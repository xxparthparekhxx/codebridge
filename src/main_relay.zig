//! codebridge-relay: passes tool calls from a chat app to the user's own PC.
const std = @import("std");
const httpz = @import("httpz");
const Db = @import("db.zig").Db;
const Hub = @import("hub.zig").Hub;
const Limiter = @import("limiter.zig").Limiter;
const util = @import("util.zig");
const web = @import("web.zig");

pub const std_options: std.Options = .{
    .log_level = .info,
    .log_scope_levels = &.{.{ .scope = .websocket, .level = .err }},
};

const Usage = @import("usage.zig").Usage;

// Each connected computer holds one socket, and so does each tool call in progress.
// The open-file limit must be above the sum: 70,000 is a good value.
const max_computers = 40_000;
const max_calls = 15_000;
const threads = 128;

const usage =
    \\codebridge-relay serve              run the relay
    \\codebridge-relay invite [count]     print new invite codes
    \\codebridge-relay block <username>   stop an account from being used
    \\codebridge-relay unblock <username>
    \\codebridge-relay stats              accounts, and the busiest ones today
    \\codebridge-relay backup <file>      copy the database, also while the relay runs
    \\
    \\Settings (environment):
    \\  PUBLIC_URL      the address people use, such as https://codebridge.example.com
    \\  PORT            port on this machine (8790)
    \\  UNIX_SOCKET     listen on this socket file instead of a port
    \\  DATA_DIR        where the database goes (data)
    \\  TRUST_PROXY=1   behind Cloudflare: take visitors' addresses from CF-Connecting-IP
    \\  CALLS_PER_MINUTE  tool calls per account (120); the daily limit is 50 times that
    \\  OPEN_SIGNUP=1   anyone can make an account; otherwise an invite code is needed
    \\
;

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const arena = init.arena.allocator();
    const env = init.environ_map;
    // Everything the relay creates is readable by its own user only. A socket file must also be open to
    // the tunnel, which shares the relay's group, so then DATA_DIR itself has to be private.
    _ = std.c.umask(if (env.get("UNIX_SOCKET") == null) 0o077 else 0o007);

    const args = try init.minimal.args.toSlice(arena);
    const cmd: []const u8 = if (args.len > 1) args[1] else "";

    const dir = env.get("DATA_DIR") orelse "data";
    try std.Io.Dir.cwd().createDirPath(io, dir);
    var db = try Db.open(io, try std.fmt.allocPrintSentinel(arena, "{s}/relay.db", .{dir}, 0));
    defer db.close();

    if (std.mem.eql(u8, cmd, "invite")) {
        const n = if (args.len > 2) try std.fmt.parseInt(usize, args[2], 10) else 1;
        for (0..@min(n, 1000)) |_| {
            const code = try util.randomToken(io);
            _ = try db.exec("INSERT INTO invites (hash, created) VALUES (?,?)", .{ util.sha256(code[0..22]), util.now(io) });
            try print(io, arena, "{s}\n", .{code[0..22]});
        }
        return;
    }
    if (std.mem.eql(u8, cmd, "block") or std.mem.eql(u8, cmd, "unblock")) {
        if (args.len < 3) return print(io, arena, usage, .{});
        const n = try db.exec("UPDATE users SET blocked = ? WHERE username = ?", .{ std.mem.eql(u8, cmd, "block"), args[2] });
        return print(io, arena, "{s}\n", .{if (n == 1) "done" else "no such user"});
    }
    if (std.mem.eql(u8, cmd, "backup")) {
        if (args.len < 3) return print(io, arena, usage, .{});
        const part = try std.fmt.allocPrint(arena, "{s}.part", .{args[2]});
        std.Io.Dir.cwd().deleteFile(io, part) catch {};
        _ = try db.exec("VACUUM INTO ?", .{part});
        return std.Io.Dir.cwd().rename(part, std.Io.Dir.cwd(), args[2], io);
    }
    if (std.mem.eql(u8, cmd, "stats")) {
        const Counts = struct { users: i64, blocked: i64, computers: i64, apps: i64 };
        const n = (try db.one(Counts, arena, "SELECT (SELECT count(*) FROM users), (SELECT count(*) FROM users WHERE blocked), (SELECT count(*) FROM devices), (SELECT count(DISTINCT user_id) FROM oauth_tokens)", .{})).?;
        try print(io, arena, "accounts: {d} ({d} blocked)\nlinked computers: {d}\naccounts with a chat app: {d}\n\nbusiest today:\n", .{ n.users, n.blocked, n.computers, n.apps });
        const Busy = struct { name: []const u8, calls: i64, errors: i64, mb: i64 };
        for (try db.all(Busy, arena, "SELECT u.username, sum(s.calls), sum(s.errors), sum(s.bytes) / 1000000 FROM usage s JOIN users u ON u.id = s.user_id WHERE s.day = ? GROUP BY u.id ORDER BY 2 DESC LIMIT 20", .{@divTrunc(util.now(io), 86400)})) |b|
            try print(io, arena, "  {s}: {d} calls, {d} errors, {d} MB\n", .{ b.name, b.calls, b.errors, b.mb });
        return;
    }
    if (!std.mem.eql(u8, cmd, "serve")) return print(io, arena, usage, .{});

    const port = try std.fmt.parseInt(u16, env.get("PORT") orelse "8790", 10);
    const public_url = std.mem.trimEnd(u8, env.get("PUBLIC_URL") orelse try std.fmt.allocPrint(arena, "http://localhost:{d}", .{port}), "/");

    var usage_totals: Usage = .{ .io = io, .gpa = init.gpa, .db = &db };
    var hub: Hub = .{ .io = io, .gpa = init.gpa, .usage = &usage_totals, .max_sessions = max_computers, .max_waiting = max_calls };
    var limiter: Limiter = .{ .io = io, .gpa = init.gpa };
    const dummy = try arena.alloc(u8, 160);
    var app: web.App = .{
        .io = io,
        .gpa = init.gpa,
        .db = &db,
        .hub = &hub,
        .limiter = &limiter,
        .public_url = public_url,
        .secure = std.mem.startsWith(u8, public_url, "https://"),
        .trust_proxy = isOn(env.get("TRUST_PROXY")),
        .allow_local_redirects = isOn(env.get("ALLOW_LOCAL_REDIRECTS")),
        .calls_per_minute = try std.fmt.parseInt(u32, env.get("CALLS_PER_MINUTE") orelse "120", 10),
        .site = try .init(arena, public_url, std.mem.eql(u8, public_url, @import("platform.zig").default_relay)),
        .open_signup = isOn(env.get("OPEN_SIGNUP")),
        .dummy_hash = try web.hashPasswordWith(init.gpa, io, &try util.randomToken(io), dummy),
    };

    var server = try httpz.Server(*web.App).init(io, init.gpa, .{
        // Either way, only programs on this machine can reach it.
        .address = if (env.get("UNIX_SOCKET")) |path| .{ .unix = path } else .localhost(port),
        .thread_pool = .{ .count = threads },
        .workers = .{ .max_conn = 60_000 },
        .request = .{ .max_body_size = 4 * 1024 * 1024, .buffer_size = 16 * 1024, .max_form_count = 16 },
        .response = .{ .max_header_count = 24 },
        .timeout = .{ .request = 30, .keepalive = 90 },
        .websocket = .{ .max_message_size = 4 * 1024 * 1024 },
    }, &app);
    defer server.deinit();
    web.addRoutes(try server.router(.{}));

    (try std.Thread.spawn(.{}, Hub.reapLoop, .{&hub})).detach();
    (try std.Thread.spawn(.{}, pruneLoop, .{ io, &db, &limiter })).detach();
    (try std.Thread.spawn(.{}, Usage.saveLoop, .{&usage_totals})).detach();
    try confine();
    std.log.info("relay started, public address {s}", .{public_url});
    try server.listen();
}

/// On OpenBSD, gives up everything the relay doesn't need. It never opens a network connection itself.
fn confine() !void {
    if (@import("builtin").os.tag != .openbsd) return;
    const bsd = struct {
        extern "c" fn pledge(?[*:0]const u8, ?[*:0]const u8) c_int;
    };
    if (bsd.pledge("stdio rpath wpath cpath flock fattr inet unix", null) != 0) return error.PledgeFailed;
}

fn isOn(v: ?[]const u8) bool {
    return std.mem.eql(u8, v orelse "", "1");
}

fn print(io: std.Io, arena: std.mem.Allocator, comptime fmt: []const u8, args: anytype) !void {
    try std.Io.File.stdout().writeStreamingAll(io, try std.fmt.allocPrint(arena, fmt, args));
}

fn pruneLoop(io: std.Io, db: *Db, limiter: *Limiter) void {
    while (true) {
        const t = util.now(io);
        limiter.clean();
        inline for (.{ "sessions", "device_codes", "oauth_codes", "oauth_tokens" }) |table|
            _ = db.exec("DELETE FROM " ++ table ++ " WHERE expires < ?", .{t}) catch {};
        _ = db.exec("DELETE FROM usage WHERE day < ?", .{@divTrunc(t, 86400) - 30}) catch {};
        // Chat apps that registered but nobody has access through any more.
        _ = db.exec("DELETE FROM oauth_clients WHERE created < ? AND id NOT IN (SELECT client_id FROM oauth_tokens)", .{t - 86400}) catch {};
        io.sleep(.fromSeconds(3600), .awake) catch return;
    }
}

test {
    _ = @import("db.zig");
    _ = @import("util.zig");
    _ = @import("hub.zig");
    _ = @import("mcp.zig");
    _ = @import("limiter.zig");
    _ = @import("usage.zig");
    _ = @import("web.zig");
}
