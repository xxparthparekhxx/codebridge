//! codebridge: runs on the user's PC, in one project folder, and does what the chat app asks.
const std = @import("std");
const websocket = @import("httpz").websocket;
const platform = @import("platform.zig");
const sandbox = @import("sandbox.zig");
const tools = @import("tools.zig");
const util = @import("util.zig");
const terminal = @import("terminal.zig");
const Io = std.Io;
const Allocator = std.mem.Allocator;

pub const std_options: std.Options = .{
    .log_level = .err,
    .log_scope_levels = &.{.{ .scope = .websocket, .level = .err }},
};

const default_relay = platform.default_relay;
const max_message = 4 * 1024 * 1024;

const usage =
    \\codebridge login [--relay URL]     link this computer to your account
    \\codebridge start [FOLDER]          connect a project folder (default: this folder)
    \\codebridge logout                  forget the login on this computer
    \\codebridge version
    \\
    \\Options for start:
    \\  --no-network       commands can't use the internet
    \\  --allow-secrets    let the chat see files like .env
    \\  --readable FOLDER  let commands read another folder (can be repeated)
    \\
;

const Config = struct { relay: []const u8, token: []const u8, mcp_url: []const u8 };

const Cli = struct {
    io: Io,
    gpa: Allocator,
    arena: Allocator,
    term: *terminal.Terminal,
    home: []const u8,
    state_dir: []const u8,

    fn configPath(self: *Cli) ![]const u8 {
        return std.fs.path.join(self.arena, &.{ self.state_dir, "login.json" });
    }

    fn die(self: *Cli, comptime fmt: []const u8, args: anytype) noreturn {
        self.term.print(fmt ++ "\n", args);
        std.process.exit(1);
    }
};

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);
    var term: terminal.Terminal = .{ .io = io, .gpa = init.gpa, .interactive = (Io.File.stdin().isTty(io) catch false) and (Io.File.stdout().isTty(io) catch false) };
    platform.setup();
    const home = platform.homeDir(init.environ_map) orelse {
        term.print("Can't find your home folder.\n", .{});
        std.process.exit(1);
    };
    var cli: Cli = .{ .io = io, .gpa = init.gpa, .arena = arena, .term = &term, .home = home, .state_dir = try platform.stateDir(arena, init.environ_map, home) };

    const cmd: []const u8 = if (args.len > 1) args[1] else "";
    const rest = args[@min(args.len, 2)..];
    if (std.mem.eql(u8, cmd, "login")) return login(&cli, rest, init.environ_map);
    if (std.mem.eql(u8, cmd, "start")) return start(&cli, rest, init.environ_map);
    if (std.mem.eql(u8, cmd, "logout")) {
        Io.Dir.cwd().deleteFile(io, try cli.configPath()) catch {};
        return term.print("Logged out on this computer. You can also remove it on your account page.\n", .{});
    }
    if (std.mem.eql(u8, cmd, "version") or std.mem.eql(u8, cmd, "--version")) return term.print("{s}\n", .{platform.version});
    term.print(usage, .{});
    if (cmd.len > 0 and !std.mem.eql(u8, cmd, "help") and !std.mem.eql(u8, cmd, "--help")) std.process.exit(1);
}

// ---------------------------------------------------------------- login

fn post(cli: *Cli, url: []const u8, body: []const u8) !struct { status: u16, body: []const u8 } {
    var client: std.http.Client = .{ .allocator = cli.gpa, .io = cli.io };
    defer client.deinit();
    var out: Io.Writer.Allocating = .init(cli.arena);
    const r = try client.fetch(.{
        .location = .{ .url = url },
        .method = .POST,
        .payload = body,
        .response_writer = &out.writer,
        .redirect_behavior = .not_allowed,
        .headers = .{ .content_type = .{ .override = "application/json" }, .user_agent = .{ .override = platform.user_agent } },
    });
    return .{ .status = @intFromEnum(r.status), .body = out.written() };
}

fn login(cli: *Cli, args: []const [:0]const u8, env: *const std.process.Environ.Map) !void {
    const a = cli.arena;
    var relay: []const u8 = default_relay;
    if (args.len == 2 and std.mem.eql(u8, args[0], "--relay")) relay = std.mem.trimEnd(u8, args[1], "/") else if (args.len != 0) cli.die("{s}", .{usage});
    if (!std.mem.startsWith(u8, relay, "https://") and !isLocal(relay)) cli.die("The relay address must start with https://", .{});

    var name_buf: [256]u8 = undefined;
    const name = platform.computerName(env, &name_buf);
    const started = post(cli, try std.fmt.allocPrint(a, "{s}/api/device/start", .{relay}), try std.fmt.allocPrint(a, "{f}", .{std.json.fmt(.{ .name = name }, .{})})) catch |err|
        cli.die("Can't reach {s} ({t}).", .{ relay, err });
    const Start = struct { device_code: []const u8, user_code: []const u8, url: []const u8, expires_in: i64 };
    if (started.status != 200) cli.die("The relay refused the login (status {d}). Try again later.", .{started.status});
    const s = try std.json.parseFromSliceLeaky(Start, a, started.body, .{ .ignore_unknown_fields = true });
    cli.term.print("Open this page and check that the code matches:\n\n  {s}\n\n  Code: {s}\n\nWaiting...\n", .{ try terminal.clean(a, s.url, 500), try terminal.clean(a, s.user_code, 40) });

    const Poll = struct { status: []const u8, token: []const u8 = "", mcp_url: []const u8 = "" };
    const body = try std.fmt.allocPrint(a, "{f}", .{std.json.fmt(.{ .device_code = s.device_code }, .{})});
    const url = try std.fmt.allocPrint(a, "{s}/api/device/poll", .{relay});
    const deadline = util.nowMs(cli.io) + s.expires_in * 1000;
    while (util.nowMs(cli.io) < deadline) {
        cli.io.sleep(.fromSeconds(2), .awake) catch {};
        const r = post(cli, url, body) catch continue;
        if (r.status == 410) break;
        if (r.status != 200) continue;
        const p = std.json.parseFromSliceLeaky(Poll, a, r.body, .{ .ignore_unknown_fields = true }) catch continue;
        if (!std.mem.eql(u8, p.status, "ok")) continue;
        try Io.Dir.cwd().createDirPath(cli.io, cli.state_dir);
        const f = try Io.Dir.cwd().createFile(cli.io, try cli.configPath(), .{ .permissions = platform.private_file });
        defer f.close(cli.io);
        try f.writeStreamingAll(cli.io, try std.fmt.allocPrint(a, "{f}\n", .{std.json.fmt(Config{ .relay = relay, .token = p.token, .mcp_url = p.mcp_url }, .{})}));
        return cli.term.print("Linked.\n\nAdd this link as a custom connector in your chat app:\n\n  {s}\n\nThen run `codebridge start` in a project folder.\n", .{try terminal.clean(a, p.mcp_url, 500)});
    }
    cli.die("The login expired. Run `codebridge login` again.", .{});
}

fn isLocal(url: []const u8) bool {
    return std.mem.startsWith(u8, url, "http://localhost:") or std.mem.startsWith(u8, url, "http://127.0.0.1:");
}

// ---------------------------------------------------------------- start

const Link = struct {
    io: Io,
    gpa: Allocator,
    term: *terminal.Terminal,
    tools: *tools.Tools,
    /// Guards `client`, which is replaced on every reconnect.
    lock: Io.Mutex = .init,
    client: ?*websocket.Client = null,

    fn send(self: *Link, client: *websocket.Client, op: enum { text, ping }, data: []u8) void {
        self.lock.lockUncancelable(self.io);
        defer self.lock.unlock(self.io);
        // An answer for an old connection means nothing to the new one.
        if (self.client != client) return;
        (if (op == .text) client.writeText(data) else client.writePing(data)) catch {};
    }

    fn pingLoop(self: *Link) void {
        while (true) {
            self.io.sleep(.fromSeconds(25), .awake) catch return;
            self.lock.lockUncancelable(self.io);
            defer self.lock.unlock(self.io);
            var beat = "hb".*;
            if (self.client) |c| c.writePing(&beat) catch {};
        }
    }

    fn handle(self: *Link, client: *websocket.Client, raw: []u8) void {
        defer self.gpa.free(raw);
        var arena_state = std.heap.ArenaAllocator.init(self.gpa);
        defer arena_state.deinit();
        const a = arena_state.allocator();
        const Msg = struct { id: u64, tool: []const u8, args: std.json.Value };
        const m = std.json.parseFromSliceLeaky(Msg, a, raw, .{ .ignore_unknown_fields = true }) catch return;
        self.term.print("  {s} {s}\n", .{ terminal.clean(a, m.tool, 40) catch "", summary(a, m.args) catch "" });
        const r = self.tools.call(a, m.tool, m.args);
        const out = std.fmt.allocPrint(a, "{f}", .{std.json.fmt(.{ .id = m.id, .text = r.text, .is_error = r.is_error }, .{})}) catch return;
        if (out.len <= max_message) return self.send(client, .text, out);
        const short = std.fmt.allocPrint(a, "{f}", .{std.json.fmt(.{ .id = m.id, .text = "Error: the result is too large. Ask for less at once.", .is_error = true }, .{})}) catch return;
        self.send(client, .text, short);
    }
};

/// One line for the user's terminal showing what the chat is touching.
fn summary(a: Allocator, args: std.json.Value) ![]const u8 {
    if (args != .object) return "";
    for ([_][]const u8{ "command", "path", "source", "job_id", "id", "content", "name" }) |k|
        if (args.object.get(k)) |v| if (v == .string) return terminal.clean(a, v.string, 160);
    const files = args.object.get("files") orelse return "";
    if (files != .array) return "";
    var out: std.ArrayList(u8) = .empty;
    for (files.array.items) |f| if (f == .object) if (f.object.get("path")) |p| if (p == .string) {
        if (out.items.len > 0) try out.appendSlice(a, ", ");
        try out.appendSlice(a, p.string);
    };
    return terminal.clean(a, out.items, 160);
}

fn start(cli: *Cli, args: []const [:0]const u8, parent_env: *std.process.Environ.Map) !void {
    const io = cli.io;
    const a = cli.arena;
    var folder: []const u8 = ".";
    var network = true;
    var show_secrets = false;
    var readable: std.ArrayList([]const u8) = .empty;
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const x = args[i];
        if (std.mem.eql(u8, x, "--no-network")) network = false else if (std.mem.eql(u8, x, "--allow-secrets")) show_secrets = true else if (std.mem.eql(u8, x, "--readable") and i + 1 < args.len) {
            i += 1;
            try readable.append(a, Io.Dir.cwd().realPathFileAlloc(io, args[i], a) catch cli.die("Can't find {s}", .{args[i]}));
        } else if (x.len > 0 and x[0] == '-') cli.die("{s}", .{usage}) else folder = x;
    }

    const raw = Io.Dir.cwd().readFileAlloc(io, try cli.configPath(), a, .limited(64 * 1024)) catch cli.die("This computer isn't linked yet. Run `codebridge login` first.", .{});
    const cfg = std.json.parseFromSliceLeaky(Config, a, raw, .{ .ignore_unknown_fields = true }) catch cli.die("The saved login is damaged. Run `codebridge login` again.", .{});

    const root: []const u8 = Io.Dir.cwd().realPathFileAlloc(io, folder, a) catch cli.die("Can't find {s}", .{folder});
    const real_home: []const u8 = Io.Dir.cwd().realPathFileAlloc(io, cli.home, a) catch cli.home;
    // Sharing the home folder, or anything above it, would share every key and project in it.
    if (std.fs.path.dirname(root) == null or platform.within(real_home, root))
        cli.die("{s} contains your whole home folder. Choose a project folder inside it.", .{root});
    const state: []const u8 = Io.Dir.cwd().realPathFileAlloc(io, cli.state_dir, a) catch cli.state_dir;
    if (platform.within(state, root) or platform.within(root, state)) cli.die("{s} holds Codebridge's own login. Choose another folder.", .{root});
    cli.state_dir = state;
    const root_dir = Io.Dir.cwd().openDir(io, root, .{ .iterate = true }) catch cli.die("{s} is not a folder.", .{root});
    pruneBackups(cli) catch {};

    var env: std.process.Environ.Map = .init(a);
    for (platform.env_names) |k| if (parent_env.get(k)) |v| try env.put(k, v);
    const sandboxed = sandbox.available(cli.gpa, io);
    const is_mac = @import("builtin").os.tag == .macos;
    if (is_mac and sandboxed) {
        // Linux puts a separate folder in place of the home folder. Here commands are pointed to it.
        const fake = try sandbox.homeFor(a, cli.state_dir);
        try env.put("HOME", fake);
        try env.put("TMPDIR", try std.fs.path.join(a, &.{ fake, "tmp" }));
    } else try env.put("HOME", cli.home);
    try env.put("TERM", "dumb");
    try env.put("CI", "1");
    // The user's git settings aren't visible in the sandbox, so pass just the name for commits.
    inline for (.{ .{ "user.name", "NAME" }, .{ "user.email", "EMAIL" } }) |pair| {
        if (std.process.run(a, io, .{ .argv = &.{ "git", "config", "--global", "--get", pair[0] } })) |r| {
            const v = std.mem.trim(u8, r.stdout, "\r\n ");
            if (v.len > 0) {
                try env.put("GIT_AUTHOR_" ++ pair[1], v);
                try env.put("GIT_COMMITTER_" ++ pair[1], v);
            }
        } else |_| {}
    }

    var t: tools.Tools = .{
        .io = io,
        .gpa = cli.gpa,
        .term = cli.term,
        .root = root,
        .root_dir = root_dir,
        .home = cli.home,
        .state_dir = cli.state_dir,
        .env = &env,
        .sandboxed = sandboxed,
        .network = network,
        .show_secrets = show_secrets,
        .readable = readable.items,
    };
    cli.term.print("Project: {s}\n{s}\n", .{ root, if (sandboxed)
        "Commands run in a sandbox and can only change this folder."
    else if (platform.windows)
        "You'll be asked here before every command, because Windows has no sandbox for them.\nFor fewer questions, run Codebridge inside WSL."
    else
        "The sandbox isn't available, so you'll be asked here before every command.\nTo fix this, install bubblewrap. On Ubuntu, see " ++ default_relay ++ "/help#sandbox" });
    try cli.term.start();

    var link: Link = .{ .io = io, .gpa = cli.gpa, .term = cli.term, .tools = &t };
    (try std.Thread.spawn(.{}, Link.pingLoop, .{&link})).detach();
    // Everyone loses the connection at once when the relay restarts, so the waits are spread out.
    var wait_ms: i64 = 4000;
    while (true) {
        const began = util.nowMs(io);
        const end = session(cli, &link, cfg) catch |err| blk: {
            cli.term.print("Can't connect ({t}).\n", .{err});
            break :blk .lost;
        };
        switch (end) {
            .replaced => cli.die("Another computer or folder connected with this account, so this one stopped.", .{}),
            .revoked => cli.die("This computer isn't linked any more. Run `codebridge login` to link it again.", .{}),
            .lost => {},
        }
        if (util.nowMs(io) - began > 60_000) wait_ms = 4000;
        var r: [8]u8 = undefined;
        io.random(&r);
        const pause = @divTrunc(wait_ms, 4) + @as(i64, @intCast(std.mem.readInt(u64, &r, .little) % @as(u64, @intCast(wait_ms))));
        cli.term.print("Disconnected. Trying again in {d}s...\n", .{@divTrunc(pause + 999, 1000)});
        io.sleep(.fromMilliseconds(pause), .awake) catch {};
        wait_ms = @min(wait_ms * 2, 60_000);
    }
}

const End = enum { lost, replaced, revoked };

fn session(cli: *Cli, link: *Link, cfg: Config) !End {
    const io = cli.io;
    const uri = try std.Uri.parse(cfg.relay);
    const tls = std.mem.eql(u8, uri.scheme, "https");
    if (!tls and !isLocal(cfg.relay)) return error.InsecureRelay;
    const host = (try uri.getHostAlloc(cli.arena)).bytes;

    const client = try cli.gpa.create(websocket.Client);
    client.* = websocket.Client.init(io, cli.gpa, .{ .host = host, .port = uri.port orelse @as(u16, if (tls) 443 else 80), .tls = tls, .max_size = max_message }) catch |err| {
        cli.gpa.destroy(client);
        return err;
    };
    // Tool calls that are still running may hold this pointer to compare it, so the small struct is kept.
    defer {
        link.lock.lockUncancelable(io);
        link.client = null;
        client.deinit();
        link.lock.unlock(io);
    }
    const headers = try std.fmt.allocPrint(cli.gpa, "Host: {s}\r\nUser-Agent: {s}\r\nAuthorization: Bearer {s}", .{ host, platform.user_agent, cfg.token });
    defer cli.gpa.free(headers);
    client.handshake("/connect", .{ .timeout_ms = 15_000, .headers = headers }) catch |err| {
        return if (try isUnlinked(cli, cfg)) .revoked else err;
    };
    link.lock.lockUncancelable(io);
    link.client = client;
    link.lock.unlock(io);
    cli.term.print("Connected. Leave this open and go to your chat app.\n", .{});

    // Our heartbeat gets an answer every 25 seconds, so a longer silence means the connection is dead.
    try client.readTimeout(70_000);
    while (true) {
        const m = (client.read() catch return .lost) orelse return .lost;
        defer client.done(m);
        switch (m.type) {
            .text, .binary => {
                const Note = struct { type: []const u8 = "" };
                if (std.json.parseFromSlice(Note, cli.gpa, m.data, .{ .ignore_unknown_fields = true })) |n| {
                    defer n.deinit();
                    if (std.mem.eql(u8, n.value.type, "replaced")) return .replaced;
                    if (std.mem.eql(u8, n.value.type, "revoked")) return .revoked;
                } else |_| {}
                const copy = try cli.gpa.dupe(u8, m.data);
                (std.Thread.spawn(.{}, Link.handle, .{ link, client, copy }) catch |err| {
                    cli.gpa.free(copy);
                    return err;
                }).detach();
            },
            .ping => {
                const copy = try cli.gpa.dupe(u8, m.data);
                defer cli.gpa.free(copy);
                link.lock.lockUncancelable(io);
                defer link.lock.unlock(io);
                client.writePong(copy) catch {};
            },
            .pong => {},
            .close => return .lost,
        }
    }
}

/// After a refused connection: was this computer removed, or is the relay just unavailable?
fn isUnlinked(cli: *Cli, cfg: Config) !bool {
    var client: std.http.Client = .{ .allocator = cli.gpa, .io = cli.io };
    defer client.deinit();
    const auth = try std.fmt.allocPrint(cli.gpa, "Bearer {s}", .{cfg.token});
    defer cli.gpa.free(auth);
    const url = try std.fmt.allocPrint(cli.gpa, "{s}/connect", .{cfg.relay});
    defer cli.gpa.free(url);
    const r = client.fetch(.{ .location = .{ .url = url }, .redirect_behavior = .not_allowed, .headers = .{ .authorization = .{ .override = auth }, .user_agent = .{ .override = platform.user_agent } } }) catch return false;
    return r.status == .unauthorized;
}

/// Backups and command logs are kept for 7 days.
fn pruneBackups(cli: *Cli) !void {
    const io = cli.io;
    const cutoff = util.now(io) - 7 * 86400;
    for ([_][]const u8{ "backups", "jobs" }) |sub| {
        var d = Io.Dir.cwd().openDir(io, try std.fs.path.join(cli.arena, &.{ cli.state_dir, sub }), .{ .iterate = true }) catch continue;
        defer d.close(io);
        var old: std.ArrayList([]const u8) = .empty;
        var it = d.iterate();
        while (try it.next(io)) |e| {
            const st = d.statFile(io, e.name, .{ .follow_symlinks = false }) catch continue;
            if (st.mtime.toSeconds() < cutoff) try old.append(cli.arena, try cli.arena.dupe(u8, e.name));
        }
        for (old.items) |name| d.deleteTree(io, name) catch {};
    }
}

test {
    _ = platform;
    _ = sandbox;
    _ = tools;
    _ = terminal;
}
