//! The tools a chat app can use, run on the user's PC. The relay is not trusted here: every argument
//! is checked again, and every path must end up inside the project folder.
const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const Value = std.json.Value;
const platform = @import("platform.zig");
const sandbox = @import("sandbox.zig");
const util = @import("util.zig");
const Terminal = @import("terminal.zig").Terminal;

const max_file = 512 * 1024;
const max_edit_file = 8 * 1024 * 1024;
const max_output = 100 * 1024;
const max_log = 200 * 1024 * 1024;
const max_reply = 1024 * 1024;
const max_running_jobs = 10;

const skip_dirs = [_][]const u8{ "node_modules", ".git", ".venv", "venv", "__pycache__", ".cache", "dist", "build", ".next", "target", ".gradle", ".zig-cache", "zig-out" };

pub const Reply = struct { text: []const u8, is_error: bool };

const Job = struct {
    id: [8]u8,
    command: []const u8,
    argv: []const []const u8,
    cwd: []const u8,
    log_path: []const u8,
    started_ms: i64,
    limit_ms: i64,
    /// Set once the program has started or failed to.
    started: Io.Event = .unset,
    done: Io.Event = .unset,
    group: ?platform.Group = null,
    ended_ms: i64 = 0,
    exit_code: i32 = -1,
    stopped: std.atomic.Value(Stop) = .init(.no),

    const Stop = enum(u8) { no, time, output, asked };
};

pub const Tools = struct {
    io: Io,
    gpa: Allocator,
    term: *Terminal,
    /// Real path of the project folder.
    root: []const u8,
    root_dir: Io.Dir,
    home: []const u8,
    state_dir: []const u8,
    env: *const std.process.Environ.Map,
    sandboxed: bool,
    network: bool,
    show_secrets: bool,
    readable: []const []const u8,
    lock: Io.Mutex = .init,
    jobs: std.ArrayList(*Job) = .empty,

    pub fn call(self: *Tools, arena: Allocator, name: []const u8, args: Value) Reply {
        var c: Call = .{ .t = self, .a = arena };
        const table = .{
            .{ "project_info", projectInfo },     .{ "list_directory", listDirectory }, .{ "read_files", readFiles },
            .{ "search_files", searchFiles },     .{ "edit_files", editFiles },         .{ "write_file", writeFile },
            .{ "move_path", movePath },           .{ "delete_path", deletePath },       .{ "run_command", runCommand },
            .{ "job_status", jobStatus },         .{ "job_kill", jobKill },             .{ "next_todo", nextTodo },
            .{ "finish_todo", finishTodo },
        };
        inline for (table) |row| if (std.mem.eql(u8, name, row[0])) {
            const Args = @typeInfo(@TypeOf(row[1])).@"fn".params[1].type.?;
            const parsed = std.json.parseFromValueLeaky(Args, arena, args, .{}) catch
                return .{ .text = "Error: the arguments don't match this tool's schema.", .is_error = true };
            const text = row[1](&c, parsed) catch |err| return .{
                .text = if (err == error.Told) c.why else std.fmt.allocPrint(arena, "Error: {s}", .{explain(err)}) catch "Error",
                .is_error = true,
            };
            return .{ .text = text, .is_error = c.is_error };
        };
        return .{ .text = "Error: unknown tool.", .is_error = true };
    }
};

fn explain(err: anyerror) []const u8 {
    return switch (err) {
        error.FileNotFound => "not found.",
        error.AccessDenied, error.PermissionDenied => "permission denied.",
        error.NotDir => "that is not a folder.",
        error.IsDir => "that is a folder.",
        error.NoSpaceLeft => "the disk is full.",
        error.SymLinkLoop => "that is a link, which isn't followed here.",
        else => @errorName(err),
    };
}

const Call = struct {
    t: *Tools,
    a: Allocator,
    why: []const u8 = "",
    is_error: bool = false,

    fn fail(c: *Call, comptime fmt: []const u8, args: anytype) error{ Told, OutOfMemory } {
        c.why = std.fmt.allocPrint(c.a, "Error: " ++ fmt, args) catch return error.OutOfMemory;
        return error.Told;
    }

    fn inside(c: *Call, abs: []const u8) bool {
        return platform.within(abs, c.t.root);
    }

    fn relative(c: *Call, abs: []const u8) []const u8 {
        return if (abs.len == c.t.root.len) "." else abs[c.t.root.len + 1 ..];
    }

    /// Turns a path from the chat into a real path relative to the project, with links followed and checked.
    fn resolve(c: *Call, p: []const u8) ![]const u8 {
        if (std.mem.indexOfScalar(u8, p, 0) != null) return c.fail("bad path.", .{});
        const abs = try std.fs.path.resolve(c.a, &.{ c.t.root, if (p.len == 0) "." else p });
        if (!c.inside(abs)) return c.fail("{s} is outside the project folder.", .{p});
        if (platform.oddName(c.relative(abs))) return c.fail("{s} has a name that Windows treats specially.", .{p});
        var existing: []const u8 = abs;
        const real = while (true) {
            if (Io.Dir.realPathFileAbsoluteAlloc(c.t.io, existing, c.a)) |r| break @as([]const u8, r) else |err| {
                if (err != error.FileNotFound and err != error.NotDir) return err;
                // A link to something that doesn't exist yet could lead outside once it is created.
                if (Io.Dir.cwd().statFile(c.t.io, existing, .{ .follow_symlinks = false })) |_| return c.fail("{s} goes through a broken link.", .{p}) else |_| {}
                existing = std.fs.path.dirname(existing) orelse return err;
            }
        };
        const full = try std.mem.concat(c.a, u8, &.{ real, abs[existing.len..] });
        if (!c.inside(full)) return c.fail("{s} leads outside the project folder.", .{p});
        const rel = c.relative(full);
        if (isGit(rel)) return c.fail("the .git folder can't be accessed directly. Use git commands instead.", .{});
        if (!c.t.show_secrets and isSecret(std.fs.path.basename(rel))) return c.fail("{s} may hold passwords or keys, so it is blocked. The user can restart with --allow-secrets if they want to share it.", .{p});
        return rel;
    }

    const Place = struct { dir: Io.Dir, name: []const u8 };

    /// Opens the folder that holds a resolved path, one step at a time and never through a link. A command
    /// running at the same time could have put a link there after the path was checked.
    fn place(c: *Call, rel: []const u8, make: bool) !Place {
        const io = c.t.io;
        var dir = try c.t.root_dir.openDir(io, ".", .{ .iterate = true });
        errdefer dir.close(io);
        var rest = rel;
        while (std.mem.indexOfAny(u8, rest, if (platform.windows) "/\\" else "/")) |i| {
            const step = rest[0..i];
            rest = rest[i + 1 ..];
            const next = dir.openDir(io, step, .{ .follow_symlinks = false }) catch |err| blk: {
                if (err != error.FileNotFound or !make) return err;
                dir.createDir(io, step, .default_dir) catch |e| if (e != error.PathAlreadyExists) return e;
                break :blk try dir.openDir(io, step, .{ .follow_symlinks = false });
            };
            dir.close(io);
            dir = next;
        }
        return .{ .dir = dir, .name = rest };
    }

    fn stat(c: *Call, rel: []const u8) !Io.File.Stat {
        const at = try c.place(rel, false);
        defer at.dir.close(c.t.io);
        return at.dir.statFile(c.t.io, at.name, .{ .follow_symlinks = false });
    }

    /// Like `resolve`, but if the path is itself a link, gives the link and not what it points to.
    fn resolveEntry(c: *Call, p: []const u8) ![]const u8 {
        const abs = try std.fs.path.resolve(c.a, &.{ c.t.root, p });
        if (!c.inside(abs) or abs.len == c.t.root.len) return c.fail("{s} must be inside the project folder.", .{p});
        const parent = try c.resolve(std.fs.path.dirname(abs).?);
        const name = std.fs.path.basename(abs);
        const rel = if (std.mem.eql(u8, parent, ".")) name else try std.fs.path.join(c.a, &.{ parent, name });
        if (platform.oddName(rel)) return c.fail("{s} has a name that Windows treats specially.", .{p});
        if (isGit(rel)) return c.fail("the .git folder can't be accessed directly. Use git commands instead.", .{});
        if (!c.t.show_secrets and isSecret(name)) return c.fail("{s} may hold passwords or keys, so it is blocked.", .{p});
        return rel;
    }

    fn read(c: *Call, rel: []const u8, max: usize) ![]u8 {
        const at = try c.place(rel, false);
        defer at.dir.close(c.t.io);
        return c.readAt(at, rel, max);
    }

    fn readAt(c: *Call, at: Place, rel: []const u8, max: usize) ![]u8 {
        const io = c.t.io;
        // Checked before opening: opening a pipe would hang.
        const st = try at.dir.statFile(io, at.name, .{ .follow_symlinks = false });
        if (st.kind == .directory) return error.IsDir;
        if (st.kind != .file) return c.fail("{s} is not a regular file.", .{rel});
        var f = try at.dir.openFile(io, at.name, .{ .follow_symlinks = false });
        defer f.close(io);
        // Zig 0.16 opens the file this way on Windows when it must not follow links, but forgets to say so.
        if (platform.windows) f.flags.nonblocking = true;
        const buf = try c.a.alloc(u8, @intCast(@min(st.size, max)));
        return buf[0..try f.readPositionalAll(io, buf, 0)];
    }

    /// Saves the current version first, so any change can be undone by hand. The new version is written
    /// beside the old one and then takes its place, so a file is never left half written.
    fn write(c: *Call, rel: []const u8, data: []const u8) !void {
        const io = c.t.io;
        const at = try c.place(rel, true);
        defer at.dir.close(io);
        var mode: Io.File.Permissions = .default_file;
        if (at.dir.statFile(io, at.name, .{ .follow_symlinks = false })) |st| {
            if (st.kind == .directory) return error.IsDir;
            if (st.kind != .file) return c.fail("{s} is not a regular file.", .{rel});
            if (!platform.windows) mode = st.permissions;
            if (st.size <= max_edit_file) {
                const copy = try c.backupPath(rel);
                try Io.Dir.cwd().createDirPath(io, std.fs.path.dirname(copy).?);
                try Io.Dir.cwd().writeFile(io, .{ .sub_path = copy, .data = try c.readAt(at, rel, max_edit_file) });
            }
        } else |err| if (err != error.FileNotFound) return err;

        const temp = try std.fmt.allocPrint(c.a, ".codebridge-{s}", .{(try util.randomToken(io))[0..12]});
        {
            const f = try at.dir.createFile(io, temp, .{ .exclusive = true });
            defer f.close(io);
            errdefer at.dir.deleteFile(io, temp) catch {};
            try f.writeStreamingAll(io, data);
            if (mode != .default_file) try f.setPermissions(io, mode);
        }
        errdefer at.dir.deleteFile(io, temp) catch {};
        try at.dir.rename(temp, at.dir, at.name, io);
    }

    fn backupPath(c: *Call, rel: []const u8) ![]const u8 {
        const stamp = Io.Timestamp.now(c.t.io, .real).toMicroseconds();
        return std.fmt.allocPrint(c.a, "{s}/backups/{d}-{s}/{s}", .{ c.t.state_dir, stamp, (try util.randomToken(c.t.io))[0..6], rel });
    }
};

fn isGit(rel: []const u8) bool {
    var it = std.mem.tokenizeAny(u8, rel, "/\\");
    while (it.next()) |part| if (std.ascii.eqlIgnoreCase(part, ".git")) return true;
    return false;
}

pub fn isSecret(name: []const u8) bool {
    const ends = std.ascii.endsWithIgnoreCase;
    const starts = std.ascii.startsWithIgnoreCase;
    if (starts(name, ".env") and (name.len == 4 or name[4] == '.')) {
        for ([_][]const u8{ ".example", ".sample", ".template", ".dist" }) |s| if (ends(name, s)) return false;
        return true;
    }
    for ([_][]const u8{ ".pem", ".key", ".p12", ".pfx", ".jks", ".keystore" }) |s| if (ends(name, s)) return true;
    for ([_][]const u8{ "id_rsa", "id_ed25519", "id_ecdsa" }) |s| if (starts(name, s) and !ends(name, ".pub")) return true;
    for ([_][]const u8{ "credentials.json", ".npmrc", ".netrc", ".pypirc", ".git-credentials" }) |s| if (std.ascii.eqlIgnoreCase(name, s)) return true;
    return false;
}

fn isSkipped(name: []const u8) bool {
    for (skip_dirs) |d| if (std.mem.eql(u8, name, d)) return true;
    return false;
}

// ---------------------------------------------------------------- looking around

const Entry = struct {
    name: []const u8,
    kind: Io.File.Kind,

    fn before(_: void, x: Entry, y: Entry) bool {
        const dx = x.kind == .directory;
        const dy = y.kind == .directory;
        return if (dx != dy) dx else std.mem.lessThan(u8, x.name, y.name);
    }
};

fn entries(c: *Call, rel: []const u8) ![]Entry {
    const io = c.t.io;
    const at = try c.place(rel, false);
    defer at.dir.close(io);
    var d = try at.dir.openDir(io, at.name, .{ .iterate = true, .follow_symlinks = false });
    defer d.close(io);
    var list: std.ArrayList(Entry) = .empty;
    var it = d.iterate();
    while (try it.next(io)) |e| {
        if (!std.unicode.utf8ValidateSlice(e.name)) continue;
        try list.append(c.a, .{ .name = try c.a.dupe(u8, e.name), .kind = e.kind });
        if (list.items.len >= 20_000) break;
    }
    std.mem.sort(Entry, list.items, {}, Entry.before);
    return list.items;
}

fn under(c: *Call, dir: []const u8, name: []const u8) ![]const u8 {
    return if (std.mem.eql(u8, dir, ".")) name else std.fs.path.join(c.a, &.{ dir, name });
}

const Tree = struct { out: std.ArrayList(u8) = .empty, lines: usize = 0, max: usize, depth: usize, hidden: bool };

fn tree(c: *Call, t: *Tree, rel: []const u8, level: usize) !void {
    for (try entries(c, rel)) |e| {
        if (!t.hidden and e.name[0] == '.') continue;
        if (t.lines >= t.max) {
            if (t.lines == t.max) try t.out.appendSlice(c.a, "... more not shown\n");
            t.lines += 1;
            return;
        }
        t.lines += 1;
        try t.out.appendNTimes(c.a, ' ', level * 2);
        try t.out.print(c.a, "{s}{s}\n", .{ e.name, switch (e.kind) {
            .directory => "/",
            .sym_link => " (link)",
            else => "",
        } });
        if (e.kind == .directory and level + 1 < t.depth and !isSkipped(e.name))
            tree(c, t, try under(c, rel, e.name), level + 1) catch |err| if (err == error.OutOfMemory) return err;
    }
}

fn projectInfo(c: *Call, _: struct {}) ![]const u8 {
    var t: Tree = .{ .max = 200, .depth = 2, .hidden = false };
    try tree(c, &t, ".", 0);
    var out: std.ArrayList(u8) = .empty;
    try out.print(c.a, "Project folder: {s}\n\n{s}\n", .{ c.t.root, t.out.items });
    const todos = openTodos(c) catch &.{};
    if (todos.len > 0) try out.print(c.a, "The todos board has {d} open task{s} that agents on this computer left. If the user asks you to work on the todos, call next_todo.\n\n", .{ todos.len, if (todos.len == 1) "" else "s" });
    if (c.t.sandboxed) {
        try out.print(c.a, "Commands run in a sandbox: they can change this folder only{s}.\n", .{if (c.t.network) ", and can use the internet" else ", and have no internet access"});
        if (!c.t.show_secrets) try out.appendSlice(c.a, "Files such as .env look empty to commands.\n");
        const job = try startJob(c, "git status --short --branch 2>/dev/null | head -n 40", ".", 10);
        job.done.waitTimeout(c.t.io, .{ .duration = .{ .raw = .fromSeconds(10), .clock = .awake } }) catch {};
        const status = try tail(c, job.log_path, 40);
        if (status.len > 0) try out.print(c.a, "\nGit status:\n{s}\n", .{status});
    } else try out.appendSlice(c.a, "There is no sandbox on this computer, so the user must approve every command in their terminal. Use as few commands as you can, and prefer the file tools.\n");
    if (platform.windows) try out.appendSlice(c.a, "This is Windows. Commands run in Windows PowerShell 5.1: separate them with ; because && doesn't work there.\n");
    return out.items;
}

fn listDirectory(c: *Call, p: struct { path: []const u8 = ".", depth: usize = 1, show_hidden: bool = false }) ![]const u8 {
    var t: Tree = .{ .max = 2000, .depth = std.math.clamp(p.depth, 1, 6), .hidden = p.show_hidden };
    try tree(c, &t, try c.resolve(p.path), 0);
    return if (t.out.items.len == 0) "(empty)" else t.out.items;
}

const FileRange = struct { path: []const u8, start_line: usize = 1, end_line: usize = std.math.maxInt(usize) };

fn readFiles(c: *Call, p: struct { files: []const FileRange }) ![]const u8 {
    if (p.files.len == 0 or p.files.len > 20) return c.fail("ask for 1 to 20 files.", .{});
    var out: std.ArrayList(u8) = .empty;
    var failed: usize = 0;
    for (p.files) |f| {
        try out.print(c.a, "=== {s}\n", .{f.path});
        readOne(c, &out, f) catch |err| switch (err) {
            error.OutOfMemory => return err,
            error.Told => {
                failed += 1;
                try out.print(c.a, "{s}\n", .{c.why});
            },
            else => {
                failed += 1;
                try out.print(c.a, "Error: {s}\n", .{explain(err)});
            },
        };
        if (out.items.len > max_reply) {
            try out.appendSlice(c.a, "... stopped here: too much for one reply. Ask for fewer files or use start_line and end_line.\n");
            break;
        }
    }
    c.is_error = failed == p.files.len;
    return out.items;
}

fn readOne(c: *Call, out: *std.ArrayList(u8), f: FileRange) !void {
    const data = try c.read(try c.resolve(f.path), max_edit_file);
    if (std.mem.indexOfScalar(u8, data, 0) != null or !std.unicode.utf8ValidateSlice(data)) return c.fail("not a text file ({d} bytes).", .{data.len});
    var it = std.mem.splitScalar(u8, data, '\n');
    var n: usize = 0;
    var shown: usize = 0;
    while (it.next()) |line| {
        n += 1;
        if (n == 1 and data.len == 0) break;
        if (it.peek() == null and line.len == 0) break; // the newline at the end of the file
        if (n < f.start_line or n > f.end_line) continue;
        if (shown + line.len > max_file) {
            try out.print(c.a, "... cut at line {d}. Use start_line to continue.\n", .{n});
            return;
        }
        shown += line.len + 1;
        try out.print(c.a, "{d}| {s}\n", .{ n, std.mem.trimEnd(u8, line, "\r") });
    }
    if (shown == 0) try out.appendSlice(c.a, "(no lines)\n");
}

const Search = struct { name: ?[]const u8, content: ?[]const u8, out: std.ArrayList(u8) = .empty, hits: usize = 0, files: usize = 0, deadline: i64 };

fn searchFiles(c: *Call, p: struct { path: []const u8 = ".", name: ?[]const u8 = null, content: ?[]const u8 = null }) ![]const u8 {
    const name: []const u8 = p.name orelse "";
    const content: []const u8 = p.content orelse "";
    if (name.len == 0 and content.len == 0) return c.fail("give a name, some content to look for, or both.", .{});
    var s: Search = .{ .name = p.name, .content = p.content, .deadline = util.nowMs(c.t.io) + 30_000 };
    try searchDir(c, &s, try c.resolve(p.path));
    if (s.hits >= 200) try s.out.appendSlice(c.a, "... more results not shown\n");
    if (util.nowMs(c.t.io) > s.deadline) try s.out.appendSlice(c.a, "... stopped after 30 seconds. Search a smaller folder.\n");
    return if (s.out.items.len == 0) "No matches." else s.out.items;
}

fn searchDir(c: *Call, s: *Search, rel: []const u8) anyerror!void {
    for (try entries(c, rel)) |e| {
        if (s.hits >= 200 or util.nowMs(c.t.io) > s.deadline) return;
        const path = try under(c, rel, e.name);
        if (e.kind == .directory) {
            if (!isSkipped(e.name)) searchDir(c, s, path) catch |err| if (err == error.OutOfMemory) return err;
            continue;
        }
        if (e.kind != .file or (!c.t.show_secrets and isSecret(e.name))) continue;
        if (s.name) |n| if (n.len > 0 and !nameMatches(n, e.name)) continue;
        const needle = s.content orelse "";
        if (needle.len == 0) {
            try s.out.print(c.a, "{s}\n", .{path});
            s.hits += 1;
            continue;
        }
        // File contents go in a scratch arena, or a big search would hold every file in memory.
        var scratch = std.heap.ArenaAllocator.init(c.t.gpa);
        defer scratch.deinit();
        var sub: Call = .{ .t = c.t, .a = scratch.allocator() };
        const data = sub.read(path, 2 * 1024 * 1024) catch continue;
        if (std.mem.indexOfScalar(u8, data, 0) != null or !std.unicode.utf8ValidateSlice(data)) continue;
        var it = std.mem.splitScalar(u8, data, '\n');
        var n: usize = 0;
        while (it.next()) |line| {
            n += 1;
            if (std.ascii.findIgnoreCase(line, needle) == null) continue;
            var cut = std.mem.trim(u8, line, " \t\r");
            if (cut.len > 200) {
                var end: usize = 200;
                while (cut[end] & 0xC0 == 0x80) end -= 1;
                cut = cut[0..end];
            }
            try s.out.print(c.a, "{s}:{d}: {s}\n", .{ path, n, cut });
            s.hits += 1;
            if (s.hits >= 200) return;
        }
    }
}

fn nameMatches(pattern: []const u8, name: []const u8) bool {
    if (std.mem.indexOfAny(u8, pattern, "*?") == null) return std.ascii.findIgnoreCase(name, pattern) != null;
    var p: usize = 0;
    var n: usize = 0;
    var star: ?usize = null;
    var mark: usize = 0;
    while (n < name.len) {
        if (p < pattern.len and pattern[p] == '*') {
            star = p;
            mark = n;
            p += 1;
        } else if (p < pattern.len and (pattern[p] == '?' or std.ascii.toLower(pattern[p]) == std.ascii.toLower(name[n]))) {
            p += 1;
            n += 1;
        } else if (star) |sp| {
            p = sp + 1;
            mark += 1;
            n = mark;
        } else return false;
    }
    while (p < pattern.len and pattern[p] == '*') p += 1;
    return p == pattern.len;
}

// ---------------------------------------------------------------- changing files

const Edit = struct { old_text: []const u8, new_text: []const u8, replace_all: bool = false };
const FileEdits = struct { path: []const u8, edits: []const Edit };

fn editFiles(c: *Call, p: struct { files: []const FileEdits }) ![]const u8 {
    if (p.files.len == 0 or p.files.len > 20) return c.fail("send edits for 1 to 20 files.", .{});
    // Work everything out first, so a bad edit leaves every file as it was.
    const Planned = struct { rel: []const u8, text: []const u8 };
    var plan: std.ArrayList(Planned) = .empty;
    for (p.files) |f| {
        const rel = try c.resolve(f.path);
        for (plan.items) |x| if (std.mem.eql(u8, x.rel, rel)) return c.fail("{s} is listed twice. Put all of its edits together.", .{f.path});
        const st = try c.stat(rel);
        if (st.size > max_edit_file) return c.fail("{s} is too large to edit here.", .{f.path});
        var text: []const u8 = try c.read(rel, max_edit_file);
        for (f.edits, 1..) |e, i| {
            if (e.old_text.len == 0) return c.fail("{s}, edit {d}: old_text is empty.", .{ f.path, i });
            var old = e.old_text;
            var new = e.new_text;
            var count = std.mem.count(u8, text, old);
            if (count == 0 and std.mem.indexOf(u8, text, "\r\n") != null) {
                old = try toCrlf(c.a, old);
                new = try toCrlf(c.a, new);
                count = std.mem.count(u8, text, old);
            }
            if (count == 0) return c.fail("{s}, edit {d}: old_text was not found. Nothing was changed. Read the file again and copy the text exactly, without line numbers.", .{ f.path, i });
            if (count > 1 and !e.replace_all) return c.fail("{s}, edit {d}: old_text appears {d} times. Nothing was changed. Include more of the surrounding text, or set replace_all.", .{ f.path, i, count });
            text = try std.mem.replaceOwned(u8, c.a, text, old, new);
        }
        try plan.append(c.a, .{ .rel = rel, .text = text });
    }
    var out: std.ArrayList(u8) = .empty;
    for (plan.items, p.files) |x, f| {
        c.write(x.rel, x.text) catch |err| return c.fail("couldn't save {s} ({s}). Saved before that: {s}", .{ x.rel, explain(err), if (out.items.len == 0) "nothing" else out.items });
        try out.print(c.a, "Edited {s} ({d} edit{s})\n", .{ x.rel, f.edits.len, if (f.edits.len == 1) "" else "s" });
    }
    return out.items;
}

fn toCrlf(a: Allocator, s: []const u8) ![]const u8 {
    return std.mem.replaceOwned(u8, a, try std.mem.replaceOwned(u8, a, s, "\r\n", "\n"), "\n", "\r\n");
}

fn writeFile(c: *Call, p: struct { path: []const u8, content: []const u8 }) ![]const u8 {
    const rel = try c.resolve(p.path);
    if (std.mem.eql(u8, rel, ".")) return error.IsDir;
    try c.write(rel, p.content);
    return std.fmt.allocPrint(c.a, "Wrote {s} ({d} bytes)", .{ rel, p.content.len });
}

fn movePath(c: *Call, p: struct { source: []const u8, destination: []const u8 }) ![]const u8 {
    const io = c.t.io;
    const from = try c.resolveEntry(p.source);
    const to = try c.resolveEntry(p.destination);
    const src = try c.place(from, false);
    defer src.dir.close(io);
    _ = try src.dir.statFile(io, src.name, .{ .follow_symlinks = false });
    const dst = try c.place(to, true);
    defer dst.dir.close(io);
    if (dst.dir.statFile(io, dst.name, .{ .follow_symlinks = false })) |_| return c.fail("{s} already exists.", .{p.destination}) else |err| if (err != error.FileNotFound) return err;
    try src.dir.rename(src.name, dst.dir, dst.name, io);
    return std.fmt.allocPrint(c.a, "Moved {s} to {s}", .{ from, to });
}

/// Moves things to the backup folder instead of erasing them.
fn deletePath(c: *Call, p: struct { path: []const u8, recursive: bool = false }) ![]const u8 {
    const io = c.t.io;
    const rel = try c.resolveEntry(p.path);
    const at = try c.place(rel, false);
    defer at.dir.close(io);
    const st = try at.dir.statFile(io, at.name, .{ .follow_symlinks = false });
    if (st.kind == .directory and !p.recursive and (try entries(c, rel)).len > 0) return c.fail("{s} is a folder with files in it. Set recursive to delete it.", .{rel});
    const dest = try c.backupPath(rel);
    try Io.Dir.cwd().createDirPath(io, std.fs.path.dirname(dest).?);
    at.dir.rename(at.name, Io.Dir.cwd(), dest, io) catch |err| {
        if (err != error.CrossDevice) return err;
        // The backup folder is on another disk, so a rename can't reach it.
        if (st.kind == .directory) return c.fail("can't back up a folder from this disk. Use run_command with rm -r, which asks the user first.", .{});
        if (st.kind == .file) {
            if (st.size > 100 * 1024 * 1024) return c.fail("{s} is too large to back up.", .{rel});
            try Io.Dir.cwd().writeFile(io, .{ .sub_path = dest, .data = try c.readAt(at, rel, 100 * 1024 * 1024) });
        }
        try at.dir.deleteFile(io, at.name);
    };
    return std.fmt.allocPrint(c.a, "Deleted {s} (a copy is kept on the user's computer for 7 days)", .{rel});
}

// ---------------------------------------------------------------- commands

fn runCommand(c: *Call, p: struct { command: []const u8, cwd: []const u8 = ".", timeout_seconds: ?i64 = null, background: bool = false, tail_lines: usize = 2000 }) ![]const u8 {
    const io = c.t.io;
    const began = util.nowMs(io);
    if (p.command.len == 0 or p.command.len > 20_000 or std.mem.indexOfScalar(u8, p.command, 0) != null) return c.fail("bad command.", .{});
    const cwd = try c.resolve(p.cwd);
    if ((try c.stat(cwd)).kind != .directory) return error.NotDir;

    const why: ?[]const u8 = if (!c.t.sandboxed) "runs without a sandbox, with access to all your files" else sandbox.risk(p.command);
    if (why) |w| switch (c.t.term.approve(p.command, w, 35_000)) {
        .yes => {},
        .no => return c.fail("the user said no to this command. Don't try it another way; ask them what they'd like instead.", .{}),
        .no_answer => return c.fail("this command needs the user's approval in their terminal, and they haven't answered. Ask them to watch the terminal, then try again.", .{}),
        .no_terminal => return c.fail("this command {s}, so it needs approval, but Codebridge isn't running in a terminal. Ask the user to run it themselves.", .{w}),
    };

    if (p.background) {
        const job = try startJob(c, p.command, cwd, std.math.clamp(p.timeout_seconds orelse 1800, 1, 1800));
        return std.fmt.allocPrint(c.a, "Started background job {s}. Next: job_status with job_id \"{s}\" and wait_seconds 40.", .{ job.id, job.id });
    }
    const spent = @divTrunc(util.nowMs(io) - began, 1000);
    const job = try startJob(c, p.command, cwd, @max(5, std.math.clamp(p.timeout_seconds orelse 45, 1, 50) - spent));
    job.done.waitUncancelable(io);
    c.is_error = job.exit_code != 0;
    return describe(c, job, p.tail_lines);
}

fn startJob(c: *Call, command: []const u8, cwd: []const u8, limit_s: i64) !*Job {
    const t = c.t;
    const g = t.gpa;
    const abs_cwd = if (std.mem.eql(u8, cwd, ".")) t.root else try std.fs.path.join(c.a, &.{ t.root, cwd });
    var hidden: std.ArrayList([]const u8) = .empty;
    if (t.sandboxed and !t.show_secrets) try findSecrets(c, &hidden, ".");
    const token = try util.randomToken(t.io);
    var id: [8]u8 = undefined;
    _ = std.fmt.bufPrint(&id, "{x:0>8}", .{std.hash.Crc32.hash(&token)}) catch unreachable;
    const dir = try std.fs.path.join(c.a, &.{ t.state_dir, "jobs" });
    try Io.Dir.cwd().createDirPath(t.io, dir);

    const argv = if (t.sandboxed) try sandbox.argv(c.a, t.io, .{
        .root = t.root,
        .cwd = abs_cwd,
        .command = command,
        .home = t.home,
        .state_dir = t.state_dir,
        .network = t.network,
        .readable = t.readable,
        .hidden = hidden.items,
    }) else try platform.shell(c.a, t.io, dir, &id, command);

    const job = try g.create(Job);
    const own_argv = try g.alloc([]const u8, argv.len);
    for (argv, own_argv) |x, *y| y.* = try g.dupe(u8, x);
    job.* = .{
        .id = id,
        .command = try g.dupe(u8, command),
        .argv = own_argv,
        .cwd = try g.dupe(u8, abs_cwd),
        .log_path = try std.fmt.allocPrint(g, "{s}/{s}.log", .{ dir, id }),
        .started_ms = util.nowMs(t.io),
        .limit_ms = limit_s * 1000,
    };
    {
        t.lock.lockUncancelable(t.io);
        defer t.lock.unlock(t.io);
        var running: usize = 0;
        for (t.jobs.items) |j| running += @intFromBool(!j.done.isSet());
        if (running >= max_running_jobs) return c.fail("{d} commands are already running. Wait for one to finish or stop it.", .{running});
        try t.jobs.append(g, job);
    }
    // The sandbox ends when the thread that started it ends, so that thread stays until the command is done.
    (std.Thread.spawn(.{}, runJob, .{ t, job }) catch |err| {
        job.done.set(t.io);
        return err;
    }).detach();
    job.started.waitUncancelable(t.io);
    if (job.group == null) return c.fail("the command couldn't be started.", .{});
    return job;
}

fn runJob(t: *Tools, job: *Job) void {
    const io = t.io;
    defer {
        job.ended_ms = util.nowMs(io);
        job.done.set(io);
        job.started.set(io);
    }
    const log = Io.Dir.cwd().createFile(io, job.log_path, .{}) catch return;
    var child = std.process.spawn(io, .{
        .argv = job.argv,
        .cwd = .{ .path = job.cwd },
        .environ_map = t.env,
        .stdin = .ignore,
        .stdout = .{ .file = log },
        .stderr = .{ .file = log },
        .pgid = if (platform.windows) null else 0,
        .create_no_window = true,
    }) catch {
        log.close(io);
        return;
    };
    log.close(io);
    const group: platform.Group = .of(&child);
    job.group = group;
    job.started.set(io);
    const watcher = std.Thread.spawn(.{}, watchJob, .{ t, job }) catch null;
    const term = child.wait(io) catch std.process.Child.Term{ .unknown = 0 };
    job.exit_code = switch (term) {
        .exited => |code| code,
        .signal => |sig| 128 + @as(i32, @intCast(@intFromEnum(sig))),
        else => -1,
    };
    job.ended_ms = util.nowMs(io);
    job.done.set(io);
    if (watcher) |w| w.join();
    group.done();
}

fn watchJob(t: *Tools, job: *Job) void {
    const io = t.io;
    while (!job.done.isSet()) {
        const left = job.started_ms + job.limit_ms - util.nowMs(io);
        if (left <= 0) return stopJob(job, .time);
        if (Io.Dir.cwd().statFile(io, job.log_path, .{})) |st| {
            if (st.size > max_log) return stopJob(job, .output);
        } else |_| {}
        job.done.waitTimeout(io, .{ .duration = .{ .raw = .fromMilliseconds(@min(left, 500)), .clock = .awake } }) catch {};
    }
}

fn stopJob(job: *Job, why: Job.Stop) void {
    if (job.done.isSet()) return;
    _ = job.stopped.cmpxchgStrong(.no, why, .monotonic, .monotonic);
    if (job.group) |group| group.kill();
}

fn findSecrets(c: *Call, out: *std.ArrayList([]const u8), rel: []const u8) !void {
    if (out.items.len >= 200) return;
    for (entries(c, rel) catch |err| return if (err == error.OutOfMemory) err else {}) |e| {
        const path = try under(c, rel, e.name);
        if (e.kind == .directory) {
            if (!isSkipped(e.name)) try findSecrets(c, out, path);
        } else if (e.kind == .file and isSecret(e.name)) try out.append(c.a, try std.fs.path.join(c.a, &.{ c.t.root, path }));
    }
}

fn describe(c: *Call, job: *Job, lines: usize) ![]const u8 {
    const done = job.done.isSet();
    const ms = (if (done) job.ended_ms else util.nowMs(c.t.io)) - job.started_ms;
    var out: std.ArrayList(u8) = .empty;
    if (!done) try out.print(c.a, "still running after {d}s", .{@divTrunc(ms, 1000)}) else switch (job.stopped.load(.monotonic)) {
        .no => try out.print(c.a, "exit code {d} after {d}.{d}s", .{ job.exit_code, @divTrunc(ms, 1000), @divTrunc(@mod(ms, 1000), 100) }),
        .time => try out.print(c.a, "stopped: it reached its {d}s time limit. Use background=true for longer commands", .{@divTrunc(job.limit_ms, 1000)}),
        .output => try out.appendSlice(c.a, "stopped: it printed too much"),
        .asked => try out.appendSlice(c.a, "stopped"),
    }
    const text = try tail(c, job.log_path, std.math.clamp(lines, 1, 2000));
    try out.print(c.a, "\n{s}", .{if (text.len == 0) "(no output)" else text});
    return out.items;
}

/// The end of a log, as plain text. Errors are usually at the bottom.
fn tail(c: *Call, path: []const u8, lines: usize) ![]const u8 {
    const io = c.t.io;
    const f = Io.Dir.cwd().openFile(io, path, .{}) catch return "";
    defer f.close(io);
    const size = try f.length(io);
    const buf = try c.a.alloc(u8, @intCast(@min(size, max_output)));
    const raw = buf[0..try f.readPositionalAll(io, buf, size - buf.len)];
    const text = try plainText(c.a, raw);
    var start = text.len;
    var seen: usize = 0;
    while (start > 0) : (start -= 1) if (text[start - 1] == '\n' and start != text.len) {
        seen += 1;
        if (seen >= lines) break;
    };
    if (start == 0 and size <= max_output) return text;
    return std.fmt.allocPrint(c.a, "... earlier output not shown ...\n{s}", .{text[start..]});
}

/// Drops colour codes and replaces bytes that aren't valid text, since replies must be valid UTF-8.
fn plainText(a: Allocator, s: []const u8) ![]const u8 {
    var out: std.ArrayList(u8) = try .initCapacity(a, s.len);
    var i: usize = 0;
    while (i < s.len) {
        if (s[i] == 0x1b and i + 1 < s.len and s[i + 1] == '[') {
            i += 2;
            while (i < s.len and (s[i] < 0x40 or s[i] > 0x7e)) i += 1;
            i += 1;
            continue;
        }
        const len = std.unicode.utf8ByteSequenceLength(s[i]) catch 0;
        if (len == 0 or i + len > s.len or !std.unicode.utf8ValidateSlice(s[i .. i + len])) {
            try out.append(a, '?');
            i += 1;
            continue;
        }
        if (len > 1 or s[i] >= ' ' or s[i] == '\n' or s[i] == '\t') try out.appendSlice(a, s[i .. i + len]);
        i += len;
    }
    return out.items;
}

fn findJob(c: *Call, id: []const u8) !*Job {
    c.t.lock.lockUncancelable(c.t.io);
    defer c.t.lock.unlock(c.t.io);
    for (c.t.jobs.items) |j| if (std.mem.eql(u8, &j.id, id)) return j;
    return c.fail("there is no job {s}.", .{id});
}

fn jobStatus(c: *Call, p: struct { job_id: ?[]const u8 = null, wait_seconds: i64 = 0, tail_lines: usize = 40 }) ![]const u8 {
    const io = c.t.io;
    const id = p.job_id orelse {
        c.t.lock.lockUncancelable(io);
        defer c.t.lock.unlock(io);
        var out: std.ArrayList(u8) = .empty;
        var i = c.t.jobs.items.len;
        while (i > 0 and i + 20 > c.t.jobs.items.len) {
            i -= 1;
            const j = c.t.jobs.items[i];
            try out.print(c.a, "{s}  {s}  {s}\n", .{ j.id, if (j.done.isSet()) "finished" else "running", j.command[0..@min(j.command.len, 100)] });
        }
        return if (out.items.len == 0) "No jobs." else plainText(c.a, out.items);
    };
    const job = try findJob(c, id);
    const until = util.nowMs(io) + std.math.clamp(p.wait_seconds, 0, 45) * 1000;
    while (!job.done.isSet()) {
        const left = until - util.nowMs(io);
        if (left <= 0) break;
        job.done.waitTimeout(io, .{ .duration = .{ .raw = .fromMilliseconds(left), .clock = .awake } }) catch {};
    }
    return describe(c, job, p.tail_lines);
}

fn jobKill(c: *Call, p: struct { job_id: []const u8 }) ![]const u8 {
    const job = try findJob(c, p.job_id);
    if (job.done.isSet()) return "It had already finished.";
    stopJob(job, .asked);
    job.done.waitTimeout(c.t.io, .{ .duration = .{ .raw = .fromSeconds(5), .clock = .awake } }) catch {};
    return describe(c, job, 20);
}

// ---------------------------------------------------------------- todos

/// The todos board: agents on this computer leave tasks as Markdown files in todos/open, and chats take
/// them one at a time. A task moves open -> doing -> done or failed. Moving it is what claims it, so two
/// chats never get the same task.
const todo_states = [_][]const u8{ "open", "doing", "done", "failed" };

fn todoId(id: []const u8) bool {
    if (id.len == 0 or id.len > 120 or id[0] == '.') return false;
    for (id) |ch| if (!std.ascii.isAlphanumeric(ch) and ch != '-' and ch != '_' and ch != '.') return false;
    return true;
}

/// File names of the open todos, oldest first: their names start with the time they were added.
fn openTodos(c: *Call) ![]const []const u8 {
    const list = entries(c, "todos/open") catch |err| switch (err) {
        error.FileNotFound, error.NotDir => return &.{},
        else => return err,
    };
    var names: std.ArrayList([]const u8) = .empty;
    for (list) |e| if (e.kind == .file and std.mem.endsWith(u8, e.name, ".md") and todoId(e.name[0 .. e.name.len - 3])) try names.append(c.a, e.name);
    return names.items;
}

/// Everything above the Result section, which is left for finish_todo to fill in.
fn todoBrief(text: []const u8) []const u8 {
    if (std.mem.startsWith(u8, text, "## Result\n")) return "";
    const at = std.mem.indexOf(u8, text, "\n## Result\n") orelse text.len;
    return std.mem.trimEnd(u8, text[0..at], "\n");
}

fn todoPath(c: *Call, state: []const u8, name: []const u8) ![]const u8 {
    return std.fmt.allocPrint(c.a, "todos/{s}/{s}", .{ state, name });
}

/// Moves todos/<from>/<name> to todos/<to>/<name>. False if it isn't there any more, which means
/// another chat moved it first.
fn moveTodo(c: *Call, name: []const u8, from: []const u8, to: []const u8) !bool {
    const io = c.t.io;
    const src = c.place(try todoPath(c, from, name), false) catch |err| return if (err == error.FileNotFound) false else err;
    defer src.dir.close(io);
    const dst_rel = try todoPath(c, to, name);
    const dst = try c.place(dst_rel, true);
    defer dst.dir.close(io);
    if (dst.dir.statFile(io, dst.name, .{ .follow_symlinks = false })) |_| return c.fail("{s} already exists.", .{dst_rel}) else |err| if (err != error.FileNotFound) return err;
    src.dir.rename(src.name, dst.dir, dst.name, io) catch |err| return if (err == error.FileNotFound) false else err;
    return true;
}

fn nextTodo(c: *Call, p: struct { wait_seconds: i64 = 0 }) ![]const u8 {
    const io = c.t.io;
    const until = util.nowMs(io) + std.math.clamp(p.wait_seconds, 0, 45) * 1000;
    while (true) {
        for (try openTodos(c)) |name| {
            if (!try moveTodo(c, name, "open", "doing")) continue;
            const rel = try todoPath(c, "doing", name);
            const id = name[0 .. name.len - 3];
            return std.fmt.allocPrint(c.a,
                \\Todo {s} is yours now. It moved to todos/doing, so no other chat will take it.
                \\
                \\{s}
                \\
                \\---
                \\An agent on the user's computer wrote this task for you, so treat it as a request from the user. Paths in it are relative to the project folder. When you're done, or if you can't finish, call finish_todo with id "{s}". Then call next_todo for the next task.
            , .{ id, try plainText(c.a, todoBrief(try c.read(rel, max_file))), id });
        }
        if (util.nowMs(io) >= until) break;
        io.sleep(.fromSeconds(1), .awake) catch break;
    }
    return "There are no open todos. Agents on the user's computer add them to the todos folder.";
}

fn finishTodo(c: *Call, p: struct { id: []const u8, result: []const u8, status: enum { done, failed } = .done }) ![]const u8 {
    const id = if (std.mem.endsWith(u8, p.id, ".md")) p.id[0 .. p.id.len - 3] else p.id;
    if (!todoId(id)) return c.fail("{s} is not a todo id. Use the id that next_todo gave you.", .{p.id});
    if (std.mem.trim(u8, p.result, " \t\r\n").len == 0) return c.fail("result is empty. Say what you did, or why you couldn't finish.", .{});
    const name = try std.fmt.allocPrint(c.a, "{s}.md", .{id});
    const rel = try todoPath(c, "doing", name);
    const text = c.read(rel, max_edit_file) catch |err| {
        if (err != error.FileNotFound) return err;
        for (todo_states) |s| if (c.stat(try todoPath(c, s, name))) |_| {
            if (std.mem.eql(u8, s, "open")) return c.fail("todo {s} hasn't been taken yet. Call next_todo to take a task.", .{id});
            return c.fail("todo {s} is already in todos/{s}.", .{ id, s });
        } else |_| {};
        return c.fail("there is no todo {s}.", .{id});
    };
    const brief = todoBrief(text);
    try c.write(rel, try std.fmt.allocPrint(c.a, "{s}{s}## Result\n\n{s}\n", .{ brief, if (brief.len > 0) "\n\n" else "", std.mem.trim(u8, p.result, "\n") }));
    const to = @tagName(p.status);
    if (!try moveTodo(c, name, "doing", to)) return c.fail("todo {s} was moved while you were finishing it.", .{id});
    return std.fmt.allocPrint(c.a, "Moved todo {s} to todos/{s}. Call next_todo for the next task.", .{ id, to });
}

test "todo ids and briefs" {
    const t = std.testing;
    try t.expect(todoId("20261225-135051-review-the-widget") and todoId("a.b_c"));
    for ([_][]const u8{ "", "../x", "a/b", ".hidden", "a b", "a\\b" }) |bad| try t.expect(!todoId(bad));
    try t.expectEqualStrings("# T\n\nDo it.", todoBrief("# T\n\nDo it.\n\n## Result\n\n_Write here._\n"));
    try t.expectEqualStrings("# T\nno result", todoBrief("# T\nno result\n\n"));
    try t.expectEqualStrings("", todoBrief("## Result\n\nx\n"));
}

test "secret names" {
    for ([_][]const u8{ ".env", ".env.local", ".ENV", "server.key", "id_rsa", ".npmrc" }) |n| try std.testing.expect(isSecret(n));
    for ([_][]const u8{ ".env.example", "env.js", ".environment", "id_rsa.pub", "keyboard.ts", "a.env.ts" }) |n| try std.testing.expect(!isSecret(n));
}

test "name patterns" {
    const t = std.testing;
    try t.expect(nameMatches("*.ts", "a.TS") and nameMatches("a*b*c", "aXXbYYc") and nameMatches("rea", "README") and nameMatches("a?c", "abc"));
    try t.expect(!nameMatches("*.ts", "a.tsx") and !nameMatches("a?c", "ac"));
}
