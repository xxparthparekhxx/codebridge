//! What differs between Linux, macOS and Windows.
const std = @import("std");
const builtin = @import("builtin");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const Env = std.process.Environ.Map;

pub const windows = builtin.os.tag == .windows;
pub const version = "0.1.0";
pub const default_relay = "https://codebridge.parthparekhdev.com";
pub const user_agent = "codebridge/" ++ version ++ " (" ++ @tagName(builtin.os.tag) ++ "; " ++ @tagName(builtin.cpu.arch) ++ ")";

const win = if (windows) struct {
    const w = std.os.windows;
    const Limits = extern struct {
        times: [2]i64 = .{ 0, 0 },
        flags: u32 = 0x2000, // end everything in the job when its last handle closes
        min_set: usize = 0,
        max_set: usize = 0,
        active: u32 = 0,
        affinity: usize = 0,
        priority: u32 = 0,
        scheduling: u32 = 0,
        io_counters: [6]u64 = @splat(0),
        memory: [4]usize = @splat(0),
    };
    extern "kernel32" fn CreateJobObjectW(?*anyopaque, ?[*:0]const u16) callconv(.winapi) ?w.HANDLE;
    extern "kernel32" fn SetInformationJobObject(w.HANDLE, c_int, *const anyopaque, u32) callconv(.winapi) c_int;
    extern "kernel32" fn AssignProcessToJobObject(w.HANDLE, w.HANDLE) callconv(.winapi) c_int;
    extern "kernel32" fn TerminateJobObject(w.HANDLE, u32) callconv(.winapi) c_int;
    extern "kernel32" fn CloseHandle(w.HANDLE) callconv(.winapi) c_int;
    extern "kernel32" fn SetConsoleOutputCP(u32) callconv(.winapi) c_int;
} else struct {};

pub fn setup() void {
    if (windows) {
        _ = win.SetConsoleOutputCP(65001);
        return;
    }
    const act: std.posix.Sigaction = .{ .handler = .{ .handler = onStop }, .mask = std.posix.sigemptyset(), .flags = 0 };
    for ([_]std.posix.SIG{ .INT, .TERM, .HUP }) |s| std.posix.sigaction(s, &act, null);
}

/// Commands that are running, so that stopping Codebridge stops them too.
var groups: [32]std.atomic.Value(i32) = @splat(.init(0));

fn onStop(_: std.posix.SIG) callconv(.c) void {
    for (&groups) |*g| {
        const pid = g.load(.monotonic);
        if (pid > 0) _ = std.c.kill(-pid, .KILL);
    }
    std.c._exit(130);
}

/// A running command together with everything it started.
pub const Group = struct {
    handle: if (windows) ?std.os.windows.HANDLE else std.posix.pid_t,

    pub fn of(child: *const std.process.Child) Group {
        if (windows) {
            const job = win.CreateJobObjectW(null, null) orelse return .{ .handle = null };
            const limits: win.Limits = .{};
            _ = win.SetInformationJobObject(job, 9, &limits, @sizeOf(win.Limits));
            _ = win.AssignProcessToJobObject(job, child.id.?);
            return .{ .handle = job };
        }
        const pid = child.id.?;
        for (&groups) |*g| if (g.cmpxchgStrong(0, pid, .monotonic, .monotonic) == null) break;
        return .{ .handle = pid };
    }

    pub fn kill(self: Group) void {
        if (windows) {
            if (self.handle) |h| _ = win.TerminateJobObject(h, 137);
        } else _ = std.c.kill(-self.handle, .KILL);
    }

    /// Call once the command has ended. Ends whatever it left running.
    pub fn done(self: Group) void {
        self.kill();
        if (windows) {
            if (self.handle) |h| _ = win.CloseHandle(h);
        } else for (&groups) |*g| {
            if (g.cmpxchgStrong(self.handle, 0, .monotonic, .monotonic) == null) break;
        }
    }
};

pub fn homeDir(env: *const Env) ?[]const u8 {
    const h = env.get(if (windows) "USERPROFILE" else "HOME") orelse return null;
    return if (std.fs.path.isAbsolute(h)) h else null;
}

pub fn stateDir(arena: Allocator, env: *const Env, home: []const u8) ![]const u8 {
    if (windows) return std.fs.path.join(arena, &.{ env.get("LOCALAPPDATA") orelse home, "codebridge" });
    return std.fs.path.join(arena, &.{ home, ".local/share/codebridge" });
}

pub fn computerName(env: *const Env, buf: *[256]u8) []const u8 {
    if (windows) return env.get("COMPUTERNAME") orelse "Windows PC";
    buf.* = @splat(0);
    _ = std.c.gethostname(buf, buf.len - 1);
    return std.mem.sliceTo(buf, 0);
}

/// Readable by this user only. On Windows the profile folder already is.
pub const private_file: Io.File.Permissions = if (windows) .default_file else @enumFromInt(0o600);

/// Settings passed on to commands. Everything else stays out, as it may hold keys.
pub const env_names = if (windows) [_][]const u8{
    "PATH",        "PATHEXT",      "SystemRoot",        "windir",      "SystemDrive", "ComSpec",     "TEMP",                 "TMP",                    "USERPROFILE",  "HOMEDRIVE",
    "HOMEPATH",    "APPDATA",      "LOCALAPPDATA",      "ProgramData", "PUBLIC",      "USERNAME",    "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE", "ProgramFiles", "ProgramFiles(x86)",
    "ProgramW6432", "PSModulePath", "CommonProgramFiles", "JAVA_HOME",   "OS",
} else [_][]const u8{ "PATH", "LANG", "LC_ALL", "TZ", "USER", "LOGNAME", "JAVA_HOME" };

/// Windows reads some names differently from how they are written ("x." is "x", "a:b" is a stream of
/// "a", "ENV~1" may be ".env"), which would get around the checks on names.
pub fn oddName(path: []const u8) bool {
    if (!windows) return false;
    var it = std.mem.tokenizeAny(u8, path, "/\\");
    while (it.next()) |part| {
        if (std.mem.eql(u8, part, ".")) continue; // the project folder itself
        if (std.mem.indexOfAny(u8, part, ":*?\"<>|") != null) return true;
        if (part[part.len - 1] == '.' or part[part.len - 1] == ' ') return true;
        if (std.mem.indexOfScalar(u8, part, '~')) |i| if (i + 1 < part.len and std.ascii.isDigit(part[i + 1])) return true;
        const stem = part[0 .. std.mem.indexOfScalar(u8, part, '.') orelse part.len];
        for ([_][]const u8{ "con", "prn", "aux", "nul", "conin$", "conout$" }) |n| if (std.ascii.eqlIgnoreCase(stem, n)) return true;
        if (stem.len == 4 and (std.ascii.startsWithIgnoreCase(stem, "com") or std.ascii.startsWithIgnoreCase(stem, "lpt"))) return true;
    }
    return false;
}

pub fn isSep(ch: u8) bool {
    return ch == '/' or (windows and ch == '\\');
}

/// Is `path` the folder `root` or something in it? Both must be real, absolute paths.
pub fn within(path: []const u8, root: []const u8) bool {
    if (path.len < root.len) return false;
    const same = if (windows) std.ascii.eqlIgnoreCase(path[0..root.len], root) else std.mem.eql(u8, path[0..root.len], root);
    return same and (path.len == root.len or isSep(path[root.len]) or isSep(root[root.len - 1]));
}

/// How to run a command without a sandbox.
pub fn shell(arena: Allocator, io: Io, script_dir: []const u8, id: []const u8, command: []const u8) ![]const []const u8 {
    if (!windows) return arena.dupe([]const u8, &.{ "/bin/sh", "-c", command });
    // From a file, so that no quoting rules get in between. The mark at the start makes it UTF-8.
    const file = try std.fmt.allocPrint(arena, "{s}\\{s}.ps1", .{ script_dir, id });
    try Io.Dir.cwd().writeFile(io, .{ .sub_path = file, .data = try std.fmt.allocPrint(arena,
        "\xEF\xBB\xBF$ProgressPreference='SilentlyContinue'\r\n[Console]::OutputEncoding=[Text.Encoding]::UTF8\r\n$global:LASTEXITCODE=$null\r\n. {{\r\n{s}\r\n$global:CodebridgeOk=$?\r\n}}\r\nif ($LASTEXITCODE -ne $null) {{ exit $LASTEXITCODE }}\r\nif (-not $CodebridgeOk) {{ exit 1 }}\r\nexit 0\r\n", .{command}) });
    return arena.dupe([]const u8, &.{ "powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", file });
}

test "inside a folder" {
    const t = std.testing;
    try t.expect(within("/a/b", "/a") and within("/a", "/a") and within("/x", "/"));
    try t.expect(!within("/ab", "/a") and !within("/", "/a"));
}
