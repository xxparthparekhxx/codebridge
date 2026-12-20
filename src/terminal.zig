//! What the user sees, and the questions they answer.
const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const util = @import("util.zig");

pub const Terminal = struct {
    io: Io,
    gpa: Allocator,
    interactive: bool,
    out_lock: Io.Mutex = .init,
    /// One question at a time.
    ask_lock: Io.Mutex = .init,
    always: std.StringHashMapUnmanaged(void) = .empty,
    /// The last line typed. A thread of its own reads them, as not every system can wait for input with a time limit.
    line_lock: Io.Mutex = .init,
    line: [64]u8 = undefined,
    line_len: usize = 0,
    typed: Io.Event = .unset,

    pub const Answer = enum { yes, no, no_answer, no_terminal };

    pub fn print(self: *Terminal, comptime fmt: []const u8, args: anytype) void {
        const text = std.fmt.allocPrint(self.gpa, fmt, args) catch return;
        defer self.gpa.free(text);
        self.out_lock.lockUncancelable(self.io);
        defer self.out_lock.unlock(self.io);
        Io.File.stdout().writeStreamingAll(self.io, text) catch {};
    }

    pub fn start(self: *Terminal) !void {
        if (self.interactive) (try std.Thread.spawn(.{}, readLoop, .{self})).detach();
    }

    fn readLoop(self: *Terminal) void {
        var buf: [64]u8 = undefined;
        var len: usize = 0;
        while (true) {
            var ch: [1]u8 = undefined;
            const n = Io.File.stdin().readStreaming(self.io, &.{&ch}) catch return;
            if (n == 0) return;
            if (ch[0] != '\n') {
                if (len < buf.len) {
                    buf[len] = ch[0];
                    len += 1;
                }
                continue;
            }
            self.line_lock.lockUncancelable(self.io);
            @memcpy(self.line[0..len], buf[0..len]);
            self.line_len = len;
            self.typed.set(self.io);
            self.line_lock.unlock(self.io);
            len = 0;
        }
    }

    /// Asks in the terminal, waiting at most `wait_ms`.
    pub fn approve(self: *Terminal, command: []const u8, why: []const u8, wait_ms: i64) Answer {
        if (!self.interactive) return .no_terminal;
        const deadline = util.nowMs(self.io) + wait_ms;
        self.ask_lock.lockUncancelable(self.io);
        defer self.ask_lock.unlock(self.io);
        if (self.always.contains(command)) return .yes;

        // Drop anything typed before the question appeared, so it can't count as an answer.
        self.line_lock.lockUncancelable(self.io);
        self.typed.reset();
        self.line_lock.unlock(self.io);

        const shown = clean(self.gpa, command, 2000) catch return .no;
        defer self.gpa.free(shown);
        self.print("\n  The chat wants to run a command that {s}:\n\n    {s}\n\n  Allow it? [y] yes  [a] always for this exact command  [n] no: ", .{ why, shown });

        while (!self.typed.isSet()) {
            const left = deadline - util.nowMs(self.io);
            if (left <= 0) {
                self.print("\n  No answer, so it was not run.\n", .{});
                return .no_answer;
            }
            self.typed.waitTimeout(self.io, .{ .duration = .{ .raw = .fromMilliseconds(left), .clock = .awake } }) catch {};
        }
        var buf: [64]u8 = undefined;
        self.line_lock.lockUncancelable(self.io);
        const len = self.line_len;
        @memcpy(buf[0..len], self.line[0..len]);
        self.line_lock.unlock(self.io);
        const reply = std.mem.trim(u8, buf[0..len], " \r\t");
        if (std.ascii.eqlIgnoreCase(reply, "a")) {
            if (self.gpa.dupe(u8, command)) |k| self.always.put(self.gpa, k, {}) catch {} else |_| {}
            return .yes;
        }
        return if (std.ascii.eqlIgnoreCase(reply, "y") or std.ascii.eqlIgnoreCase(reply, "yes")) .yes else .no;
    }
};

/// Makes text safe to show: control characters could otherwise redraw the screen and hide what a command does.
pub fn clean(gpa: Allocator, s: []const u8, max: usize) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    var i: usize = 0;
    while (i < s.len) {
        if (out.items.len >= max) {
            try out.print(gpa, " ... ({d} more characters)", .{s.len - i});
            break;
        }
        const len = std.unicode.utf8ByteSequenceLength(s[i]) catch 1;
        const good = i + len <= s.len and std.unicode.utf8ValidateSlice(s[i .. i + len]);
        if (good and len == 1 and s[i] == '\n') {
            try out.appendSlice(gpa, "\n    ");
        } else if (good and len == 1 and (s[i] < ' ' or s[i] == 0x7f)) {
            try out.print(gpa, "\\x{x:0>2}", .{s[i]});
        } else if (good and len > 1) {
            const cp = std.unicode.utf8Decode(s[i .. i + len]) catch 0;
            // Invisible and direction-changing characters.
            if (cp < 0xa0 or (cp >= 0x200b and cp <= 0x200f) or (cp >= 0x2028 and cp <= 0x202e) or (cp >= 0x2060 and cp <= 0x206f) or cp == 0xfeff) {
                try out.print(gpa, "\\u{{{x}}}", .{cp});
            } else try out.appendSlice(gpa, s[i .. i + len]);
        } else if (good) {
            try out.append(gpa, s[i]);
        } else {
            try out.print(gpa, "\\x{x:0>2}", .{s[i]});
            i += 1;
            continue;
        }
        i += len;
    }
    return out.toOwnedSlice(gpa);
}

test "control characters are shown, not obeyed" {
    const t = std.testing;
    const s = try clean(t.allocator, "rm -rf x\x1b[2K\rls \u{202e}\xff é", 500);
    defer t.allocator.free(s);
    try t.expectEqualStrings("rm -rf x\\x1b[2K\\x0dls \\u{202e}\\xff é", s);
}
