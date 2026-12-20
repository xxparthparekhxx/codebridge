//! Counts events per key in fixed time windows. In memory only, so a restart resets it.
const std = @import("std");
const Io = std.Io;
const util = @import("util.zig");

pub const Limiter = struct {
    io: Io,
    gpa: std.mem.Allocator,
    lock: Io.Mutex = .init,
    entries: std.AutoHashMapUnmanaged(u64, Entry) = .empty,
    next_sweep: i64 = 0,

    const Entry = struct { count: u32, resets: i64 };
    const max_entries = 1_000_000;

    /// Counts one event and says whether it is still within `limit` per `window_s`.
    pub fn allow(self: *Limiter, what: []const u8, who: []const u8, limit: u32, window_s: i64) bool {
        var h = std.hash.Wyhash.init(0);
        h.update(what);
        h.update("\x00");
        h.update(who);
        const now = util.now(self.io);

        self.lock.lockUncancelable(self.io);
        defer self.lock.unlock(self.io);
        // At most once a minute, or a full table would be swept on every call.
        if (self.entries.count() >= max_entries and now >= self.next_sweep) {
            self.next_sweep = now + 60;
            self.sweep(now);
        }
        const slot = self.entries.getOrPut(self.gpa, h.final()) catch return false;
        if (!slot.found_existing or slot.value_ptr.resets <= now) slot.value_ptr.* = .{ .count = 0, .resets = now + window_s };
        slot.value_ptr.count +|= 1;
        return slot.value_ptr.count <= limit;
    }

    /// Forgets everything that is no longer needed.
    pub fn clean(self: *Limiter) void {
        self.lock.lockUncancelable(self.io);
        defer self.lock.unlock(self.io);
        self.sweep(util.now(self.io));
    }

    fn sweep(self: *Limiter, now: i64) void {
        var kept: std.AutoHashMapUnmanaged(u64, Entry) = .empty;
        var it = self.entries.iterator();
        while (it.next()) |e| if (e.value_ptr.resets > now) kept.put(self.gpa, e.key_ptr.*, e.value_ptr.*) catch break;
        self.entries.deinit(self.gpa);
        self.entries = kept;
    }
};

test "limit per key" {
    var l: Limiter = .{ .io = std.testing.io, .gpa = std.testing.allocator };
    defer l.entries.deinit(std.testing.allocator);
    try std.testing.expect(l.allow("login", "a", 2, 60));
    try std.testing.expect(l.allow("login", "a", 2, 60));
    try std.testing.expect(!l.allow("login", "a", 2, 60));
    try std.testing.expect(l.allow("login", "b", 2, 60));
    try std.testing.expect(l.allow("signup", "a", 2, 60));
}
