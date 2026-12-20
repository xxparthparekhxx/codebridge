//! Daily totals per user and tool, kept to spot abuse. Never arguments, file names, commands or output.
//! Totals are collected in memory and saved every few seconds, so calls don't wait for the disk.
const std = @import("std");
const Db = @import("db.zig").Db;
const util = @import("util.zig");
const Io = std.Io;

pub const Usage = struct {
    io: Io,
    gpa: std.mem.Allocator,
    db: *Db,
    lock: Io.Mutex = .init,
    totals: std.StringHashMapUnmanaged(Total) = .empty,

    const Total = struct { user_len: usize, calls: i64 = 0, errors: i64 = 0, ms: i64 = 0, bytes: i64 = 0 };

    pub fn add(self: *Usage, user_id: []const u8, tool: []const u8, ok: bool, ms: i64, bytes: usize) void {
        var buf: [200]u8 = undefined;
        const key = std.fmt.bufPrint(&buf, "{s}{s}", .{ user_id, tool }) catch return;
        self.lock.lockUncancelable(self.io);
        defer self.lock.unlock(self.io);
        const slot = self.totals.getOrPut(self.gpa, key) catch return;
        if (!slot.found_existing) {
            slot.key_ptr.* = self.gpa.dupe(u8, key) catch {
                self.totals.removeByPtr(slot.key_ptr);
                return;
            };
            slot.value_ptr.* = .{ .user_len = user_id.len };
        }
        const t = slot.value_ptr;
        t.calls += 1;
        t.errors += @intFromBool(!ok);
        t.ms += ms;
        t.bytes += @intCast(bytes);
    }

    pub fn save(self: *Usage) void {
        self.lock.lockUncancelable(self.io);
        var batch = self.totals;
        self.totals = .empty;
        self.lock.unlock(self.io);
        defer batch.deinit(self.gpa);
        if (batch.count() == 0) return;

        const day = @divTrunc(util.now(self.io), 86400);
        var it = batch.iterator();
        while (it.next()) |e| {
            const t = e.value_ptr.*;
            _ = self.db.exec(
                "INSERT INTO usage VALUES (?,?,?,?,?,?,?) ON CONFLICT DO UPDATE SET calls = calls + excluded.calls, errors = errors + excluded.errors, ms = ms + excluded.ms, bytes = bytes + excluded.bytes",
                .{ day, e.key_ptr.*[0..t.user_len], e.key_ptr.*[t.user_len..], t.calls, t.errors, t.ms, t.bytes },
            ) catch {};
            self.gpa.free(e.key_ptr.*);
        }
    }

    pub fn saveLoop(self: *Usage) void {
        while (true) {
            self.io.sleep(.fromSeconds(10), .awake) catch return;
            self.save();
        }
    }
};

test "totals add up" {
    const t = std.testing;
    var db = try Db.open(t.io, ":memory:");
    defer db.close();
    _ = try db.exec("INSERT INTO users (id, username, password, created) VALUES ('alice','alice','x',0)", .{});
    var u: Usage = .{ .io = t.io, .gpa = t.allocator, .db = &db };
    u.add("alice", "read_files", true, 5, 100);
    u.add("alice", "read_files", false, 7, 10);
    u.save();
    u.add("alice", "read_files", true, 1, 1);
    u.save();
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const Row = struct { user_id: []const u8, tool: []const u8, calls: i64, errors: i64, ms: i64, bytes: i64 };
    const r = (try db.one(Row, arena.allocator(), "SELECT user_id, tool, calls, errors, ms, bytes FROM usage", .{})).?;
    try t.expectEqualStrings("alice", r.user_id);
    try t.expectEqualStrings("read_files", r.tool);
    try t.expect(r.calls == 3 and r.errors == 1 and r.ms == 13 and r.bytes == 111);
}
