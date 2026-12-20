//! Small SQLite wrapper. One connection behind a lock; every value is bound, never pasted into SQL.
const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;

const c = struct {
    const Handle = opaque {};
    const Stmt = opaque {};
    extern fn sqlite3_open_v2([*:0]const u8, *?*Handle, c_int, ?[*:0]const u8) c_int;
    extern fn sqlite3_close_v2(?*Handle) c_int;
    extern fn sqlite3_errmsg(?*Handle) [*:0]const u8;
    extern fn sqlite3_exec(*Handle, [*:0]const u8, ?*anyopaque, ?*anyopaque, ?*anyopaque) c_int;
    extern fn sqlite3_prepare_v2(*Handle, [*]const u8, c_int, *?*Stmt, ?*anyopaque) c_int;
    extern fn sqlite3_finalize(?*Stmt) c_int;
    extern fn sqlite3_step(*Stmt) c_int;
    extern fn sqlite3_changes(*Handle) c_int;
    extern fn sqlite3_bind_text(*Stmt, c_int, [*]const u8, c_int, ?*const anyopaque) c_int;
    extern fn sqlite3_bind_int64(*Stmt, c_int, i64) c_int;
    extern fn sqlite3_bind_null(*Stmt, c_int) c_int;
    extern fn sqlite3_column_count(*Stmt) c_int;
    extern fn sqlite3_column_type(*Stmt, c_int) c_int;
    extern fn sqlite3_column_int64(*Stmt, c_int) i64;
    extern fn sqlite3_column_text(*Stmt, c_int) ?[*]const u8;
    extern fn sqlite3_column_bytes(*Stmt, c_int) c_int;
    const OK = 0;
    const CONSTRAINT = 19;
    const ROW = 100;
    const DONE = 101;
    const NULL = 5;
    const OPEN_RW_CREATE_FULLMUTEX = 0x2 | 0x4 | 0x10000;
};

pub const Error = error{ Sqlite, Constraint, OutOfMemory };

const schema =
    \\PRAGMA journal_mode = WAL;
    \\PRAGMA synchronous = NORMAL;
    \\PRAGMA foreign_keys = ON;
    \\PRAGMA busy_timeout = 5000;
    \\CREATE TABLE IF NOT EXISTS users (
    \\  id TEXT PRIMARY KEY, username TEXT NOT NULL UNIQUE COLLATE NOCASE, password TEXT NOT NULL,
    \\  created INTEGER NOT NULL, blocked INTEGER NOT NULL DEFAULT 0);
    \\CREATE TABLE IF NOT EXISTS invites (hash TEXT PRIMARY KEY, created INTEGER NOT NULL, used_by TEXT);
    \\CREATE TABLE IF NOT EXISTS sessions (
    \\  hash TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, expires INTEGER NOT NULL);
    \\CREATE TABLE IF NOT EXISTS devices (
    \\  id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, name TEXT NOT NULL,
    \\  token_hash TEXT NOT NULL UNIQUE, created INTEGER NOT NULL, last_seen INTEGER);
    \\CREATE TABLE IF NOT EXISTS device_codes (
    \\  hash TEXT PRIMARY KEY, user_code TEXT NOT NULL UNIQUE, name TEXT NOT NULL, expires INTEGER NOT NULL, user_id TEXT);
    \\CREATE TABLE IF NOT EXISTS oauth_clients (
    \\  id TEXT PRIMARY KEY, name TEXT NOT NULL, secret_hash TEXT, redirect_uris TEXT NOT NULL, created INTEGER NOT NULL);
    \\CREATE TABLE IF NOT EXISTS oauth_codes (
    \\  hash TEXT PRIMARY KEY, user_id TEXT NOT NULL, client_id TEXT NOT NULL, redirect_uri TEXT NOT NULL,
    \\  challenge TEXT NOT NULL, expires INTEGER NOT NULL);
    \\CREATE TABLE IF NOT EXISTS oauth_tokens (
    \\  hash TEXT PRIMARY KEY, kind TEXT NOT NULL, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    \\  client_id TEXT NOT NULL, expires INTEGER NOT NULL);
    \\CREATE TABLE IF NOT EXISTS usage (
    \\  day INTEGER NOT NULL, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE, tool TEXT NOT NULL, calls INTEGER NOT NULL,
    \\  errors INTEGER NOT NULL, ms INTEGER NOT NULL, bytes INTEGER NOT NULL, PRIMARY KEY (day, user_id, tool)) WITHOUT ROWID;
    \\CREATE INDEX IF NOT EXISTS sessions_user ON sessions(user_id);
    \\CREATE INDEX IF NOT EXISTS devices_user ON devices(user_id);
    \\CREATE INDEX IF NOT EXISTS tokens_user ON oauth_tokens(user_id);
    \\CREATE INDEX IF NOT EXISTS tokens_client ON oauth_tokens(client_id);
;

pub const Db = struct {
    handle: *c.Handle,
    io: Io,
    lock: Io.Mutex = .init,

    pub fn open(io: Io, path: [:0]const u8) Error!Db {
        var h: ?*c.Handle = null;
        if (c.sqlite3_open_v2(path.ptr, &h, c.OPEN_RW_CREATE_FULLMUTEX, null) != c.OK) {
            _ = c.sqlite3_close_v2(h);
            return error.Sqlite;
        }
        errdefer _ = c.sqlite3_close_v2(h);
        if (c.sqlite3_exec(h.?, schema, null, null, null) != c.OK) {
            std.log.err("database setup: {s}", .{c.sqlite3_errmsg(h)});
            return error.Sqlite;
        }
        return .{ .handle = h.?, .io = io };
    }

    pub fn close(self: *Db) void {
        _ = c.sqlite3_close_v2(self.handle);
    }

    /// Runs a statement and returns how many rows it changed.
    pub fn exec(self: *Db, sql: []const u8, args: anytype) Error!usize {
        self.lock.lockUncancelable(self.io);
        defer self.lock.unlock(self.io);
        const st = try self.prepare(sql, args);
        defer _ = c.sqlite3_finalize(st);
        while (try self.step(st)) {}
        return @intCast(c.sqlite3_changes(self.handle));
    }

    /// First row as a T (fields match columns in order), or null. Text is copied into `arena`.
    pub fn one(self: *Db, comptime T: type, arena: Allocator, sql: []const u8, args: anytype) Error!?T {
        self.lock.lockUncancelable(self.io);
        defer self.lock.unlock(self.io);
        const st = try self.prepare(sql, args);
        defer _ = c.sqlite3_finalize(st);
        return if (try self.step(st)) try readRow(T, arena, st) else null;
    }

    pub fn all(self: *Db, comptime T: type, arena: Allocator, sql: []const u8, args: anytype) Error![]T {
        self.lock.lockUncancelable(self.io);
        defer self.lock.unlock(self.io);
        const st = try self.prepare(sql, args);
        defer _ = c.sqlite3_finalize(st);
        var out: std.ArrayList(T) = .empty;
        while (try self.step(st)) try out.append(arena, try readRow(T, arena, st));
        return out.items;
    }

    fn prepare(self: *Db, sql: []const u8, args: anytype) Error!*c.Stmt {
        var st: ?*c.Stmt = null;
        if (c.sqlite3_prepare_v2(self.handle, sql.ptr, @intCast(sql.len), &st, null) != c.OK) return self.fail(sql);
        errdefer _ = c.sqlite3_finalize(st);
        inline for (args, 1..) |arg, i| if (bind(st.?, i, arg) != c.OK) return self.fail(sql);
        return st.?;
    }

    fn step(self: *Db, st: *c.Stmt) Error!bool {
        return switch (c.sqlite3_step(st)) {
            c.ROW => true,
            c.DONE => false,
            c.CONSTRAINT => error.Constraint,
            else => self.fail("step"),
        };
    }

    fn fail(self: *Db, what: []const u8) Error {
        std.log.err("sqlite: {s} ({s})", .{ c.sqlite3_errmsg(self.handle), what });
        return error.Sqlite;
    }
};

// Arguments arrive as short-lived copies, so SQLite is told to make its own.
const copy_text: ?*const anyopaque = @ptrFromInt(std.math.maxInt(usize)); // SQLITE_TRANSIENT

fn bind(st: *c.Stmt, i: c_int, arg: anytype) c_int {
    switch (@typeInfo(@TypeOf(arg))) {
        .null => return c.sqlite3_bind_null(st, i),
        .optional => return if (arg) |v| bind(st, i, v) else c.sqlite3_bind_null(st, i),
        .int, .comptime_int => return c.sqlite3_bind_int64(st, i, @intCast(arg)),
        .bool => return c.sqlite3_bind_int64(st, i, @intFromBool(arg)),
        .array => return bind(st, i, @as([]const u8, &arg)),
        else => {
            const s: []const u8 = arg;
            return c.sqlite3_bind_text(st, i, s.ptr, @intCast(s.len), copy_text);
        },
    }
}

fn readRow(comptime T: type, arena: Allocator, st: *c.Stmt) Error!T {
    const fields = @typeInfo(T).@"struct".fields;
    std.debug.assert(c.sqlite3_column_count(st) == fields.len);
    var row: T = undefined;
    inline for (fields, 0..) |f, i| @field(row, f.name) = try readCol(f.type, arena, st, i);
    return row;
}

fn readCol(comptime T: type, arena: Allocator, st: *c.Stmt, i: c_int) Error!T {
    switch (@typeInfo(T)) {
        .optional => |o| return if (c.sqlite3_column_type(st, i) == c.NULL) null else try readCol(o.child, arena, st, i),
        .int => return @intCast(c.sqlite3_column_int64(st, i)),
        .bool => return c.sqlite3_column_int64(st, i) != 0,
        else => {
            const p = c.sqlite3_column_text(st, i) orelse return "";
            return arena.dupe(u8, p[0..@intCast(c.sqlite3_column_bytes(st, i))]);
        },
    }
}

test "bind, read, constraint and injection" {
    const t = std.testing;
    var arena = std.heap.ArenaAllocator.init(t.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var db = try Db.open(t.io, ":memory:");
    defer db.close();

    const nasty = "x'); DROP TABLE users; --";
    try t.expectEqual(1, try db.exec("INSERT INTO users (id, username, password, created) VALUES (?,?,?,?)", .{ "u1", nasty, "h", 5 }));
    const U = struct { id: []const u8, username: []const u8, created: i64, blocked: bool };
    const u = (try db.one(U, a, "SELECT id, username, created, blocked FROM users WHERE username = ?", .{nasty})).?;
    try t.expectEqualStrings(nasty, u.username);
    try t.expect(!u.blocked and u.created == 5);
    try t.expectError(error.Constraint, db.exec("INSERT INTO users (id, username, password, created) VALUES (?,?,?,?)", .{ "u2", nasty, "h", 5 }));
    try t.expectError(error.Constraint, db.exec("INSERT INTO sessions VALUES (?,?,?)", .{ "s", "nobody", 1 }));

    _ = try db.exec("INSERT INTO device_codes VALUES (?,?,?,?,?)", .{ "h", "ABCD", "pc", 9, null });
    const D = struct { name: []const u8, user_id: ?[]const u8 };
    const d = (try db.one(D, a, "DELETE FROM device_codes WHERE hash = ? RETURNING name, user_id", .{"h"})).?;
    try t.expect(d.user_id == null);
    try t.expect(try db.one(D, a, "SELECT name, user_id FROM device_codes", .{}) == null);
}
