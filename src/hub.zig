//! Keeps the live connection to each user's PC and passes tool calls through it.
//! Nothing that passes through here is stored or logged.
//!
//! A waiting call holds no thread. It owns the chat app's socket, and whichever thread learns the
//! outcome (reply, timeout, PC gone) takes it out of the tables and writes the HTTP response.
//!
//! Locking: `Hub.lock` guards the session map, reference counts and the tables of waiting calls.
//! `Session.conn_lock` guards the socket, which the WebSocket library frees after `close`.
//! Never take `Hub.lock` while holding a `conn_lock`.
const std = @import("std");
const websocket = @import("httpz").websocket;
const mcp = @import("mcp.zig");
const usage = @import("usage.zig");
const util = @import("util.zig");
const Io = std.Io;
const Allocator = std.mem.Allocator;

const max_per_user = 8;
const dead_after_ms = 90_000;

pub const Result = struct { text: []const u8, is_error: bool };

const not_connected = "The user's computer is not connected. Ask them to run `codebridge start` in their project folder, then try again.";
const lost = "The connection to the user's computer was lost. Try again in a few seconds.";
const gone = "The user's computer disconnected before this finished. Check the current state before retrying.";
const too_slow = "No answer within the time limit. It may still be running, so check before retrying. Use background=true for long commands.";

/// A call waiting for the PC. Whoever removes it from the tables finishes it, so that happens once.
const Pending = struct {
    /// Every call has the same time limit, so this list is in order of deadline.
    node: std.DoublyLinkedList.Node = .{},
    id: u64,
    session: *Session,
    socket: std.c.fd_t,
    rpc_id: []u8,
    user_id: []u8,
    tool: []const u8, // static
    started_ms: i64,
};

pub const Session = struct {
    user_id: []u8,
    device_id: []u8,
    refs: usize = 1,
    pending: std.AutoHashMapUnmanaged(u64, *Pending) = .empty,
    last_seen_ms: std.atomic.Value(i64),
    conn_lock: Io.Mutex = .init,
    conn: ?*websocket.Conn,

    fn send(self: *Session, io: Io, data: []const u8) !void {
        self.conn_lock.lockUncancelable(io);
        defer self.conn_lock.unlock(io);
        const conn = self.conn orelse return error.Closed;
        if (conn.isClosed()) return error.Closed;
        conn.writeText(data) catch |err| {
            // Part of a message may have gone out, so this connection can't be used again.
            _ = std.c.shutdown(conn.stream.socket.handle, 2);
            return err;
        };
    }

    /// Ends the connection. The library then notices and cleans up on its own thread.
    fn hangUp(self: *Session, io: Io) void {
        self.conn_lock.lockUncancelable(io);
        defer self.conn_lock.unlock(io);
        const conn = self.conn orelse return;
        if (!conn.isClosed()) _ = std.c.shutdown(conn.stream.socket.handle, 2);
    }
};

pub const Hub = struct {
    io: Io,
    gpa: Allocator,
    lock: Io.Mutex = .init,
    sessions: std.StringHashMapUnmanaged(*Session) = .empty,
    usage: *usage.Usage,
    next_id: u64 = 1,
    waiting: std.DoublyLinkedList = .{},
    waiting_count: usize = 0,
    /// Each PC and each waiting call holds a socket, so both are capped.
    max_sessions: usize,
    max_waiting: usize,
    timeout_ms: i64 = 55_000,

    /// Says why a call can't start now, or null. Saves taking over the socket for nothing.
    pub fn refusal(self: *Hub, user_id: []const u8) ?[]const u8 {
        self.lock.lockUncancelable(self.io);
        defer self.lock.unlock(self.io);
        return self.refusalLocked(self.sessions.get(user_id));
    }

    fn refusalLocked(self: *Hub, s: ?*Session) ?[]const u8 {
        if (s == null) return not_connected;
        if (s.?.pending.count() >= max_per_user) return "Too many calls at once. Wait for the earlier ones to finish, then try again.";
        if (self.waiting_count >= self.max_waiting) return "The service is very busy. Try again in a minute.";
        return null;
    }

    /// Sends a call to the user's PC. Takes over `socket` and always answers and closes it.
    pub fn call(self: *Hub, arena: Allocator, socket: std.c.fd_t, user_id: []const u8, rpc_id: []const u8, tool: []const u8, args: std.json.Value) void {
        const io = self.io;
        const p = self.newPending(socket, user_id, rpc_id, tool) catch {
            _ = std.c.close(socket);
            return;
        };
        // Reserve the id first: the arguments can be large, and the lock is shared by everyone.
        p.id = @atomicRmw(u64, &self.next_id, .Add, 1, .monotonic);
        const msg = std.fmt.allocPrint(arena, "{f}", .{std.json.fmt(.{ .id = p.id, .tool = tool, .args = args }, .{})}) catch
            return self.finish(p, failure(lost));

        self.lock.lockUncancelable(io);
        const found = self.sessions.get(user_id);
        var refused = self.refusalLocked(found);
        if (refused == null) found.?.pending.put(self.gpa, p.id, p) catch {
            refused = lost;
        };
        if (refused) |why| {
            self.lock.unlock(io);
            return self.finish(p, failure(why));
        }
        const s = found.?;
        p.session = s;
        self.waiting.append(&p.node);
        self.waiting_count += 1;
        s.refs += 1;
        self.lock.unlock(io);

        // From here on another thread may finish and free `p` at any time.
        const id = p.id;
        s.send(io, msg) catch if (self.take(s, id)) |mine| self.finish(mine, failure(lost));
        self.lock.lockUncancelable(io);
        self.release(s);
        self.lock.unlock(io);
    }

    fn newPending(self: *Hub, socket: std.c.fd_t, user_id: []const u8, rpc_id: []const u8, tool: []const u8) !*Pending {
        const user = try self.gpa.dupe(u8, user_id);
        errdefer self.gpa.free(user);
        const rpc = try self.gpa.dupe(u8, rpc_id);
        errdefer self.gpa.free(rpc);
        const p = try self.gpa.create(Pending);
        p.* = .{ .id = 0, .session = undefined, .socket = socket, .rpc_id = rpc, .user_id = user, .tool = tool, .started_ms = util.nowMs(self.io) };
        return p;
    }

    fn take(self: *Hub, s: *Session, id: u64) ?*Pending {
        self.lock.lockUncancelable(self.io);
        defer self.lock.unlock(self.io);
        return self.takeLocked(s, id);
    }

    fn takeLocked(self: *Hub, s: *Session, id: u64) ?*Pending {
        const entry = s.pending.fetchRemove(id) orelse return null;
        self.waiting.remove(&entry.value.node);
        self.waiting_count -= 1;
        return entry.value;
    }

    /// Answers the chat app. Call without any lock held: it writes to a socket.
    fn finish(self: *Hub, p: *Pending, r: Result) void {
        self.usage.add(p.user_id, p.tool, !r.is_error, util.nowMs(self.io) - p.started_ms, r.text.len);
        if (mcp.toolResult(self.gpa, p.rpc_id, r)) |body| {
            defer self.gpa.free(body);
            answer(p.socket, body);
        } else |_| {}
        _ = std.c.close(p.socket);
        self.gpa.free(p.rpc_id);
        self.gpa.free(p.user_id);
        self.gpa.destroy(p);
    }

    pub fn isOnline(self: *Hub, user_id: []const u8, device_id: []const u8) bool {
        self.lock.lockUncancelable(self.io);
        defer self.lock.unlock(self.io);
        const s = self.sessions.get(user_id) orelse return false;
        return std.mem.eql(u8, s.device_id, device_id);
    }

    /// Drops the user's connection; with a device_id, only if it is that device.
    pub fn disconnect(self: *Hub, user_id: []const u8, device_id: ?[]const u8) void {
        self.lock.lockUncancelable(self.io);
        const s = self.sessions.get(user_id);
        const hit = s != null and (device_id == null or std.mem.eql(u8, s.?.device_id, device_id.?));
        if (hit) s.?.refs += 1;
        self.lock.unlock(self.io);
        if (hit) self.endSession(s.?, "{\"type\":\"revoked\"}");
    }

    fn endSession(self: *Hub, s: *Session, reason: []const u8) void {
        s.send(self.io, reason) catch {};
        s.hangUp(self.io);
        self.lock.lockUncancelable(self.io);
        self.release(s);
        self.lock.unlock(self.io);
    }

    /// Caller holds `lock`.
    fn release(self: *Hub, s: *Session) void {
        s.refs -= 1;
        if (s.refs > 0) return;
        std.debug.assert(s.pending.count() == 0);
        s.pending.deinit(self.gpa);
        self.gpa.free(s.user_id);
        self.gpa.free(s.device_id);
        self.gpa.destroy(s);
    }

    fn attach(self: *Hub, s: *Session) !void {
        self.lock.lockUncancelable(self.io);
        if (self.sessions.count() >= self.max_sessions and !self.sessions.contains(s.user_id)) {
            self.lock.unlock(self.io);
            return error.Full;
        }
        const slot = self.sessions.getOrPut(self.gpa, s.user_id) catch |err| {
            self.lock.unlock(self.io);
            return err;
        };
        const old: ?*Session = if (slot.found_existing) slot.value_ptr.* else null;
        if (old) |o| o.refs += 1;
        // The key must belong to the session that stays in the map.
        slot.key_ptr.* = s.user_id;
        slot.value_ptr.* = s;
        self.lock.unlock(self.io);
        if (old) |o| self.endSession(o, "{\"type\":\"replaced\"}");
    }

    fn detach(self: *Hub, s: *Session) void {
        s.conn_lock.lockUncancelable(self.io);
        s.conn = null;
        s.conn_lock.unlock(self.io);

        var orphans: std.DoublyLinkedList = .{};
        self.lock.lockUncancelable(self.io);
        if (self.sessions.get(s.user_id) == s) _ = self.sessions.remove(s.user_id);
        var it = s.pending.valueIterator();
        while (it.next()) |p| {
            self.waiting.remove(&p.*.node);
            self.waiting_count -= 1;
            orphans.append(&p.*.node);
        }
        s.pending.clearRetainingCapacity();
        self.release(s);
        self.lock.unlock(self.io);
        while (orphans.popFirst()) |n| self.finish(@fieldParentPtr("node", n), failure(gone));
    }

    fn onMessage(self: *Hub, s: *Session, data: []const u8) !void {
        s.last_seen_ms.store(util.nowMs(self.io), .monotonic);
        const Reply = struct { id: u64, text: []const u8, is_error: bool = false };
        const parsed = std.json.parseFromSlice(Reply, self.gpa, data, .{ .ignore_unknown_fields = true }) catch return error.BadMessage;
        defer parsed.deinit();
        // Only this PC's own calls can be answered; late or made-up ids are ignored.
        const p = self.take(s, parsed.value.id) orelse return;
        self.finish(p, .{ .text = parsed.value.text, .is_error = parsed.value.is_error });
    }

    /// Runs for the life of the server: ends calls that took too long, and drops PCs that went silent.
    pub fn reapLoop(self: *Hub) void {
        var tick: usize = 0;
        while (true) : (tick += 1) {
            self.io.sleep(.fromSeconds(1), .awake) catch return;
            while (self.takeExpired()) |p| self.finish(p, failure(too_slow));
            if (tick % 30 == 0) {
                const cutoff = util.nowMs(self.io) - dead_after_ms;
                while (self.takeSilent(cutoff)) |s| self.endSession(s, "{\"type\":\"timeout\"}");
            }
            if (tick % 300 == 299) {
                self.lock.lockUncancelable(self.io);
                const online = self.sessions.count();
                const waiting = self.waiting_count;
                self.lock.unlock(self.io);
                std.log.info("computers connected: {d}, calls in progress: {d}", .{ online, waiting });
            }
        }
    }

    fn takeExpired(self: *Hub) ?*Pending {
        self.lock.lockUncancelable(self.io);
        defer self.lock.unlock(self.io);
        const oldest: *Pending = @fieldParentPtr("node", self.waiting.first orelse return null);
        if (util.nowMs(self.io) - oldest.started_ms < self.timeout_ms) return null;
        return self.takeLocked(oldest.session, oldest.id);
    }

    fn takeSilent(self: *Hub, cutoff: i64) ?*Session {
        self.lock.lockUncancelable(self.io);
        defer self.lock.unlock(self.io);
        var it = self.sessions.valueIterator();
        while (it.next()) |sp| {
            const s = sp.*;
            if (s.last_seen_ms.load(.monotonic) >= cutoff) continue;
            s.refs += 1;
            _ = self.sessions.remove(s.user_id);
            return s;
        }
        return null;
    }
};

fn failure(text: []const u8) Result {
    return .{ .text = text, .is_error = true };
}

fn setTimeout(socket: std.c.fd_t) void {
    const limit: std.c.timeval = .{ .sec = 10, .usec = 0 };
    _ = std.c.setsockopt(socket, std.posix.SOL.SOCKET, std.posix.SO.SNDTIMEO, &limit, @sizeOf(std.c.timeval));
}

/// Writes the whole HTTP response. A chat app that stops reading can hold this up for 10 seconds per write.
fn answer(socket: std.c.fd_t, body: []const u8) void {
    const flags = std.c.fcntl(socket, std.c.F.GETFL, @as(c_int, 0));
    const nonblock: c_int = @bitCast(std.c.O{ .NONBLOCK = true });
    if (flags < 0 or std.c.fcntl(socket, std.c.F.SETFL, flags & ~nonblock) < 0) return;
    const buffer: c_int = 256 * 1024;
    _ = std.c.setsockopt(socket, std.posix.SOL.SOCKET, std.posix.SO.SNDBUF, &buffer, @sizeOf(c_int));
    setTimeout(socket);
    var head: [256]u8 = undefined;
    const h = std.fmt.bufPrint(&head, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {d}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n", .{body.len}) catch unreachable;
    if (writeAll(socket, h)) _ = writeAll(socket, body);
}

fn writeAll(socket: std.c.fd_t, data: []const u8) bool {
    var rest = data;
    while (rest.len > 0) {
        const n = std.c.send(socket, rest.ptr, rest.len, std.c.MSG.NOSIGNAL);
        if (n > 0) {
            rest = rest[@intCast(n)..];
        } else if (std.c.errno(n) != .INTR) return false;
    }
    return true;
}

/// What the WebSocket library calls for each connected PC.
pub const Client = struct {
    hub: *Hub,
    session: *Session,

    pub const Context = struct { hub: *Hub, user_id: []const u8, device_id: []const u8 };

    pub fn init(conn: *websocket.Conn, ctx: *const Context) !Client {
        const hub = ctx.hub;
        // Room for most messages, so that sending one rarely has to wait for the PC.
        const buffer: c_int = 256 * 1024;
        _ = std.c.setsockopt(conn.stream.socket.handle, std.posix.SOL.SOCKET, std.posix.SO.SNDBUF, &buffer, @sizeOf(c_int));

        const user_id = try hub.gpa.dupe(u8, ctx.user_id);
        errdefer hub.gpa.free(user_id);
        const device_id = try hub.gpa.dupe(u8, ctx.device_id);
        errdefer hub.gpa.free(device_id);
        const s = try hub.gpa.create(Session);
        s.* = .{ .user_id = user_id, .device_id = device_id, .last_seen_ms = .init(util.nowMs(hub.io)), .conn = conn };
        return .{ .hub = hub, .session = s };
    }

    pub fn afterInit(self: *Client) !void {
        try self.hub.attach(self.session);
    }

    pub fn clientMessage(self: *Client, data: []const u8) !void {
        try self.hub.onMessage(self.session, data);
    }

    pub fn clientPing(self: *Client, data: []const u8) !void {
        self.session.last_seen_ms.store(util.nowMs(self.hub.io), .monotonic);
        const conn = self.session.conn orelse return;
        try conn.writeFrame(.pong, data);
    }

    pub fn close(self: *Client) void {
        self.hub.detach(self.session);
    }
};
