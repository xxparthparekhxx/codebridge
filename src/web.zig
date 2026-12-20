//! HTTP side of the relay: accounts, linking a PC, OAuth for chat apps, and the MCP endpoint.
const std = @import("std");
const httpz = @import("httpz");
const Db = @import("db.zig").Db;
const hub_mod = @import("hub.zig");
const mcp = @import("mcp.zig");
const util = @import("util.zig");
const Limiter = @import("limiter.zig").Limiter;
const Allocator = std.mem.Allocator;
const Req = httpz.Request;
const Res = httpz.Response;

const session_ttl = 30 * 86400;
const access_ttl = 3600;
const refresh_ttl = 30 * 86400;
const code_ttl = 300;
const device_code_ttl = 900;
const max_devices = 10;

const User = struct { id: []const u8, username: []const u8 };

pub const App = struct {
    io: std.Io,
    gpa: Allocator,
    db: *Db,
    hub: *hub_mod.Hub,
    limiter: *Limiter,
    /// No trailing slash, e.g. https://example.com
    public_url: []const u8,
    secure: bool,
    /// True behind cloudflared, which sets CF-Connecting-IP itself.
    trust_proxy: bool,
    allow_local_redirects: bool,
    /// Anyone can make an account. Otherwise an invite code is needed.
    open_signup: bool,
    calls_per_minute: u32,
    /// Checked when a username doesn't exist, so both cases take equally long.
    dummy_hash: []const u8,
    /// Password hashing uses 32 MB a time; one at a time keeps memory flat.
    hash_lock: std.Io.Mutex = .init,
    site: Site,
    hash_queue: std.atomic.Value(u32) = .init(0),

    pub const WebsocketHandler = hub_mod.Client;

    pub fn dispatch(self: *App, action: httpz.Action(*App), req: *Req, res: *Res) !void {
        res.header("x-content-type-options", "nosniff");
        res.header("referrer-policy", "same-origin");
        res.header("cache-control", "no-store");
        res.header("content-security-policy", "default-src 'none'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self'; base-uri 'none'; frame-ancestors 'none'");
        if (self.secure) res.header("strict-transport-security", "max-age=31536000");
        try action(self, req, res);
    }

    pub fn notFound(_: *App, _: *Req, res: *Res) !void {
        res.status = 404;
        res.body = "Not found\n";
    }

    pub fn uncaughtError(_: *App, req: *Req, res: *Res, err: anyerror) void {
        if (err == error.Busy) {
            res.status = 503;
            res.body = "Too many people are signing in right now. Please try again in a minute.\n";
            return;
        }
        // The path only: query strings can hold codes.
        std.log.err("{s}: {t}", .{ req.url.path, err });
        res.status = 500;
        res.body = "Something went wrong. Please try again.\n";
    }

    fn clientIp(self: *App, req: *Req) []const u8 {
        if (!self.trust_proxy) return "direct";
        return networkOf(req.header("cf-connecting-ip") orelse "unknown");
    }

    fn cookieName(self: *App) []const u8 {
        return if (self.secure) "__Host-codebridge" else "codebridge";
    }

    fn currentUser(self: *App, req: *Req) !?User {
        const token = req.cookies().get(self.cookieName()) orelse return null;
        return self.db.one(User, req.arena, "SELECT u.id, u.username FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.hash = ? AND s.expires > ? AND u.blocked = 0", .{ util.sha256(token), util.now(self.io) });
    }

    fn startSession(self: *App, req: *Req, res: *Res, user_id: []const u8) !void {
        const token = try util.randomToken(self.io);
        _ = try self.db.exec("INSERT INTO sessions VALUES (?,?,?)", .{ util.sha256(&token), user_id, util.now(self.io) + session_ttl });
        try res.setCookie(self.cookieName(), try req.arena.dupe(u8, &token), .{
            .path = "/",
            .max_age = session_ttl,
            .http_only = true,
            .secure = self.secure,
            .same_site = .lax,
        });
    }

    /// Browsers always send Origin on form posts, so this stops other sites from submitting our forms.
    fn sameOrigin(self: *App, req: *Req, res: *Res) bool {
        if (std.mem.eql(u8, req.header("origin") orelse "", self.public_url)) return true;
        res.status = 403;
        res.body = "This form was sent from another site.\n";
        return false;
    }

    /// Waiting requests hold a server thread each, so a flood of logins must not take them all.
    fn waitToHash(self: *App) !void {
        if (self.hash_queue.fetchAdd(1, .monotonic) >= 64) {
            _ = self.hash_queue.fetchSub(1, .monotonic);
            return error.Busy;
        }
        self.hash_lock.lockUncancelable(self.io);
    }

    fn doneHashing(self: *App) void {
        self.hash_lock.unlock(self.io);
        _ = self.hash_queue.fetchSub(1, .monotonic);
    }

    fn hashPassword(self: *App, password: []const u8, out: []u8) ![]const u8 {
        try self.waitToHash();
        defer self.doneHashing();
        return hashPasswordWith(self.gpa, self.io, password, out);
    }

    fn passwordMatches(self: *App, password: []const u8, stored: []const u8) !bool {
        try self.waitToHash();
        defer self.doneHashing();
        std.crypto.pwhash.scrypt.strVerify(stored, password, .{ .allocator = self.gpa }) catch return false;
        return true;
    }
};

/// One home can use a whole IPv6 /64, so that is what gets counted.
fn networkOf(ip: []const u8) []const u8 {
    if (std.mem.indexOfScalar(u8, ip, ':') == null) return ip;
    var groups: usize = 0;
    for (ip, 0..) |ch, i| if (ch == ':') {
        groups += 1;
        // A "::" inside the first half means the rest of it is zeros.
        if (groups == 4 or (i + 1 < ip.len and ip[i + 1] == ':')) return ip[0..i];
    };
    return ip;
}

pub fn hashPasswordWith(gpa: Allocator, io: std.Io, password: []const u8, out: []u8) ![]const u8 {
    return std.crypto.pwhash.scrypt.strHash(password, .{ .allocator = gpa, .params = .{ .ln = 15, .r = 8, .p = 1 }, .encoding = .phc }, out, io);
}

/// The fixed pages, with this relay's own address filled in.
pub const Site = struct {
    home: []const u8,
    help: []const u8,
    privacy: []const u8,
    install_sh: []const u8,
    install_ps1: []const u8,

    pub fn init(arena: Allocator, public_url: []const u8, is_default: bool) !Site {
        const login_cmd = if (is_default) "codebridge login" else try std.fmt.allocPrint(arena, "codebridge login --relay {s}", .{public_url});
        var site: Site = undefined;
        inline for (.{ "home", "help", "privacy", "install_sh", "install_ps1" }, .{ "home.html", "help.html", "privacy.html", "install.sh", "install.ps1" }) |field, file| {
            const with_url = try std.mem.replaceOwned(u8, arena, @embedFile("site/" ++ file), "@URL@", public_url);
            @field(site, field) = try std.mem.replaceOwned(u8, arena, with_url, "@LOGIN@", login_cmd);
        }
        return site;
    }
};

pub fn addRoutes(router: anytype) void {
    router.get("/", home, .{});
    router.get("/help", help, .{});
    router.get("/privacy", privacy, .{});
    router.get("/install.sh", installSh, .{});
    router.get("/install.ps1", installPs1, .{});
    router.get("/style.css", styleCss, .{});
    router.get("/archivo.woff2", font, .{});
    router.get("/icon.svg", icon, .{});
    router.get("/preview.png", preview, .{});
    router.get("/robots.txt", robots, .{});
    router.get("/healthz", healthz, .{});
    router.get("/signup", signupPage, .{});
    router.post("/signup", signup, .{});
    router.get("/login", loginPage, .{});
    router.post("/login", login, .{});
    router.post("/logout", logout, .{});
    router.get("/account", account, .{});
    router.post("/account/device/remove", removeDevice, .{});
    router.post("/account/app/remove", removeApp, .{});
    router.post("/account/delete", deleteAccount, .{});
    router.get("/device", devicePage, .{});
    router.post("/device", approveDevice, .{});
    router.post("/api/device/start", deviceStart, .{});
    router.post("/api/device/poll", devicePoll, .{});
    router.get("/connect", connect, .{});

    router.get("/.well-known/oauth-protected-resource", resourceMetadata, .{});
    router.get("/.well-known/oauth-protected-resource/mcp", resourceMetadata, .{});
    router.get("/.well-known/oauth-authorization-server", serverMetadata, .{});
    router.post("/register", registerClient, .{});
    router.get("/authorize", authorizePage, .{});
    router.post("/authorize", authorize, .{});
    router.post("/token", tokenEndpoint, .{});
    router.post("/mcp", mcpPost, .{});
    router.get("/mcp", mcpOther, .{});
    router.delete("/mcp", mcpOther, .{});
}

// ---------------------------------------------------------------- pages

fn esc(arena: Allocator, s: []const u8) ![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    for (s) |ch| switch (ch) {
        '&' => try out.appendSlice(arena, "&amp;"),
        '<' => try out.appendSlice(arena, "&lt;"),
        '>' => try out.appendSlice(arena, "&gt;"),
        '"' => try out.appendSlice(arena, "&quot;"),
        '\'' => try out.appendSlice(arena, "&#39;"),
        else => try out.append(arena, ch),
    };
    return out.items;
}

fn urlEncode(arena: Allocator, s: []const u8) ![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    for (s) |ch| switch (ch) {
        'a'...'z', 'A'...'Z', '0'...'9', '-', '_', '.', '~' => try out.append(arena, ch),
        else => try out.print(arena, "%{X:0>2}", .{ch}),
    };
    return out.items;
}

const top =
    \\<header class="wrap top"><a class="name" href="/">Codebridge</a><a href="/help">Help</a><a href="https://github.com/xxparthparekhxx/codebridge">Code</a><a href="/account">Account</a></header>
;
const bottom =
    \\<footer><div class="wrap"><p>Made by <a href="https://parthparekhdev.com">Parth</a>. Free and open source.</p>
    \\<p>Not connected to OpenAI, Anthropic or Google.</p><p><a href="/privacy">Privacy</a> &nbsp; <a href="/help">Help</a> &nbsp; <a href="https://github.com/xxparthparekhxx/codebridge">GitHub</a></p></div></footer>
;

fn write(public_url: []const u8, req: *Req, res: *Res, title: []const u8, body: []const u8) !void {
    res.content_type = .HTML;
    res.body = try std.fmt.allocPrint(req.arena,
        \\<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
        \\<title>{s}</title><meta name="description" content="Connect ChatGPT, Claude or Gemini to a project folder on your computer, for free.">
        \\<meta property="og:title" content="{s}"><meta property="og:description" content="Connect ChatGPT, Claude or Gemini to a project folder on your computer, for free.">
        \\<meta property="og:image" content="{s}/preview.png"><meta name="twitter:card" content="summary_large_image">
        \\<link rel="icon" href="/icon.svg"><link rel="preload" href="/archivo.woff2" as="font" type="font/woff2" crossorigin><link rel="stylesheet" href="/style.css?{s}"></head>
        \\<body>{s}{s}{s}</body></html>
    , .{ title, title, public_url, style_version, top, body, bottom });
}

const style_version = blk: {
    @setEvalBranchQuota(100_000);
    break :blk std.fmt.comptimePrint("{x}", .{std.hash.Fnv1a_32.hash(@embedFile("site/style.css"))});
};

/// Account pages: one narrow column.
fn page(app: *App, req: *Req, res: *Res, title: []const u8, body: []const u8) !void {
    try write(app.public_url, req, res, try std.fmt.allocPrint(req.arena, "{s} - Codebridge", .{title}), try std.fmt.allocPrint(req.arena, "<main class=\"narrow\"><h1>{s}</h1>{s}</main>", .{ title, body }));
}

fn redirect(res: *Res, to: []const u8) void {
    res.status = 303;
    res.header("location", to);
}

/// Only paths on this site, so a login link can't send people elsewhere.
fn safeNext(next: ?[]const u8) []const u8 {
    const n = next orelse return "/account";
    if (n.len == 0 or n[0] != '/' or std.mem.startsWith(u8, n, "//")) return "/account";
    for (n) |ch| if (ch <= ' ' or ch == '\\' or ch >= 0x7f) return "/account";
    return n;
}

fn goLogin(req: *Req, res: *Res) !void {
    redirect(res, try std.fmt.allocPrint(req.arena, "/login?next={s}", .{try urlEncode(req.arena, req.url.raw)}));
}

fn home(app: *App, req: *Req, res: *Res) !void {
    try write(app.public_url, req, res, "Codebridge: let your free AI chat work on your code", app.site.home);
}

fn help(app: *App, req: *Req, res: *Res) !void {
    try write(app.public_url, req, res, "Help - Codebridge", app.site.help);
}

fn privacy(app: *App, req: *Req, res: *Res) !void {
    try write(app.public_url, req, res, "Privacy - Codebridge", app.site.privacy);
}

fn installSh(app: *App, _: *Req, res: *Res) !void {
    res.content_type = .TEXT;
    res.body = app.site.install_sh;
}

fn installPs1(app: *App, _: *Req, res: *Res) !void {
    res.content_type = .TEXT;
    res.body = app.site.install_ps1;
}

fn keep(res: *Res) void {
    for (res.headers.keys[0..res.headers.len], res.headers.values[0..res.headers.len]) |k, *v| if (std.mem.eql(u8, k, "cache-control")) {
        v.* = "public, max-age=604800";
    };
}

fn styleCss(_: *App, _: *Req, res: *Res) !void {
    keep(res);
    res.content_type = .CSS;
    res.body = @embedFile("site/style.css");
}

fn font(_: *App, _: *Req, res: *Res) !void {
    keep(res);
    res.content_type = .WOFF2;
    res.body = @embedFile("site/archivo.woff2");
}

/// The picture that sites show beside a link to this one.
fn preview(_: *App, _: *Req, res: *Res) !void {
    keep(res);
    res.content_type = .PNG;
    res.body = @embedFile("site/preview.png");
}

fn icon(_: *App, _: *Req, res: *Res) !void {
    keep(res);
    res.content_type = .SVG;
    res.body =
        \\<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect width="32" height="32" rx="6" fill="#1a5852"/><g fill="none" stroke="#f2b51d" stroke-width="2.5" stroke-linecap="round"><path d="M3 11Q6 9 9 6Q16 24 23 6Q26 9 29 11"/></g><path d="M9 6v21M23 6v21M3 23h26" stroke="#f1f7f5" stroke-width="2.5"/></svg>
    ;
}

fn robots(_: *App, _: *Req, res: *Res) !void {
    res.content_type = .TEXT;
    res.body = "User-agent: *\nDisallow: /account\nDisallow: /authorize\nDisallow: /device\n";
}

fn healthz(_: *App, _: *Req, res: *Res) !void {
    res.body = "ok\n";
}

fn signupForm(app: *App, req: *Req, res: *Res, next: []const u8, err: []const u8) !void {
    try page(app, req, res, "Create an account", try std.fmt.allocPrint(req.arena,
        \\<p class="err">{s}</p><form method="post" action="/signup"><input type="hidden" name="next" value="{s}">
        \\{s}<label>Username<input name="username" required maxlength="32" autocomplete="username"></label>
        \\<label>Password (at least 10 characters)<input type="password" name="password" required minlength="10" autocomplete="new-password"></label>
        \\<p class="dim">There is no email on your account, so a lost password can't be reset. Save it somewhere safe.</p>
        \\<button class="main">Create account</button></form><p>Have an account? <a href="/login?next={s}">Sign in</a></p>
    , .{
        err,
        try esc(req.arena, next),
        if (app.open_signup) "" else "<label>Invite code<input name=\"invite\" required autocomplete=\"off\"></label>",
        try urlEncode(req.arena, next),
    }));
}

fn signupPage(app: *App, req: *Req, res: *Res) !void {
    try signupForm(app, req, res, safeNext((try req.query()).get("next")), "");
}

fn signup(app: *App, req: *Req, res: *Res) !void {
    if (!app.sameOrigin(req, res)) return;
    const f = try req.formData();
    const next = safeNext(f.get("next"));
    const username = f.get("username") orelse "";
    const password = f.get("password") orelse "";
    // Phone networks put many people behind one address, so this can't be too tight.
    if (!app.limiter.allow("signup", app.clientIp(req), 30, 3600) or !app.limiter.allow("signup", "everyone", 10_000, 3600)) return signupForm(app, req, res, next, "Too many attempts. Try again in an hour.");
    if (!validUsername(username)) return signupForm(app, req, res, next, "Use 3 to 32 letters, numbers, - or _ for the username.");
    if (password.len < 10 or password.len > 200) return signupForm(app, req, res, next, "Use a password of 10 to 200 characters.");

    const user_id = try util.randomToken(app.io);
    const invite = util.sha256(std.mem.trim(u8, f.get("invite") orelse "", " "));
    if (!app.open_signup and try app.db.exec("UPDATE invites SET used_by = ? WHERE hash = ? AND used_by IS NULL", .{ user_id, invite }) != 1)
        return signupForm(app, req, res, next, "That invite code isn't valid or was already used.");
    var buf: [160]u8 = undefined;
    const hash = app.hashPassword(password, &buf) catch |err| {
        _ = try app.db.exec("UPDATE invites SET used_by = NULL WHERE hash = ?", .{invite});
        return err;
    };
    _ = app.db.exec("INSERT INTO users (id, username, password, created) VALUES (?,?,?,?)", .{ user_id, username, hash, util.now(app.io) }) catch |err| {
        _ = try app.db.exec("UPDATE invites SET used_by = NULL WHERE hash = ?", .{invite});
        if (err == error.Constraint) return signupForm(app, req, res, next, "That username is taken.");
        return err;
    };
    try app.startSession(req, res, &user_id);
    redirect(res, next);
}

fn validUsername(s: []const u8) bool {
    if (s.len < 3 or s.len > 32) return false;
    for (s) |ch| if (!std.ascii.isAlphanumeric(ch) and ch != '-' and ch != '_') return false;
    return true;
}

fn loginForm(app: *App, req: *Req, res: *Res, next: []const u8, err: []const u8) !void {
    try page(app, req, res, "Sign in", try std.fmt.allocPrint(req.arena,
        \\<p class="err">{s}</p><form method="post" action="/login"><input type="hidden" name="next" value="{s}">
        \\<label>Username<input name="username" required autocomplete="username"></label>
        \\<label>Password<input type="password" name="password" required autocomplete="current-password"></label>
        \\<button class="main">Sign in</button></form><p>New here? <a href="/signup?next={s}">Create an account</a></p>
    , .{ err, try esc(req.arena, next), try urlEncode(req.arena, next) }));
}

fn loginPage(app: *App, req: *Req, res: *Res) !void {
    try loginForm(app, req, res, safeNext((try req.query()).get("next")), "");
}

fn login(app: *App, req: *Req, res: *Res) !void {
    if (!app.sameOrigin(req, res)) return;
    const f = try req.formData();
    const next = safeNext(f.get("next"));
    const username = f.get("username") orelse "";
    const password = f.get("password") orelse "";
    const lower = try std.ascii.allocLowerString(req.arena, username[0..@min(username.len, 32)]);
    if (!app.limiter.allow("login-ip", app.clientIp(req), 30, 900) or !app.limiter.allow("login-user", lower, 10, 900))
        return loginForm(app, req, res, next, "Too many attempts. Try again in 15 minutes.");

    const Row = struct { id: []const u8, password: []const u8, blocked: bool };
    const row = try app.db.one(Row, req.arena, "SELECT id, password, blocked FROM users WHERE username = ?", .{username});
    const matches = password.len <= 200 and try app.passwordMatches(password, if (row) |r| r.password else app.dummy_hash);
    if (row == null or !matches) return loginForm(app, req, res, next, "Wrong username or password.");
    if (row.?.blocked) return loginForm(app, req, res, next, "This account is blocked.");
    try app.startSession(req, res, row.?.id);
    redirect(res, next);
}

fn logout(app: *App, req: *Req, res: *Res) !void {
    if (!app.sameOrigin(req, res)) return;
    if (req.cookies().get(app.cookieName())) |t| _ = try app.db.exec("DELETE FROM sessions WHERE hash = ?", .{util.sha256(t)});
    try res.setCookie(app.cookieName(), "", .{ .path = "/", .max_age = 0, .http_only = true, .secure = app.secure, .same_site = .lax });
    redirect(res, "/");
}

fn account(app: *App, req: *Req, res: *Res) !void {
    const user = try app.currentUser(req) orelse return goLogin(req, res);
    const a = req.arena;
    var out: std.ArrayList(u8) = .empty;
    try out.print(a,
        \\<p>Signed in as <b>{s}</b></p><h2>Your MCP link</h2><p><code>{s}/mcp</code></p>
        \\<p class="dim">Add this as a custom connector in ChatGPT, Claude or Gemini, then sign in when it asks.</p><h2>Your computers</h2>
    , .{ try esc(a, user.username), app.public_url });
    const Device = struct { id: []const u8, name: []const u8 };
    const devices = try app.db.all(Device, a, "SELECT id, name FROM devices WHERE user_id = ? ORDER BY created", .{user.id});
    for (devices) |d| try out.print(a,
        \\<form class="row" method="post" action="/account/device/remove"><span>{s} <span class="dim">{s}</span></span>
        \\<input type="hidden" name="id" value="{s}"><button>Remove</button></form>
    , .{ try esc(a, d.name), if (app.hub.isOnline(user.id, d.id)) "connected" else "offline", try esc(a, d.id) });
    if (devices.len == 0) try out.appendSlice(a, "<p class=\"dim\">None yet. Run <code>codebridge login</code> on your computer.</p>");

    try out.appendSlice(a, "<h2>Chat apps with access</h2>");
    const ChatApp = struct { id: []const u8, name: []const u8 };
    const apps = try app.db.all(ChatApp, a, "SELECT DISTINCT c.id, c.name FROM oauth_tokens t JOIN oauth_clients c ON c.id = t.client_id WHERE t.user_id = ? AND t.expires > ?", .{ user.id, util.now(app.io) });
    for (apps) |c| try out.print(a,
        \\<form class="row" method="post" action="/account/app/remove"><span>{s}</span>
        \\<input type="hidden" name="id" value="{s}"><button>Remove</button></form>
    , .{ try esc(a, c.name), try esc(a, c.id) });
    if (apps.len == 0) try out.appendSlice(a, "<p class=\"dim\">None yet.</p>");
    try out.appendSlice(a,
        \\<form method="post" action="/logout" style="margin-top:32px"><button>Sign out</button></form>
        \\<details><summary>Delete account</summary><form method="post" action="/account/delete">
        \\<p>This deletes your account, its computers and chat app access, and its usage totals. It can't be undone.</p>
        \\<label>Password<input type="password" name="password" required autocomplete="current-password"></label>
        \\<button>Delete my account</button></form></details>
    );
    try page(app, req, res, "Your account", out.items);
}

fn removeDevice(app: *App, req: *Req, res: *Res) !void {
    if (!app.sameOrigin(req, res)) return;
    const user = try app.currentUser(req) orelse return goLogin(req, res);
    const id = (try req.formData()).get("id") orelse "";
    if (try app.db.exec("DELETE FROM devices WHERE id = ? AND user_id = ?", .{ id, user.id }) == 1) app.hub.disconnect(user.id, id);
    redirect(res, "/account");
}

fn removeApp(app: *App, req: *Req, res: *Res) !void {
    if (!app.sameOrigin(req, res)) return;
    const user = try app.currentUser(req) orelse return goLogin(req, res);
    const id = (try req.formData()).get("id") orelse "";
    _ = try app.db.exec("DELETE FROM oauth_tokens WHERE client_id = ? AND user_id = ?", .{ id, user.id });
    _ = try app.db.exec("DELETE FROM oauth_codes WHERE client_id = ? AND user_id = ?", .{ id, user.id });
    redirect(res, "/account");
}

fn deleteAccount(app: *App, req: *Req, res: *Res) !void {
    if (!app.sameOrigin(req, res)) return;
    const user = try app.currentUser(req) orelse return goLogin(req, res);
    if (!app.limiter.allow("login-user", user.id, 10, 900)) return page(app, req, res, "Try again later", "<p>Too many attempts. Try again in 15 minutes.</p>");
    const password = (try req.formData()).get("password") orelse "";
    const Row = struct { password: []const u8 };
    const row = try app.db.one(Row, req.arena, "SELECT password FROM users WHERE id = ?", .{user.id}) orelse return redirect(res, "/");
    if (password.len > 200 or !try app.passwordMatches(password, row.password))
        return page(app, req, res, "Wrong password", "<p>Nothing was deleted. <a href=\"/account\">Go back</a></p>");
    _ = try app.db.exec("DELETE FROM oauth_codes WHERE user_id = ?", .{user.id});
    _ = try app.db.exec("DELETE FROM device_codes WHERE user_id = ?", .{user.id});
    _ = try app.db.exec("DELETE FROM users WHERE id = ?", .{user.id}); // the rest goes with it
    app.hub.disconnect(user.id, null);
    try page(app, req, res, "Account deleted", "<p>Your account is gone. Thanks for trying Codebridge.</p>");
}

// ---------------------------------------------------------------- linking a PC

fn deviceStart(app: *App, req: *Req, res: *Res) !void {
    if (!app.limiter.allow("device-start", app.clientIp(req), 30, 3600)) return apiError(res, 429, "Too many attempts. Try again later.");
    const body = (req.json(struct { name: []const u8 = "" }) catch null) orelse return apiError(res, 400, "Bad request");
    const name = if (body.name.len == 0) "My computer" else body.name[0..@min(body.name.len, 60)];
    if (!std.unicode.utf8ValidateSlice(name)) return apiError(res, 400, "Bad name");
    const secret = try util.randomToken(app.io);
    const user_code = try util.randomUserCode(app.io);
    _ = try app.db.exec("INSERT INTO device_codes VALUES (?,?,?,?,NULL)", .{ util.sha256(&secret), user_code, name, util.now(app.io) + device_code_ttl });
    try res.json(.{
        .device_code = &secret,
        .user_code = &user_code,
        .url = try std.fmt.allocPrint(req.arena, "{s}/device?code={s}", .{ app.public_url, user_code }),
        .expires_in = device_code_ttl,
    }, .{});
}

fn devicePoll(app: *App, req: *Req, res: *Res) !void {
    if (!app.limiter.allow("device-poll", app.clientIp(req), 600, 600)) return apiError(res, 429, "Too many attempts. Try again later.");
    const body = (req.json(struct { device_code: []const u8 }) catch null) orelse return apiError(res, 400, "Bad request");
    const hash = util.sha256(body.device_code);
    const now = util.now(app.io);
    const Done = struct { name: []const u8, user_id: []const u8 };
    const done = try app.db.one(Done, req.arena, "DELETE FROM device_codes WHERE hash = ? AND user_id IS NOT NULL AND expires > ? RETURNING name, user_id", .{ hash, now }) orelse {
        const Waiting = struct { expires: i64 };
        const w = try app.db.one(Waiting, req.arena, "SELECT expires FROM device_codes WHERE hash = ?", .{hash});
        if (w == null or w.?.expires <= now) return apiError(res, 410, "This login expired. Start again.");
        return res.json(.{ .status = "pending" }, .{});
    };
    const id = try util.randomToken(app.io);
    const secret = try util.randomToken(app.io);
    _ = try app.db.exec("INSERT INTO devices (id, user_id, name, token_hash, created) VALUES (?,?,?,?,?)", .{ id, done.user_id, done.name, util.sha256(&secret), now });
    try res.json(.{ .status = "ok", .token = &secret, .mcp_url = try std.fmt.allocPrint(req.arena, "{s}/mcp", .{app.public_url}) }, .{});
}

fn apiError(res: *Res, status: u16, message: []const u8) !void {
    res.status = status;
    try res.json(.{ .status = "error", .message = message }, .{});
}

fn devicePage(app: *App, req: *Req, res: *Res) !void {
    if (try app.currentUser(req) == null) return goLogin(req, res);
    try deviceForm(app, req, res, (try req.query()).get("code") orelse "", "");
}

fn deviceForm(app: *App, req: *Req, res: *Res, code: []const u8, err: []const u8) !void {
    try page(app, req, res, "Link this computer?", try std.fmt.allocPrint(req.arena,
        \\<p>Check that this code matches the one in your terminal. Only continue if you just ran <code>codebridge login</code> yourself.</p>
        \\<p class="err">{s}</p><form method="post" action="/device"><label>Code<input name="code" value="{s}" required autocomplete="off"></label>
        \\<button class="main">Link computer</button></form>
    , .{ err, try esc(req.arena, code[0..@min(code.len, 20)]) }));
}

fn approveDevice(app: *App, req: *Req, res: *Res) !void {
    if (!app.sameOrigin(req, res)) return;
    const user = try app.currentUser(req) orelse return goLogin(req, res);
    const typed = (try req.formData()).get("code") orelse "";
    const code = try std.ascii.allocUpperString(req.arena, std.mem.trim(u8, typed, " "));
    if (!app.limiter.allow("device-approve", user.id, 10, 600)) return deviceForm(app, req, res, "", "Too many attempts. Try again in 10 minutes.");
    const Count = struct { n: i64 };
    const have = (try app.db.one(Count, req.arena, "SELECT count(*) FROM devices WHERE user_id = ?", .{user.id})).?.n;
    if (have >= max_devices) return deviceForm(app, req, res, code, "You've reached the limit of 10 computers. Remove one first.");
    if (try app.db.exec("UPDATE device_codes SET user_id = ? WHERE user_code = ? AND user_id IS NULL AND expires > ?", .{ user.id, code, util.now(app.io) }) != 1)
        return deviceForm(app, req, res, code, "That code isn't valid or has expired.");
    try page(app, req, res, "Computer linked", "<p>You can close this page and go back to your terminal.</p><p><a href=\"/account\">Go to your account</a></p>");
}

fn bearer(req: *Req) ?[]const u8 {
    const h = req.header("authorization") orelse return null;
    if (h.len < 8 or !std.ascii.eqlIgnoreCase(h[0..7], "bearer ")) return null;
    return h[7..];
}

fn connect(app: *App, req: *Req, res: *Res) !void {
    const Device = struct { id: []const u8, user_id: []const u8 };
    const d = blk: {
        const t = bearer(req) orelse break :blk null;
        break :blk try app.db.one(Device, req.arena, "SELECT d.id, d.user_id FROM devices d JOIN users u ON u.id = d.user_id WHERE d.token_hash = ? AND u.blocked = 0", .{util.sha256(t)});
    } orelse return apiError(res, 401, "This computer isn't linked. Run codebridge login.");
    if (!app.limiter.allow("connect", d.user_id, 60, 600)) return apiError(res, 429, "Reconnecting too often. Try again later.");
    _ = try app.db.exec("UPDATE devices SET last_seen = ? WHERE id = ?", .{ util.now(app.io), d.id });
    const ctx: hub_mod.Client.Context = .{ .hub = app.hub, .user_id = d.user_id, .device_id = d.id };
    if (!try httpz.upgradeWebsocket(hub_mod.Client, req, res, &ctx)) try apiError(res, 400, "Expected a WebSocket connection");
}

// ---------------------------------------------------------------- OAuth for chat apps

fn resourceMetadata(app: *App, req: *Req, res: *Res) !void {
    try res.json(.{
        .resource = try std.fmt.allocPrint(req.arena, "{s}/mcp", .{app.public_url}),
        .authorization_servers = .{app.public_url},
        .scopes_supported = .{ "code", "offline_access" },
        .bearer_methods_supported = .{"header"},
        .resource_name = "Codebridge",
    }, .{});
}

fn serverMetadata(app: *App, req: *Req, res: *Res) !void {
    const a = req.arena;
    try res.json(.{
        .issuer = app.public_url,
        .authorization_endpoint = try std.fmt.allocPrint(a, "{s}/authorize", .{app.public_url}),
        .token_endpoint = try std.fmt.allocPrint(a, "{s}/token", .{app.public_url}),
        .registration_endpoint = try std.fmt.allocPrint(a, "{s}/register", .{app.public_url}),
        .response_types_supported = .{"code"},
        .grant_types_supported = .{ "authorization_code", "refresh_token" },
        .code_challenge_methods_supported = .{"S256"},
        .token_endpoint_auth_methods_supported = .{ "client_secret_basic", "client_secret_post", "none" },
        .scopes_supported = .{ "code", "offline_access" },
    }, .{});
}

/// Login codes are only ever sent to known chat apps.
fn redirectAllowed(uri: []const u8, allow_local: bool) bool {
    if (uri.len > 500) return false;
    // Characters that different URL parsers read differently.
    for (uri) |ch| if (ch <= ' ' or ch >= 0x7f or ch == '\\' or ch == '@' or ch == '#') return false;
    if (allow_local and (std.mem.startsWith(u8, uri, "http://localhost:") or std.mem.startsWith(u8, uri, "http://127.0.0.1:"))) return true;
    const prefixes = [_][]const u8{
        "https://chatgpt.com/",
        "https://claude.ai/",
        "https://claude.com/",
        "https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-",
        "https://oauth-redirect.googleusercontent.com/a/user_bound_custom-mcp-",
        "https://oauth-redirect-sandbox.googleusercontent.com/r/user_bound_custom-mcp-",
        "https://oauth-redirect-sandbox.googleusercontent.com/a/user_bound_custom-mcp-",
        "https://oauth-redirect-test.googleusercontent.com/r/user_bound_custom-mcp-",
        "https://oauth-redirect-test.googleusercontent.com/a/user_bound_custom-mcp-",
    };
    for (prefixes) |p| if (std.mem.startsWith(u8, uri, p)) return true;
    return false;
}

fn oauthError(res: *Res, status: u16, code: []const u8, description: []const u8) !void {
    res.status = status;
    try res.json(.{ .@"error" = code, .error_description = description }, .{});
}

fn registerClient(app: *App, req: *Req, res: *Res) !void {
    // Chat apps register from their own servers, so one address stands for a great many people.
    if (!app.limiter.allow("register", app.clientIp(req), 5000, 3600) or !app.limiter.allow("register", "everyone", 20_000, 3600))
        return oauthError(res, 429, "temporarily_unavailable", "Too many registrations");
    const Body = struct { redirect_uris: []const []const u8, client_name: []const u8 = "Chat app", token_endpoint_auth_method: []const u8 = "client_secret_basic" };
    const body = (std.json.parseFromSliceLeaky(Body, req.arena, req.body() orelse "", .{ .ignore_unknown_fields = true }) catch null) orelse
        return oauthError(res, 400, "invalid_client_metadata", "Bad request body");
    if (body.redirect_uris.len == 0 or body.redirect_uris.len > 10) return oauthError(res, 400, "invalid_redirect_uri", "Expected 1 to 10 redirect URIs");
    for (body.redirect_uris) |u| if (!redirectAllowed(u, app.allow_local_redirects))
        return oauthError(res, 400, "invalid_redirect_uri", "This app isn't supported yet");
    const public = std.mem.eql(u8, body.token_endpoint_auth_method, "none");

    const id = try util.randomToken(app.io);
    const secret = try util.randomToken(app.io);
    const secret_hash = util.sha256(&secret);
    const name = body.client_name[0..@min(body.client_name.len, 60)];
    const now = util.now(app.io);
    _ = try app.db.exec("INSERT INTO oauth_clients VALUES (?,?,?,?,?)", .{
        id, if (std.unicode.utf8ValidateSlice(name)) name else "Chat app", if (public) null else @as(?[]const u8, &secret_hash), try std.mem.join(req.arena, "\n", body.redirect_uris), now,
    });
    res.status = 201;
    try res.json(.{
        .client_id = &id,
        .client_secret = if (public) null else @as(?[]const u8, &secret),
        .client_secret_expires_at = if (public) null else @as(?i64, 0),
        .client_id_issued_at = now,
        .client_name = name,
        .redirect_uris = body.redirect_uris,
        .grant_types = .{ "authorization_code", "refresh_token" },
        .response_types = .{"code"},
        .token_endpoint_auth_method = if (public) "none" else body.token_endpoint_auth_method,
    }, .{ .emit_null_optional_fields = false });
}

const Client = struct { id: []const u8, name: []const u8, secret_hash: ?[]const u8, redirect_uris: []const u8 };

fn findClient(app: *App, arena: Allocator, id: []const u8) !?Client {
    return app.db.one(Client, arena, "SELECT id, name, secret_hash, redirect_uris FROM oauth_clients WHERE id = ?", .{id});
}

const AuthRequest = struct {
    client: Client,
    redirect_uri: []const u8,
    challenge: []const u8,
    state: ?[]const u8,
};

/// Checks an authorization request. Used for both the page and the submitted form, so the form can't skip a check.
/// On failure it has already answered, and returns null.
fn checkAuthRequest(app: *App, req: *Req, res: *Res, p: anytype) !?AuthRequest {
    const a = req.arena;
    const client = try findClient(app, a, p.get("client_id") orelse "") orelse {
        res.status = 400;
        try page(app, req, res, "Can't connect", "<p>This chat app isn't registered here. Remove the connector in your chat app and add it again.</p>");
        return null;
    };
    const uri = p.get("redirect_uri") orelse "";
    const known = blk: {
        var it = std.mem.splitScalar(u8, client.redirect_uris, '\n');
        while (it.next()) |u| if (std.mem.eql(u8, u, uri)) break :blk true;
        break :blk false;
    };
    if (!known) {
        res.status = 400;
        try page(app, req, res, "Can't connect", "<p>The address this chat app wants to return to doesn't match the one it registered.</p>");
        return null;
    }
    const state = p.get("state");
    const problem: ?[]const u8 = blk: {
        if (!std.mem.eql(u8, p.get("response_type") orelse "", "code")) break :blk "unsupported_response_type";
        if (!std.mem.eql(u8, p.get("code_challenge_method") orelse "", "S256")) break :blk "invalid_request";
        if (@as([]const u8, p.get("code_challenge") orelse "").len != 43) break :blk "invalid_request";
        if (p.get("resource")) |r| {
            const want = try std.fmt.allocPrint(a, "{s}/mcp", .{app.public_url});
            const got = std.mem.trimEnd(u8, r, "/");
            if (!std.mem.eql(u8, got, want) and !std.mem.eql(u8, got, app.public_url)) break :blk "invalid_target";
        }
        break :blk null;
    };
    if (problem) |e| {
        try redirectBack(app, req, res, uri, state, "error", e);
        return null;
    }
    return .{ .client = client, .redirect_uri = uri, .challenge = p.get("code_challenge").?, .state = state };
}

fn redirectBack(app: *App, req: *Req, res: *Res, uri: []const u8, state: ?[]const u8, key: []const u8, value: []const u8) !void {
    const a = req.arena;
    var out: std.ArrayList(u8) = .empty;
    try out.print(a, "{s}{c}{s}={s}&iss={s}", .{ uri, @as(u8, if (std.mem.indexOfScalar(u8, uri, '?') == null) '?' else '&'), key, try urlEncode(a, value), try urlEncode(a, app.public_url) });
    if (state) |s| try out.print(a, "&state={s}", .{try urlEncode(a, s)});
    redirect(res, out.items);
}

fn authorizePage(app: *App, req: *Req, res: *Res) !void {
    const q = try req.query();
    const r = try checkAuthRequest(app, req, res, q) orelse return;
    const user = try app.currentUser(req) orelse return goLogin(req, res);
    const a = req.arena;
    const host = blk: {
        const rest = r.redirect_uri[(std.mem.indexOf(u8, r.redirect_uri, "://") orelse 0) + 3 ..];
        break :blk rest[0 .. std.mem.indexOfAny(u8, rest, "/?") orelse rest.len];
    };
    var out: std.ArrayList(u8) = .empty;
    try out.print(a,
        \\<p><b>{s}</b> (<code>{s}</code>) will be able to read and change files and run commands in the project folder you open with Codebridge.</p>
        \\<p>Only continue if you just added Codebridge there yourself.</p><p class="dim">Signed in as {s}</p>
        \\<form method="post" action="/authorize">
    , .{ try esc(a, r.client.name), try esc(a, host), try esc(a, user.username) });
    for ([_][]const u8{ "client_id", "redirect_uri", "response_type", "code_challenge", "code_challenge_method", "state", "resource" }) |k|
        if (q.get(k)) |v| try out.print(a, "<input type=\"hidden\" name=\"{s}\" value=\"{s}\">", .{ k, try esc(a, v) });
    try out.appendSlice(a, "<button class=\"main\" name=\"action\" value=\"allow\">Allow</button> <button name=\"action\" value=\"deny\">Cancel</button></form>");
    try page(app, req, res, "Connect this chat app?", out.items);
}

fn authorize(app: *App, req: *Req, res: *Res) !void {
    if (!app.sameOrigin(req, res)) return;
    const f = try req.formData();
    const r = try checkAuthRequest(app, req, res, f) orelse return;
    const user = try app.currentUser(req) orelse return redirect(res, "/login");
    if (!std.mem.eql(u8, f.get("action") orelse "", "allow")) return redirectBack(app, req, res, r.redirect_uri, r.state, "error", "access_denied");
    const code = try util.randomToken(app.io);
    _ = try app.db.exec("INSERT INTO oauth_codes VALUES (?,?,?,?,?,?)", .{ util.sha256(&code), user.id, r.client.id, r.redirect_uri, r.challenge, util.now(app.io) + code_ttl });
    try redirectBack(app, req, res, r.redirect_uri, r.state, "code", &code);
}

fn percentDecode(arena: Allocator, s: []const u8) ![]const u8 {
    return std.Uri.percentDecodeInPlace(try arena.dupe(u8, s));
}

fn tokenEndpoint(app: *App, req: *Req, res: *Res) !void {
    const a = req.arena;
    const f = try req.formData();
    var client_id = f.get("client_id") orelse "";
    var secret = f.get("client_secret") orelse "";
    if (req.header("authorization")) |h| if (h.len > 6 and std.ascii.eqlIgnoreCase(h[0..6], "basic ")) {
        const dec = std.base64.standard.Decoder;
        const raw = std.mem.trim(u8, h[6..], " ");
        const buf = try a.alloc(u8, dec.calcSizeForSlice(raw) catch return oauthError(res, 401, "invalid_client", "Bad credentials"));
        dec.decode(buf, raw) catch return oauthError(res, 401, "invalid_client", "Bad credentials");
        const colon = std.mem.indexOfScalar(u8, buf, ':') orelse return oauthError(res, 401, "invalid_client", "Bad credentials");
        client_id = try percentDecode(a, buf[0..colon]);
        secret = try percentDecode(a, buf[colon + 1 ..]);
    };
    const client = try findClient(app, a, client_id) orelse return oauthError(res, 401, "invalid_client", "Unknown client");
    if (client.secret_hash) |want| if (!std.mem.eql(u8, want, &util.sha256(secret))) return oauthError(res, 401, "invalid_client", "Bad credentials");

    const now = util.now(app.io);
    const grant = f.get("grant_type") orelse "";
    var user_id: []const u8 = undefined;
    if (std.mem.eql(u8, grant, "authorization_code")) {
        const Code = struct { user_id: []const u8, client_id: []const u8, redirect_uri: []const u8, challenge: []const u8, expires: i64 };
        // Deleting while reading makes a code work once, even if two requests race.
        const c = try app.db.one(Code, a, "DELETE FROM oauth_codes WHERE hash = ? RETURNING user_id, client_id, redirect_uri, challenge, expires", .{util.sha256(f.get("code") orelse "")}) orelse
            return oauthError(res, 400, "invalid_grant", "Unknown or used code");
        if (c.expires <= now or !std.mem.eql(u8, c.client_id, client.id) or !std.mem.eql(u8, c.redirect_uri, f.get("redirect_uri") orelse "") or
            !util.pkceMatches(f.get("code_verifier") orelse "", c.challenge)) return oauthError(res, 400, "invalid_grant", "Code check failed");
        user_id = c.user_id;
    } else if (std.mem.eql(u8, grant, "refresh_token")) {
        const Row = struct { user_id: []const u8 };
        const row = try app.db.one(Row, a, "DELETE FROM oauth_tokens WHERE hash = ? AND kind = 'refresh' AND client_id = ? AND expires > ? RETURNING user_id", .{ util.sha256(f.get("refresh_token") orelse ""), client.id, now }) orelse
            return oauthError(res, 400, "invalid_grant", "Unknown or expired refresh token");
        user_id = row.user_id;
    } else return oauthError(res, 400, "unsupported_grant_type", "Use authorization_code or refresh_token");

    const Ok = struct { n: i64 };
    if (try app.db.one(Ok, a, "SELECT 1 FROM users WHERE id = ? AND blocked = 0", .{user_id}) == null) return oauthError(res, 400, "invalid_grant", "Account unavailable");

    const access = try util.randomToken(app.io);
    const refresh = try util.randomToken(app.io);
    _ = try app.db.exec("INSERT INTO oauth_tokens VALUES (?,?,?,?,?), (?,?,?,?,?)", .{
        util.sha256(&access),  "access",  user_id, client.id, now + access_ttl,
        util.sha256(&refresh), "refresh", user_id, client.id, now + refresh_ttl,
    });
    try res.json(.{ .access_token = &access, .token_type = "Bearer", .expires_in = access_ttl, .refresh_token = &refresh, .scope = "code offline_access" }, .{});
}

// ---------------------------------------------------------------- MCP

const Caller = struct {
    app: *App,
    res: *Res,
    arena: Allocator,
    user_id: []const u8,

    pub fn callTool(self: *Caller, rpc_id: []const u8, name: []const u8, args: std.json.Value) !?hub_mod.Result {
        const app = self.app;
        if (!app.limiter.allow("calls-minute", self.user_id, app.calls_per_minute, 60)) return .{ .text = "Too many calls. Wait a minute, then continue.", .is_error = true };
        if (!app.limiter.allow("calls-day", self.user_id, app.calls_per_minute *| 50, 86400)) return .{ .text = "This account reached its daily limit. Tell the user to try again tomorrow.", .is_error = true };
        if (app.hub.refusal(self.user_id)) |why| return .{ .text = why, .is_error = true };
        const socket = self.res.conn.stream.socket.handle;
        try self.res.disown();
        app.hub.call(self.arena, socket, self.user_id, rpc_id, name, args);
        return null;
    }
};

fn mcpPost(app: *App, req: *Req, res: *Res) !void {
    const Row = struct { user_id: []const u8 };
    const row = blk: {
        const t = bearer(req) orelse break :blk null;
        break :blk try app.db.one(Row, req.arena, "SELECT t.user_id FROM oauth_tokens t JOIN users u ON u.id = t.user_id WHERE t.hash = ? AND t.kind = 'access' AND t.expires > ? AND u.blocked = 0", .{ util.sha256(t), util.now(app.io) });
    } orelse {
        res.header("www-authenticate", try std.fmt.allocPrint(req.arena, "Bearer resource_metadata=\"{s}/.well-known/oauth-protected-resource/mcp\"", .{app.public_url}));
        return oauthError(res, 401, "invalid_token", "Sign in again");
    };
    var caller: Caller = .{ .app = app, .res = res, .arena = req.arena, .user_id = row.user_id };
    const reply = try mcp.handle(req.arena, req.body() orelse "", &caller);
    if (reply.deferred) return;
    res.status = reply.status;
    if (reply.body.len > 0) {
        res.content_type = .JSON;
        res.body = reply.body;
    }
}

fn mcpOther(_: *App, _: *Req, res: *Res) !void {
    res.header("allow", "POST");
    res.status = 405;
}

test "redirects only to known chat apps" {
    const t = std.testing;
    try t.expect(redirectAllowed("https://chatgpt.com/connector/oauth/abc", false));
    try t.expect(redirectAllowed("https://claude.ai/api/mcp/auth_callback", false));
    try t.expect(redirectAllowed("https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-1a", false));
    for ([_][]const u8{
        "https://chatgpt.com.evil.com/x", "https://chatgpt.com@evil.com/", "http://chatgpt.com/x",           "https://evil.com/https://chatgpt.com/",
        "https://chatgpt.com\\@evil.com", "https://chatgpt.com/a\nb",      "javascript:alert(1)",            "http://localhost:1/x",
        "https://claude.ai/#x",           "",                              "https://oauth-redirect.googleusercontent.com/r/someone-elses-project",
    }) |u| try t.expect(!redirectAllowed(u, false));
}

test "next stays on this site" {
    const t = std.testing;
    try t.expectEqualStrings("/device?code=A", safeNext("/device?code=A"));
    for ([_]?[]const u8{ null, "", "//evil.com", "https://evil.com", "/\\evil.com", "/a\r\nSet-Cookie: x" }) |n| try t.expectEqualStrings("/account", safeNext(n));
}

test "IPv6 addresses are counted per network" {
    const t = std.testing;
    try t.expectEqualStrings("1.2.3.4", networkOf("1.2.3.4"));
    try t.expectEqualStrings("2001:db8:1:2", networkOf("2001:db8:1:2:aaaa:bbbb:cccc:dddd"));
    try t.expectEqualStrings("2001:db8:1:2", networkOf("2001:db8:1:2::5"));
    try t.expectEqualStrings("2001:db8", networkOf("2001:db8::1"));
}
