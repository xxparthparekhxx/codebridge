#!/usr/bin/env python3
"""End-to-end test: starts a real relay and plays the browser, the chat app and the user's PC."""
import base64, hashlib, http.client, json, os, re, secrets, socket, struct, subprocess, sys, tempfile, threading, time, urllib.parse

RELAY = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else "zig-out/bin/codebridge-relay")
with socket.socket() as s:
    s.bind(("127.0.0.1", 0))
    PORT = s.getsockname()[1]
BASE = f"http://localhost:{PORT}"
CALLBACK = "http://localhost:9/cb"
passed = 0


def check(name, ok, detail=""):
    global passed
    if not ok:
        raise SystemExit(f"FAIL  {name}  {detail}")
    passed += 1
    print(f"ok    {name}")


def http_req(method, path, body=None, headers=None, form=None):
    h = dict(headers or {})
    if form is not None:
        body, h["content-type"] = urllib.parse.urlencode(form), "application/x-www-form-urlencoded"
    elif isinstance(body, (dict, list)):
        body, h["content-type"] = json.dumps(body), "application/json"
    c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=70)
    c.request(method, path, body, h)
    r = c.getresponse()
    data = r.read().decode()
    out = (r.status, {k.lower(): v for k, v in r.getheaders()}, data)
    c.close()
    return out


class Browser:
    def __init__(self):
        self.cookie = ""

    def go(self, method, path, form=None, origin=BASE):
        h = {"cookie": self.cookie}
        if method == "POST":
            h["origin"] = origin
        st, hd, body = http_req(method, path, headers=h, form=form)
        if "set-cookie" in hd:
            self.cookie = hd["set-cookie"].split(";")[0]
        return st, hd, body


class PC:
    """Minimal WebSocket client standing in for the CLI."""

    def __init__(self, token, handler=None, pause=0):
        self.pause = pause  # how long to leave arriving data unread
        self.s = socket.create_connection(("127.0.0.1", PORT), timeout=70)
        key = base64.b64encode(os.urandom(16)).decode()
        self.s.sendall(f"GET /connect HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {key}\r\nAuthorization: Bearer {token}\r\n\r\n".encode())
        self.buf = b""
        while b"\r\n\r\n" not in self.buf:
            d = self.s.recv(4096)
            if not d:
                break
            self.buf += d
        head, _, self.buf = self.buf.partition(b"\r\n\r\n")
        self.status = int(head.split()[1])
        self.seen, self.closed, self.pongs = [], threading.Event(), 0
        if self.status == 101:
            self.handler = handler
            threading.Thread(target=self.loop, daemon=True).start()

    def need(self, n):
        while len(self.buf) < n:
            d = self.s.recv(65536)
            if not d:
                raise EOFError
            self.buf += d
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def loop(self):
        time.sleep(self.pause)
        try:
            while True:
                b0, b1 = self.need(2)
                n = b1 & 127
                if n == 126:
                    n = struct.unpack(">H", self.need(2))[0]
                elif n == 127:
                    n = struct.unpack(">Q", self.need(8))[0]
                data = self.need(n)
                if b0 & 15 == 10:
                    self.pongs += 1
                elif b0 & 15 == 1:
                    msg = json.loads(data)
                    self.seen.append(msg)
                    if "id" in msg and self.handler:
                        threading.Thread(target=self.handler, args=(self, msg), daemon=True).start()
                elif b0 & 15 == 8:
                    break
        except (EOFError, OSError):
            pass
        self.closed.set()

    def frame(self, op, data):
        mask = os.urandom(4)
        n = len(data)
        head = bytes([0x80 | op]) + (bytes([0x80 | n]) if n < 126 else bytes([0xFE]) + struct.pack(">H", n) if n < 65536 else bytes([0xFF]) + struct.pack(">Q", n))
        self.s.sendall(head + mask + bytes(a ^ b for a, b in zip(data, (mask * (n // 4 + 1))[:n])))

    def reply(self, msg, text, is_error=False):
        self.frame(1, json.dumps({"id": msg["id"], "text": text, "is_error": is_error}).encode())


def signup(name, invite):
    b = Browser()
    st, hd, body = b.go("POST", "/signup", {"invite": invite, "username": name, "password": "correct horse battery", "next": "/account"})
    assert st == 303 and hd["location"] == "/account", (st, body)
    return b


def link_pc(browser, name="pc"):
    _, _, body = http_req("POST", "/api/device/start", {"name": name})
    d = json.loads(body)
    assert json.loads(http_req("POST", "/api/device/poll", {"device_code": d["device_code"]})[2])["status"] == "pending"
    st, _, page = browser.go("POST", "/device", {"code": d["user_code"].lower()})
    assert st == 200 and "Computer linked" in page, page
    got = json.loads(http_req("POST", "/api/device/poll", {"device_code": d["device_code"]})[2])
    assert got["status"] == "ok", got
    assert http_req("POST", "/api/device/poll", {"device_code": d["device_code"]})[0] == 410
    return got["token"]


def register(method="none"):
    st, _, body = http_req("POST", "/register", {"redirect_uris": [CALLBACK], "client_name": "Test <b>Chat</b>", "token_endpoint_auth_method": method})
    assert st == 201, body
    return json.loads(body)


def auth_params(client, verifier, **over):
    ch = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    return {"client_id": client["client_id"], "redirect_uri": CALLBACK, "response_type": "code", "code_challenge": ch, "code_challenge_method": "S256", "state": "s&t=1", "resource": BASE + "/mcp", **over}


def get_code(browser, client, verifier):
    st, hd, body = browser.go("POST", "/authorize", {**auth_params(client, verifier), "action": "allow"})
    assert st == 303, (st, body)
    q = urllib.parse.parse_qs(urllib.parse.urlparse(hd["location"]).query)
    assert q["state"] == ["s&t=1"], q
    return q["code"][0]


def exchange(client, code, verifier, **over):
    return http_req("POST", "/token", form={"grant_type": "authorization_code", "code": code, "redirect_uri": CALLBACK, "client_id": client["client_id"], "code_verifier": verifier, **over})


def connect_chat(browser):
    client, v = register(), secrets.token_urlsafe(48)
    st, _, body = exchange(client, get_code(browser, client, v), v)
    assert st == 200, body
    return client, json.loads(body)


def rpc(tok, method, params=None, id=1):
    st, hd, body = http_req("POST", "/mcp", {"jsonrpc": "2.0", "id": id, "method": method, "params": params or {}}, {"authorization": "Bearer " + tok})
    return st, hd, json.loads(body) if body else None


def call(tok, tool="read_files", args=None):
    r = rpc(tok, "tools/call", {"name": tool, "arguments": args or {}})[2]["result"]
    return r["content"][0]["text"], r["isError"]


def main(data):
    env = {**os.environ, "PORT": str(PORT), "PUBLIC_URL": BASE, "DATA_DIR": data, "ALLOW_LOCAL_REDIRECTS": "1"}
    invites = subprocess.run([RELAY, "invite", "3"], env=env, capture_output=True, text=True, check=True).stdout.split()
    check("admin command makes invites", len(invites) == 3, invites)
    log = open(os.path.join(data, "relay.log"), "w+")
    proc = subprocess.Popen([RELAY, "serve"], env=env, stdout=log, stderr=log)
    try:
        for _ in range(100):
            try:
                if http_req("GET", "/healthz")[0] == 200:
                    break
            except OSError:
                time.sleep(0.05)
        run(data, invites, env)
        check("relay still running", proc.poll() is None)
    finally:
        proc.terminate()
        proc.wait()
        log.seek(0)
        text = log.read()
        if text.strip():
            print("--- relay log ---\n" + text[-3000:])
    return text


def run(data, invites, env):
    # Accounts
    b = Browser()
    check("bad invite refused", "invite code" in b.go("POST", "/signup", {"invite": "nope", "username": "eve", "password": "x" * 12})[2] and not b.cookie)
    alice = signup("alice", invites[0])
    check("used invite refused", "already used" in Browser().go("POST", "/signup", {"invite": invites[0], "username": "eve", "password": "x" * 12})[2])
    check("taken username refused", "taken" in Browser().go("POST", "/signup", {"invite": invites[1], "username": "ALICE", "password": "x" * 12})[2])
    bob = signup("bob", invites[1])
    check("invite survives a failed signup", bool(bob.cookie))
    check("wrong password refused", "Wrong username" in Browser().go("POST", "/login", {"username": "alice", "password": "nope nope nope"})[2])
    b = Browser()
    check("login works", b.go("POST", "/login", {"username": "alice", "password": "correct horse battery"})[0] == 303)
    check("other sites can't post forms", b.go("POST", "/logout", {}, origin="https://evil.com")[0] == 403)
    b.go("POST", "/logout", {})
    check("account page needs login", Browser().go("GET", "/account")[1]["location"] == "/login?next=%2Faccount")

    # OAuth
    st, hd, _ = http_req("POST", "/mcp", {"jsonrpc": "2.0", "id": 1, "method": "ping"})
    check("no token gives 401 with metadata link", st == 401 and "/.well-known/oauth-protected-resource/mcp" in hd["www-authenticate"])
    check("metadata names this server", json.loads(http_req("GET", "/.well-known/oauth-protected-resource/mcp")[2])["resource"] == BASE + "/mcp")
    check("unknown app can't register", http_req("POST", "/register", {"redirect_uris": ["https://evil.com/cb"]})[0] == 400)
    client, v = register(), secrets.token_urlsafe(48)
    path = "/authorize?" + urllib.parse.urlencode(auth_params(client, v))
    st, hd, _ = Browser().go("GET", path)
    back = urllib.parse.parse_qs(urllib.parse.urlparse(hd["location"]).query)["next"][0]
    check("login returns to the same request", st == 303 and back == path, back)
    page = alice.go("GET", path)[2]
    check("app name is escaped", "Test &lt;b&gt;Chat" in page and "<b>Chat" not in page)
    evil = alice.go("POST", "/authorize", {**auth_params(client, v, redirect_uri="https://evil.com/"), "action": "allow"})
    check("changed return address refused", evil[0] == 400 and "location" not in evil[1])
    denied = alice.go("POST", "/authorize", {**auth_params(client, v), "action": "deny"})
    check("cancel gives no code", "error=access_denied" in denied[1]["location"] and "code=" not in denied[1]["location"])
    check("PKCE is required", "error=invalid_request" in alice.go("GET", "/authorize?" + urllib.parse.urlencode(auth_params(client, v, code_challenge_method="plain")))[1]["location"])
    check("token for another server refused", "error=invalid_target" in alice.go("GET", "/authorize?" + urllib.parse.urlencode(auth_params(client, v, resource="https://other.com/mcp")))[1]["location"])
    check("wrong verifier refused", exchange(client, get_code(alice, client, v), secrets.token_urlsafe(48))[0] == 400)
    check("another app can't use the code", exchange(register(), get_code(alice, client, v), v)[0] == 400)
    code = get_code(alice, client, v)
    st, _, body = exchange(client, code, v)
    tok = json.loads(body)
    check("code becomes a token", st == 200 and tok["token_type"] == "Bearer", body)
    check("a code works once", exchange(client, code, v)[0] == 400)
    refresh = {"grant_type": "refresh_token", "refresh_token": tok["refresh_token"], "client_id": client["client_id"]}
    st, _, body = http_req("POST", "/token", form=refresh)
    tok2 = json.loads(body)
    check("refresh works", st == 200 and tok2["access_token"] != tok["access_token"])
    check("an old refresh token is dead", http_req("POST", "/token", form=refresh)[0] == 400)
    check("a refresh token is not an access token", rpc(tok2["refresh_token"], "ping")[0] == 401)
    sc = register("client_secret_basic")
    code = get_code(alice, sc, v)
    check("missing client secret refused", exchange(sc, code, v)[0] == 401)
    basic = base64.b64encode(f"{sc['client_id']}:{sc['client_secret']}".encode()).decode()
    st = http_req("POST", "/token", form={"grant_type": "authorization_code", "code": code, "redirect_uri": CALLBACK, "code_verifier": v}, headers={"authorization": "Basic " + basic})[0]
    check("client secret works", st == 200)
    a_tok = tok2["access_token"]

    # MCP
    init = rpc(a_tok, "initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}})[2]["result"]
    check("initialize", init["protocolVersion"] == "2025-06-18" and "tools" in init["capabilities"])
    check("thirteen tools listed", len(rpc(a_tok, "tools/list")[2]["result"]["tools"]) == 13)
    text, err = call(a_tok)
    check("no PC connected is explained", err and "codebridge start" in text)

    # Tool calls through a PC
    check("made-up PC token refused", PC("x" * 43).status == 401)
    a_dev, b_dev = link_pc(alice, "Alice <i>laptop</i>"), link_pc(bob)
    secret = "TOPSECRET-" + secrets.token_hex(8)
    a_pc = PC(a_dev, lambda pc, m: pc.reply(m, f"alice {m['tool']} {m['args'].get('q', '')} {secret}"))
    b_pc = PC(b_dev, lambda pc, m: pc.reply(m, "bob"))
    _, b_tok = connect_chat(bob)
    text, err = call(a_tok, args={"q": "zażółć \"x\" \n"})
    check("call goes to the PC and back", text == f"alice read_files zażółć \"x\" \n {secret}" and not err, text)
    check("users never mix", call(b_tok["access_token"])[0] == "bob" and len(a_pc.seen) == 1)
    a_pc.handler = lambda pc, m: pc.reply(m, "x" * 3_000_000)
    check("3 MB result", len(call(a_tok)[0]) == 3_000_000)
    check("PC name is escaped", "Alice &lt;i&gt;laptop" in alice.go("GET", "/account")[2])
    a_pc.frame(9, b"hb")
    a_pc.handler = lambda pc, m: (time.sleep(0.3), pc.reply(m, str(m["args"]["n"])))
    out = [None] * 30
    ts = [threading.Thread(target=lambda i=i: out.__setitem__(i, call(a_tok, args={"n": i}))) for i in range(30)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    good = [i for i, (x, e) in enumerate(out) if not e]
    check("30 calls at once: at most 8 run, each gets its own answer", len(good) >= 8 and all(out[i][0] == str(i) for i in good) and all("Too many" in x for x, e in out if e), len(good))
    check("heartbeat answered", a_pc.pongs == 1)
    b_pc.frame(1, json.dumps({"id": 1, "text": "forged"}).encode())
    b_pc.frame(1, b"not json")
    check("a PC sending junk is dropped", b_pc.closed.wait(5))

    a_pc.handler = lambda pc, m: pc.s.shutdown(socket.SHUT_RDWR)
    t0 = time.time()
    text, err = call(a_tok)
    check("PC dying mid-call is reported at once", err and "disconnected" in text and time.time() - t0 < 5, text)

    slow = PC(a_dev, lambda pc, m: pc.reply(m, str(len(m["args"]["content"]))), pause=2)
    text, err = call(a_tok, "write_file", {"path": "a", "content": "x" * 3_000_000})
    check("a big message waits for a slow PC", text == "3000000", text)
    rude = PC(a_dev, pause=3600)
    rude.s.settimeout(3)
    try:
        for _ in range(400):
            rude.s.sendall(b"\x89\x80\0\0\0\0" * 10_000)
    except OSError:
        pass
    check("a PC that floods and never reads can't stop the relay", http_req("GET", "/healthz")[0] == 200)
    rude.s.close()

    a1 = PC(a_dev, lambda pc, m: pc.reply(m, "first"))
    while call(a_tok)[0] != "first":  # a connection counts a moment after it is accepted
        time.sleep(0.01)
    a1.seen.clear()
    a2 = PC(a_dev, lambda pc, m: pc.reply(m, "second"))
    check("newest connection wins", a1.closed.wait(5) and a1.seen == [{"type": "replaced"}] and call(a_tok)[0] == "second", a1.seen)
    for _ in range(40):
        p = PC(a_dev, lambda pc, m: pc.reply(m, "churn"))
        threading.Thread(target=call, args=(a_tok,), daemon=True).start()
        if p.status != 101:
            break
    check("reconnect storm is limited, not fatal", http_req("GET", "/healthz")[0] == 200)

    # Removing access
    page = alice.go("GET", "/account")[2]
    dev_id = re.search(r'device/remove".*?name="id" value="([^"]+)"', page, re.S).group(1)
    bob.go("POST", "/account/device/remove", {"id": dev_id})
    check("can't remove someone else's PC", dev_id in alice.go("GET", "/account")[2])
    alice.go("POST", "/account/device/remove", {"id": dev_id})
    check("a removed PC can't connect", PC(a_dev).status == 401 and "not connected" in call(a_tok)[0])
    alice.go("POST", "/account/app/remove", {"id": client["client_id"]})
    check("a removed chat app loses access", rpc(a_tok, "ping")[0] == 401)
    subprocess.run([RELAY, "block", "bob"], env=env, check=True, capture_output=True)
    check("a blocked account loses access", rpc(b_tok["access_token"], "ping")[0] == 401 and PC(b_dev).status == 401 and bob.go("GET", "/account")[0] == 303)

    # Deleting an account
    check("deleting needs the password", "Wrong password" in alice.go("POST", "/account/delete", {"password": "not the password"})[2])
    check("deleting the account", "Account deleted" in alice.go("POST", "/account/delete", {"password": "correct horse battery"})[2] and alice.go("GET", "/account")[0] == 303)

    # Privacy: nothing that passed through may be on disk.
    end = time.time() + 20
    while True:
        raw = b"".join(open(os.path.join(data, f), "rb").read() for f in os.listdir(data))
        if b"read_files" in raw or time.time() > end:  # totals are saved every few seconds
            break
        time.sleep(0.2)
    check("usage is logged", b"read_files" in raw)
    check("no content, tokens or passwords on disk", not any(x.encode() in raw for x in (secret, a_tok, a_dev, b_tok["refresh_token"], "correct horse", alice.cookie.split("=")[1])))


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as d:
        log_text = main(d)
    check("no memory leaks or crashes reported", not re.search(r"leak|panic|SIG", log_text))
    print(f"\n{passed} checks passed")
