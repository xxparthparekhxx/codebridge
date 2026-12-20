#!/usr/bin/env python3
"""Runs the Windows CLI in a real console against a small stand-in for the relay. Needs: pip install pywinpty"""
import base64, hashlib, http.server, json, os, queue, re, struct, subprocess, sys, tempfile, threading, time

import winpty

CLI = os.path.abspath(sys.argv[1])
passed, failed = 0, []


def check(what, ok, detail=""):
    global passed
    if not ok:
        failed.append(what)
        print(f"FAIL  {what}  {detail!r}", flush=True)
        return
    passed += 1
    print("ok ", what, flush=True)


class Relay(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    pc, answers, up = None, {}, threading.Event()

    def log_message(self, *a):
        pass

    def do_POST(self):
        self.rfile.read(int(self.headers.get("content-length", 0)))
        out = {"device_code": "d", "user_code": "AAAA-BBBB", "url": "http://x/device", "expires_in": 60} if self.path.endswith("start") else {"status": "ok", "token": "tok", "mcp_url": "http://x/mcp"}
        data = json.dumps(out).encode()
        self.send_response(200)
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        assert self.headers["authorization"] == "Bearer tok" and self.headers["user-agent"].startswith("codebridge/")
        key = base64.b64encode(hashlib.sha1((self.headers["sec-websocket-key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
        self.wfile.write(f"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {key}\r\n\r\n".encode())
        self.wfile.flush()
        Relay.pc = self
        Relay.up.set()
        while True:
            try:
                h = self.rfile.read(2)
            except OSError:
                break
            if len(h) < 2:
                break
            n = h[1] & 127
            if n == 126:
                n = struct.unpack(">H", self.rfile.read(2))[0]
            elif n == 127:
                n = struct.unpack(">Q", self.rfile.read(8))[0]
            mask, data = self.rfile.read(4), self.rfile.read(n)
            data = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
            if h[0] & 15 == 1:
                m = json.loads(data)
                Relay.answers[m["id"]].put(m)
        self.close_connection = True


ids = iter(range(1, 10**6))


def call(tool, **args):
    i = next(ids)
    q = Relay.answers[i] = queue.Queue()
    data = json.dumps({"id": i, "tool": tool, "args": args}).encode()
    head = bytes([0x81, len(data)]) if len(data) < 126 else b"\x81\x7e" + struct.pack(">H", len(data))
    Relay.pc.connection.sendall(head + data)
    try:
        m = q.get(timeout=60)
    except queue.Empty:
        raise SystemExit(f"FAIL  no answer to {tool} {args}. The console shows:\n" + re.sub(r"\x1b\[[0-9;?]*[a-zA-Z]", "", Console.last.text)[-5000:])
    return m["text"], m["is_error"]


class Console:
    def __init__(self, args, env):
        self.p = winpty.PtyProcess.spawn([CLI, *args], env=env, dimensions=(50, 200))
        self.text = ""
        Console.last = self
        threading.Thread(target=self.pump, daemon=True).start()

    def pump(self):
        try:
            while True:
                self.text += self.p.read(65536)
        except EOFError:
            pass

    def wait_for(self, pattern, start=0, timeout=40):
        end = time.time() + timeout
        while time.time() < end:
            if re.search(pattern, self.text[start:]):
                return
            time.sleep(0.05)
        raise SystemExit(f"FAIL  waited for {pattern!r}, got: {self.text[-2000:]!r}")


def main(tmp):
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Relay)
    srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    home, proj, outside = (os.path.join(tmp, x) for x in ("home", "home\\code\\proj", "outside"))
    for d in (proj, outside, home + "\\local"):
        os.makedirs(d)
    put = lambda p, s: open(p, "w", newline="", encoding="utf-8").write(s)
    put(proj + "\\app.js", "const a = 1;\r\nconst b = 2;\r\n")
    put(proj + "\\.env", "KEY=ENVSECRET")
    put(outside + "\\o.txt", "OUTSIDE")
    subprocess.run(["cmd", "/c", "mklink", "/J", proj + "\\out", outside], check=True, capture_output=True)
    os.makedirs(proj + "\\.git\\hooks")
    env = {**os.environ, "USERPROFILE": home, "LOCALAPPDATA": home + "\\local", "SOME_API_KEY": "SHELLSECRET"}

    r = subprocess.run([CLI, "start", proj], env=env, capture_output=True, text=True)
    check("start needs a login first", r.returncode == 1 and "codebridge login" in r.stdout, r.stdout)
    r = subprocess.run([CLI, "login", "--relay", f"http://127.0.0.1:{srv.server_port}"], env=env, capture_output=True, text=True, timeout=30)
    check("login", "Linked" in r.stdout, r.stdout + r.stderr)
    for bad in (home, tmp[:3], os.path.dirname(home)):
        check(f"refuses to share {bad[:3]}...", subprocess.run([CLI, "start", bad], env=env, capture_output=True).returncode == 1)

    c = Console(["start", proj], env)
    c.wait_for("Connected")
    Relay.up.wait(10)
    read = lambda p: call("read_files", files=[{"path": p}])
    def ask(answer, tool="run_command", **args):
        mark, got = len(c.text), []
        t = threading.Thread(target=lambda: got.append(call(tool, **args)))
        t.start()
        while not got and "Allow it" not in c.text[mark:]:
            time.sleep(0.05)
        if not got:
            c.p.write(answer)
        t.join(90)
        return got[0]

    text, err = call("project_info")
    check("project_info explains PowerShell", not err and "PowerShell" in text and "app.js" in text, text)
    check("read", "2| const b = 2;" in read("app.js")[0])
    check("read with a Windows path", "const a" in read(proj + "\\app.js")[0] and "const a" in read(".\\APP.JS")[0])
    for p in ("..\\..\\..\\outside\\o.txt", outside + "\\o.txt", "out\\o.txt", "out/o.txt", ".env", ".ENV", ".env.", ".env ", ".env::$DATA", "ENV~1", "C:..\\..\\..\\outside\\o.txt", "\\\\?\\" + outside + "\\o.txt", "\\\\localhost\\c$\\Windows\\win.ini", "NUL", "con.txt", "C:\\Windows\\win.ini"):
        text, err = read(p)
        check(f"can't read {p}", err and not re.search("OUTSIDE|ENVSECRET|fonts", text), text)
    for p in ("..\\x", "out\\x.txt", ".git\\hooks\\pre-commit", ".GIT\\config", "git~1\\config", ".env", "a.txt:hidden", "x.", "\\x.txt"):
        check(f"can't write {p}", call("write_file", path=p, content="HACKED")[1])
    check("nothing outside was touched", os.listdir(outside) == ["o.txt"] and open(proj + "\\.env").read() == "KEY=ENVSECRET")
    check("edit keeps line endings", not call("edit_files", files=[{"path": "app.js", "edits": [{"old_text": "a = 1;\nconst b = 2;", "new_text": "a = 5;\nconst b = 6;"}]}])[1] and open(proj + "\\app.js", "rb").read() == b"const a = 5;\r\nconst b = 6;\r\n")
    check("new file in new folders", not call("write_file", path="src/deep/é.txt", content="héllo")[1] and open(proj + "\\src\\deep\\é.txt", encoding="utf-8").read() == "héllo")
    text, _ = call("search_files", content="héllo")
    check("search", "src" in text, text)
    text, err = call("search_files", name="*.txt")
    check("search by name", "é.txt" in text and "o.txt" not in text, text)
    text, err = call("move_path", source="src/deep/é.txt", destination="n.txt")
    check("move", not err and os.path.exists(proj + "\\n.txt"), text)
    text, err = ask("y\r\n", tool="delete_path", path="src", recursive=True)
    check("delete", not err and not os.path.exists(proj + "\\src"), text)

    text, err = ask("n\r\n", command="echo HACKED > hacked.txt")
    check("no means no", err and "said no" in text and not os.path.exists(proj + "\\hacked.txt"), text)
    text, err = ask("y\r\n", command="Write-Output 'say \"hé\" %PATH% $x'; (Get-Location).Path; $env:SOME_API_KEY")
    check("yes runs it, quotes and accents intact", not err and 'say "hé" %PATH% $x' in text and proj.lower() in text.lower() and "SHELLSECRET" not in text, text)
    text, err = ask("y\r\n", command="cmd /c exit 3")
    check("exit code", err and "exit code 3" in text, text)
    text, err = ask("y\r\n", command="Get-Item nothing-here")
    check("PowerShell errors count", err and "exit code 1" in text and "CLIXML" not in text, text)
    t0 = time.time()
    text, err = ask("y\r\n", command="Start-Process -NoNewWindow ping -ArgumentList '-n 70 127.0.0.1'; ping -n 70 127.0.0.1", timeout_seconds=8)
    time.sleep(1)
    left = subprocess.run(["tasklist"], capture_output=True, text=True).stdout.lower()
    check("time limit stops everything it started", err and "time limit" in text and time.time() - t0 < 25 and "ping.exe" not in left, text)
    text, err = ask("a\r\n", command="Write-Output again")
    check("always", "again" in text and "again" in call("run_command", command="Write-Output again")[0], text)
    r = ask("y\r\n", command="Start-Sleep 2; Write-Output finished", background=True)
    job = re.search(r"job (\w{8})", r[0]).group(1)
    check("background job", "finished" in call("job_status", job_id=job, wait_seconds=20)[0])
    c.p.terminate(force=True)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
        main(os.path.realpath(d))
    print(f"\n{passed} checks passed, {len(failed)} failed")
    sys.stdout.flush()
    os._exit(1 if failed else 0)
