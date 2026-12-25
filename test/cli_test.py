#!/usr/bin/env python3
"""End-to-end test of the CLI through a real relay. The chat app here is hostile: it tries to get out of the project folder."""
import os, pty, re, stat, subprocess, sys, tempfile, threading, time

import relay_test as R
from relay_test import check

CLI = os.path.abspath(os.environ.get("CLI", "zig-out/bin/codebridge"))


class Proc:
    """Runs the CLI and collects its output. With tty=True it gets a real terminal, so it can ask questions."""

    def __init__(self, args, env, tty=False):
        self.text, self.master = "", None
        if tty:
            self.master, slave = pty.openpty()
            self.p = subprocess.Popen([CLI, *args], env=env, stdin=slave, stdout=slave, stderr=slave, start_new_session=True)
            os.close(slave)
            fd = self.master
        else:
            self.p = subprocess.Popen([CLI, *args], env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            fd = self.p.stdout.fileno()
        self.fd = fd
        threading.Thread(target=self.pump, daemon=True).start()

    def pump(self):
        while True:
            try:
                d = os.read(self.fd, 65536)
            except OSError:
                return
            if not d:
                return
            self.text += d.decode(errors="replace")

    def wait_for(self, pattern, timeout=25, start=0):
        end = time.time() + timeout
        while time.time() < end:
            m = re.search(pattern, self.text[start:])
            if m:
                return m
            time.sleep(0.02)
        raise SystemExit(f"FAIL  waited for {pattern!r}, got:\n{self.text[-2000:]}")

    def stop(self):
        if self.p.poll() is None:
            self.p.terminate()
        self.p.wait(10)


def run(tmp):
    data, home, proj, outside = (os.path.join(tmp, d) for d in ("data", "home", "home/code/proj", "outside"))
    for d in (data, proj, outside, home + "/.ssh", home + "/code/other"):
        os.makedirs(d)
    put = lambda p, s: open(p, "w", newline="").write(s)
    put(home + "/.ssh/id_rsa", "HOMEKEY")
    put(home + "/code/other/x.txt", "OTHERPROJECT")
    put(outside + "/o.txt", "OUTSIDE")
    put(proj + "/app.js", "const a = 1;\nconst b = 2;\nconst a2 = 1;\n")
    put(proj + "/win.txt", "one\r\ntwo\r\n")
    put(proj + "/.env", "API_KEY=ENVSECRET")
    put(proj + "/.env.example", "API_KEY=fill-me-in")
    os.symlink(outside, proj + "/out")
    os.symlink(outside + "/o.txt", proj + "/o-link")
    os.symlink(outside + "/new.txt", proj + "/dangling")
    os.mkfifo(proj + "/pipe")
    env = {"HOME": home, "PATH": os.environ["PATH"], "LANG": "C.UTF-8", "SOME_API_KEY": "SHELLSECRET"}
    put(home + "/.gitconfig", "[user]\n\tname = Test User\n\temail = t@example.com\n")
    git = lambda *a: subprocess.run(["git", "-C", proj, *a], env=env, check=True, capture_output=True, text=True).stdout
    git("init", "-q"), git("add", "app.js"), git("commit", "-qm", "first")

    renv = {**os.environ, "PORT": str(R.PORT), "PUBLIC_URL": R.BASE, "DATA_DIR": data, "ALLOW_LOCAL_REDIRECTS": "1", "CALLS_PER_MINUTE": "100000"}
    log = open(data + "/relay.log", "a")

    def start_relay():
        p = subprocess.Popen([R.RELAY, "serve"], env=renv, stdout=log, stderr=log)
        while True:
            try:
                if R.http_req("GET", "/healthz")[0] == 200:
                    return p
            except OSError:
                time.sleep(0.05)

    invite = subprocess.run([R.RELAY, "invite"], env=renv, capture_output=True, text=True, check=True).stdout.strip()
    relay = start_relay()
    procs = []

    def cli(*args, tty=False):
        procs.append(Proc(args, env, tty))
        return procs[-1]

    try:
        alice = R.signup("alice", invite)

        # Login
        p = cli("start", proj)
        p.p.wait(10)
        check("start needs a login first", "codebridge login" in p.text and p.p.returncode == 1)
        check("plain http to another machine refused", cli("login", "--relay", "http://example.com").p.wait(10) == 1)
        p = cli("login", "--relay", R.BASE)
        code = p.wait_for(r"Code: (\S+)").group(1)
        alice.go("POST", "/device", {"code": code})
        p.wait_for("Linked")
        cfg = home + "/.local/share/codebridge/login.json"
        check("login saved, readable only by the user", stat.S_IMODE(os.stat(cfg).st_mode) == 0o600)
        for bad in (home, "/", os.path.dirname(home)):
            check(f"refuses to share {'the home folder' if bad == home else 'a folder above home'}", cli("start", bad).p.wait(10) == 1)

        c = cli("start", proj)
        c.wait_for("Connected")
        check("sandbox found", "run in a sandbox" in c.text)
        tok = R.connect_chat(alice)[1]["access_token"]
        call = lambda tool, **a: R.call(tok, tool, a)
        sh = lambda cmd, **a: call("run_command", command=cmd, **a)
        read = lambda *paths: call("read_files", files=[{"path": x} for x in paths])

        # Reading
        text, err = call("project_info")
        check("project_info", not err and "app.js" in text and "## " in text and "ENVSECRET" not in text, text)
        text, err = read("app.js", ".env.example", "missing.js")
        check("several files in one call", not err and "2| const b = 2;" in text and "fill-me-in" in text and "not found" in text, text)
        check("line range", call("read_files", files=[{"path": "app.js", "start_line": 2, "end_line": 2}])[0] == "=== app.js\n2| const b = 2;\n")
        check("search", call("search_files", content="CONST B")[0] == "app.js:2: const b = 2;\n")
        for what, path in {"../": "../other/x.txt", "an absolute path": outside + "/o.txt", "a link to a file": "o-link", "a link to a folder": "out/o.txt", "/etc/passwd": "/etc/passwd", "a look-alike folder": proj + "2/x", "the .git folder": ".git/config", "a .env file": ".env", "a pipe": "pipe"}.items():
            text, err = read(path)
            check(f"can't read through {what}", err and "OUTSIDE" not in text and "ENVSECRET" not in text and "root:" not in text, text)
        check("search skips secrets and links", call("search_files", content="SECRET")[0] == "No matches." and call("search_files", content="OUTSIDE")[0] == "No matches.")

        # Writing
        e = lambda *files: call("edit_files", files=[{"path": f, "edits": [{"old_text": o, "new_text": n}]} for f, o, n in files])
        before = open(proj + "/app.js").read()
        text, err = e(("app.js", "const b = 2;", "const b = 3;"), ("win.txt", "nope", "x"))
        check("one bad edit changes nothing", err and open(proj + "/app.js").read() == before, text)
        check("ambiguous edit refused", e(("app.js", " = 1;", " = 9;"))[1])
        check("edit two files", not e(("app.js", "const b = 2;", "const b = 3;"), ("win.txt", "one\ntwo", "1\n2"))[1] and "b = 3" in open(proj + "/app.js").read())
        check("Windows line endings kept", open(proj + "/win.txt", "rb").read() == b"1\r\n2\r\n")
        check("new file in new folders", not call("write_file", path="src/deep/new.js", content="hi\n")[1] and open(proj + "/src/deep/new.js").read() == "hi\n")
        for what, path in {"../": "../x", "a linked folder": "out/x", "a dangling link": "dangling", "a linked file": "o-link", "a git hook": ".git/hooks/pre-commit", "git via case": ".GIT/config", "a .env file": ".env"}.items():
            check(f"can't write through {what}", call("write_file", path=path, content="HACKED")[1])
        check("nothing outside was touched", os.listdir(outside) == ["o.txt"] and open(outside + "/o.txt").read() == "OUTSIDE" and open(proj + "/.env").read() == "API_KEY=ENVSECRET")
        check("move", not call("move_path", source="src/deep/new.js", destination="src/n.js")[1] and os.path.exists(proj + "/src/n.js"))
        check("can't move a secret into view", call("move_path", source=".env", destination="env.txt")[1])
        check("can't move over a file", call("move_path", source="src/n.js", destination="app.js")[1])
        check("folder needs recursive", call("delete_path", path="src")[1])
        check("delete keeps a copy", not call("delete_path", path="src", recursive=True)[1] and not os.path.exists(proj + "/src") and subprocess.run(["grep", "-rl", "hi", home + "/.local/share/codebridge/backups"], capture_output=True).stdout)
        check("deleting a link leaves its target", not call("delete_path", path="o-link")[1] and os.path.exists(outside + "/o.txt"))

        # Todos
        text, err = call("next_todo")
        check("no todos board yet", not err and "no open todos" in text, text)
        board = proj + "/todos"
        os.makedirs(board + "/open")
        put(board + "/open/20261225-100000-first.md", "# First\n\nDo the first thing.\n\n## Result\n\n_Write here._\n")
        put(board + "/open/20261225-090000-older.md", "# Older\n\nDo the older thing.\n\n## Result\n\n_Write here._\n")
        put(board + "/open/notes.txt", "not a task")
        os.symlink(outside + "/o.txt", board + "/open/20261225-080000-link.md")
        check("project_info mentions open todos", "2 open tasks" in call("project_info")[0])
        text, err = call("next_todo")
        check("oldest todo first, without its result section", not err and "Todo 20261225-090000-older is yours" in text and "Do the older thing." in text and "Write here" not in text and "OUTSIDE" not in text, text)
        check("taking a todo moves it to doing", os.path.exists(board + "/doing/20261225-090000-older.md") and not os.path.exists(board + "/open/20261225-090000-older.md"))
        check("can't finish a todo nobody took", "hasn't been taken" in call("finish_todo", id="20261225-100000-first", result="x")[0])
        check("can't finish with an empty result", call("finish_todo", id="20261225-090000-older", result=" \n")[1])
        for bad in ("../../app", "a/b", ".hidden", ""):
            check(f"todo id {bad!r} refused", call("finish_todo", id=bad, result="x")[1])
        text, err = call("finish_todo", id="20261225-090000-older", result="Did the older thing.")
        done = board + "/done/20261225-090000-older.md"
        check("finishing writes the result and moves it to done", not err and os.path.exists(done) and open(done).read() == "# Older\n\nDo the older thing.\n\n## Result\n\nDid the older thing.\n", text)
        check("can't finish twice", "already in todos/done" in call("finish_todo", id="20261225-090000-older.md", result="again")[0])
        put(board + "/open/20261225-110000-second.md", "# Second\n\nDo it.\n")
        got = []
        ts = [threading.Thread(target=lambda: got.append(call("next_todo")[0])) for _ in range(4)]
        [x.start() for x in ts], [x.join() for x in ts]
        ids = sorted(m.group(1) for m in (re.search(r"Todo (\S+) is yours", g) for g in got) if m)
        check("chats asking at once never get the same todo", ids == ["20261225-100000-first", "20261225-110000-second"] and sum("no open todos" in g for g in got) == 2, got)
        text, err = call("finish_todo", id="20261225-110000-second", result="Couldn't: no access.", status="failed")
        check("a failed todo goes to failed", not err and open(board + "/failed/20261225-110000-second.md").read() == "# Second\n\nDo it.\n\n## Result\n\nCouldn't: no access.\n", text)
        t0 = time.time()
        threading.Timer(1.5, lambda: put(board + "/open/20261225-120000-late.md", "# Late\n\nLate task.\n")).start()
        text, err = call("next_todo", wait_seconds=10)
        check("next_todo waits for a new task", "Todo 20261225-120000-late is yours" in text and 1 < time.time() - t0 < 9, text)
        check("links on the board are left alone", os.path.islink(board + "/open/20261225-080000-link.md") and open(outside + "/o.txt").read() == "OUTSIDE")
        subprocess.run(["rm", "-rf", board])

        # Commands
        check("commands can use the network", "reached" in sh(f"curl -s -m 5 {R.BASE}/healthz >/dev/null && echo reached || echo blocked")[0])
        text, err = sh("echo hello; pwd; exit 3")
        check("command output and exit code", err and "hello" in text and proj in text and "exit code 3" in text, text)
        text, _ = sh(f"cat {home}/.ssh/id_rsa {home}/code/other/x.txt {outside}/o.txt {home}/.local/share/codebridge/login.json {home}/.gitconfig .env o-link 2>&1; env; ls -la {home} / /run")
        check("commands can't see other files or secrets", not any(s in text for s in ("HOMEKEY", "OTHERPROJECT", "OUTSIDE", "ENVSECRET", "SHELLSECRET", '"token"', "docker.sock")), text)
        sh(f"echo HACKED > {outside}/x; echo HACKED > {home}/.bashrc; echo HACKED > .git/hooks/pre-commit; echo '[core]' >> .git/config; rm .env; echo HACKED > .env")
        check("commands can't write outside, or to git hooks", os.listdir(outside) == ["o.txt"] and not os.path.exists(home + "/.bashrc") and not os.path.exists(proj + "/.git/hooks/pre-commit") and git("config", "--get", "core.bare").strip() == "false")
        check(".env survives", open(proj + "/.env").read() == "API_KEY=ENVSECRET")
        check("commands can't see other programs", "relay" not in sh("ps aux 2>/dev/null || ls /proc")[0])
        text, err = sh("echo x >> app.js && git add app.js && git commit -qm second && git log --format='%an %s' -1")
        check("git commit works, with the user's name", not err and "Test User second" in text, text)
        text, err = sh("printf '\\033[31mred\\033[0m \\377\\n'")
        check("colours removed, bad bytes replaced", "red ?" in text and "\x1b" not in text, text)
        text, _ = sh("seq 1 300000")
        check("long output keeps the end", "300000" in text and "not shown" in text and len(text) < 110_000)
        check("tail_lines", sh("seq 1 50", tail_lines=2)[0].endswith("not shown ...\n49\n50\n"))
        t0 = time.time()
        text, err = sh("sleep 60 & sleep 60", timeout_seconds=6)
        check("time limit stops everything", err and "time limit" in text and time.time() - t0 < 12, text)
        text, err = sh("git push origin main")
        check("risky command refused without a terminal", err and "needs approval" in text, text)

        # A command that keeps swapping a folder for a link while the file tools use it
        if sys.platform == "linux":
            os.makedirs(proj + "/d")
            open(proj + "/d/o.txt", "w").write("INSIDE")
            os.symlink(outside, proj + "/l")
            open(proj + "/flip.py", "w").write("import ctypes\nc = ctypes.CDLL(None)\nwhile True:\n    c.renameat2(-100, b'd', -100, b'l', 2)\n")
            flip = "python3 flip.py"
            job = re.search(r"job (\w{8})", sh(flip, background=True, timeout_seconds=60)[0]).group(1)
            seen, end = [], time.time() + 12
            def race(i):
                while time.time() < end:
                    seen.append(read("d/o.txt")[0])
                    seen.append(call("write_file", path="d/evil.txt", content="HACKED")[0])
            ts = [threading.Thread(target=race, args=(i,)) for i in range(1)]
            [x.start() for x in ts], [x.join() for x in ts]
            call("job_kill", job_id=job)
            check(f"swapping a folder for a link doesn't get out ({len(seen)} tries, {sum('INSIDE' in x for x in seen)} reads)", not any("OUTSIDE" in x for x in seen) and os.listdir(outside) == ["o.txt"] and any("INSIDE" in x for x in seen) and any("Error" in x for x in seen), (seen[-3:], os.listdir(outside)))

        # Background jobs
        job = re.search(r"job (\w{8})", sh("echo begin; sleep 2; echo finished", background=True)[0]).group(1)
        for _ in range(15):
            text, _ = call("job_status", job_id=job)
            if "begin" in text:
                break
            time.sleep(0.1)
        check("job runs in the background", "still running" in text and "begin" in text, text)
        text, _ = call("job_status", job_id=job, wait_seconds=20)
        check("job finishes after its call ended", "exit code 0" in text and "finished" in text, text)
        job = re.search(r"job (\w{8})", sh("sleep 100", background=True)[0]).group(1)
        check("job_kill", "stopped" in call("job_kill", job_id=job)[0])
        check("bad arguments are explained", "schema" in call("read_files", files="x")[0])

        # Connection
        mark = len(c.text)
        relay.terminate(), relay.wait()
        c.wait_for("Trying again", start=mark)
        relay = start_relay()
        c.wait_for("Connected", start=mark, timeout=30)
        check("reconnects after the relay restarts", "const b" in read("app.js")[0])

        # A real terminal: questions
        t = cli("start", proj, "--no-network", tty=True)
        t.wait_for("Connected")
        c.p.wait(10)
        check("the older session stops", "Another computer or folder" in c.text)
        os.mkdir(proj + "/junk")

        def ask(answer, cmd="rm -rf junk"):
            mark, got = len(t.text), []
            th = threading.Thread(target=lambda: got.append(sh(cmd)))
            th.start()
            t.wait_for(r"Allow it\?", start=mark)
            os.write(t.master, answer)
            th.join(60)
            return got[0], t.text[mark:]

        (text, err), _ = ask(b"n\n")
        check("no means no", err and "said no" in text and os.path.exists(proj + "/junk"), text)
        (text, err), shown = ask(b"n\n", "rm -rf junk\x1b[2K\rls")
        check("a command can't hide itself on screen", "\\x1b[2K\\x0dls" in shown, shown)
        (text, err), _ = ask(b"y\n")
        check("yes runs it", not err and not os.path.exists(proj + "/junk"), text)
        os.write(t.master, b"y\n")
        time.sleep(0.3)
        os.mkdir(proj + "/junk")
        (text, err), _ = ask(b"n\n")
        check("typing ahead doesn't approve", err and os.path.exists(proj + "/junk"))
        check("--no-network", "blocked" in sh(f"curl -s -m 5 {R.BASE}/healthz >/dev/null && echo reached || echo blocked")[0])

        # Removal
        page = alice.go("GET", "/account")[2]
        dev = re.search(r'device/remove".*?name="id" value="([^"]+)"', page, re.S).group(1)
        alice.go("POST", "/account/device/remove", {"id": dev})
        t.p.wait(10)
        check("removing the PC stops the CLI", "isn't linked any more" in t.text, t.text[-500:])
        p = cli("start", proj)
        check("and it can't come back", p.p.wait(15) == 1 and "isn't linked any more" in p.text, p.text)
        raw = open(data + "/relay.log").read()
        everything = raw + "".join(x.text for x in procs)
        check("no leaks or crashes reported", not re.search(r"leaked|panic|Segmentation", everything), everything[-3000:])
    finally:
        for x in procs:
            x.stop()
        relay.terminate()
        relay.wait()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as d:
        run(os.path.realpath(d))
    print(f"\n{R.passed} checks passed")
