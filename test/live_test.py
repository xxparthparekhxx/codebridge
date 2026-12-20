#!/usr/bin/env python3
"""Checks a running relay with the real program: makes an account, links this computer, plays the chat app, then deletes the account.
Usage: live_test.py https://relay.example.com PATH_TO_CODEBRIDGE. The relay needs open sign-up."""
import http.client, json, os, re, secrets, subprocess, sys, tempfile, threading, time, urllib.parse

import relay_test as R

URL, CLI = sys.argv[1].rstrip("/"), os.path.abspath(sys.argv[2])
R.BASE, R.CALLBACK = URL, "https://claude.ai/api/mcp/auth_callback"  # only text here: nothing is sent there
R.Browser.go.__defaults__ = (None, URL)


def http_req(method, path, body=None, headers=None, form=None):
    h = {"user-agent": "codebridge-test", **(headers or {})}
    if form is not None:
        body, h["content-type"] = urllib.parse.urlencode(form), "application/x-www-form-urlencoded"
    elif isinstance(body, (dict, list)):
        body, h["content-type"] = json.dumps(body), "application/json"
    c = http.client.HTTPSConnection(urllib.parse.urlparse(URL).netloc, timeout=70)
    c.request(method, path, body, h)
    r = c.getresponse()
    out = (r.status, {k.lower(): v for k, v in r.getheaders()}, r.read().decode())
    c.close()
    return out


R.http_req = http_req


class Program:
    def __init__(self, args, env):
        self.p = subprocess.Popen([CLI, *args], env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self.text = ""
        threading.Thread(target=self.pump, daemon=True).start()

    def pump(self):
        for line in self.p.stdout:
            self.text += line.decode(errors="replace")

    def wait_for(self, pattern):
        end = time.time() + 60
        while time.time() < end:
            if m := re.search(pattern, self.text):
                return m
            time.sleep(0.05)
        raise SystemExit(f"FAIL  waited for {pattern!r}, got:\n{self.text[-2000:]}")


with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
    home = os.path.realpath(tmp)
    proj = os.path.join(home, "project")
    os.makedirs(proj), os.makedirs(os.path.join(home, "local"))
    with open(os.path.join(proj, "a.txt"), "w") as f:
        f.write("one\ntwo\n")
    env = {**os.environ, "HOME": home, "USERPROFILE": home, "LOCALAPPDATA": os.path.join(home, "local")}
    browser = R.signup("test" + secrets.token_hex(5), "")
    R.check("sign up", True)
    try:
        login = Program(["login", "--relay", URL], env)
        browser.go("POST", "/device", {"code": login.wait_for(r"Code: (\S+)").group(1)})
        login.wait_for("Linked")
        R.check("link this computer", True)
        pc = Program(["start", proj], env)
        pc.wait_for("Connected")
        R.check("connect", True)
        token = R.connect_chat(browser)[1]["access_token"]
        text, err = R.call(token, "read_files", {"files": [{"path": "a.txt"}]})
        R.check("the chat reads a file", not err and "2| two" in text, text)
        text, err = R.call(token, "write_file", {"path": "b.txt", "content": "y" * 300_000})
        R.check("the chat writes a big file", not err and os.path.getsize(os.path.join(proj, "b.txt")) == 300_000, text)
        text, err = R.call(token, "run_command", {"command": "echo it works"})
        R.check("the chat runs a command, or is refused without a sandbox", ("it works" in text) != err, text)
        print(text)
        pc.p.terminate()
        pc.p.wait(10)
    finally:
        browser.go("POST", "/account/delete", {"password": "correct horse battery"})
print(f"{R.passed} checks passed")
