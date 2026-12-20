#!/usr/bin/env python3
"""Load test: N connected PCs, then as many tool calls as the relay can pass on. Usage: load_test.py RELAY [N] [SECONDS] [CALLS_AT_ONCE] [PC_DELAY]"""
import asyncio, base64, hashlib, json, multiprocessing as mp, os, random, resource, socket, sqlite3, struct, subprocess, sys, tempfile, time

RELAY = os.path.abspath(sys.argv[1])
N, SECS, AT_ONCE, DELAY = (t(sys.argv[i]) if len(sys.argv) > i else d for i, t, d in ((2, int, 10000), (3, int, 10), (4, int, 120), (5, float, 0)))
CALLERS = 4
SPLIT = "SPLIT" in os.environ  # send answers in small pieces
PER_CALLER = AT_ONCE // CALLERS
sha = lambda s: hashlib.sha256(s.encode()).hexdigest()
HARD = resource.getrlimit(resource.RLIMIT_NOFILE)[1]
resource.setrlimit(resource.RLIMIT_NOFILE, (min(70000, HARD), HARD))


async def dial(path):
    """Returns the connection and how often it was refused because the server's queue was full."""
    refused = 0
    while True:
        s = socket.socket(socket.AF_UNIX)
        s.setblocking(False)
        try:
            s.connect(path)
            return await asyncio.open_unix_connection(sock=s), refused
        except (BlockingIOError, ConnectionRefusedError):
            s.close()
            refused += 1
            await asyncio.sleep(0.05)


async def in_pieces(w, lock, frame):
    """A real network delivers a message in pieces of any size."""
    cuts = sorted({0, len(frame), *(random.choice((1, 2, 3, 4, 5, 7, 8, 9, random.randrange(1, len(frame)))) for _ in range(3))})
    async with lock:
        for a, b in zip(cuts, cuts[1:]):
            w.write(frame[a:b])
            await asyncio.sleep(random.choice((0, 0.001, 0.005)))


def pcs(port, first, count, ready, stop):
    async def one(i, gate):
        async with gate:
            (r, w), _ = await dial(port)
            w.write(f"GET /connect HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {base64.b64encode(os.urandom(16)).decode()}\r\nAuthorization: Bearer dev{i}\r\n\r\n".encode())
            head = await r.readuntil(b"\r\n\r\n")
            assert b" 101 " in head, head
        ready.release()
        lock = asyncio.Lock()
        try:
            while True:
                _, b1 = await r.readexactly(2)
                n = b1 & 127
                if n == 126:
                    n = struct.unpack(">H", await r.readexactly(2))[0]
                m = json.loads(await r.readexactly(n))
                out = json.dumps({"id": m["id"], "text": f"{i}:" + "x" * 4000}).encode()
                frame = b"\x81\xfe" + struct.pack(">H", len(out)) + b"\0\0\0\0" + out
                if SPLIT:
                    asyncio.create_task(in_pieces(w, lock, frame))
                elif DELAY:
                    asyncio.get_running_loop().call_later(DELAY, w.write, frame)
                else:
                    w.write(frame)
        except (asyncio.IncompleteReadError, ConnectionError):
            pass

    async def main():
        gate = asyncio.Semaphore(50)
        ts = [asyncio.create_task(one(i, gate)) for i in range(first, first + count)]
        while not stop.is_set():
            await asyncio.sleep(0.2)
            for t in ts:
                if t.done() and t.exception():
                    raise t.exception()
        for t in ts:
            t.cancel()

    asyncio.run(main())


def caller(port, k, go, q):
    lat, bad, refused = [], 0, 0

    async def one(j, end):
        nonlocal bad, refused
        u = k * PER_CALLER + j
        while time.perf_counter() < end:
            u = (u + CALLERS * PER_CALLER) % N
            body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read_files", "arguments": {"files": [{"path": "a"}]}}})
            t = time.perf_counter()
            (r, w), n_refused = await dial(port)
            refused += n_refused
            w.write(f"POST /mcp HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer tok{u}\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n{body}".encode())
            head = await r.readuntil(b"\r\n\r\n")
            n = int([l for l in head.lower().split(b"\r\n") if l.startswith(b"content-length")][0].split(b":")[1])
            data = await r.readexactly(n)
            lat.append(time.perf_counter() - t)
            w.close()
            bad += f'"text":"{u}:x'.encode() not in data

    async def main():
        end = time.perf_counter() + SECS
        await asyncio.gather(*(one(j, end) for j in range(PER_CALLER)))

    go.wait()
    asyncio.run(main())
    q.put((lat, bad, refused))


def rss(pid):
    return int(subprocess.check_output(["ps", "-o", "rss=", "-p", str(pid)])) / 1024


def cpu_seconds(pid):
    total = 0
    for part in subprocess.check_output(["ps", "-o", "time=", "-p", str(pid)], text=True).strip().replace("-", ":").split(":"):
        total = total * 60 + float(part)
    return total


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as d:
        port = d + "/sock"
        env = {**os.environ, "UNIX_SOCKET": port, "DATA_DIR": d}
        subprocess.run([RELAY, "block", "nobody"], env=env, check=True, capture_output=True)
        db = sqlite3.connect(d + "/relay.db")
        far = int(time.time()) + 9999
        db.executemany("INSERT INTO users VALUES (?,?,'x',0,0)", ((f"u{i}", f"u{i}") for i in range(N)))
        db.executemany("INSERT INTO devices VALUES (?,?,'pc',?,0,NULL)", ((f"d{i}", f"u{i}", sha(f"dev{i}")) for i in range(N)))
        db.executemany("INSERT INTO oauth_tokens VALUES (?,'access',?,'c',?)", ((sha(f"tok{i}"), f"u{i}", far) for i in range(N)))
        db.commit(), db.close()
        log = open(d + "/log", "w+")
        relay = subprocess.Popen([RELAY, "serve"], env=env, stdout=log, stderr=log)
        procs, stop = [], mp.Event()
        try:
            while True:
                try:
                    socket.socket(socket.AF_UNIX).connect(port)
                    break
                except OSError:
                    time.sleep(0.05)
            base = rss(relay.pid)
            ready, go, q = mp.Semaphore(0), mp.Event(), mp.Queue()
            t = time.time()
            half = N // 2
            procs = [mp.Process(target=pcs, args=(port, 0, half, ready, stop)), mp.Process(target=pcs, args=(port, half, N - half, ready, stop))]
            callers = [mp.Process(target=caller, args=(port, k, go, q), daemon=True) for k in range(CALLERS)]
            [p.start() for p in procs + callers]
            for i in range(N):
                assert ready.acquire(timeout=60), f"only {i} connected"
            print(f"{N} PCs connected in {time.time() - t:.1f}s")
            print(f"memory: {base:.0f} MB empty, {rss(relay.pid):.0f} MB with {N} connected")
            cpu0 = cpu_seconds(relay.pid)
            go.set()
            res = [q.get(timeout=SECS + 60) for _ in callers]
            cpu = cpu_seconds(relay.pid) - cpu0
            lat = sorted(x for r in res for x in r[0])
            print(f"{len(lat) / SECS:.0f} tool calls/s, half under {lat[len(lat) // 2] * 1000:.1f} ms, 99% under {lat[len(lat) * 99 // 100] * 1000:.1f} ms")
            print(f"wrong or failed answers: {sum(r[1] for r in res)} of {len(lat)}; queue full {sum(r[2] for r in res)} times; relay used {cpu / SECS:.1f} CPU cores")
            print(f"memory after: {rss(relay.pid):.0f} MB; relay still running: {relay.poll() is None}")
        finally:
            stop.set()
            relay.terminate(), relay.wait()
            [p.join(10) for p in procs]
            log.seek(0)
            print("relay log:", log.read()[-600:])
