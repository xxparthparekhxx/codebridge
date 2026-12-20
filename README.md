# Codebridge

Codebridge lets the free version of an AI chat (ChatGPT, Claude or Gemini) work on a project folder on your computer. The chat can read and edit files, search, and run commands.

**Use it:** https://codebridge.parthparekhdev.com has the installer and the steps for each chat app.

```
chat app  --https-->  relay  <--websocket--  codebridge on your computer
```

The chat app talks to the relay over [MCP](https://modelcontextprotocol.io). The relay passes each tool call to the `codebridge` program you started in a folder, and passes the answer back. Your computer only makes an outgoing connection, so you don't open any ports.

## What keeps your computer safe

- File tools only work inside the folder you chose. They don't follow links out of it.
- On Linux, commands run in [bubblewrap](https://github.com/containers/bubblewrap). On macOS they run in the system's sandbox. They can't see the rest of your home folder, your keys or your shell's environment variables.
- Without a sandbox (Windows, or Linux without bubblewrap), you approve every command in the terminal.
- `sudo`, `git push`, deleting folders and similar commands always need your approval.
- `.env`, private keys and similar files are blocked unless you pass `--allow-secrets`.
- Files that the file tools change or delete are backed up for 7 days.

Commands can use the internet unless you pass `--no-network`. So a chat that was tricked by something it read could send your project's code somewhere. Don't use Codebridge on code you must keep secret.

The relay reads each call in order to pass it on. It doesn't store or log file names, contents, commands or output. It keeps daily totals per account and tool, for 30 days. If you don't want to trust somebody else's relay, run your own.

## Run your own relay

You need a machine, and an https address that leads to it. A [Cloudflare Tunnel](https://developers.cloudflare.com/tunnel/) is the easy way. Download `codebridge-relay` from the [releases](https://github.com/xxparthparekhxx/codebridge/releases), then:

```sh
PUBLIC_URL=https://codebridge.example.com TRUST_PROXY=1 ./codebridge-relay serve
./codebridge-relay invite     # prints an invite code for a new account
```

Point the tunnel at `http://localhost:8790`. On your computer, log in with `codebridge login --relay https://codebridge.example.com`.

Run `codebridge-relay` without arguments to see every command and setting. All data is in one folder, `data`.

- Set `TRUST_PROXY=1` only behind Cloudflare. Otherwise visitors can fake their address and get around the limits.
- Sign-up needs an invite code unless you set `OPEN_SIGNUP=1`.
- Each connected computer and each running call takes one open file, so raise `ulimit -n` for many users. Above about 25,000 computers, use `UNIX_SOCKET` instead of a port.

[`deploy/openbsd`](deploy/openbsd) holds the setup that the public relay uses.

## Build it

It's written in Zig 0.16.

```sh
sh tools/get-zig.sh          # puts the right Zig in .toolchain
.toolchain/zig build         # zig-out/bin/codebridge and codebridge-relay
test/run.sh                  # all tests (Linux and macOS, needs Python 3)
```

`test/load_test.py` measures a relay. On a desktop PC, with 30,000 connected computers and 5,000 calls in progress, the relay used about 370 MB of memory and got every answer right.

`vendor/httpz` and `vendor/websocket` are [http.zig](https://github.com/karlseguin/http.zig) and [websocket.zig](https://github.com/karlseguin/websocket.zig) with a few fixes, marked "Codebridge patch". One stops closed WebSockets from using up the connection limit. Others fix encrypted connections that hung, messages to slow computers, and crashes.

## Report a problem

Open an [issue](https://github.com/xxparthparekhxx/codebridge/issues). For a security problem, please use [private reporting](https://github.com/xxparthparekhxx/codebridge/security/advisories/new) instead.

MIT license. Not connected to OpenAI, Anthropic or Google.
