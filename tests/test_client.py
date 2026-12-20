"""Test client for wrserver (windowsRemote).

Usage:
    python test_client.py [--host 127.0.0.1] [--port 9736] [--token TOKEN]

Reads the token from config.json when --token is not given.
"""

import argparse
import json
import socket
import sys
import time


class Client:
    def __init__(self, host, port, timeout=30):
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.f = self.sock.makefile("r", encoding="utf-8", newline="\n")

    def send(self, obj):
        self.sock.sendall((json.dumps(obj) + "\n").encode("utf-8"))

    def recv(self):
        line = self.f.readline()
        if not line:
            raise EOFError("connection closed")
        return json.loads(line)

    def auth(self, token):
        self.send({"type": "auth", "token": token})
        return self.recv()

    def exec(self, cmd, timeout=60):
        self.send({"type": "exec", "cmd": cmd, "timeout": timeout})
        chunks = []
        while True:
            msg = self.recv()
            if msg["type"] == "chunk":
                chunks.append(msg["data"])
            elif msg["type"] == "result":
                return msg, "".join(chunks)
            else:
                return msg, "".join(chunks)

    def ping(self):
        self.send({"type": "ping"})
        return self.recv()

    def info(self):
        self.send({"type": "info"})
        return self.recv()

    def kill(self):
        self.send({"type": "kill"})
        return self.recv()

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


def read_token(path):
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)["token"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=9736)
    ap.add_argument("--token", default=None)
    ap.add_argument("--config", default="config.json")
    args = ap.parse_args()

    token = args.token or read_token(args.config)
    passed = failed = 0

    def check(name, cond, detail=""):
        nonlocal passed, failed
        if cond:
            passed += 1
            print(f"  [PASS] {name}")
        else:
            failed += 1
            print(f"  [FAIL] {name} {detail}")

    c = Client(args.host, args.port)

    print("== 1. auth ==")
    r = c.auth(token)
    check("auth_ok", r.get("type") == "auth_ok", r)
    print(f"       shell={r.get('shell')} pid={r.get('pid')} cwd={r.get('cwd')}")

    print("== 2. exec echo ==")
    res, out = c.exec("Write-Output 'hello-from-wrserver'")
    check("exit_code=0", res.get("exit_code") == 0, res)
    check("stdout contains hello", "hello-from-wrserver" in out, repr(out))

    print("== 3. exec dir (multi-line output) ==")
    res, out = c.exec("Get-ChildItem -Name | Select-Object -First 5")
    check("exit_code=0", res.get("exit_code") == 0, res)
    check("multi-line", out.count("\n") >= 1, repr(out[:200]))

    print("== 4. state persistence (cd) ==")
    c.exec("Set-Location $env:TEMP")
    res, out = c.exec("(Get-Location).Path")
    check("cwd changed to TEMP", "Temp" in out or "TEMP" in out.upper(), repr(out))
    c.exec("Set-Location C:\\")

    print("== 5. stderr stream ==")
    res, out = c.exec("Write-Error 'boom-stderr'")
    check("stderr captured", "boom-stderr" in out, repr(out))

    print("== 6. exit code ==")
    res, out = c.exec("cmd /c exit 42")
    check("exit_code=42", res.get("exit_code") == 42, res)

    print("== 7. ping ==")
    r = c.ping()
    check("pong", r.get("type") == "pong", r)

    print("== 8. info ==")
    r = c.info()
    check("info", r.get("type") == "info" and r.get("pid", 0) > 0, r)

    print("== 9. bad token (new connection) ==")
    c2 = Client(args.host, args.port)
    r = c2.auth("deadbeef" * 8)
    check("auth_failed", r.get("type") == "auth_failed", r)
    c2.close()

    print("== 10. kill + restart ==")
    r = c.kill()
    check("killed", r.get("type") == "killed", r)
    time.sleep(1.5)
    res, out = c.exec("Write-Output 'after-restart'")
    check("shell alive after restart", "after-restart" in out, repr(out))

    c.close()
    print(f"\n== RESULT: {passed} passed, {failed} failed ==")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
