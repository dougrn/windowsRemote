"""cmd.exe-specific checks against wrserver (port 9737)."""
import json, socket, sys

with open("config.json", encoding="utf-8") as fh:
    token = json.load(fh)["token"]

port = int(sys.argv[1]) if len(sys.argv) > 1 else 9737
s = socket.create_connection(("127.0.0.1", port), timeout=40)
f = s.makefile("r", encoding="utf-8", newline="\n")

def send(o): s.sendall((json.dumps(o) + "\n").encode())
def recv(): return json.loads(f.readline())

def run(cmd, timeout=20):
    send({"type": "exec", "cmd": cmd, "timeout": timeout})
    chunks = []
    while True:
        m = recv()
        if m["type"] == "chunk":
            chunks.append(m["data"])
        elif m["type"] == "result":
            return m, "".join(chunks)

passed = failed = 0
def check(name, cond, detail=""):
    global passed, failed
    if cond: passed += 1; print(f"  [PASS] {name}")
    else: failed += 1; print(f"  [FAIL] {name} {detail}")

send({"type": "auth", "token": token})
r = recv()
check("auth_ok", r.get("type") == "auth_ok", r)

print("== echo ==")
res, out = run("echo hello-cmd")
check("exit 0", res["exit_code"] == 0, res)
check("stdout", "hello-cmd" in out, repr(out))

print("== exit code ==")
res, out = run("cmd /c exit 42")
check("exit 42", res["exit_code"] == 42, res)

print("== cwd persistence ==")
run("cd C:\\Windows")
res, out = run("cd")
check("cwd is Windows", "Windows" in out, repr(out))
run("cd C:\\")

print("== stderr ==")
res, out = run("cmd /c echo boom 1>&2")
check("stderr captured", "boom" in out, repr(out))

print("== multi-line ==")
res, out = run("dir /b C:\\Windows | findstr /n . > nul & echo a& echo b& echo c")
check("multi-line", out.count("\n") >= 3, repr(out))

print("== ping ==")
send({"type": "ping"}); check("pong", recv().get("type") == "pong")

s.close()
print(f"\n== RESULT: {passed} passed, {failed} failed ==")
sys.exit(1 if failed else 0)
