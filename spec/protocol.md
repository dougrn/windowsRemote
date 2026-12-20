# windowsRemote — Especificação do Protocolo

Servidor TCP que expõe um shell Windows persistente (PowerShell) via
protocolo JSON newline-delimited, para que um agente de IA controle um PC
remoto através de um túnel (ngrok-style).

## Transporte

- TCP, uma linha JSON (UTF-8) por mensagem, terminada em `\n`.
- Limite de entrada: **1 MiB** por linha JSON (`auth_failed` no handshake ou `error` no loop se exceder).
- Timeout de handshake: **10s** para enviar o frame inicial `auth`.
- Cliente conecta, autentica, e então envia comandos.
- O servidor mantém **uma** sessão de shell; múltiplas conexões TCP podem
  coexistir, mas os `exec` são serializados pelo mutex da sessão.
- Se o shell morrer inesperadamente, o próximo `exec` tenta reiniciá-lo automaticamente.

## Handshake

```jsonc
// cliente -> servidor
{"type": "auth", "token": "<token de 256 bits>"}

// servidor -> cliente (sucesso)
{"type": "auth_ok", "shell": "pwsh", "pid": 1234, "cwd": "C:\\Users\\..."}

// servidor -> cliente (falha)
{"type": "auth_failed", "error": "invalid token"}
```

Rejeições antes do handshake:
- IP fora da allowlist → `{"type":"auth_failed","error":"ip not allowed"}`
- Rate-limit (10 falhas de auth / 60s por IP) → `{"type":"auth_failed","error":"too many auth attempts, try again later"}`

## Execução de comando

```jsonc
// cliente -> servidor
{"type": "exec", "cmd": "Get-ChildItem", "timeout": 60}

// servidor -> cliente (0..n chunks, stdout e stderr entrelaçados)
{"type": "chunk", "stream": "stdout", "data": "linha de saída\n"}
{"type": "chunk", "stream": "stderr", "data": "erro\n"}

// servidor -> cliente (fim)
{"type": "result", "exit_code": 0, "duration_ms": 42, "truncated": false}
```

- `timeout` em segundos (default 120, máx 3600).
- `exit_code`: código do último comando (PowerShell combina `$LASTEXITCODE` e `$?`, zerando `$global:LASTEXITCODE = 0` antes de cada `exec`; `cmd.exe` usa `%ERRORLEVEL%`); `-1` em timeout ou shell morto.
- `truncated`: `true` quando a saída **total** do comando excede `max_output_bytes`.
- Em timeout, o comando continua rodando no shell; o servidor drena até o
  marker (bounded, 5 min) para não herdar linhas velhas no próximo exec.

## Outros comandos

```jsonc
{"type": "ping"}  -> {"type": "pong"}
{"type": "info"}  -> {"type": "info", "shell": "pwsh", "pid": 1234, "cwd": "...", "uptime_sec": 42}
{"type": "kill"}  -> {"type": "killed"}   // mata e reinicia o shell de forma síncrona
```

## Mecanismo interno (marker)

Cada `exec` envolve o comando do cliente e inclui o `cwd` atual no marker:

```powershell
$global:LASTEXITCODE = 0
<cmd>
$__wr_ok = $?
$__wr = $LASTEXITCODE
if ($null -eq $__wr) { $__wr = 0 }
if ($__wr -eq 0 -and -not $__wr_ok) { $__wr = 1 }
"__WR__<seq>_<nanos>__" + ":" + "$__wr" + ":" + (Get-Location).Path
```

O servidor lê as linhas até encontrar `__WR__<id>__:<code>:<cwd>` (usando
`strings.Index` no token `marker+":"` e `strings.Cut` no primeiro `:` após
o código, preservando `:` em caminhos Windows como `C:\`) e descarta as
linhas de **eco** (apenas quando o prefixo antes de `>` tem formato de
prompt). Sequências ANSI são removidas dos chunks e linhas em branco só são
descartadas antes do primeiro chunk real.

> **Nota de parsing**: o marker usa concatenação explícita
> (`"..." + ":" + "$__wr" + ":" + (Get-Location).Path`). A forma
> `"$marker":$__wr` quebra o parser do PowerShell (`:` após string fecha a
> expressão → ParserError).

> **Nota cmd.exe**: com `-shell cmd`, o wrapper é
> `echo __WR__<id>__:%ERRORLEVEL%:%CD%` (sem aspas — cmd as imprime
> literalmente). A linha de eco do marker também contém o marker, então o
> filtro de eco é avaliado **antes** da detecção do marker.

> **Nota UTF-8**: no warm-up de cada sessão, o servidor envia
> `[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false); $OutputEncoding = [System.Text.UTF8Encoding]::new($false)`
> (PowerShell) ou `chcp 65001 > nul` (`cmd.exe`).

## API HTTP (opcional, padrão `127.0.0.1:9737`)

Compartilha a mesma sessão de shell persistente do servidor TCP (`runExec`).
Desabilite com `"http_listen": ""` ou `-http-listen off`.

- Autenticação (fail-closed): `Authorization: Bearer <token>` ou `X-WR-Token: <token>`.
- Aplica `allow_ips`, rate-limit (10 falhas / 60s por IP) e limite de body de 1 MiB.

| Método | Rota | Auth | Resposta |
|---|---|---|---|
| `GET` | `/health` | não | `{"ok":true}` |
| `GET` | `/ping` | sim | `{"type":"pong"}` |
| `GET` | `/info` | sim | `{"type":"info","shell":"...","pid":123,"cwd":"...","uptime_sec":42}` |
| `POST` | `/exec` | sim | `{"type":"result","exit_code":0,"duration_ms":12,"truncated":false,"stdout":"...","stderr":"...","cwd":"..."}` |
| `POST` | `/kill` | sim | `{"type":"killed","shell":"...","pid":456,"cwd":"..."}` |

## Exemplo de sessão (Python)

```python
import json, socket

s = socket.create_connection(("host", 9736), timeout=30)
f = s.makefile("r", encoding="utf-8", newline="\n")

def send(o): s.sendall((json.dumps(o) + "\n").encode())
def recv():  return json.loads(f.readline())

send({"type": "auth", "token": TOKEN})
print(recv())  # auth_ok

send({"type": "exec", "cmd": "Get-Date", "timeout": 30})
while True:
    m = recv()
    if m["type"] == "chunk":
        print(m["data"], end="")
    elif m["type"] == "result":
        print(f"[exit={m['exit_code']}]")
        break
```
