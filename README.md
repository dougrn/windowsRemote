<p align="center">
  <img src="assets/cover.png" alt="windowsRemote" width="100%" />
</p>

# windowsRemote (`wrserver`)

![Go](https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go&logoColor=white)
![Platform](https://img.shields.io/badge/Platform-Windows-0078D6?logo=windows&logoColor=white)
![Protocol](https://img.shields.io/badge/Protocol-JSON%20over%20TCP-4B5563)
![Dependencies](https://img.shields.io/badge/Dependencies-stdlib%20only-16A34A)
![License](https://img.shields.io/badge/License-MIT-blue)

Servidor TCP minimalista em Go (zero dependências externas) que expõe um **shell Windows persistente** (`pwsh`, `powershell` ou `cmd.exe`) por meio de um protocolo JSON newline-delimited — ideal para agentes de IA, automações e administração remota através de um túnel seguro (ngrok, SSH reverse tunnel, etc.).

O processo de shell pertence ao **servidor**, não à conexão TCP: diretório atual (`cwd`), variáveis de ambiente e estado da sessão sobrevivem a desconexões e quedas de túnel.

---

## Sumário

- [Arquitetura](#arquitetura)
- [Principais recursos](#principais-recursos)
- [Pré-requisitos](#pré-requisitos)
- [Instalação e Quick Start](#instalação-e-quick-start)
- [Flags de linha de comando](#flags-de-linha-de-comando)
- [Configuração (`config.json`)](#configuração-configjson)
- [Exemplos práticos](#exemplos-práticos)
- [Referência do protocolo](#referência-do-protocolo)
- [Testes](#testes)
- [Segurança](#segurança)
- [Estrutura do projeto](#estrutura-do-projeto)
- [Documentação adicional](#documentação-adicional)
- [Contribuindo](#contribuindo)
- [Licença](#licença)

---

## Arquitetura

```mermaid
flowchart LR
    C["Cliente / Agente de IA"] -->|"JSONL over TCP + token"| T["Túnel (ngrok / SSH)"]
    T --> S["wrserver.exe<br/>127.0.0.1:9736"]
    S -->|"stdin / stdout / stderr"| P["Shell persistente<br/>pwsh | powershell | cmd"]
    S -.->|"auditoria"| L["wrserver.log"]
```

- **Binário único** em Go usando apenas a biblioteca padrão (`stdlib`).
- **Sessão única persistente** protegida por mutex para serializar `exec` entre múltiplas conexões.
- **Dois goroutines de leitura fixos** por sessão (um para `stdout`, outro para `stderr`) alimentando um canal único, evitando condições de corrida em `bufio.Reader`.

---

## Principais recursos

- **Multi-shell com fallback automático**: suporte a PowerShell 7 (`pwsh`), Windows PowerShell 5.1 (`powershell`) e `cmd.exe` (`cmd`), com fallback `pwsh` → `powershell` → `cmd` se o executável não estiver no `PATH`.
- **TCP + HTTP na mesma sessão**: além do protocolo JSONL sobre TCP (`127.0.0.1:9736`), expõe uma API HTTP opcional (`127.0.0.1:9737`) compartilhando o mesmo shell persistente.
- **Streaming em tempo real**: saída `stdout` e `stderr` entregue linha a linha via chunks JSON.
- **Estado persistente**: `cwd`, variáveis de ambiente e sessão permanecem ativos entre comandos e reconexões.
- **Rastreamento de `cwd` e `exit_code`**: cada comando retorna o código de saída real (incluindo correção de `$LASTEXITCODE` no PowerShell) e atualiza o diretório atual reportado por `info` e `auth_ok`.
- **Encoding UTF-8 automático**: inicializa PowerShell com `[Console]::OutputEncoding = UTF8` e `cmd.exe` com `chcp 65001 > nul`.
- **Resiliência integrada**:
  - `kill` síncrono (só responde `killed` quando o novo shell está pronto).
  - Auto-restart se o processo de shell morrer inesperadamente.
  - Limite total de bytes por comando (`max_output_bytes`) com flag `truncated`.
  - Graceful shutdown em `SIGINT`/`SIGTERM` (encerra o processo filho).
- **Segurança por padrão**:
  - Token de 256 bits (`crypto/rand`) gerado no primeiro start.
  - Comparação constant-time (SHA-256 + `subtle.ConstantTimeCompare`).
  - Rate-limit por IP (10 falhas → lockout de 60s) com limpeza automática.
  - Allowlist opcional de IPs e CIDRs (`allow_ips`).
  - Limite de 1 MiB por linha JSON de entrada e timeout de 10s no handshake `auth`.
  - Escuta padrão em `127.0.0.1:9736` e mascaramento do token no console após o primeiro start.

---

## Pré-requisitos

- **Windows** (10/11 ou Server)
- **Go 1.26+** (para compilar o binário)
- **Shell**: PowerShell 7 (`pwsh`), Windows PowerShell 5.1 (`powershell`) ou `cmd.exe`
- **Python 3** *(opcional, apenas para os scripts em `tests/`)*

---

## Instalação e Quick Start

### 1. Compilar

```powershell
go build -o wrserver.exe .
```

### 2. Executar pela primeira vez

```powershell
.\wrserver.exe
```

No primeiro start, o servidor cria `config.json` com um token de 256 bits e exibe o valor completo **uma única vez** no console:

```text
============================================================
 windowsRemote (wrserver)
============================================================
 listen   : 127.0.0.1:9736
 shell    : pwsh -NoLogo -NoProfile -NonInteractive
 config   : C:\...\config.json
 log      : C:\...\wrserver.log
 token    : <64 caracteres hex>
------------------------------------------------------------
 Tunnel example (ngrok):  ngrok tcp 9736
============================================================
```

> Nos starts seguintes o token aparece mascarado (ex.: `eec982ac...5a592`). Passe `-show-token` se precisar exibi-lo novamente.

### 3. Expor via túnel

**Com ngrok (TCP com TLS no transporte):**

```powershell
ngrok tcp 9736
```

**Com SSH reverse tunnel (alternativa sem serviços de terceiros):**

```powershell
ssh -R 9736:127.0.0.1:9736 usuario@seu-servidor
```

---

## Flags de linha de comando

| Flag | Padrão | Descrição |
|---|---|---|
| `-dir` | pasta do executável | Diretório onde fica `config.json` |
| `-listen` | `config.json` | Sobrescreve o endereço TCP `host:port` |
| `-http-listen` | `config.json` | Sobrescreve o endereço HTTP `host:port` (ou `off` para desabilitar) |
| `-shell` | `config.json` | Sobrescreve o executável (`pwsh`, `powershell` ou `cmd`) |
| `-show-token` | `false` | Exibe o token completo no console ao iniciar |

**Exemplos:**

```powershell
# Rodar com cmd.exe em outra porta
.\wrserver.exe -listen 127.0.0.1:9737 -shell cmd

# Rodar com Windows PowerShell 5.1
.\wrserver.exe -shell powershell

# Usar config.json de outro diretório
.\wrserver.exe -dir C:\servicos\windowsRemote
```

---

## Configuração (`config.json`)

Copie [config.example.json](config.example.json) para `config.json` ou deixe o servidor gerar automaticamente no primeiro start:

```json
{
  "listen": "127.0.0.1:9736",
  "http_listen": "127.0.0.1:9737",
  "token": "",
  "allow_ips": [],
  "shell": "pwsh",
  "shell_args": [
    "-NoLogo",
    "-NoProfile",
    "-NonInteractive"
  ],
  "max_output_bytes": 10485760,
  "log_file": "wrserver.log"
}
```

| Campo | Padrão | Descrição |
|---|---|---|
| `listen` | `"127.0.0.1:9736"` | Endereço TCP de escuta |
| `http_listen` | `"127.0.0.1:9737"` | Endereço HTTP da API (`""` ou `-http-listen off` desabilita) |
| `token` | `""` (auto-gerado) | Token hex de 256 bits; se vazio, é gerado e salvo |
| `allow_ips` | `[]` | Lista opcional de IPs exatos ou CIDRs permitidos (ex.: `["127.0.0.1", "10.0.0.0/8"]`) |
| `shell` | `"pwsh"` | Executável do shell (`pwsh`, `powershell` ou `cmd`) |
| `shell_args` | `["-NoLogo", "-NoProfile", "-NonInteractive"]` | Argumentos passados ao shell |
| `max_output_bytes` | `10485760` | Limite total de bytes de saída por comando (10 MiB) |
| `log_file` | `"wrserver.log"` | Arquivo de log (relativo à pasta do config ou absoluto) |

### Exemplo para `cmd.exe`

```json
{
  "listen": "127.0.0.1:9737",
  "token": "",
  "allow_ips": ["127.0.0.1"],
  "shell": "cmd",
  "shell_args": ["/Q"],
  "max_output_bytes": 10485760,
  "log_file": "wrserver-cmd.log"
}
```

---

## Exemplos práticos

### Cliente Python completo (com streaming e persistência de estado)

```python
import json
import socket


class WindowsRemoteClient:
    def __init__(self, host: str, port: int, token: str, timeout: int = 30):
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.reader = self.sock.makefile("r", encoding="utf-8", newline="\n")
        auth = self._call({"type": "auth", "token": token})
        if auth.get("type") != "auth_ok":
            raise RuntimeError(f"Falha na autenticação: {auth}")
        self.session = auth

    def _send(self, payload: dict) -> None:
        self.sock.sendall((json.dumps(payload) + "\n").encode("utf-8"))

    def _recv(self) -> dict:
        line = self.reader.readline()
        if not line:
            raise EOFError("Conexão encerrada pelo servidor")
        return json.loads(line)

    def _call(self, payload: dict) -> dict:
        self._send(payload)
        return self._recv()

    def exec(self, cmd: str, timeout: int = 60, stream: bool = True) -> dict:
        self._send({"type": "exec", "cmd": cmd, "timeout": timeout})
        output = []
        while True:
            msg = self._recv()
            if msg["type"] == "chunk":
                if stream:
                    print(msg["data"], end="", flush=True)
                output.append(msg["data"])
            elif msg["type"] == "result":
                msg["output"] = "".join(output)
                return msg
            else:
                raise RuntimeError(f"Erro do servidor: {msg}")

    def info(self) -> dict:
        return self._call({"type": "info"})

    def ping(self) -> dict:
        return self._call({"type": "ping"})

    def kill(self) -> dict:
        return self._call({"type": "kill"})

    def close(self) -> None:
        self.sock.close()


if __name__ == "__main__":
    client = WindowsRemoteClient("127.0.0.1", 9736, token="SEU_TOKEN_AQUI")
    try:
        print("Conectado:", client.session)

        # Estado persiste entre comandos
        client.exec("Set-Location $env:TEMP")
        print("Info atual:", client.info())

        # Comando com streaming e código de saída
        res = client.exec("Get-ChildItem | Select-Object -First 5")
        print(f"\nexit={res['exit_code']} dur={res['duration_ms']}ms truncated={res['truncated']}")

        # Reinício síncrono do shell
        print("Kill:", client.kill())
    finally:
        client.close()
```

### Teste rápido via PowerShell (`TcpClient`)

```powershell
$token = (Get-Content .\config.json | ConvertFrom-Json).token
$client = [System.Net.Sockets.TcpClient]::new("127.0.0.1", 9736)
$stream = $client.GetStream()
$writer = [System.IO.StreamWriter]::new($stream); $writer.AutoFlush = $true
$reader = [System.IO.StreamReader]::new($stream)

$writer.WriteLine((@{ type = "auth"; token = $token } | ConvertTo-Json -Compress))
$reader.ReadLine()

$writer.WriteLine((@{ type = "ping" } | ConvertTo-Json -Compress))
$reader.ReadLine()

$client.Close()
```

### API HTTP (`curl` / `Invoke-RestMethod`)

Todas as rotas exceto `GET /health` exigem o token em `Authorization: Bearer <token>` ou `X-WR-Token: <token>`:

```bash
# Health check público (sem dados internos)
curl http://127.0.0.1:9737/health

# Info da sessão
curl -H "Authorization: Bearer SEU_TOKEN" http://127.0.0.1:9737/info

# Executar comando
curl -X POST http://127.0.0.1:9737/exec \
  -H "Authorization: Bearer SEU_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"cmd":"Get-Date","timeout":30}'

# Reiniciar o shell de forma síncrona
curl -X POST -H "Authorization: Bearer SEU_TOKEN" http://127.0.0.1:9737/kill
```

### Teste rápido via `ncat`

```bash
printf '{"type":"auth","token":"SEU_TOKEN"}\n{"type":"info"}\n' | ncat 127.0.0.1 9736
```

---

## Referência do protocolo

Mensagens em **JSON UTF-8**, uma por linha terminada em `\n` (limite de entrada: **1 MiB** por linha; handshake `auth` expira em **10s**).

| Ação | Request (`client -> server`) | Response (`server -> client`) |
|---|---|---|
| **Auth** | `{"type":"auth","token":"..."}` | `{"type":"auth_ok","shell":"pwsh","pid":123,"cwd":"C:\\..."}` ou `auth_failed` |
| **Exec** | `{"type":"exec","cmd":"...","timeout":60}` | 0..n `chunk` + `{"type":"result","exit_code":0,"duration_ms":12,"truncated":false}` |
| **Ping** | `{"type":"ping"}` | `{"type":"pong"}` |
| **Info** | `{"type":"info"}` | `{"type":"info","shell":"pwsh","pid":123,"cwd":"C:\\...","uptime_sec":42}` |
| **Kill** | `{"type":"kill"}` | `{"type":"killed"}` *(retornado após o novo shell estar pronto)* |

### Chunk de saída

```json
{"type": "chunk", "stream": "stdout", "data": "linha de saída\n"}
{"type": "chunk", "stream": "stderr", "data": "mensagem de erro\n"}
```

### Notas sobre `exec`

- `timeout` em segundos (padrão `120`, máximo `3600`).
- Em timeout, `exit_code` retorna `-1` e o servidor faz drain limitado (5 min) antes de liberar a sessão.
- `truncated: true` indica que a saída **total** do comando ultrapassou `max_output_bytes`.

---

## Testes

```powershell
# Análise estática e testes unitários/integração em Go
go vet ./...
go test -v ./...

# Testes ponta a ponta em Python (a partir da raiz, com o servidor rodando)
python tests/test_client.py --host 127.0.0.1 --port 9736
python tests/test_cmd.py 9737
```

Os testes Go cobrem `parseMarkerLine`, `isPromptEcho`, `readLineLimited`, rate-limit/limpeza de `authAttempts`, `ipAllowed`, `maskToken`/`constantTimeEqual`, rejeição de frame gigante no handshake e integração real com PowerShell (`$LASTEXITCODE`, `cwd`, truncamento total e `kill` síncrono).

---

## Segurança

| Controle | Comportamento |
|---|---|
| **Token** | 32 bytes CSPRNG (256 bits) persistido em `config.json` |
| **Comparação** | SHA-256 + `subtle.ConstantTimeCompare` (timing uniforme) |
| **Rate-limit** | 10 falhas por IP → lockout de 60s com limpeza automática |
| **Allowlist** | `allow_ips` opcional (IP exato ou CIDR), checada antes do handshake |
| **Handshake** | Timeout de 10s e limite de 1 MiB por linha JSON |
| **Logs** | Registra IP, auth ok/falhas, desconexão, `exec` (exit/duração) e `kill` — **nunca** grava comandos ou o token |

### Boas práticas recomendadas

- **Nunca versione `config.json` ou `wrserver.log`** (já estão no `.gitignore`).
- **Atrás de túnel local (ngrok/SSH/proxy)**, o IP visto pelo servidor é sempre `127.0.0.1`: nesse cenário, `allow_ips` não filtra o IP externo — configure autenticação ou restrição de IP no próprio provedor do túnel.
- **Princípio do menor privilégio**: execute o `wrserver.exe` com uma conta de usuário dedicada (não administrador).
- **Rotação de token**: apague o valor de `"token"` em `config.json` (ou substitua por outro segredo de 256 bits) e reinicie o servidor.

---

## Estrutura do projeto

```text
windowsRemote/
├── .gitattributes          # Padronização de finais de linha (LF)
├── .gitignore              # Ignora config.json, binários e logs
├── CHANGELOG.md            # Histórico de versões
├── CONTRIBUTING.md         # Guia de contribuição
├── LICENSE                 # Licença MIT
├── README.md               # Esta documentação
├── SECURITY.md             # Política de segurança e reporte de falhas
├── config.example.json     # Modelo de configuração sem segredos
├── go.mod                  # Módulo Go (zero dependências externas)
├── main.go                 # Servidor completo (config, auth, protocolo, sessão, shutdown)
├── main_test.go            # Testes unitários e de integração em Go
├── spec/
│   ├── architecture.md     # Arquitetura, concorrência e modelo de segurança
│   └── protocol.md         # Especificação detalhada do protocolo
└── tests/
    ├── test_client.py      # Verificações ponta a ponta para PowerShell
    └── test_cmd.py         # Verificações ponta a ponta para cmd.exe
```

---

## Documentação adicional

- [Especificação do protocolo](spec/protocol.md)
- [Arquitetura e segurança](spec/architecture.md)
- [Histórico de mudanças](CHANGELOG.md)
- [Política de segurança](SECURITY.md)

## Contribuindo

Contribuições são bem-vindas! Veja [CONTRIBUTING.md](CONTRIBUTING.md) para detalhes sobre testes e padrão de Pull Requests.

## Licença

Distribuído sob a licença **MIT**. Veja [LICENSE](LICENSE) para mais informações.
