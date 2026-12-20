# windowsRemote — Arquitetura e Segurança

## Visão geral

```mermaid
flowchart LR
    AI["IA (cliente)"] -->|"TCP + token"| T["Túnel (ngrok-style)"]
    T --> S["wrserver.exe :9736"]
    S -->|"stdin/stdout/stderr"| P["pwsh -NoLogo -NoProfile -NonInteractive<br/>(sessão persistente)"]
    S -.->|"loga"| L["wrserver.log"]
```

- **wrserver.exe** (Go, binário único): escuta TCP, faz auth, roteia
  comandos para a sessão de shell e devolve chunks JSON.
- **Sessão de shell**: um shell vivo, dono do servidor (não da conexão).
  cwd, env e estado sobrevivem a desconexões e quedas de túnel.
- **Túnel**: ngrok (ou similar) expõe a porta 9736 e fornece o endereço
  público; o token é a única barreira.

## Shells suportados

| Shell | Como ativar | Wrapper de conclusão |
|---|---|---|
| **PowerShell 7** (`pwsh`) | default (fallback automático para `powershell` → `cmd`) | `$global:LASTEXITCODE = 0` + `$?`/`$LASTEXITCODE` + `"marker" + ":" + "$__wr" + ":" + (Get-Location).Path` |
| **Windows PowerShell 5.1** (`powershell`) | `-shell powershell` | idem pwsh |
| **cmd.exe** | `-shell cmd` | `echo marker:%ERRORLEVEL%:%CD%` |

O servidor detecta cmd.exe pelo base name (`isCmdShell`) e escolhe o
wrapper automaticamente. Detalhe crítico: no cmd, a **linha de eco** do
marker (`C:\path>echo __WR__...:%ERRORLEVEL%:%CD%`) também contém o marker,
então o filtro de eco é checado **antes** da detecção do marker.

## Modelo de concorrência

- Cada `shellSession` tem **exatamente dois** goroutines de pump (um por
  pipe) que alimentam um único canal `lines`.
- `drain()` (warm-up) e `exec()` são os únicos consumidores, serializados
  pelo mutex da sessão → um `bufio.Reader` nunca é lido por dois
  goroutines ao mesmo tempo.
- `cmd.Wait()` roda em background (reap + fecha `killFlag` quando o shell
  morre, desbloqueando leitores).

## Segurança

| Controle | Implementação |
|---|---|
| **Token** | 32 bytes CSPRNG (`crypto/rand`), hex (256 bits), gerado no 1º start e salvo em `config.json` |
| **Comparação** | SHA-256 de ambos os lados + `subtle.ConstantTimeCompare` (timing uniforme) |
| **Rate-limit** | 10 falhas de auth por IP → lockout de 60s, verificado **antes** do lookup do token, com limpeza automática de entradas expiradas |
| **Allowlist de IPs** | opcional (`allow_ips`), aceita IP exato ou CIDR, checada antes de tudo |
| **Frame & Timeout** | leitura limitada a 1 MiB por linha JSON (`readLineLimited`) e deadline de 10s no handshake `auth` |
| **Bind padrão** | `127.0.0.1:9736` (reduz exposição na LAN ao usar túnel local) |
| **Fail-closed** | sem token válido, nada roda; primeira linha da conexão **deve** ser `auth` |
| **Token no console** | impresso completo apenas no 1º start (ou com `-show-token`); mascarado nos demais |

### Ameaças residuais (conscientes)

- **Token vaza** → shell completo na máquina. Mitigar: túnel com auth
  própria (ngrok basic auth / IP restrict), allowlist de IPs, trocar o
  token periodicamente (editar `config.json` e reiniciar).
- **Sem TLS próprio** → o túnel fornece a criptografia. ngrok TCP dá TLS
  no transporte; túneis puros (ex.: frp) não.
- **Shell = poder total do usuário** → rodar wrserver com um usuário de
  serviço dedicado (não admin) reduz o blast radius.
- **Log** grava eventos de conexão/auditoria (IP, auth ok/rejeições, desconexão, `exec` com `exit_code`/duração/truncated/timeout e `kill`), sem gravar os comandos nem o token.

## Configuração (`config.json`)

```jsonc
{
  "listen": "127.0.0.1:9736",       // endereço de escuta TCP
  "http_listen": "127.0.0.1:9737",  // endereço HTTP ("" desabilita)
  "token": "<gerado no 1º start>",  // vazio => gera e persiste
  "allow_ips": [],                  // vazio => qualquer IP (com token)
  "shell": "pwsh",                  // "pwsh", "powershell" ou "cmd"
  "shell_args": ["-NoLogo", "-NoProfile", "-NonInteractive"],
  "max_output_bytes": 10485760,     // limite total por comando (10 MB)
  "log_file": "wrserver.log"
}
```

Flags: `-dir` (pasta do config), `-listen` (override TCP), `-http-listen` (override HTTP ou `off`), `-shell` (override: `pwsh`, `powershell` ou `cmd`), `-show-token` (exibe token completo no startup).

## Operação

```powershell
# build
go build -o wrserver.exe .

# rodar (1º start gera o token e imprime no console)
.\wrserver.exe

# túnel
ngrok tcp 9736

# teste
python tests/test_client.py
```

## Arquivos

| Arquivo | Papel |
|---|---|
| `README.md` | guia rápido de build, uso, configuração e segurança |
| `main.go` | servidor completo (config, protocolo, sessão, auth, shutdown) |
| `main_test.go` | testes unitários e de integração em Go |
| `config.json` | configuração + token persistido |
| `tests/test_client.py` | cliente de teste PowerShell (13 verificações) |
| `tests/test_cmd.py` | cliente de teste `cmd.exe` (8 verificações) |
| `spec/protocol.md` | especificação do protocolo |
| `spec/architecture.md` | este documento |
| `CHANGELOG.md` | histórico de mudanças |
