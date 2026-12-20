# Changelog

## [1.3.0] - 2026-12-20

### Adicionado
- **API HTTP opcional (`http_listen`, padrão `127.0.0.1:9737`)** compartilhando a
  mesma sessão de shell persistente do servidor TCP:
  - `GET /health` (público, retorna apenas `{"ok":true}`).
  - `GET /ping`, `GET /info`, `POST /exec` e `POST /kill` (autenticação obrigatória
    via `Authorization: Bearer <token>` ou `X-WR-Token`, `allow_ips` e rate-limit).
- **Flag `-http-listen`** para sobrescrever o endereço HTTP (ou `off` para desabilitar).
- **Fallback automático de shell** (`pwsh` → `powershell` → `cmd`) quando o
  executável configurado não está no `PATH`, ajustando argumentos automaticamente
  (`defaultArgsForShell` garante `["/Q"]` para `cmd.exe`).
- Novos testes em `main_test.go`: `TestDefaultArgsForShell` e `TestHTTPHandlerAuthAndExec`.

## [1.2.0] - 2026-12-20

### Adicionado
- **Documentação**: novo `README.md` com guia de build, uso, flags,
  configuração, protocolo, testes e notas de segurança.
- **Testes em Go (`main_test.go`)**: cobertura para `parseMarkerLine`,
  `isPromptEcho`, `readLineLimited`, rate-limit/limpeza de `authAttempts`,
  `ipAllowed`, `maskToken`/`constantTimeEqual`, frame gigante no handshake
  e integração com PowerShell (`$LASTEXITCODE`, `cwd`, truncamento total e
  `kill` síncrono).
- **Encoding UTF-8** forçado no warm-up da sessão (`[Console]::OutputEncoding`
  no PowerShell e `chcp 65001 > nul` no `cmd.exe`).
- **Auto-restart do shell** em `exec` quando o processo morre sozinho.
- **Graceful shutdown** via `SIGINT`/`SIGTERM` (encerra listener e shell filho).
- **Log de auditoria**: eventos de `auth ok`, `disconnected`, `exec`
  (exit code, duração, truncated, timeout) e `kill`, sem gravar comandos nem token.
- Flag `-show-token` para exibir o token completo no console (no 1º start continua sempre visível).

### Corrigido
- **`$LASTEXITCODE` stale no PowerShell**: agora zera `$global:LASTEXITCODE = 0`
  antes do comando e combina `$LASTEXITCODE` com `$?`.
- **`cwd` desatualizado**: o marker agora retorna o diretório atual (`Get-Location`
  / `%CD%`), atualizando `sh.cwd` com `metaMu` (`RWMutex`) para `info`/`auth_ok`.
- **Parsing do marker**: usa `strings.Index` no token `marker+":"` e
  `strings.Cut` no primeiro `:` após o código, evitando erro com `:` antes do
  marker e preservando `:` em caminhos Windows (`C:\`).
- **Filtro de eco mais preciso**: valida se o prefixo antes de `>` parece um
  prompt (`looksLikePrompt`), trata continuação `>>` e preserva linhas em branco
  após o início da saída real.
- **Limite total de saída**: `max_output_bytes` agora soma o total de bytes do
  comando inteiro (não apenas uma única linha).
- **`kill` síncrono**: aguarda `restartShell()` concluir antes de responder
  `killed`, evitando corrida com `exec` imediato.
- Help da flag `-shell` atualizado para citar `cmd`.

### Segurança
- **Limite de linha e timeout**: `readLineLimited` (1 MiB) e deadline de 10s no
  handshake `auth`, mitigando OOM e conexões ociosas.
- **Limpeza de `authAttempts`**: remove entradas expiradas ao verificar lockout,
  registrar falhas ou autenticar com sucesso.
- **Listen padrão**: alterado de `0.0.0.0:9736` para `127.0.0.1:9736`.
- **Token mascarado** no console após o primeiro start.

## [1.1.0] - 2026-12-20

### Adicionado
- **Suporte a cmd.exe** além do PowerShell: `-shell cmd` (ou
  `powershell` para o Windows PowerShell 5.1). Detecção automática pelo
  base name (`isCmdShell`).
- Wrapper de conclusão por shell: cmd usa `echo marker:%ERRORLEVEL%`
  (sem aspas); PowerShell mantém `$LASTEXITCODE` + concatenação.
- `test_cmd.py`: 8 verificações específicas de cmd (echo, exit code,
  persistência de cwd, stderr, multi-linha, ping).

### Corrigido
- **Eco do marker no cmd**: a linha de eco (`C:\path>echo __WR__...`)
  também contém o marker; o filtro de eco agora é checado **antes** da
  detecção do marker, evitando parsear o eco como saída real.
- Reordenação do loop de exec: eco/blank primeiro, marker depois.

## [1.0.0] - 2026-12-20

### Adicionado
- Servidor TCP `wrserver` (Go) que expõe um shell Windows persistente
  (PowerShell) via protocolo JSON newline-delimited.
- Sessão de shell única, dona do servidor: cwd/env/estado sobrevivem a
  desconexões e quedas de túnel.
- Protocolo: `auth`, `exec` (chunks `stdout`/`stderr` + `result`), `ping`,
  `info`, `kill` (mata e reinicia o shell).
- Auth: token de 256 bits (CSPRNG, gerado no 1º start e persistido em
  `config.json`), comparação constant-time (SHA-256 + subtle).
- Rate-limit de auth por IP (10 falhas → lockout 60s) antes do lookup.
- Allowlist de IPs opcional (IP exato ou CIDR).
- Filtro de eco do prompt do pwsh (remove prefixo de prompt + linhas
  enviadas) e strip de sequências ANSI dos chunks.
- Marker de conclusão com concatenação explícita (`"..." + ":" + "$__wr"`)
  para extrair `$LASTEXITCODE`.
- Timeout por comando (default 120s, máx 3600s) com drena bounded pós-timeout.
- Logging em arquivo + console.
- `test_client.py`: 13 verificações (auth, exec, multi-linha, persistência
  de cwd, stderr, exit code, ping, info, token inválido, kill/restart).
- Specs em `spec/` (protocolo + arquitetura) e este CHANGELOG.

### Corrigido (durante o desenvolvimento)
- **Panic `slice bounds out of range`** em `bufio.ReadSlice`: dois
  goroutines liam o mesmo `bufio.Reader` (drain do warm-up + pump do exec).
  Corrigido com um único par de pumps por sessão alimentando um canal.
- **ParserError no marker**: `"__WR__...__":$__wr` — o `:` após a string
  fecha a expressão no PowerShell. Corrigido para concatenação explícita.
- **Eco do prompt**: pwsh com stdin redirecionado ecoava `PS C:\...>` +
  cada linha enviada antes da saída real. Corrigido com filtro de eco por
  prefixo (strip até o primeiro `>`).
- **Códigos ANSI** no stderr (`\x1b[31;1m`): removidos via regex.
- Teste 5 (stderr) usava `-ErrorAction SilentlyContinue` (suprimia o erro);
  corrigido para `Write-Error` puro.
