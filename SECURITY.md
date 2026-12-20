# Política de Segurança

## Reportando vulnerabilidades

Como o `windowsRemote` expõe um shell remoto com os privilégios do usuário que executa o servidor, tratamos vulnerabilidades de segurança com prioridade máxima.

**Não abra issues públicas para falhas de segurança.**

Em vez disso, envie um relato privado (por exemplo, via **GitHub Security Advisories** quando o repositório estiver publicado) contendo:

- Descrição clara do problema e impacto.
- Passos para reproduzir ou prova de conceito (PoC).
- Versão do `windowsRemote`, versão do Go e shell utilizado (`pwsh`, `powershell` ou `cmd`).

## Escopo recomendado para uso seguro

- Execute o `wrserver.exe` em um usuário sem privilégios administrativos sempre que possível.
- Mantenha `"listen": "127.0.0.1:9736"` ao usar túneis locais (ngrok, SSH reverse tunnel, etc.).
- Não compartilhe nem versione `config.json` ou `wrserver.log`.
- Utilize autenticação/restrição de IP adicional no provedor do túnel.
