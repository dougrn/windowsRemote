# Contribuindo

Obrigado pelo interesse em contribuir com o `windowsRemote`!

## Princípios do projeto

- **Simplicidade**: manter o binário único em Go usando apenas a biblioteca padrão (`stdlib`), salvo necessidade real.
- **Segurança por padrão**: toda mudança em autenticação, protocolo ou leitura de rede deve manter o comportamento *fail-closed*.
- **Mudanças cirúrgicas**: prefira pull requests pequenos, focados e fáceis de revisar.

## Como contribuir

1. Faça um fork e crie uma branch a partir de `main`.
2. Implemente a mudança junto com testes (em `main_test.go` ou `tests/`).
3. Valide antes de abrir o PR:

```powershell
go vet ./...
go test -v ./...
go build -o wrserver.exe .
```

4. Se o protocolo, arquitetura ou comportamento mudar, atualize `README.md`, `spec/` e `CHANGELOG.md` no mesmo PR.
5. Abra um Pull Request descrevendo o problema, a solução e como você validou.

## Padrão de commits

Use [Conventional Commits](https://www.conventionalcommits.org/) com os prefixos: `feat:`, `fix:`, `refactor:`, `docs:` ou `chore:`.
