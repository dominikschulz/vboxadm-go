# Contributing to `vboxadm-go`

Contributions, bug reports, and security improvements are welcome!

## Development Setup

### Prerequisites

- Go 1.27 or later
- Docker (for `cmd/query-tester` MariaDB integration tests and local MariaDB via `docker-compose.dev.yml`)
- Standard POSIX tools (`bash`, `make`)

### Running Tests & Checks

Before opening a pull request, please run the full check suite:

```sh
gofmt -l .
go vet ./...
go test -race ./...
./scripts/check-docs.sh
```

If your change touches SQL queries, database migrations (`sql/migrations/`), or Postfix/Dovecot example configs (`docs/postfix/sql/`, `docs/dovecot/`), also run the MariaDB integration query tester (requires Docker):

```sh
go run ./cmd/query-tester
```

If you have `govulncheck` installed, verify dependencies are clean:

```sh
govulncheck ./...
```

## Architecture & Coding Guidelines

- **Go stdlib first:** Prefer the Go standard library over third-party dependencies.
- **No ORM:** Keep all SQL queries in `internal/store/` using parameterized `?` placeholders and UTC timestamps.
- **Zero frontend frameworks & strict CSP:** Templates (`web/templates/*.html`) use Go `html/template`, pure CSS3, and vanilla ES6+ JavaScript. Do not add inline `<script>`, inline event handlers (`onclick=`, etc.), or inline `style=` attributes.
- **Sensitive data:** Password hashes, TOTP secrets, recovery code hashes, WebAuthn keys, and OAuth tokens must remain tagged `json:"-"` and never be rendered in HTML, JSON APIs, or logs.
- **Migrations:** Always add paired `NNNN_description.up.sql` and `NNNN_description.down.sql` files under `sql/migrations/`.

## Submitting Changes

1. Fork the repository and create a focused feature or bugfix branch.
2. Write unit tests covering your changes.
3. Keep commits clear, concise, and scoped to a single logical change.
4. Open a pull request describing the motivation, changes, and verification performed.

## Security Issues

For security vulnerabilities, please follow [SECURITY.md](SECURITY.md) instead of opening a public issue or pull request.
