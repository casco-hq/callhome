# Contributing to Callhome

Contributions are welcome!

## Prerequisites

- Go 1.26+
- Docker (optional, for `docker compose up` and image builds)

## Running Locally

```bash
# Run the full test suite with race detector
go test -race ./...
go vet ./...

# Run capture-edge + mcp-server + Valkey locally
docker compose up --build
```

## Pull Request Checklist

1. Format Go code with `gofmt -w .`.
2. Verify `go vet ./...` and `go test -race ./...` pass.
3. Add or update unit/E2E tests for behavioral changes (including public-tier safety guardrails when touching HTTP or DNS response rules).
4. Use Conventional Commits (`feat(...)`, `fix(...)`, `docs(...)`, `chore(...)`).

## License

By contributing to Callhome, you agree that your contributions will be licensed under the [Apache License 2.0](./LICENSE).
