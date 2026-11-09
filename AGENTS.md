# quadsec: notes for coding agents

`the original brief` is the brief; `docs/DECISIONS.md` records where the implementation interprets or departs from it. Runtime code uses the Go standard library only: never add a `require` to `go.mod`.

## Verify before committing

```sh
gofmt -l .                                                    # must print nothing
go vet ./...
go run honnef.co/go/tools/cmd/staticcheck@v0.8.2 ./...
go test -race ./...
go run ./cmd/quadsec examples/bad.container                   # exit 1, 17 findings
go run ./cmd/quadsec examples/good.container                  # exit 0, no findings
```

## After changing a rule

- Rule metadata or `internal/rules/docs/QSxxx.txt` changed: `go generate ./...` (rewrites `docs/rules/*.md` and the README table), then `go test ./... -update` (rewrites `testdata/golden/`).
- Every rule needs at least 2 bad and 2 good fixtures in `testdata/rules/QSxxx/{bad,good}/`. A `# want: QSxxx` comment asserts a finding on the next line.
- Update `docs/SOURCES.md` in the same commit: cite only documents you actually fetched, and list anything else as quadsec's judgment.
- Rule IDs are permanent; retire a rule with `Deprecated: true`.
- Messages must never contain a secret value.

## Optional

- `go test -tags integration ./internal/rules` runs `quadlet -dryrun` on the good fixtures (Linux with Podman only).
- `podman build -f Containerfile .` builds the image; `goreleaser release --snapshot --clean --skip=sign,sbom` builds release archives.
