# Dagger CI

The `dagger/` module wraps `github.com/disaster37/dagger-library-go` and runs
the full merge gate inside containers.

## Cached tool layer

`tools()` builds a `golang:1.27-bookworm` container before any source is
copied. Module downloads, the Go build cache, and installed binaries are
backed by stable cache volumes:

| Mount | Cache key |
|---|---|
| `/go/pkg/mod` | `go-raft-go-mod` |
| `/root/.cache/go-build` | `go-raft-go-build` |
| `/go/bin` | `go-raft-go-bin` |

One `go install` step puts `golangci-lint`, `govulncheck`, `gosec` and
`gomarkdoc` into `/go/bin`, which is on `PATH` (`GOBIN=/go/bin`).
`toolsContainer()` adds `--src` at `/src` on top of the installed tools, while
`srcContainer()` adds the source to the cached Go image for steps that only
need the Go toolchain (`format-check`, `test-race`, `build`, `coverage`).
Editing the source therefore never invalidates the tool installs or the module
cache.

## Timeouts

Every external CI step runs under its own `context.WithTimeout`; a timeout
fails with an error naming the step.

| Step | Limit |
|---|---|
| `format-check` | 2m |
| `lint` | 10m |
| `vulncheck` | 10m |
| `gosec` | 10m |
| `test-race` (`go vet` + tests) | 40m |
| `test-race` fuzz smoke | 10m |
| `coverage` | 5m |
| `build` | 10m |
| `docs` | 10m |

`test-race` passes `-timeout=30m` to `go test`, keeps
`-race -covermode=atomic -coverprofile=coverage.out`, and adds
`-coverpkg=./...` so integration tests contribute coverage for the library
packages they exercise. The six fuzz targets still run for 5s each.

## Parallel CI

`ci` runs `format-check` first (cheap, fail-fast). It then starts `lint`,
`vulncheck`, `gosec`, `test-race`, `build` and `docs` concurrently in separate
containers under an `errgroup` with a shared cancelable context: the first
failure cancels the rest. The coverage gate runs after `test-race`, using the
returned `coverage.out`.

## Source context

`.dockerignore` and `.daggerignore` at the repository root record the
exclusions for `.git`, `.opencode`, `bin`, `out`, coverage profiles, test
binaries and editor temp directories. Dagger does not apply those files to an
explicit `--src`, so the `New` source argument carries the same patterns in a
`+ignore` annotation; that is what actually shrinks the upload from ~131 MB to
~2 MB. `docs/api.md` is generated inside the container, and `examples/` plus
all test sources remain in the context.

## Commands

```bash
# Full CI (format, lint, vulncheck, gosec, coverage, build, docs)
dagger call -m ./dagger --src . ci --static=true export --path out

# Individual steps
dagger call -m ./dagger --src . format-check
dagger call -m ./dagger --src . lint
dagger call -m ./dagger --src . vulncheck
dagger call -m ./dagger --src . gosec
dagger call -m ./dagger --src . test
dagger call -m ./dagger --src . test-race export --path coverage.out
dagger call -m ./dagger --src . coverage --min-total 90
dagger call -m ./dagger --src . build --static=true export --path bin
dagger call -m ./dagger --src . docs --check=false export --path docs/api.md
dagger call -m ./dagger --src . release --version v0.1.0 --github-token env:GITHUB_TOKEN
```

## Pins

| Tool | Version |
|---|---|
| Go image | `golang:1.27-bookworm` |
| Dagger engine | `v0.21.8` |
| `golangci-lint` | `v2.14.0` |
| `govulncheck` | `v1.9.0` |
| `gosec` | `v2.30.0` |
| `gomarkdoc` | `v1.1.0` |
| `dagger-library-go/golang` | `2.0.12` (`69b57f8ff6f970a8e28480741f14c58ae4aac014`) |
| `dagger-library-go/codecov` | `2.0.19` (`d7e755bbd544480c8a96adc2204d70cf40ee6c0c`) |

## Updating dependencies

1. Update the `source` and `pin` in `dagger/dagger.json`.
2. Run `dagger develop -m ./dagger` to regenerate bindings.
3. Run `dagger call -m ./dagger --src . ci` and commit the regenerated
   `dagger/dagger.gen.go` and `dagger/internal/dagger/*.gen.go`.

## Troubleshooting

- **Engine cannot start / cloud URL returns HTML**: unset
  `_EXPERIMENTAL_DAGGER_RUNNER_HOST`, `DAGGER_CLOUD_URL`, and
  `DAGGER_CLOUD_TOKEN` to use the local Docker engine.
- **GitHub API TLS timeout during `vulncheck`/`lint`**: the upstream
  `golang` module queries GitHub for the latest release when the tool is not
  already on `PATH`. The cached tool layer installs `govulncheck` and
  `golangci-lint` into `/go/bin`, which is on `PATH`, so the lookup is
  skipped. If the network is still unavailable, run the local fallback below.
- **Gosec G101 on Secret key names**: `k8s/secret_bootstrap.go` annotates the
  key-name constants with `//nolint:gosec`; standalone gosec does not read
  `nolint`, so the CI invocation excludes that one false-positive rule with
  `-exclude=G101`.
- **A step stalls past its limit**: the command fails with
  `<step> timed out after <duration>`. Check the step's context limit above;
  slow first runs are usually module or tool downloads, which the cache
  volumes make cheap on later runs.
- **Coverage gate**: the gate excludes `examples/` and `test/` from the
  statement total; library packages must stay at or above 90% overall and
  `config`, `discovery`, and `keyring` at or above 95%.

## Local fallback

When Dagger cannot run (no Docker daemon or no network):

```bash
gofmt -s -l .
goimports -l -local github.com/disaster37/go-raft .
go build ./...
go vet ./...
go test -race -timeout=30m -covermode=atomic -coverpkg=./... -coverprofile=coverage.out ./...
golangci-lint run --timeout 5m
govulncheck ./...
gosec -exclude-generated -exclude=G101 -quiet ./...
gomarkdoc ./... --exclude-dirs ./test/... --output docs/api.md
for d in examples/*/; do CGO_ENABLED=0 go build -o /tmp/$(basename "$d") "./$d"; done
```
