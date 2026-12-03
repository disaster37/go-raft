package main

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"dagger/go-raft/internal/dagger"

	"golang.org/x/sync/errgroup"
)

const (
	golangImage         = "golang:1.27-bookworm"
	golangciLintVersion = "v2.14.0"
	govulncheckVersion  = "v1.9.0"
	gosecVersion        = "v2.30.0"
	gomarkdocVersion    = "v1.1.0"
)

const (
	formatTimeout    = 2 * time.Minute
	lintTimeout      = 10 * time.Minute
	vulncheckTimeout = 10 * time.Minute
	gosecTimeout     = 10 * time.Minute
	testRaceTimeout  = 40 * time.Minute
	fuzzTimeout      = 10 * time.Minute
	coverageTimeout  = 5 * time.Minute
	buildTimeout     = 10 * time.Minute
	docsTimeout      = 10 * time.Minute
)

// GoRaft is the Dagger CI module for github.com/disaster37/go-raft.
type GoRaft struct {
	Src *dagger.Directory
}

// New initializes the go-raft CI module.
func New(
	// The source directory.
	// +required
	// +ignore=[".git", ".opencode", "bin", "out", "coverage.out", "coverage.filtered.out", "coverage-integration*.out", "*.test", ".idea", ".vscode", "*.swp", "*.swo", "*~", ".DS_Store"]
	src *dagger.Directory,
) *GoRaft {
	return &GoRaft{Src: src}
}

// cached builds the Go image with persistent module, build and binary caches.
func (m *GoRaft) cached() *dagger.Container {
	return dag.Container().
		From(golangImage).
		WithMountedCache("/go/pkg/mod", dag.CacheVolume("go-raft-go-mod")).
		WithMountedCache("/root/.cache/go-build", dag.CacheVolume("go-raft-go-build")).
		WithMountedCache("/go/bin", dag.CacheVolume("go-raft-go-bin")).
		WithEnvVariable("GOBIN", "/go/bin").
		WithEnvVariable("PATH", "/usr/local/go/bin:/go/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
}

// tools builds the shared toolchain layer. It must stay independent of the
// source tree so source edits never invalidate the tool installs.
func (m *GoRaft) tools() *dagger.Container {
	install := strings.Join([]string{
		fmt.Sprintf("go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@%s", golangciLintVersion),
		fmt.Sprintf("go install golang.org/x/vuln/cmd/govulncheck@%s", govulncheckVersion),
		fmt.Sprintf("go install github.com/securego/gosec/v2/cmd/gosec@%s", gosecVersion),
		fmt.Sprintf("go install github.com/princjef/gomarkdoc/cmd/gomarkdoc@%s", gomarkdocVersion),
	}, " && ")
	return m.cached().WithExec([]string{"sh", "-c", install})
}

// srcContainer adds the source tree to the cached Go toolchain.
func (m *GoRaft) srcContainer() *dagger.Container {
	return m.cached().WithDirectory("/src", m.Src).WithWorkdir("/src")
}

// toolsContainer adds the source tree to the cached external tools.
func (m *GoRaft) toolsContainer() *dagger.Container {
	return m.tools().WithDirectory("/src", m.Src).WithWorkdir("/src")
}

// stepError names the step that failed and calls out timeouts explicitly.
func stepError(ctx context.Context, step string, timeout time.Duration, err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("%s timed out after %s: %w", step, timeout, err)
	}
	return fmt.Errorf("%s: %w", step, err)
}

// FormatCheck fails when any Go file is not gofmt-formatted.
func (m *GoRaft) FormatCheck(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, formatTimeout)
	defer cancel()
	_, err := m.srcContainer().WithExec([]string{"sh", "-c", `test -z "$(gofmt -s -l .)"`}).Sync(ctx)
	return stepError(ctx, "format-check", formatTimeout, err)
}

// Lint runs golangci-lint.
func (m *GoRaft) Lint(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, lintTimeout)
	defer cancel()
	out, err := m.toolsContainer().WithExec([]string{"golangci-lint", "run", "--timeout", "5m"}).Stdout(ctx)
	if err != nil {
		return "", stepError(ctx, "lint", lintTimeout, err)
	}
	return out, nil
}

// Vulncheck runs govulncheck.
func (m *GoRaft) Vulncheck(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, vulncheckTimeout)
	defer cancel()
	out, err := m.toolsContainer().WithExec([]string{"govulncheck", "./..."}).Stdout(ctx)
	if err != nil {
		return "", stepError(ctx, "vulncheck", vulncheckTimeout, err)
	}
	return out, nil
}

// Gosec runs gosec. G101 is excluded because the Kubernetes Secret key-name
// constants carry a //nolint:gosec false-positive annotation that golangci-lint
// honors but standalone gosec does not.
func (m *GoRaft) Gosec(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, gosecTimeout)
	defer cancel()
	out, err := m.toolsContainer().WithExec([]string{"gosec", "-exclude-generated", "-exclude=G101", "-quiet", "./..."}).Stdout(ctx)
	if err != nil {
		return "", stepError(ctx, "gosec", gosecTimeout, err)
	}
	return out, nil
}

// Test runs the unit tests.
func (m *GoRaft) Test(ctx context.Context) (*dagger.File, error) {
	return dag.Golang(m.Src).Test(), nil
}

// TestRace runs go vet, the race-enabled test suite and the fuzz smoke tests.
func (m *GoRaft) TestRace(ctx context.Context) (*dagger.File, error) {
	ctx, cancel := context.WithTimeout(ctx, testRaceTimeout)
	defer cancel()

	ctr := m.srcContainer().
		WithExec([]string{"go", "vet", "./..."}).
		WithExec([]string{"go", "test", "-race", "-timeout=30m", "-covermode=atomic", "-coverprofile=coverage.out", "-coverpkg=./...", "./..."})
	ctr, err := ctr.Sync(ctx)
	if err != nil {
		return nil, stepError(ctx, "test-race", testRaceTimeout, err)
	}

	fuzzCtx, fuzzCancel := context.WithTimeout(ctx, fuzzTimeout)
	defer fuzzCancel()
	fuzz := "go test -run=^$ -fuzz=FuzzParseLegacyPeers -fuzztime=5s ./discovery && " +
		"go test -run=^$ -fuzz=FuzzPodSANs -fuzztime=5s ./discovery && " +
		"go test -run=^$ -fuzz=FuzzParsePEMCert -fuzztime=5s ./pki && " +
		"go test -run=^$ -fuzz=FuzzFixPKCS1Key -fuzztime=5s ./pki && " +
		"go test -run=^$ -fuzz=FuzzKeyringJSON -fuzztime=5s ./keyring && " +
		"go test -run=^$ -fuzz=FuzzCommandDecode -fuzztime=5s ./fsm"
	if _, err := ctr.WithExec([]string{"sh", "-c", fuzz}).Sync(fuzzCtx); err != nil {
		return nil, stepError(fuzzCtx, "test-race fuzz", fuzzTimeout, err)
	}
	return ctr.File("coverage.out"), nil
}

// Coverage enforces the minimum statement coverage.
func (m *GoRaft) Coverage(ctx context.Context, minTotal float64) (string, error) {
	file, err := m.TestRace(ctx)
	if err != nil {
		return "", err
	}
	return m.checkCoverageFile(ctx, file, minTotal)
}

func (m *GoRaft) checkCoverageFile(ctx context.Context, coverage *dagger.File, minTotal float64) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, coverageTimeout)
	defer cancel()
	// -coverpkg=./... makes the go command concatenate one profile per test
	// binary, so every block appears once per package under test. Deduplicate
	// by location (a block is covered when any binary covered it) before
	// aggregating; otherwise repeated uncovered copies drown out covered ones.
	// `go tool cover` does not merge duplicate blocks either, so the total is
	// computed from the same deduplicated set.
	script := `grep -v '/examples/' coverage.out | grep -v '/test/' > coverage.filtered.out
awk 'NR>1 { loc=$1; stmts=$2; count=$3+0; if (!(loc in best) || count > best[loc]) { best[loc]=count; stmtsByLoc[loc]=stmts } } END { for (loc in best) { split(loc,a,":"); file=a[1]; n=split(file,parts,"/"); pkg=parts[n-1]; stmts=stmtsByLoc[loc]; total[pkg]+=stmts; totalAll+=stmts; if (best[loc] > 0) { covered[pkg]+=stmts; coveredAll+=stmts } } printf "total:\t(statements)\t%.1f%%\n", 100*coveredAll/totalAll; for (pkg in total) printf "pkg %s %.1f\n", pkg, 100*covered[pkg]/total[pkg] }' coverage.filtered.out`
	out, err := m.srcContainer().WithFile("coverage.out", coverage).WithExec([]string{"sh", "-c", script}).Stdout(ctx)
	if err != nil {
		return "", stepError(ctx, "coverage", coverageTimeout, err)
	}
	var total float64
	required := map[string]float64{"config": 95.0, "discovery": 95.0, "keyring": 95.0}
	found := map[string]float64{}
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "total:") {
			if _, err := fmt.Sscanf(line, "total:\t(statements)\t%f%%", &total); err != nil {
				return "", fmt.Errorf("parse coverage: %w", err)
			}
			continue
		}
		var pkg string
		var pct float64
		if _, err := fmt.Sscanf(line, "pkg %s %f", &pkg, &pct); err == nil {
			found[pkg] = pct
		}
	}
	if total < minTotal {
		return "", fmt.Errorf("coverage %.1f%% is below %.1f%%", total, minTotal)
	}
	for pkg, min := range required {
		pct, ok := found[pkg]
		if !ok {
			return "", fmt.Errorf("coverage for package %s not found", pkg)
		}
		if pct < min {
			return "", fmt.Errorf("coverage for package %s is %.1f%% (below %.1f%%)", pkg, pct, min)
		}
	}
	return out, nil
}

// Build compiles every example into bin/examples.
func (m *GoRaft) Build(ctx context.Context, static bool) (*dagger.Directory, error) {
	ctx, cancel := context.WithTimeout(ctx, buildTimeout)
	defer cancel()
	ctr := m.srcContainer()
	if static {
		ctr = ctr.WithEnvVariable("CGO_ENABLED", "0")
	} else {
		ctr = ctr.WithEnvVariable("CGO_ENABLED", "1")
	}
	ctr, err := ctr.WithExec([]string{"sh", "-c", "mkdir -p bin/examples && for d in examples/*/; do go build -o bin/examples/$(basename $d) ./$d; done"}).Sync(ctx)
	if err != nil {
		return nil, stepError(ctx, "build", buildTimeout, err)
	}
	return ctr.Directory("bin"), nil
}

// Docs generates docs/api.md with gomarkdoc.
func (m *GoRaft) Docs(ctx context.Context, check bool) (*dagger.File, error) {
	ctx, cancel := context.WithTimeout(ctx, docsTimeout)
	defer cancel()
	cmd := "gomarkdoc ./... --exclude-dirs ./test/... --output docs/api.md"
	if check {
		cmd += " --check"
	}
	ctr, err := m.toolsContainer().WithExec([]string{"sh", "-c", cmd}).Sync(ctx)
	if err != nil {
		return nil, stepError(ctx, "docs", docsTimeout, err)
	}
	return ctr.File("docs/api.md"), nil
}

// Ci runs the full CI pipeline.
func (m *GoRaft) Ci(ctx context.Context, static bool) (*dagger.Directory, error) {
	if err := m.FormatCheck(ctx); err != nil {
		return nil, err
	}

	group, groupCtx := errgroup.WithContext(ctx)
	var (
		coverage *dagger.File
		bin      *dagger.Directory
		docs     *dagger.File
	)
	group.Go(func() error { _, err := m.Lint(groupCtx); return err })
	group.Go(func() error { _, err := m.Vulncheck(groupCtx); return err })
	group.Go(func() error { _, err := m.Gosec(groupCtx); return err })
	group.Go(func() error {
		var err error
		coverage, err = m.TestRace(groupCtx)
		return err
	})
	group.Go(func() error {
		var err error
		bin, err = m.Build(groupCtx, static)
		return err
	})
	group.Go(func() error {
		var err error
		docs, err = m.Docs(groupCtx, false)
		return err
	})
	if err := group.Wait(); err != nil {
		return nil, err
	}
	if _, err := m.checkCoverageFile(ctx, coverage, 90.0); err != nil {
		return nil, err
	}
	return dag.Directory().WithFile("coverage.out", coverage).WithFile("docs/api.md", docs).WithDirectory("bin", bin), nil
}

// Release validates the version and publishes a GitHub release.
func (m *GoRaft) Release(ctx context.Context, version string, githubToken *dagger.Secret) (string, error) {
	if !strings.HasPrefix(version, "v") || strings.Count(version, ".") != 2 {
		return "", fmt.Errorf("version %q is not a clean semver tag", version)
	}
	if _, err := m.Ci(ctx, true); err != nil {
		return "", err
	}
	bin, err := m.Build(ctx, true)
	if err != nil {
		return "", err
	}
	return m.srcContainer().WithSecretVariable("GITHUB_TOKEN", githubToken).WithDirectory("bin", bin).WithExec([]string{"sh", "-c", fmt.Sprintf("gh release create %s --generate-notes bin/examples/*", version)}).Stdout(ctx)
}
