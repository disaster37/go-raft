package pki

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestBootstrapIntentEdgeCases(t *testing.T) {
	if intent, err := ReadBootstrapIntent(""); err != nil || intent != nil {
		t.Fatalf("empty read = %+v err=%v", intent, err)
	}
	if err := RemoveBootstrapIntent(""); err != nil {
		t.Fatalf("empty remove: %v", err)
	}

	dir := t.TempDir()
	if err := RemoveBootstrapIntent(dir); err != nil {
		t.Fatalf("missing remove: %v", err)
	}
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadBootstrapIntent(file); err == nil {
		t.Fatal("expected read error for file data dir")
	}

	path := filepath.Join(dir, BootstrapIntentFileName)
	write := func(raw string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("{")
	if _, err := ReadBootstrapIntent(dir); err == nil {
		t.Fatal("expected decode error")
	}
	write(`{"cluster_id":"c"}`)
	if _, err := ReadBootstrapIntent(dir); err == nil {
		t.Fatal("expected incomplete token error")
	}
	write(`{"bootstrap_token":"t"}`)
	if _, err := ReadBootstrapIntent(dir); err == nil {
		t.Fatal("expected incomplete cluster error")
	}
	write(`{"cluster_id":"c","bootstrap_token":"t"}`)
	if intent, err := ReadBootstrapIntent(dir); err != nil || intent.ClusterID != "c" {
		t.Fatalf("read intent = %+v err=%v", intent, err)
	}

	if err := WriteBootstrapIntent("", &BootstrapIntent{ClusterID: "c", BootstrapToken: "t"}); err == nil {
		t.Fatal("expected empty dir error")
	}
	if err := WriteBootstrapIntent(dir, nil); err == nil {
		t.Fatal("expected nil intent error")
	}
	if err := WriteBootstrapIntent(dir, &BootstrapIntent{}); err == nil {
		t.Fatal("expected incomplete intent error")
	}
	if err := WriteBootstrapIntent(file, &BootstrapIntent{ClusterID: "c", BootstrapToken: "t"}); err == nil {
		t.Fatal("expected atomic write error")
	}
	if err := WriteBootstrapIntent(dir, &BootstrapIntent{ClusterID: "c", BootstrapToken: "t", CreatedAt: time.Now()}); err != nil {
		t.Fatalf("write intent: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var decoded BootstrapIntent
	if err := json.Unmarshal(raw, &decoded); err != nil || decoded.ClusterID != "c" {
		t.Fatalf("decoded = %+v err=%v", decoded, err)
	}

	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(path, "child"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := RemoveBootstrapIntent(dir); err == nil {
		t.Fatal("expected remove error for non-empty intent path")
	}
}

func TestLoadOrIssueLeafErrorBranches(t *testing.T) {
	ca, err := NewMintingCA("ca", "org", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrIssueLeaf(LeafOptions{Mode: LeafModeSelfSigned, CA: ca, Dir: t.TempDir()}); err == nil {
		t.Fatal("expected non-cached mode error")
	}
	if _, err := LoadOrIssueLeaf(LeafOptions{Mode: LeafModeSharedCA, Dir: t.TempDir()}); err == nil {
		t.Fatal("expected nil CA error")
	}
	if _, err := LoadOrIssueLeaf(LeafOptions{Mode: LeafModeSharedCA, CA: ca}); err == nil {
		t.Fatal("expected empty dir error")
	}
	if _, ok := validateLeafPEM([]byte("not-a-pair"), LeafOptions{CA: ca}); ok {
		t.Fatal("invalid pair was accepted")
	}

	if err := (*LeafMaterial)(nil).Commit(); err != nil {
		t.Fatalf("nil commit: %v", err)
	}
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := (&LeafMaterial{dir: file, NeedsWrite: true, PEM: []byte("x")}).Commit(); err == nil {
		t.Fatal("expected leaf directory creation error")
	}
	leafDir := t.TempDir()
	leafPath := filepath.Join(leafDir, LeafFileName)
	if err := os.MkdirAll(filepath.Join(leafPath, "child"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := (&LeafMaterial{dir: leafDir, NeedsWrite: true, PEM: []byte("x")}).Commit(); err == nil {
		t.Fatal("expected leaf write error")
	}
	legacyDir := t.TempDir()
	legacyCert := filepath.Join(legacyDir, LegacyCertFileName)
	if err := os.MkdirAll(filepath.Join(legacyCert, "child"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := (&LeafMaterial{dir: legacyDir, legacy: true}).Commit(); err == nil {
		t.Fatal("expected legacy removal error")
	}

	if _, _, err := IssueOrReuseNodeCert(t.TempDir(), nil, "node", "org", nil, nil, time.Hour, time.Minute); err == nil {
		t.Fatal("expected nil CA error")
	}
	if _, _, err := IssueOrReuseNodeCert(file, ca, "node", "org", nil, nil, time.Hour, time.Minute); err == nil {
		t.Fatal("expected directory creation error")
	}
	if ReusableNodeCert(nil, ca, "node", nil, nil, 0, time.Now()) {
		t.Fatal("nil certificate was reusable")
	}
}
