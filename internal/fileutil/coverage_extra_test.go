package fileutil

import (
	"os"
	"path/filepath"
	"testing"
)

func TestHelperErrorBranches(t *testing.T) {
	if err := EnsureDir0700(""); err == nil {
		t.Fatal("expected empty dir error")
	}
	if err := WriteFile0600("", []byte("x")); err == nil {
		t.Fatal("expected empty path error")
	}
	if err := AtomicWriteFile0600("", []byte("x")); err == nil {
		t.Fatal("expected empty atomic path error")
	}

	dir := t.TempDir()
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WriteFile0600(filepath.Join(file, "child"), []byte("x")); err == nil {
		t.Fatal("expected parent creation error")
	}
	if err := AtomicWriteFile0600(filepath.Join(file, "child"), []byte("x")); err == nil {
		t.Fatal("expected atomic parent creation error")
	}

	targetDir := filepath.Join(dir, "target")
	if err := os.MkdirAll(targetDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := WriteFile0600(targetDir, []byte("x")); err == nil {
		t.Fatal("expected write-to-directory error")
	}
	if err := os.WriteFile(filepath.Join(targetDir, "child"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := AtomicWriteFile0600(targetDir, []byte("x")); err == nil {
		t.Fatal("expected rename-over-directory error")
	}
	if err := SyncDir(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("expected sync open error")
	}

	path := filepath.Join(dir, "written", "file")
	if err := AtomicWriteFile0600(path, []byte("payload")); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil || string(raw) != "payload" {
		t.Fatalf("written = %q err=%v", raw, err)
	}
	if err := SyncDir(filepath.Dir(path)); err != nil {
		t.Fatalf("SyncDir: %v", err)
	}
}
