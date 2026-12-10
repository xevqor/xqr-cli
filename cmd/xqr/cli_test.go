package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestKeyFileAndByteSize(t *testing.T) {
	kf := filepath.Join(t.TempDir(), "my.key")
	if err := cmdKey([]string{"-o", kf}); err != nil {
		t.Fatal(err)
	}
	if p, err := resolveKeyValue(kf, "xqrpk1_"); err != nil || len(p) != 50 {
		t.Fatal(err)
	}
	if s, err := resolveKeyValue(kf, "xqrsk1_"); err != nil || len(s) != 50 {
		t.Fatal(err)
	}
	if n, err := parseByteSize("500M"); err != nil || n != 500*1024*1024 {
		t.Fatal(err)
	}
}

func TestValidateKeyfilePath(t *testing.T) {
        tmp := t.TempDir()
        kf := filepath.Join(tmp, "valid.keyfile")
        if err := os.WriteFile(kf, []byte("secret-keyfile-material"), 0600); err != nil {
                t.Fatal(err)
        }
        if err := validateKeyfilePath(""); err != nil {
                t.Fatalf("empty keyfile should pass: %v", err)
        }
        if err := validateKeyfilePath(kf); err != nil {
                t.Fatalf("valid keyfile failed: %v", err)
        }
        if err := validateKeyfilePath(filepath.Join(tmp, "missing.key")); err == nil {
                t.Fatal("expected error for missing keyfile")
        }
        if err := validateKeyfilePath(tmp); err == nil {
                t.Fatal("expected error for directory keyfile")
        }
}
