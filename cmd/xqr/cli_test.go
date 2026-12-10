package main

import (
	"os"
	"path/filepath"
	"strings"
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
	_ = os.WriteFile(kf, []byte("secret-keyfile-material"), 0600)
	emptyKf := filepath.Join(tmp, "empty.keyfile")
	_ = os.WriteFile(emptyKf, nil, 0600)
	if err := validateKeyfilePath(""); err != nil {
		t.Fatal(err)
	}
	if err := validateKeyfilePath(kf); err != nil {
		t.Fatal(err)
	}
	if err := validateKeyfilePath(emptyKf); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Fatalf("expected empty error, got: %v", err)
	}
	if err := validateKeyfilePath(filepath.Join(tmp, "missing.key")); err == nil {
		t.Fatal("expected missing keyfile error")
	}
	if err := validateKeyfilePath(tmp); err == nil {
		t.Fatal("expected directory keyfile error")
	}
}

func TestCommandFailFastBeforePrompt(t *testing.T) {
	t.Setenv("XQR_PASS", "")
	t.Setenv("XQR_HIDDEN_PASS", "")
	t.Setenv("XQR_SK", "")
	r, w, _ := os.Pipe()
	_ = w.Close()
	orig := os.Stdin
	os.Stdin = r
	defer func() { os.Stdin = orig; _ = r.Close() }()

	tmp := t.TempDir()
	src := filepath.Join(tmp, "plain.txt")
	_ = os.WriteFile(src, []byte("hello xqr 2.0.8"), 0600)
	vault := filepath.Join(tmp, "out.xqr")
	miss := filepath.Join(tmp, "nope.key")
	zero := filepath.Join(tmp, "zero.key")
	_ = os.WriteFile(zero, nil, 0600)

	for _, args := range [][]string{{src, "-k", miss, "-o", vault}, {src, "-k", zero, "-o", vault}} {
		if err := cmdEnc(args); err == nil || strings.Contains(err.Error(), "stdin") {
			t.Fatalf("cmdEnc did not fail fast: %v", err)
		}
	}
	t.Setenv("XQR_PASS", "correct-horse-battery-staple")
	if err := cmdEnc([]string{src, "--no-ecc", "-o", vault}); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XQR_PASS", "")

	for _, args := range [][]string{{vault, "-k", miss, "-o", filepath.Join(tmp, "a.txt")}, {vault, "--max-size", "bad", "-o", filepath.Join(tmp, "b.txt")}} {
		if err := cmdDec(args); err == nil || strings.Contains(err.Error(), "stdin") {
			t.Fatalf("cmdDec did not fail fast: %v", err)
		}
	}
	for _, args := range [][]string{{vault, "-u", "-k", miss}, {filepath.Join(tmp, "missing.xqr"), "-u"}} {
		if err := cmdInfo(args); err == nil || strings.Contains(err.Error(), "stdin") {
			t.Fatalf("cmdInfo did not fail fast: %v", err)
		}
	}
}
