package main

import (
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
