package main

import (
	"flag"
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
	_ = os.WriteFile(src, []byte("hello xqr 2.0.9"), 0600)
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

func TestV212CliGuards(t *testing.T) {
	for _, bad := range []string{"-1M", "+1M", "0M", "99999999999G"} {
		if _, err := parseByteSize(bad); err == nil {
			t.Fatalf("V-06: expected reject for %s", bad)
		}
	}
	if got := safeTerm("a\nb\x1b[31m\u202ec"); strings.ContainsAny(got, "\n\x1b\u202e") {
		t.Fatalf("V-05: control/bidi leaked: %q", got)
	}
	if isValidKeyToken("xqrsigpk1_"+strings.Repeat("!", 43), "xqrsigpk1_") {
		t.Fatal("V-08: invalid base64 accepted")
	}
	tmp := t.TempDir()
	big := filepath.Join(tmp, "big.key")
	_ = os.WriteFile(big, make([]byte, (1<<20)+10), 0600)
	if _, err := resolveKeyValue(big, "xqrpk1_"); err == nil {
		t.Fatal("V-08: oversized keyfile accepted")
	}
	target := filepath.Join(tmp, "victim.txt")
	_ = os.WriteFile(target, []byte("keep"), 0600)
	link := filepath.Join(tmp, "link.key")
	if err := os.Symlink(target, link); err == nil {
		if err := cmdKey([]string{"-o", link, "-f"}); err != nil {
			t.Fatal(err)
		}
		got, _ := os.ReadFile(target)
		if string(got) != "keep" {
			t.Fatal("V-14: cmdKey -f overwrote symlink target")
		}
	}
}

func TestV213CliHardening(t *testing.T) {
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	var out, hid string
	fs.StringVar(&out, "o", "", "")
	fs.StringVar(&hid, "hidden", "", "")
	vf := buildValueFlags(fs)
	got := reorderFlags([]string{"a.txt", "--o", "out.xqr", "-hidden", "sec"}, vf)
	if want := "--o out.xqr -hidden sec -- a.txt"; strings.Join(got, " ") != want {
		t.Fatalf("reorderFlags = %q, want %q", strings.Join(got, " "), want)
	}
	got2 := reorderFlags([]string{"--o", "out.xqr", "--", "-weird.txt"}, vf)
	if want := "--o out.xqr -- -weird.txt"; strings.Join(got2, " ") != want {
		t.Fatalf("reorderFlags -- = %q, want %q", strings.Join(got2, " "), want)
	}
	var pl pathList
	if err := pl.Set("a,b.txt"); err != nil || len(pl) != 1 || pl[0] != "a,b.txt" {
		t.Fatalf("pathList split comma: %v", pl)
	}
	tmp := t.TempDir()
	d := filepath.Join(tmp, "dir")
	_ = os.MkdirAll(d, 0700)
	real := filepath.Join(d, "ok.txt")
	_ = os.WriteFile(real, []byte("ok"), 0600)
	sym := filepath.Join(d, "sym.txt")
	if os.Symlink(real, sym) == nil {
		if _, err := collectInputFiles([]string{sym}); err == nil {
			t.Fatal("expected explicit symlink reject")
		}
		fs2, err := collectInputFiles([]string{d})
		if err != nil || len(fs2) != 1 {
			t.Fatalf("expected symlink skipped, got %v %d", err, len(fs2))
		}
	}
	kf := filepath.Join(tmp, "id.key")
	if err := cmdKey([]string{"-o", kf}); err != nil {
		t.Fatal(err)
	}
	hv := filepath.Join(tmp, "h.xqr")
	t.Setenv("XQR_PASS", "hybrid-pw")
	if err := cmdEnc([]string{real, "-r", kf, "-p", "--no-ecc", "-o", hv}); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XQR_PASS", "")
	if err := cmdInfo([]string{hv, "-i", kf}); err != nil {
		t.Fatalf("hybrid cmdInfo -i without -u should print locked header: %v", err)
	}
}

func TestV2131CliHardening(t *testing.T) {
	tmp := t.TempDir()
	orig, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(orig) }()
	if err := os.Chdir(tmp); err != nil {
		t.Fatal(err)
	}
	if err := cmdKey([]string{"sign", "--o", "out.key"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat("out.key"); err != nil {
		t.Fatalf("out.key: %v", err)
	}
	if _, err := os.Lstat("--"); !os.IsNotExist(err) {
		t.Fatalf("-- created: %v", err)
	}
	if err := cmdKey([]string{"--o", "enc.key"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat("enc.key"); err != nil {
		t.Fatalf("enc.key: %v", err)
	}
	ck := filepath.Join(tmp, "k,1.key")
	if err := cmdKey([]string{"-o", ck}); err != nil {
		t.Fatal(err)
	}
	src, vlt, out := filepath.Join(tmp, "s.txt"), filepath.Join(tmp, "c.xqr"), filepath.Join(tmp, "o.txt")
	if err := os.WriteFile(src, []byte("comma-ok"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := cmdEnc([]string{src, "-r", ck, "-o", vlt}); err != nil {
		t.Fatal(err)
	}
	if err := cmdDec([]string{vlt, "-i", ck, "-o", out}); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(out); err != nil || string(got) != "comma-ok" {
		t.Fatalf("comma -r: %v %q", err, got)
	}
}

func TestV2132CliKeyAtomicGuards(t *testing.T) {
	tmp := t.TempDir()
	kf := filepath.Join(tmp, "k.key")
	_ = os.WriteFile(kf, []byte("orig"), 0600)
	if err := cmdKey([]string{"-o", kf}); err == nil {
		t.Fatal("cmdKey overwrote existing key without -f")
	}
	if b, _ := os.ReadFile(kf); string(b) != "orig" {
		t.Fatalf("orig key modified: %q", b)
	}
	if err := cmdKey([]string{"-o", kf, "-f"}); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(kf); string(b) == "orig" || !strings.Contains(string(b), "XQR2") {
		t.Fatalf("unexpected replaced key: %q", b)
	}
	if err := cmdKey([]string{"-o", tmp, "-f"}); err == nil {
		t.Fatal("cmdKey accepted directory")
	}
	if err := cmdKey([]string{"-o", filepath.Join(tmp, "bad") + string(os.PathSeparator)}); err == nil {
		t.Fatal("cmdKey accepted trailing separator")
	}
	ents, _ := os.ReadDir(tmp)
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".xqr-key-") {
			t.Fatalf("temp key leaked: %s", e.Name())
		}
	}
}
