package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"unicode"

	"encoding/base64"
	"github.com/xevqor/xqr-cli/internal/xqr2"
	"io"
	"math"
)

type stringList []string

type pathList []string

func (p *pathList) String() string { return strings.Join(*p, ",") }
func (p *pathList) Set(v string) error {
	if v != "" {
		*p = append(*p, v)
	}
	return nil
}

func (s *stringList) String() string { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error {
	for _, part := range strings.Split(v, ",") {
		if t := strings.TrimSpace(part); t != "" {
			*s = append(*s, t)
		}
	}
	return nil
}

func isValidKeyToken(tok, expectedPrefix string) bool {
	if !strings.HasPrefix(tok, expectedPrefix) {
		return false
	}
	switch expectedPrefix {
	case "xqrpk1_":
		_, _, err := xqr2.ParseX25519Pub(tok)
		return err == nil
	case "xqrsk1_":
		_, _, err := xqr2.ParseX25519Priv(tok)
		return err == nil
	case "xqrsigpk1_", "xqrsigsk1_":
		if len(tok) != len(expectedPrefix)+43 {
			return false
		}
		raw, err := base64.RawURLEncoding.Strict().DecodeString(tok[len(expectedPrefix):])
		return err == nil && len(raw) == 32
	default:
		return len(tok) > len(expectedPrefix)
	}
}

func resolveKeyValue(val, expectedPrefix string) (string, error) {
	clean := strings.TrimSpace(val)
	if clean == "" {
		return "", nil
	}
	if isValidKeyToken(clean, expectedPrefix) {
		return clean, nil
	}
	if strings.HasPrefix(clean, expectedPrefix) {
		return "", fmt.Errorf("malformed %s* key value", expectedPrefix)
	}
	const maxKeyBytes = 1 << 20
	kf, err := os.Open(clean)
	if err != nil {
		return "", fmt.Errorf("cannot read key %q: %w", clean, err)
	}
	raw, err := io.ReadAll(io.LimitReader(kf, maxKeyBytes+1))
	_ = kf.Close()
	if err != nil {
		xqr2.Zeroize(raw)
		return "", fmt.Errorf("cannot read key %q: %w", clean, err)
	}
	if len(raw) > maxKeyBytes {
		xqr2.Zeroize(raw)
		return "", fmt.Errorf("key file %q exceeds %d bytes limit", clean, maxKeyBytes)
	}
	defer xqr2.Zeroize(raw)
	allowComments := expectedPrefix == "xqrpk1_" || expectedPrefix == "xqrsigpk1_"
	for _, line := range strings.Split(string(raw), "\n") {
		t := strings.TrimSpace(line)
		if t == "" {
			continue
		}
		if strings.HasPrefix(t, "#") && !allowComments {
			continue
		}
		if !allowComments {
			if idx := strings.IndexByte(t, '#'); idx >= 0 {
				t = strings.TrimSpace(t[:idx])
			}
		}
		tokens := strings.FieldsFunc(t, func(r rune) bool {
			return unicode.IsSpace(r) || strings.ContainsRune(`"'=:,;()[]{}<>`, r)
		})
		for _, tok := range tokens {
			if isValidKeyToken(tok, expectedPrefix) {
				return tok, nil
			}
		}
	}
	return "", fmt.Errorf("no valid %s* key found in %s", expectedPrefix, clean)
}

var (
	termMu            sync.Mutex
	activeTermRestore func()
)

func setActiveTermRestore(fn func()) {
	termMu.Lock()
	activeTermRestore = fn
	termMu.Unlock()
}

func restoreActiveTerminal() {
	termMu.Lock()
	fn := activeTermRestore
	activeTermRestore = nil
	termMu.Unlock()
	if fn != nil {
		fn()
	}
}

func readSecretPrompt(label string, confirm bool) (string, error) {
	fi, err := os.Stdin.Stat()
	if err != nil || (fi.Mode()&os.ModeCharDevice) == 0 {
		reader := bufio.NewReader(os.Stdin)
		line, rErr := reader.ReadString('\n')
		if rErr != nil && len(line) == 0 {
			return "", errors.New("empty credential from stdin")
		}
		return strings.TrimRight(line, "\r\n"), nil
	}
	readHidden := func(prompt string) (string, error) {
		restoreTerm, ok := setTerminalEcho(os.Stdin, false)
		if !ok {
			return "", errors.New("terminal echo could not be disabled; aborting prompt")
		}
		fmt.Fprint(os.Stderr, prompt)
		var once sync.Once
		restore := func() {
			once.Do(func() {
				if ok {
					restoreTerm()
				}
				fmt.Fprintln(os.Stderr)
			})
		}
		setActiveTermRestore(restore)
		defer func() {
			setActiveTermRestore(nil)
			restore()
		}()
		reader := bufio.NewReader(os.Stdin)
		line, rErr := reader.ReadString('\n')
		if rErr != nil && len(line) == 0 {
			return "", rErr
		}
		return strings.TrimRight(line, "\r\n"), nil
	}
	p1, err := readHidden(label + ": ")
	if err != nil {
		return "", err
	}
	if !confirm {
		return p1, nil
	}
	p2, err := readHidden("Confirm " + label + ": ")
	if err != nil {
		return "", err
	}
	if p1 != p2 {
		return "", errors.New("passphrases do not match")
	}
	return p1, nil
}

func parseByteSize(s string) (int64, error) {
	t := strings.ToUpper(strings.TrimSpace(s))
	if t == "" || t == "0" {
		return 0, nil
	}
	var mult int64 = 1
	hasSuf := false
	for _, suf := range []struct {
		k string
		m int64
	}{
		{"GB", 1024 * 1024 * 1024}, {"G", 1024 * 1024 * 1024},
		{"MB", 1024 * 1024}, {"M", 1024 * 1024},
		{"KB", 1024}, {"K", 1024}, {"B", 1},
	} {
		if strings.HasSuffix(t, suf.k) {
			mult, hasSuf = suf.m, true
			t = strings.TrimSuffix(t, suf.k)
			break
		}
	}
	if strings.HasPrefix(t, "+") || strings.HasPrefix(t, "-") {
		return 0, fmt.Errorf("invalid byte size %q (use e.g. 100M, 500M, 1G)", s)
	}
	n, err := strconv.ParseInt(t, 10, 64)
	if err != nil || n < 0 || (hasSuf && n == 0) || n > math.MaxInt64/mult {
		return 0, fmt.Errorf("invalid byte size %q (use e.g. 100M, 500M, 1G)", s)
	}
	return n * mult, nil
}

func formatBytes(b int64) string {
	switch {
	case b >= 1024*1024*1024:
		return fmt.Sprintf("%.2f GB", float64(b)/(1024*1024*1024))
	case b >= 1024*1024:
		return fmt.Sprintf("%.2f MB", float64(b)/(1024*1024))
	case b >= 1024:
		return fmt.Sprintf("%.2f KB", float64(b)/1024)
	default:
		return fmt.Sprintf("%d B", b)
	}
}

func collectInputFiles(paths []string) ([]xqr2.InputFile, error) {
	var out []xqr2.InputFile
	for _, p := range paths {
		clean := filepath.Clean(p)
		st, err := os.Lstat(clean)
		if err != nil {
			return nil, err
		}
		if !st.IsDir() {
			if !st.Mode().IsRegular() {
				return nil, fmt.Errorf("non-regular input rejected: %s", clean)
			}
			out = append(out, xqr2.InputFile{DiskPath: clean, RelPath: filepath.Base(clean), Size: st.Size()})
			continue
		}
		baseName := filepath.Base(clean)
		err = filepath.WalkDir(clean, func(wp string, d fs.DirEntry, wErr error) error {
			if wErr != nil || d.IsDir() {
				return wErr
			}
			info, iErr := d.Info()
			if iErr != nil {
				return iErr
			}
			if !info.Mode().IsRegular() {
				fmt.Fprintf(os.Stderr, "Warning: skipping non-regular entry %s\n", wp)
				return nil
			}
			rel, rErr := filepath.Rel(clean, wp)
			if rErr != nil {
				return rErr
			}
			out = append(out, xqr2.InputFile{DiskPath: wp, RelPath: filepath.ToSlash(filepath.Join(baseName, rel)), Size: info.Size()})
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no files found in target path")
	}
	return out, nil
}

func reorderFlags(args []string, valueFlags map[string]bool) []string {
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			flags = append(flags, a)
			if !strings.Contains(a, "=") && valueFlags[a] && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
		} else {
			pos = append(pos, a)
		}
	}
	if len(pos) > 0 {
		return append(append(flags, "--"), pos...)
	}
	return flags
}

func validateKeyfilePath(path string) error {
	if path == "" {
		return nil
	}
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("cannot access keyfile %q: %w", path, err)
	}
	if info.IsDir() {
		return fmt.Errorf("keyfile path %q is a directory, not a file", path)
	}
	if info.Size() == 0 {
		return fmt.Errorf("keyfile %q is empty (0 bytes)", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("cannot read keyfile %q: %w", path, err)
	}
	return f.Close()
}

func safeTerm(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f):
			fmt.Fprintf(&b, `\x%02x`, r)
		case (r >= 0x2028 && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) || r == 0x200e || r == 0x200f || r == 0x061c:
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

type boolFlagger interface{ IsBoolFlag() bool }

func buildValueFlags(fs *flag.FlagSet) map[string]bool {
	m := make(map[string]bool)
	fs.VisitAll(func(f *flag.Flag) {
		if bf, ok := f.Value.(boolFlagger); ok && bf.IsBoolFlag() {
			return
		}
		m["-"+f.Name] = true
		m["--"+f.Name] = true
	})
	return m
}
