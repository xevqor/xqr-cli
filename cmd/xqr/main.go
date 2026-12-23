package main

import (
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/xevqor/xqr-cli/internal/xqr2"
)

const cliVersion = "xqr 2.1.31 (XQR2)"

func defaultVaultName() (string, error) {
	for i := 0; i < 32; i++ {
		n, err := rand.Int(rand.Reader, big.NewInt(900000))
		if err != nil {
			return "", err
		}
		name := fmt.Sprintf("xevqorvault%d.xqr", 100000+n.Int64())
		if _, err := os.Stat(name); os.IsNotExist(err) {
			return name, nil
		}
	}
	return "", errors.New("failed to allocate unique random vault filename")
}

func main() {
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigCh
		restoreActiveTerminal()
		xqr2.CleanupTempFiles()
		fmt.Fprintln(os.Stderr, "\nInterrupted; cleaned temporary files.")
		os.Exit(130)
	}()
	args := os.Args[1:]
	exe, _ := os.Executable()
	exeInfo, exeErr := os.Stat(exe)
	for len(args) > 0 {
		t := strings.TrimSpace(args[0])
		if t == "" {
			args = args[1:]
			continue
		}
		if strings.Contains(t, "/") {
			if t == os.Args[0] || (exe != "" && t == exe) {
				args = args[1:]
				continue
			}
			if exeErr == nil {
				if ti, err := os.Stat(t); err == nil && os.SameFile(exeInfo, ti) {
					args = args[1:]
					continue
				}
			}
		}
		break
	}
	if len(args) == 0 {
		printHelp()
		os.Exit(0)
	}
	sub := args[0]
	rest := args[1:]
	var err error
	switch strings.ToLower(sub) {
	case "enc", "e", "encrypt":
		err = cmdEnc(rest)
	case "dec", "d", "decrypt":
		err = cmdDec(rest)
	case "key", "k", "keygen":
		err = cmdKey(rest)
	case "info", "i", "inspect":
		err = cmdInfo(rest)
	case "help", "-h", "--help":
		printHelp()
	case "version", "-v", "--version":
		fmt.Println(cliVersion)
	default:
		if strings.HasPrefix(sub, "-") {
			printHelp()
			os.Exit(2)
		}
		if strings.HasSuffix(strings.ToLower(sub), ".xqr") {
			err = cmdDec(args)
		} else {
			err = cmdEnc(args)
		}
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}

func printHelp() {
	fmt.Print(`xqr - XEVQOR XQR2 Vault CLI

Commands:
  xqr enc <file/folder...>   Lock files into .xqr vault (alias: e)
  xqr dec <vault.xqr>        Unlock .xqr vault (alias: d)
  xqr key [sign]             Generate X25519 or Ed25519 keys (alias: k)
  xqr info <vault.xqr>       Inspect vault header or manifest (alias: i)

Shortcut:
  xqr photo.jpg              Auto-encrypts to xevqorvault<random>.xqr
  xqr photo.jpg.xqr          Auto-decrypts to xevqor.photo.jpg

Common Flags:
  -o <path>          Output file or folder
  -f, --force        Overwrite existing output file or key file
  -r <pub/file>      Recipient X25519 public key (repeatable, max 4)
  -p, --pass         Require passphrase (enables Hybrid mode with -r)
  -i <priv/file>     Your X25519 private key (for decrypt)
  -u                 Unlock and inspect encrypted manifest in xqr info
  -k <file>          Optional keyfile (HMAC-SHA512)
  -s <priv/file>     Sign vault with Ed25519 sender key
  -t <pub/file>      Verify trusted sender Ed25519 public key (fail-closed)
  --hidden <path>    Embed hidden volume (enc) or unlock hidden volume (dec)
  --pad <size>       Pad vault size to bucket (e.g. 100M, 500M, 1G)
  --max              Paranoid KDF (3,000,000 PBKDF2 iterations)
  --max-size <size>  Abort decrypt if uncompressed output exceeds limit
  --no-ecc           Disable Reed-Solomon ECC
  --no-zip           Disable DEFLATE compression

Environment:
  XQR_PASS, XQR_HIDDEN_PASS, XQR_SK (prefer -i my.key over CLI args)
`)
}

func modeLabel(m byte) string {
	switch m {
	case 1:
		return "Passphrase"
	case 2:
		return "X25519"
	case 3:
		return "Hybrid (Passphrase + X25519)"
	default:
		return fmt.Sprintf("Unknown (%d)", m)
	}
}

func cmdEnc(rawArgs []string) error {
	fs := flag.NewFlagSet("enc", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var outPath, keyfile, signArg, padStr string
	var recips pathList
	var hiddenPaths pathList
	var maxKdf, noEcc, noZip, force, usePass bool
	fs.StringVar(&outPath, "o", "", "")
	fs.Var(&recips, "r", "")
	fs.StringVar(&keyfile, "k", "", "")
	fs.StringVar(&signArg, "s", "", "")
	fs.Var(&hiddenPaths, "hidden", "")
	fs.StringVar(&padStr, "pad", "", "")
	fs.BoolVar(&maxKdf, "max", false, "")
	fs.BoolVar(&noEcc, "no-ecc", false, "")
	fs.BoolVar(&noZip, "no-zip", false, "")
	fs.BoolVar(&force, "f", false, "")
	fs.BoolVar(&force, "force", false, "")
	fs.BoolVar(&usePass, "p", false, "")
	fs.BoolVar(&usePass, "pass", false, "")

	if err := fs.Parse(reorderFlags(rawArgs, buildValueFlags(fs))); err != nil {
		return err
	}
	targets := fs.Args()
	if len(targets) == 0 {
		return errors.New("specify at least one file or folder to encrypt")
	}
	if len(hiddenPaths) > 0 && !noEcc {
		return errors.New("hidden decoy volume cannot use RS-ECC (syndromes at 1 MB alignment leak decoy); pass --no-ecc")
	}
	if outPath != "" {
		outClean := filepath.Clean(outPath)
		outInfo, outErr := os.Stat(outClean)
		for _, t := range append(append([]string{}, targets...), hiddenPaths...) {
			tClean := filepath.Clean(t)
			if outClean == tClean {
				return fmt.Errorf("output path %q cannot be the same as input %q", outPath, t)
			}
			if outErr == nil {
				if tInfo, tErr := os.Stat(tClean); tErr == nil && os.SameFile(outInfo, tInfo) {
					return fmt.Errorf("output path %q points to the same file as input %q", outPath, t)
				}
			}
		}
		if !force {
			if _, err := os.Lstat(outPath); err == nil {
				return fmt.Errorf("output file %q already exists (use -f to overwrite)", outPath)
			}
		}
	}
	outerFiles, err := collectInputFiles(targets)
	if err != nil {
		return err
	}
	var hiddenFiles []xqr2.InputFile
	if len(hiddenPaths) > 0 {
		hiddenFiles, err = collectInputFiles(hiddenPaths)
		if err != nil {
			return err
		}
	}
	bucketBytes, err := parseByteSize(padStr)
	if err != nil {
		return err
	}
	if err := validateKeyfilePath(keyfile); err != nil {
		return err
	}
	if len(recips) > 4 {
		return errors.New("maximum 4 X25519 recipients (-r) supported")
	}
	var resolvedRecips []string
	for _, r := range recips {
		pk, rErr := resolveKeyValue(r, "xqrpk1_")
		if rErr != nil {
			return rErr
		}
		resolvedRecips = append(resolvedRecips, pk)
	}
	var signerPriv string
	if signArg != "" {
		signerPriv, err = resolveKeyValue(signArg, "xqrsigsk1_")
		if err != nil {
			return err
		}
	}
	if outPath == "" {
		outPath, err = defaultVaultName()
		if err != nil {
			return err
		}
	}
	var outerPass string
	if len(resolvedRecips) == 0 || usePass {
		outerPass = os.Getenv("XQR_PASS")
		if outerPass == "" {
			outerPass, err = readSecretPrompt("Password", true)
			if err != nil {
				return err
			}
			if outerPass == "" {
				return errors.New("password cannot be empty")
			}
		}
	} else if os.Getenv("XQR_PASS") != "" {
		fmt.Fprintln(os.Stderr, "Note: ignoring XQR_PASS in X25519 mode (pass -p for Hybrid mode)")
	}
	hiddenPass := os.Getenv("XQR_HIDDEN_PASS")
	if len(hiddenFiles) > 0 {
		if hiddenPass == "" {
			hiddenPass, err = readSecretPrompt("Hidden password", true)
			if err != nil {
				return err
			}
		}
		if hiddenPass == "" {
			return errors.New("hidden volume password cannot be empty")
		}
		if outerPass != "" && hiddenPass == outerPass {
			return errors.New("hidden password must differ from outer password")
		}
	}
	var hiddenModeCode byte
	if len(hiddenFiles) > 0 && len(resolvedRecips) > 0 && !usePass {
		hiddenModeCode = 3
		fmt.Fprintln(os.Stderr, "Note: hidden volume uses Hybrid mode (X25519 + Hidden Password)")
	}
	var kdfCode byte = 1
	if maxKdf {
		kdfCode = 2
	}
	res, err := xqr2.EncryptArchive(xqr2.EncryptOptions{
		OuterFiles:     outerFiles,
		HiddenFiles:    hiddenFiles,
		OutputPath:     outPath,
		Overwrite:      force,
		ModeCode:       0,
		HiddenModeCode: hiddenModeCode,
		KdfCode:        kdfCode,
		Compress:       !noZip,
		EccEnabled:     !noEcc,
		BucketSize:     bucketBytes,
		OuterPassword:  outerPass,
		HiddenPassword: hiddenPass,
		KeyfilePath:    keyfile,
		RecipientPubs:  resolvedRecips,
		SignerPrivKey:  signerPriv,
		ProgressCb: func(stage string, done, total int64) {
			if total > 0 {
				fmt.Fprintf(os.Stderr, "\r[%s] %d%% (%s / %s)   ", stage, (done*100)/total, formatBytes(done), formatBytes(total))
			}
		},
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "\r%60s\r", "")
	fmt.Printf("Locked -> %s (%s)\n", safeTerm(res.OutputPath), formatBytes(res.VaultSize))
	if res.AutoPadReason != "" {
		fmt.Printf("Padding: %s\n", res.AutoPadReason)
	}
	if res.IndexNotice != "" {
		fmt.Fprintf(os.Stderr, "Note: %s\n", res.IndexNotice)
	}
	fmt.Printf("SHA-256: %s\n", res.PostSha256)
	if res.HiddenMeta != nil {
		fmt.Println("Dual-Volume: Outer + Hidden embedded")
	}
	return nil
}

func cmdDec(rawArgs []string) error {
	fs := flag.NewFlagSet("dec", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var outPath, idArg, keyfile, trustArg, maxSizeStr string
	var probeHidden, force bool
	fs.StringVar(&outPath, "o", "", "")
	fs.StringVar(&idArg, "i", "", "")
	fs.StringVar(&keyfile, "k", "", "")
	fs.StringVar(&trustArg, "t", "", "")
	fs.StringVar(&maxSizeStr, "max-size", "", "")
	fs.BoolVar(&probeHidden, "hidden", false, "")
	fs.BoolVar(&force, "f", false, "")
	fs.BoolVar(&force, "force", false, "")

	if err := fs.Parse(reorderFlags(rawArgs, buildValueFlags(fs))); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return errors.New("specify a .xqr archive to decrypt")
	}
	archivePath := fs.Arg(0)

	if idArg == "" {
		idArg = os.Getenv("XQR_SK")
	}
	var privKey string
	var err error
	if idArg != "" {
		privKey, err = resolveKeyValue(idArg, "xqrsk1_")
		if err != nil {
			return err
		}
	}
	var trustedPub string
	if trustArg != "" {
		trustedPub, err = resolveKeyValue(trustArg, "xqrsigpk1_")
		if err != nil {
			return err
		}
	}
	if err := validateKeyfilePath(keyfile); err != nil {
		return err
	}
	maxSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "max-size" {
			maxSet = true
		}
	})
	var maxBytes, maxCompBytes int64
	if maxSet && strings.TrimSpace(maxSizeStr) != "" {
		maxBytes, err = parseByteSize(maxSizeStr)
		if err != nil {
			return err
		}
	} else {
		maxCompBytes = 4 << 30
	}

	f, err := os.Open(archivePath)
	if err != nil {
		return err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	hdr, _, err := xqr2.ReadArchiveHeader(f, st.Size())
	f.Close()
	if err != nil {
		return err
	}

	pass := os.Getenv("XQR_PASS")
	if probeHidden {
		pass = os.Getenv("XQR_HIDDEN_PASS")
	}
	if !probeHidden && hdr.ModeCode == 2 && privKey == "" {
		return errors.New("this vault requires an X25519 private key (-i <key>)")
	}
	if !probeHidden && hdr.ModeCode == 3 && privKey == "" {
		return errors.New("hybrid vault requires both -i <key> and passphrase")
	}
	if pass == "" && (probeHidden || hdr.ModeCode != 2) {
		label := "Password"
		if probeHidden {
			label = "Hidden password"
		}
		pass, err = readSecretPrompt(label, false)
		if err != nil {
			return err
		}
	}

	res, err := xqr2.DecryptArchive(xqr2.DecryptOptions{
		ArchivePath:         archivePath,
		OutputPath:          outPath,
		Overwrite:           force,
		MaxUncompressedSize: maxBytes,
		MaxCompressedSize:   maxCompBytes,
		Password:            pass,
		KeyfilePath:         keyfile,
		PrivKeyStr:          privKey,
		TrustedSigner:       trustedPub,
		ProbeHidden:         probeHidden,
		ProgressCb: func(stage string, done, total int64) {
			if total > 0 {
				fmt.Fprintf(os.Stderr, "\r[%s] %d%% (%s / %s)   ", stage, (done*100)/total, formatBytes(done), formatBytes(total))
			}
		},
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "\r%60s\r", "")
	fmt.Printf("Unlocked [%s] -> %d file(s), SHA-256 OK\n", res.VolumeKind, len(res.OutputFiles))
	for _, wf := range res.OutputFiles {
		fmt.Printf("  -> %s\n", safeTerm(wf))
	}
	if res.Signed {
		status := "Signed by " + safeTerm(res.SignerPub)
		if res.TrustedMatch != nil && *res.TrustedMatch {
			status += " [TRUSTED MATCH]"
		} else if trustedPub == "" {
			status += " (unpinned; pass -t to verify trusted key)"
		}
		fmt.Println(status)
	}
	if res.RepairedBytes > 0 {
		fmt.Printf("RS-ECC Healed: %d corrupted byte(s) repaired\n", res.RepairedBytes)
	}
	return nil
}

func cmdInfo(rawArgs []string) error {
	fs := flag.NewFlagSet("info", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var idArg, keyfile, trustArg string
	var probeHidden, unlock bool
	fs.StringVar(&idArg, "i", "", "")
	fs.StringVar(&keyfile, "k", "", "")
	fs.StringVar(&trustArg, "t", "", "")
	fs.BoolVar(&probeHidden, "hidden", false, "")
	fs.BoolVar(&unlock, "u", false, "")

	if err := fs.Parse(reorderFlags(rawArgs, buildValueFlags(fs))); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return errors.New("specify a .xqr file to inspect")
	}
	archivePath := fs.Arg(0)

	if idArg == "" {
		idArg = os.Getenv("XQR_SK")
	}
	var privKey, trustedPub string
	var err error
	if idArg != "" {
		privKey, err = resolveKeyValue(idArg, "xqrsk1_")
		if err != nil {
			return err
		}
	}
	if trustArg != "" {
		trustedPub, err = resolveKeyValue(trustArg, "xqrsigpk1_")
		if err != nil {
			return err
		}
	}
	if err := validateKeyfilePath(keyfile); err != nil {
		return err
	}
	f, err := os.Open(archivePath)
	if err != nil {
		return err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	hdr, _, err := xqr2.ReadArchiveHeader(f, st.Size())
	f.Close()
	if err != nil {
		return err
	}
	pass, usePriv := "", ""
	if unlock || probeHidden {
		usePriv = privKey
		pass = os.Getenv("XQR_PASS")
		if probeHidden {
			pass = os.Getenv("XQR_HIDDEN_PASS")
		}
		if !probeHidden && hdr.ModeCode == 2 && usePriv == "" {
			return errors.New("this vault requires an X25519 private key (-i <key>)")
		}
		if !probeHidden && hdr.ModeCode == 3 && usePriv == "" {
			return errors.New("hybrid vault requires both -i <key> and passphrase")
		}
		if pass == "" && (probeHidden || hdr.ModeCode != 2) {
			lbl := "Password"
			if probeHidden {
				lbl = "Hidden password"
			}
			pass, err = readSecretPrompt(lbl, false)
			if err != nil {
				return err
			}
		}
		if pass == "" && usePriv == "" {
			return errors.New("unlock requires a passphrase or -i <key>")
		}
	} else if privKey != "" && hdr.ModeCode == 2 {
		usePriv = privKey
	}
	res, err := xqr2.InspectArchive(archivePath, pass, keyfile, usePriv, trustedPub, probeHidden)
	if err != nil {
		return err
	}
	fmt.Printf("Archive : %s (%s)\n", safeTerm(archivePath), formatBytes(res.FileSize))
	fmt.Printf("Format  : XQR2 (v%d) | Mode: %s\n", res.Header.Ver, modeLabel(res.Header.ModeCode))
	fmt.Printf("Security: PBKDF2-SHA512 (%d iter) | RS-ECC: %v | Zip: %v\n", res.Header.Iterations, res.Header.EccEnabled, res.Header.Compressed)
	if res.RepairedBytes > 0 {
		fmt.Printf("RS-ECC  : Healed %d corrupted byte(s)\n", res.RepairedBytes)
	}
	if !res.Unlocked {
		if !unlock && !probeHidden && privKey != "" && res.Header.ModeCode == 3 {
			fmt.Println("Manifest: Locked (hybrid vault requires -u with -i to unlock)")
		} else {
			fmt.Println("Manifest: Locked (pass -u or -i to inspect contents)")
		}
		if trustedPub != "" {
			return errors.New("trusted signer (-t) cannot be verified while manifest is locked (pass -u or -i)")
		}
		return nil
	}
	fmt.Printf("Volume  : %s (%s)\n", res.VolumeKind, res.Meta.Mode)
	if res.Meta.Mode == "single" && res.Meta.OrigSize != nil {
		fmt.Printf("Content : %s (%s)\n", safeTerm(res.Meta.Name), formatBytes(*res.Meta.OrigSize))
	} else if res.Meta.Count != nil && res.Meta.OrigTotalSize != nil {
		fmt.Printf("Content : %d files (%s)\n", *res.Meta.Count, formatBytes(*res.Meta.OrigTotalSize))
	}
	if res.Signed {
		if trustedPub == "" {
			fmt.Printf("Signer  : %s (unpinned; pass -t to verify trusted key)\n", safeTerm(res.SignerPub))
		} else {
			fmt.Printf("Signer  : %s\n", safeTerm(res.SignerPub))
		}
	}
	if trustedPub != "" {
		if !res.Signed {
			return errors.New("trusted signer (-t) required, but archive is unsigned")
		}
		if res.TrustedMatch == nil || !*res.TrustedMatch {
			return fmt.Errorf("trusted signer mismatch: signed by %s, expected %s", res.SignerPub, trustedPub)
		}
		fmt.Println("Trusted : VERIFIED MATCH (-t)")
	}
	return nil
}

func cmdKey(rawArgs []string) error {
	fs := flag.NewFlagSet("key", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var outPath string
	var force bool
	fs.StringVar(&outPath, "o", "", "")
	fs.BoolVar(&force, "f", false, "")
	fs.BoolVar(&force, "force", false, "")
	if err := fs.Parse(reorderFlags(rawArgs, buildValueFlags(fs))); err != nil {
		return err
	}
	kind := "enc"
	if fs.NArg() > 0 {
		kind = strings.ToLower(fs.Arg(0))
	}
	var pub, priv, label string
	var err error
	switch kind {
	case "enc", "x25519":
		label = "X25519 Encryption"
		pub, priv, err = xqr2.GenerateX25519Pair()
	case "sign", "sig", "ed25519":
		label = "Ed25519 Sender Signing"
		pub, priv, err = xqr2.GenerateEd25519Pair()
	default:
		return errors.New("usage: xqr key [sign] [-o keyfile] [-f]")
	}
	if err != nil {
		return err
	}
	if outPath != "" {
		if force {
			if err := os.Remove(outPath); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
		kf, err := os.OpenFile(outPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			if errors.Is(err, os.ErrExist) {
				return fmt.Errorf("key file %q already exists (refusing to overwrite; pass -f to force)", outPath)
			}
			return err
		}
		body := []byte(fmt.Sprintf("# %s key (XQR2)\n# public key: %s\n%s\n", label, pub, priv))
		defer xqr2.Zeroize(body)
		if _, err := kf.Write(body); err != nil {
			_ = kf.Close()
			_ = os.Remove(outPath)
			return err
		}
		if err := kf.Sync(); err != nil {
			_ = kf.Close()
			_ = os.Remove(outPath)
			return err
		}
		if err := kf.Close(); err != nil {
			return err
		}
		xqr2.SyncParentDir(filepath.Dir(outPath))
		fmt.Printf("Saved %s key -> %s\nPublic key: %s\n", label, safeTerm(outPath), safeTerm(pub))
		return nil
	}
	fmt.Printf("# %s key (XQR2)\nPublic: %s\nSecret: %s\n", label, pub, priv)
	return nil
}
