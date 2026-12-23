package xqr2

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRoundTripAllModesAndSecurityGuards(t *testing.T) {
	tmp := t.TempDir()
	src1 := filepath.Join(tmp, "alpha.txt")
	src2 := filepath.Join(tmp, "sub", "beta.bin")
	hid1 := filepath.Join(tmp, "hidden_secret.txt")
	kf := filepath.Join(tmp, "user.keyfile")
	_ = os.MkdirAll(filepath.Dir(src2), 0700)

	plain1 := bytes.Repeat([]byte("XEVQOR-XQR2-PARITY-TEST-"), 2048)
	plain2 := make([]byte, 32768)
	_, _ = rand.Read(plain2)
	hidPlain := []byte("TOP-SECRET-HIDDEN-VOLUME-PAYLOAD")
	kfBytes := make([]byte, 128)
	_, _ = rand.Read(kfBytes)

	_ = os.WriteFile(src1, plain1, 0600)
	_ = os.WriteFile(src2, plain2, 0600)
	_ = os.WriteFile(hid1, hidPlain, 0600)
	_ = os.WriteFile(kf, kfBytes, 0600)

	pubX, privX, err := GenerateX25519Pair()
	if err != nil {
		t.Fatal(err)
	}
	pubSig, privSig, err := GenerateEd25519Pair()
	if err != nil {
		t.Fatal(err)
	}
	otherPubSig, _, _ := GenerateEd25519Pair()

	vault := filepath.Join(tmp, "dual.xqr")
	encRes, err := EncryptArchive(EncryptOptions{
		OuterFiles:     []InputFile{{DiskPath: src1, RelPath: "alpha.txt"}, {DiskPath: src2, RelPath: "sub/beta.bin"}},
		HiddenFiles:    []InputFile{{DiskPath: hid1, RelPath: "hidden_secret.txt"}},
		OutputPath:     vault,
		KdfCode:        1,
		Compress:       true,
		EccEnabled:     false,
		BucketSize:     2 * 1024 * 1024,
		OuterPassword:  "outer-pass-2026",
		HiddenPassword: "hidden-pass-2026",
		KeyfilePath:    kf,
		RecipientPubs:  []string{pubX},
		SignerPrivKey:  privSig,
	})
	if err != nil {
		t.Fatalf("encrypt failed: %v", err)
	}
	if encRes.VaultSize != 2*1024*1024 {
		t.Fatalf("expected padded size 2MB, got %d", encRes.VaultSize)
	}

	if _, err := EncryptArchive(EncryptOptions{
		OuterFiles:    []InputFile{{DiskPath: src1, RelPath: "alpha.txt"}},
		OutputPath:    vault,
		OuterPassword: "x",
	}); err == nil {
		t.Fatal("expected clobber error when Overwrite=false")
	}

	badOut := filepath.Join(tmp, "bad_out")
	if _, err := DecryptArchive(DecryptOptions{
		ArchivePath:   vault,
		OutputPath:    badOut,
		Password:      "outer-pass-2026",
		KeyfilePath:   kf,
		PrivKeyStr:    privX,
		TrustedSigner: otherPubSig,
	}); err == nil {
		t.Fatal("expected fail-closed error on wrong TrustedSigner")
	}
	if _, err := os.Stat(badOut); !os.IsNotExist(err) {
		t.Fatal("untrusted payload must not be written to disk")
	}

	rawVault, _ := os.ReadFile(vault)

	outerOut := filepath.Join(tmp, "outer_extracted")
	decOuter, err := DecryptArchive(DecryptOptions{
		ArchivePath:   vault,
		OutputPath:    outerOut,
		Password:      "outer-pass-2026",
		KeyfilePath:   kf,
		PrivKeyStr:    privX,
		TrustedSigner: pubSig,
	})
	if err != nil {
		t.Fatalf("outer decrypt with ECC heal failed: %v", err)
	}
	if decOuter.VolumeKind != "OUTER" {
		t.Fatalf("expected OUTER volume, got %+v", decOuter)
	}
	got1, _ := os.ReadFile(filepath.Join(outerOut, "alpha.txt"))
	if !bytes.Equal(got1, plain1) {
		t.Fatal("outer file parity mismatch")
	}

	hidOut := filepath.Join(tmp, "hid_extracted")
	_ = os.MkdirAll(hidOut, 0700)
	decHid, err := DecryptArchive(DecryptOptions{
		ArchivePath:   vault,
		OutputPath:    hidOut,
		Password:      "hidden-pass-2026",
		KeyfilePath:   kf,
		PrivKeyStr:    privX,
		TrustedSigner: pubSig,
		ProbeHidden:   true,
	})
	if err != nil {
		t.Fatalf("hidden decrypt failed: %v", err)
	}
	if decHid.VolumeKind != "HIDDEN" {
		t.Fatalf("expected HIDDEN volume, got %s", decHid.VolumeKind)
	}
	gotHid, _ := os.ReadFile(filepath.Join(hidOut, "xevqor.hidden_secret.txt"))
	if !bytes.Equal(gotHid, hidPlain) {
		t.Fatal("hidden file parity mismatch")
	}

	trunc := filepath.Join(tmp, "trunc.xqr")
	_ = os.WriteFile(trunc, rawVault[:500], 0600)
	if _, err := InspectArchive(trunc, "", "", "", "", false); err == nil {
		t.Fatal("expected error on truncated archive")
	}
}

func TestSameFileGuardAndBundleRollback(t *testing.T) {
	tmp := t.TempDir()
	f1 := filepath.Join(tmp, "one.txt")
	f2 := filepath.Join(tmp, "two.txt")
	_ = os.WriteFile(f1, []byte("file-one-payload"), 0600)
	_ = os.WriteFile(f2, []byte("file-two-payload"), 0600)

	if _, err := EncryptArchive(EncryptOptions{
		OuterFiles:    []InputFile{{DiskPath: f1, RelPath: "one.txt"}},
		OutputPath:    f1,
		Overwrite:     true,
		OuterPassword: "pw",
	}); err == nil {
		t.Fatal("expected same-file rejection even when Overwrite=true")
	}

	vault := filepath.Join(tmp, "bundle.xqr")
	if _, err := EncryptArchive(EncryptOptions{
		OuterFiles:    []InputFile{{DiskPath: f1, RelPath: "one.txt"}, {DiskPath: f2, RelPath: "two.txt"}},
		OutputPath:    vault,
		EccEnabled:    false,
		OuterPassword: "pw",
	}); err != nil {
		t.Fatal(err)
	}

	raw, _ := os.ReadFile(vault)
	raw[len(raw)-5] ^= 0xFF
	_ = os.WriteFile(vault, raw, 0600)

	rbOut := filepath.Join(tmp, "rollback_dir")
	if _, err := DecryptArchive(DecryptOptions{
		ArchivePath: vault,
		OutputPath:  rbOut,
		Password:    "pw",
	}); err == nil {
		t.Fatal("expected bundle decryption failure on corrupted tail")
	}
	if _, err := os.Stat(rbOut); !os.IsNotExist(err) {
		t.Fatal("expected atomic rollback to remove partially extracted bundle directory")
	}
}

func TestV202LimitsSameFileAndCleanup(t *testing.T) {
	tmp := t.TempDir()
	src := filepath.Join(tmp, "big.txt")
	_ = os.WriteFile(src, bytes.Repeat([]byte("A"), 4096), 0600)
	vault := filepath.Join(tmp, "lim.xqr")
	if _, err := EncryptArchive(EncryptOptions{
		OuterFiles: []InputFile{{DiskPath: src, RelPath: "big.txt"}},
		OutputPath: vault, Compress: true, OuterPassword: "pw",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := DecryptArchive(DecryptOptions{
		ArchivePath: vault, OutputPath: filepath.Join(tmp, "no.txt"),
		MaxUncompressedSize: 1024, Password: "pw",
	}); err == nil {
		t.Fatal("expected MaxUncompressedSize error")
	}
	if _, err := DecryptArchive(DecryptOptions{
		ArchivePath: vault, OutputPath: vault, Overwrite: true, Password: "pw",
	}); err == nil {
		t.Fatal("expected same-file dec error")
	}
	ghost := filepath.Join(tmp, ".xqr-dec-ghost")
	_ = os.WriteFile(ghost, []byte("x"), 0600)
	RegisterTempFile(ghost)
	CleanupTempFiles()
	if _, err := os.Stat(ghost); !os.IsNotExist(err) {
		t.Fatal("temp left")
	}
}

func TestV203BundleSameFileAndAtomicTemp(t *testing.T) {
	tmp := t.TempDir()
	a := filepath.Join(tmp, "a.txt")
	b := filepath.Join(tmp, "b.txt")
	_ = os.WriteFile(a, []byte("alpha"), 0600)
	_ = os.WriteFile(b, []byte("bravo"), 0600)

	dirOut := filepath.Join(tmp, "out")
	_ = os.MkdirAll(dirOut, 0700)
	vault := filepath.Join(dirOut, "a.txt")
	if _, err := EncryptArchive(EncryptOptions{
		OuterFiles: []InputFile{{DiskPath: a, RelPath: "a.txt"}, {DiskPath: b, RelPath: "b.txt"}},
		OutputPath: vault, OuterPassword: "pw",
	}); err != nil {
		t.Fatal(err)
	}
	origBytes, _ := os.ReadFile(vault)
	if _, err := DecryptArchive(DecryptOptions{
		ArchivePath: vault, OutputPath: dirOut, Overwrite: true, Password: "pw",
	}); err == nil {
		t.Fatal("expected bundle same-file rejection with Overwrite=true")
	}
	afterBytes, _ := os.ReadFile(vault)
	if !bytes.Equal(origBytes, afterBytes) {
		t.Fatal("input archive was modified")
	}
}

func TestVerifyManifestRejectsForgedSig(t *testing.T) {
	_, priv, err := GenerateEd25519Pair()
	if err != nil {
		t.Fatal(err)
	}
	var h [48]byte
	copy(h[0:4], "XQR2")
	h[4] = 2
	m := &Manifest{Fmt: "XQR2", Sha256: strings.Repeat("b", 64)}
	if err := SignManifest(priv, h, m); err != nil {
		t.Fatal(err)
	}
	raw, err := b64u.DecodeString(m.Sig)
	if err != nil {
		t.Fatal(err)
	}
	raw[0] ^= 0xFF
	m.Sig = b64u.EncodeToString(raw)
	if ok, _, err := VerifyManifest(h, m); ok || err == nil {
		t.Fatal("expected forged Ed25519 signature to fail cryptographic verification")
	}
}

func TestSenderTranscriptSurvivesRekey(t *testing.T) {
	_, priv, err := GenerateEd25519Pair()
	if err != nil {
		t.Fatal(err)
	}
	var h [48]byte
	copy(h[0:4], "XQR2")
	h[4], h[5], h[6], h[7] = 2, 1, 1, 0x81
	m := &Manifest{Fmt: "XQR2", Sha256: strings.Repeat("a", 64)}
	if err := SignManifest(priv, h, m); err != nil {
		t.Fatal(err)
	}
	hRekey := h
	hRekey[5], hRekey[6] = 3, 2
	hRekey[7] ^= 0x10
	if ok, _, err := VerifyManifest(hRekey, m); err != nil || !ok {
		t.Fatalf("re-key slot mutation must preserve sender signature: ok=%v err=%v", ok, err)
	}
	hTamperSalt := h
	hTamperSalt[8] ^= 0xFF
	if ok, _, _ := VerifyManifest(hTamperSalt, m); ok {
		t.Fatal("outerSalt mutation must invalidate sender signature")
	}
}

func TestRsEccMultiStripeRecovery(t *testing.T) {
	tmp := t.TempDir()
	src := filepath.Join(tmp, "multistripe.bin")
	plain := make([]byte, 120000) // > 57,088 B (melintasi batas RS stripe 0 -> stripe 1)
	if _, err := rand.Read(plain); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(src, plain, 0600); err != nil {
		t.Fatal(err)
	}
	vault := filepath.Join(tmp, "multistripe.xqr")
	if _, err := EncryptArchive(EncryptOptions{
		OuterFiles:    []InputFile{{DiskPath: src, RelPath: "multistripe.bin"}},
		OutputPath:    vault,
		Compress:      false,
		EccEnabled:    true,
		OuterPassword: "stripe-parity-password",
	}); err != nil {
		t.Fatal(err)
	}
	vb, err := os.ReadFile(vault)
	if err != nil {
		t.Fatal(err)
	}
	const streamStart = 19467 // 255B header + 432B keyring + 18,780B manifest
	const stripeBytes = 65280 // 256 * 255
	if len(vb) <= streamStart+2*stripeBytes {
		t.Fatalf("unexpectedly small multi-stripe vault: %d bytes", len(vb))
	}
	// Suntikkan korupsi di Stripe 0, lintas batas Stripe 0->1, dan di dalam Stripe 1
	for _, off := range []int{
		streamStart + 257,
		streamStart + stripeBytes - 2,
		streamStart + stripeBytes - 1,
		streamStart + stripeBytes,
		streamStart + stripeBytes + 1,
		streamStart + stripeBytes + 512,
	} {
		vb[off] ^= 0xA5
	}
	if err := os.WriteFile(vault, vb, 0600); err != nil {
		t.Fatal(err)
	}
	outFile := filepath.Join(tmp, "recovered.bin")
	res, err := DecryptArchive(DecryptOptions{
		ArchivePath: vault,
		OutputPath:  outFile,
		Password:    "stripe-parity-password",
	})
	if err != nil {
		t.Fatalf("multi-stripe RS-ECC recovery failed: %v", err)
	}
	if res.RepairedBytes < 6 {
		t.Fatalf("expected at least 6 repaired bytes across stripes, got %d", res.RepairedBytes)
	}
	got, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatal("recovered multi-stripe payload mismatch")
	}
}

func TestAutoPaddingAndHeaderValidation(t *testing.T) {
	tmp := t.TempDir()
	src := filepath.Join(tmp, "note.txt")
	if err := os.WriteFile(src, bytes.Repeat([]byte("XEVQOR-SHIELD-"), 500), 0600); err != nil {
		t.Fatal(err)
	}
	vComp := filepath.Join(tmp, "comp.xqr")
	resComp, err := EncryptArchive(EncryptOptions{
		OuterFiles:    []InputFile{{DiskPath: src, RelPath: "note.txt", Size: 7000}},
		OutputPath:    vComp,
		Compress:      true,
		EccEnabled:    true,
		OuterPassword: "outer-pass-shield",
	})
	if err != nil {
		t.Fatal(err)
	}
	if resComp.EffectiveBucket != 65536 || resComp.VaultSize%65536 != 0 {
		t.Fatalf("expected 64KB auto-pad, got bucket=%d size=%d", resComp.EffectiveBucket, resComp.VaultSize)
	}
	vDecoy := filepath.Join(tmp, "decoy.xqr")
	resDecoy, err := EncryptArchive(EncryptOptions{
		OuterFiles:     []InputFile{{DiskPath: src, RelPath: "note.txt", Size: 7000}},
		HiddenFiles:    []InputFile{{DiskPath: src, RelPath: "secret.txt", Size: 7000}},
		OutputPath:     vDecoy,
		Compress:       false,
		EccEnabled:     false,
		OuterPassword:  "outer-pass-shield",
		HiddenPassword: "hidden-pass-shield",
	})
	if err != nil {
		t.Fatal(err)
	}
	if resDecoy.EffectiveBucket != HiddenAlign || resDecoy.VaultSize%HiddenAlign != 0 {
		t.Fatalf("expected 1MB auto-pad for decoy, got bucket=%d size=%d", resDecoy.EffectiveBucket, resDecoy.VaultSize)
	}
	var s1, s2 [16]byte
	badMode, _ := BuildHeader(9, 1, false, false, s1, s2)
	if _, err := ParseHeader(badMode); err == nil {
		t.Fatal("expected error for invalid modeCode")
	}
	badKdf, _ := BuildHeader(1, 9, false, false, s1, s2)
	if _, err := ParseHeader(badKdf); err == nil {
		t.Fatal("expected error for invalid kdfCode")
	}
}

func TestSealedSenderV2Canonical(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	privStr := "xqrsigsk1_" + b64u.EncodeToString(priv.Seed())
	var hdr [48]byte
	copy(hdr[:], "XQR2\x02TESTHDR012345678901234567890123456789")
	sz := int64(42)
	m := &Manifest{
		Fmt: "XQR2", Mode: "bundle", Compressed: false, Sha256: strings.Repeat("a", 64),
		TotalSize: &sz, OrigTotalSize: &sz,
		Index: []ManifestEntry{{Path: "a<b&c>.txt", Offset: 0, Size: 42, Sha256: strings.Repeat("b", 64)}},
	}
	if err := SignManifest(privStr, hdr, m); err != nil {
		t.Fatal(err)
	}
	t2, err := BuildSenderTranscriptV2(hdr, m)
	if err != nil {
		t.Fatal(err)
	}
	s := string(t2)
	if !strings.HasPrefix(s, "XEVQOR-ED25519-SEALED-SENDER-V2") || strings.Contains(s, "sigPub") || !strings.Contains(s, `"a<b&c>.txt"`) {
		t.Fatalf("unexpected canonical transcript: %s", s)
	}
	ok, _, err := VerifyManifest(hdr, m)
	if err != nil || !ok {
		t.Fatalf("verify V2 failed: ok=%v err=%v", ok, err)
	}
	m.Index[0].Path = "tampered.txt"
	if ok2, _, _ := VerifyManifest(hdr, m); ok2 {
		t.Fatal("expected tampered manifest path to fail V2 verification")
	}
}

func TestV212SecurityGuards(t *testing.T) {
	tmp := t.TempDir()
	src := filepath.Join(tmp, "a.txt")
	hid := filepath.Join(tmp, "h.txt")
	outerBuf := make([]byte, 8192)
	if _, err := rand.Read(outerBuf); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(src, outerBuf, 0600)
	_ = os.WriteFile(hid, []byte(strings.Repeat("H", 8192)), 0600)
	pubX, privX, err := GenerateX25519Pair()
	if err != nil {
		t.Fatal(err)
	}

	vEcc := filepath.Join(tmp, "vecc.xqr")
	if _, err := EncryptArchive(EncryptOptions{
		OuterFiles:  []InputFile{{DiskPath: src, RelPath: "a.txt"}},
		HiddenFiles: []InputFile{{DiskPath: hid, RelPath: "h.txt"}},
		OutputPath:  vEcc, EccEnabled: true, OuterPassword: "o", HiddenPassword: "h",
	}); err == nil {
		t.Fatal("V-01: expected hidden+ECC rejection")
	}

	vM2 := filepath.Join(tmp, "vm2.xqr")
	if _, err := EncryptArchive(EncryptOptions{
		OuterFiles:  []InputFile{{DiskPath: src, RelPath: "a.txt"}},
		HiddenFiles: []InputFile{{DiskPath: hid, RelPath: "h.txt"}},
		OutputPath:  vM2, EccEnabled: false, HiddenModeCode: 2,
		RecipientPubs: []string{pubX}, HiddenPassword: "h",
	}); err == nil {
		t.Fatal("V-03: expected mode2+hiddenPass rejection")
	}

	vHyb := filepath.Join(tmp, "vhyb.xqr")
	if _, err := EncryptArchive(EncryptOptions{
		OuterFiles:  []InputFile{{DiskPath: src, RelPath: "a.txt"}},
		HiddenFiles: []InputFile{{DiskPath: hid, RelPath: "h.txt"}},
		OutputPath:  vHyb, Compress: true, EccEnabled: false,
		HiddenModeCode: 3, RecipientPubs: []string{pubX}, HiddenPassword: "h-pw",
	}); err != nil {
		t.Fatal(err)
	}

	raw, _ := os.ReadFile(vHyb)
	var h48 [V2HeaderLen]byte
	copy(h48[:], raw[:V2HeaderLen])
	hdr, err := ParseHeader(h48)
	if err != nil {
		t.Fatal(err)
	}
	if hdr.Compressed {
		t.Fatal("V-02: hdr.Compressed must match outer (false)")
	}

	for i := 0; i < 16; i++ {
		raw[V2HeaderLen+i] ^= 0xFF
	}
	_ = os.WriteFile(vHyb, raw, 0600)

	badOut := filepath.Join(tmp, "bad_h")
	if _, err := DecryptArchive(DecryptOptions{
		ArchivePath: vHyb, OutputPath: badOut, PrivKeyStr: privX,
		Password: "wrong", ProbeHidden: true,
	}); err == nil {
		t.Fatal("V-03: wrong hidden pass must fail")
	}

	if _, err := DecryptArchive(DecryptOptions{
		ArchivePath: vHyb, OutputPath: badOut, PrivKeyStr: "xqrsk1_bad",
		Password: "h-pw", ProbeHidden: true,
	}); err == nil {
		t.Fatal("V-10: bad privKey must fail")
	}

	okOut := filepath.Join(tmp, "ok_h")
	decH, err := DecryptArchive(DecryptOptions{
		ArchivePath: vHyb, OutputPath: okOut, PrivKeyStr: privX,
		Password: "h-pw", ProbeHidden: true,
	})
	if err != nil || decH.VolumeKind != "HIDDEN" {
		t.Fatalf("V-09/V-02 hidden rescue failed: err=%v res=%+v", err, decH)
	}
}

func TestManifestStrictAndLineSeps(t *testing.T) {
	sz := int64(1)
	m := &Manifest{
		Fmt: "XQR2", Mode: "single", Name: "a b\\u2028c",
		Size: &sz, OrigSize: &sz, Sha256: strings.Repeat("a", 64),
	}
	canon, err := CanonicalizeManifest(m)
	if err != nil {
		t.Fatal(err)
	}
	cs := string(canon)
	if !strings.Contains(cs, "\u2028"[0:0]+"a b") {
		t.Fatalf("V-12: raw U+2028 missing in %q", cs)
	}
	if !strings.Contains(cs, "\\u2028") {
		t.Fatalf("V-12: literal \\u2028 corrupted in %q", cs)
	}
	for _, bad := range []string{
		`{"fmt":"XQR2","mode":"single","extra":1}`,
		`{"fmt":"XQR2","mode":"single","mode":"bundle"}`,
		`{"fmt":"XQR2","mode":"single"} {}`,
		`{"fmt":"XQR2","mode":"single","size":-1}`,
		`{"fmt":"XQR2","mode":"single","sha256":"zz"}`,
	} {
		blk := make([]byte, V2MetaFixedLen)
		blk[0] = byte(len(bad))
		blk[1] = byte(len(bad) >> 8)
		copy(blk[2:], bad)
		if _, err := UnpackFixedMetadata(blk); err == nil {
			t.Fatalf("V-13: expected reject for %s", bad)
		}
	}
}

func TestV213Hardening(t *testing.T) {
	tmp := t.TempDir()
	a := filepath.Join(tmp, "a.txt")
	b := filepath.Join(tmp, "b.txt")
	_ = os.WriteFile(a, bytes.Repeat([]byte("A"), 65536), 0600)
	_ = os.WriteFile(b, []byte("BB"), 0600)
	v := filepath.Join(tmp, "v.xqr")
	for _, pair := range [][2]string{{"a:b.txt", "a_b.txt"}, {".hid", "hid"}} {
		if _, err := EncryptArchive(EncryptOptions{
			OuterFiles: []InputFile{{DiskPath: a, RelPath: pair[0]}, {DiskPath: b, RelPath: pair[1]}},
			OutputPath: v, EccEnabled: false, OuterPassword: "pw",
		}); err == nil || !strings.Contains(err.Error(), "duplicate") {
			t.Fatalf("expected dup err for %v, got %v", pair, err)
		}
	}
	if _, err := EncryptArchive(EncryptOptions{
		OuterFiles: []InputFile{{DiskPath: a, RelPath: strings.Repeat("p", 4097)}},
		OutputPath: v, EccEnabled: false, OuterPassword: "pw",
	}); err == nil || !strings.Contains(err.Error(), "4096") {
		t.Fatalf("expected 4096 err, got %v", err)
	}
	if _, err := DeriveKeyfileDigest512(bytes.NewReader(nil)); err == nil {
		t.Fatal("expected empty keyfile error")
	}
	ln := filepath.Join(tmp, "sym.txt")
	if os.Symlink(a, ln) == nil {
		if _, err := EncryptArchive(EncryptOptions{
			OuterFiles: []InputFile{{DiskPath: ln, RelPath: "sym.txt"}},
			OutputPath: v, EccEnabled: false, OuterPassword: "pw",
		}); err == nil {
			t.Fatal("expected symlink rejection")
		}
	}
	cv := filepath.Join(tmp, "c.xqr")
	if _, err := EncryptArchive(EncryptOptions{
		OuterFiles: []InputFile{{DiskPath: a, RelPath: "a.txt"}},
		OutputPath: cv, Compress: true, EccEnabled: false, OuterPassword: "pw",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := DecryptArchive(DecryptOptions{
		ArchivePath: cv, OutputPath: filepath.Join(tmp, "bad"), Password: "pw", MaxCompressedSize: 1024,
	}); err == nil || !strings.Contains(err.Error(), "safety cap") {
		t.Fatalf("expected cap err, got %v", err)
	}
	rb := make([]byte, 4096)
	_, _ = rand.Read(rb)
	rf := filepath.Join(tmp, "r.bin")
	_ = os.WriteFile(rf, rb, 0600)
	uv := filepath.Join(tmp, "u.xqr")
	if _, err := EncryptArchive(EncryptOptions{
		OuterFiles: []InputFile{{DiskPath: rf, RelPath: "r.bin"}},
		OutputPath: uv, Compress: false, EccEnabled: false, OuterPassword: "pw",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := DecryptArchive(DecryptOptions{
		ArchivePath: uv, OutputPath: filepath.Join(tmp, "u.out"), Password: "pw", MaxCompressedSize: 1024,
	}); err != nil {
		t.Fatalf("uncompressed ignored MaxCompressedSize: %v", err)
	}
	if _, err := DecryptArchive(DecryptOptions{
		ArchivePath: uv, OutputPath: filepath.Join(tmp, "p.out"), Password: "pw", ProbeHidden: true,
	}); err == nil {
		t.Fatal("probeHidden must not return OUTER")
	}
	zeroF := filepath.Join(tmp, "z.bin")
	_ = os.WriteFile(zeroF, nil, 0600)
	zv := filepath.Join(tmp, "z.xqr")
	if _, err := EncryptArchive(EncryptOptions{
		OuterFiles: []InputFile{{DiskPath: zeroF, RelPath: "z.bin"}},
		OutputPath: zv, Compress: true, EccEnabled: false, OuterPassword: "pw",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := DecryptArchive(DecryptOptions{
		ArchivePath: zv, OutputPath: filepath.Join(tmp, "z.out"), Password: "pw",
	}); err != nil {
		t.Fatal(err)
	}
	bv := filepath.Join(tmp, "b.xqr")
	er, err := EncryptArchive(EncryptOptions{
		OuterFiles: []InputFile{{DiskPath: a, RelPath: "f1.txt"}, {DiskPath: b, RelPath: "f2.txt"}},
		OutputPath: bv, Compress: true, EccEnabled: false, OuterPassword: "pw",
	})
	if err != nil || er.IndexNotice == "" {
		t.Fatalf("expected IndexNotice, err=%v", err)
	}
	bd := filepath.Join(tmp, "bd")
	_ = os.MkdirAll(filepath.Join(bd, "f2.txt"), 0700)
	_ = os.WriteFile(filepath.Join(bd, "f1.txt"), []byte("OLD1"), 0600)
	if _, err := DecryptArchive(DecryptOptions{
		ArchivePath: bv, OutputPath: bd, Overwrite: true, Password: "pw",
	}); err == nil {
		t.Fatal("expected dir overwrite error")
	}
	if got, _ := os.ReadFile(filepath.Join(bd, "f1.txt")); string(got) != "OLD1" {
		t.Fatalf("backup rollback failed: %q", string(got))
	}
	s1, s2, cnt := int64(10), int64(20), 2
	if err := validateManifest(&Manifest{Fmt: "XQR2", Mode: "single", Size: &s1, OrigSize: &s2}); err == nil {
		t.Fatal("expected single uncompressed mismatch")
	}
	if err := validateManifest(&Manifest{Fmt: "XQR2", Mode: "bundle", Count: &cnt, Index: []ManifestEntry{{Path: "a", Offset: 0, Size: 5}}}); err == nil {
		t.Fatal("expected count/index mismatch")
	}
	if err := validateManifest(&Manifest{Fmt: "XQR2", Mode: "bundle", OrigTotalSize: &s1, Index: []ManifestEntry{{Path: "a", Offset: 6, Size: 5}, {Path: "b", Offset: 7, Size: 1}}}); err == nil {
		t.Fatal("expected index overlap error")
	}
	cO := filepath.Join(tmp, "co.txt")
	cH := filepath.Join(tmp, "ch.txt")
	_ = os.WriteFile(cO, bytes.Repeat([]byte("O"), 8192), 0600)
	_ = os.WriteFile(cH, bytes.Repeat([]byte("H"), 8192), 0600)
	pubX, privX, _ := GenerateX25519Pair()
	cvh := filepath.Join(tmp, "cvh.xqr")
	if _, err := EncryptArchive(EncryptOptions{
		OuterFiles:  []InputFile{{DiskPath: cO, RelPath: "o.txt"}},
		HiddenFiles: []InputFile{{DiskPath: cH, RelPath: "h.txt"}},
		OutputPath:  cvh, Compress: true, EccEnabled: false,
		HiddenModeCode: 3, RecipientPubs: []string{pubX}, HiddenPassword: "hpw",
	}); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(cvh)
	var h48 [V2HeaderLen]byte
	copy(h48[:], raw[:V2HeaderLen])
	if hh, err := ParseHeader(h48); err != nil || !hh.Compressed {
		t.Fatalf("V-02 compressible outer: err=%v hdr=%+v", err, hh)
	}
	if dec, err := DecryptArchive(DecryptOptions{
		ArchivePath: cvh, OutputPath: filepath.Join(tmp, "ch.out"), PrivKeyStr: privX, Password: "hpw", ProbeHidden: true,
	}); err != nil || dec.VolumeKind != "HIDDEN" {
		t.Fatalf("V-02 hidden: %v", err)
	}
}

func TestV2131Hardening(t *testing.T) {
	tmp := t.TempDir()
	dst := filepath.Join(tmp, "orig.txt")
	_ = os.WriteFile(dst, []byte("OLD"), 0600)
	bf, _ := os.CreateTemp(tmp, ".xqr-bak-*")
	bp := bf.Name()
	_ = bf.Close()
	RegisterTempFile(bp)
	st := filepath.Join(tmp, "stg.tmp")
	_ = os.WriteFile(st, []byte("NEW"), 0600)
	RegisterTempFile(st)
	if err := stageBackup(dst, bp); err != nil {
		t.Fatal(err)
	}
	CleanupTempFiles()
	if got, err := os.ReadFile(dst); err != nil || string(got) != "OLD" {
		t.Fatalf("restore failed: %v %q", err, got)
	}
	if _, err := os.Lstat(bp); err == nil {
		t.Fatal("bak left")
	}
	if _, err := os.Lstat(st); err == nil {
		t.Fatal("stg left")
	}
	nf := filepath.Join(tmp, "new.txt")
	nst := filepath.Join(tmp, "nst.tmp")
	_ = os.WriteFile(nst, []byte("X"), 0600)
	RegisterTempFile(nst)
	if err := commitStagedFile(nst, nf, false); err != nil {
		t.Fatal(err)
	}
	CleanupTempFiles()
	if _, err := os.Lstat(nf); err == nil {
		t.Fatal("new not cleaned")
	}
	pre := filepath.Join(tmp, "pre")
	_ = os.Mkdir(pre, 0700)
	var cr []string
	if err := ensureDirTracked(filepath.Join(pre, "a/b"), &cr); err != nil {
		t.Fatal(err)
	}
	if len(cr) != 2 {
		t.Fatalf("want 2 created, got %v", cr)
	}
	CleanupTempFiles()
	if _, err := os.Lstat(pre); err != nil {
		t.Fatal("pre removed")
	}
}

func TestV2131HardeningMore(t *testing.T) {
	tmp := t.TempDir()
	dst := filepath.Join(tmp, "ok.txt")
	_ = os.WriteFile(dst, []byte("OLD"), 0600)
	bf, _ := os.CreateTemp(tmp, ".xqr-bak-*")
	bp := bf.Name()
	_ = bf.Close()
	RegisterTempFile(bp)
	st := filepath.Join(tmp, "s2.tmp")
	_ = os.WriteFile(st, []byte("NEW"), 0600)
	RegisterTempFile(st)
	if err := stageBackup(dst, bp); err != nil {
		t.Fatal(err)
	}
	if err := commitStagedFile(st, dst, true); err != nil {
		t.Fatal(err)
	}
	if !claimBackup(bp) {
		t.Fatal("claimBackup false")
	}
	_ = os.Remove(bp)
	CleanupTempFiles()
	if got, err := os.ReadFile(dst); err != nil || string(got) != "NEW" {
		t.Fatalf("committed lost: %v %q", err, got)
	}
	nf := filepath.Join(tmp, "n2.txt")
	ns := filepath.Join(tmp, "n2.tmp")
	_ = os.WriteFile(ns, []byte("Z"), 0600)
	RegisterTempFile(ns)
	if err := commitStagedFile(ns, nf, false); err != nil {
		t.Fatal(err)
	}
	if !claimBundleNew(nf) {
		t.Fatal("claimBundleNew false")
	}
	CleanupTempFiles()
	if _, err := os.Lstat(nf); err != nil {
		t.Fatal("n2 removed")
	}
	nonDir := filepath.Join(tmp, "f")
	_ = os.WriteFile(nonDir, []byte("x"), 0600)
	var cr []string
	if err := ensureDirTracked(filepath.Join(nonDir, "sub"), &cr); err == nil {
		t.Fatal("expected error for non-dir parent")
	}
	CleanupTempFiles()
	if _, err := os.Lstat(nonDir); err != nil {
		t.Fatal("nonDir removed")
	}
}

func resetShutdownForTest() {
	activeTempMu.Lock()
	shuttingDown = false
	shutdownDone = nil
	activeTempMu.Unlock()
	CleanupTempFiles()
}

func TestV2132ShutdownGuards(t *testing.T) {
	defer resetShutdownForTest()
	tmp := t.TempDir()
	dst := filepath.Join(tmp, "orig.txt")
	_ = os.WriteFile(dst, []byte("OLD"), 0600)
	bf, err := createTempTracked(tmp, ".xqr-bak-*")
	if err != nil {
		t.Fatal(err)
	}
	bp := bf.Name()
	_ = bf.Close()
	sf, err := createTempTracked(tmp, ".xqr-dec-*")
	if err != nil {
		t.Fatal(err)
	}
	sp := sf.Name()
	_, _ = sf.WriteString("NEW")
	_ = sf.Close()
	ShutdownCleanup()
	if !WaitIfShuttingDown() {
		t.Fatal("want true")
	}
	if _, err := createTempTracked(tmp, ".xqr-*"); err != errShuttingDown {
		t.Fatalf("ct: %v", err)
	}
	if err := stageBackup(dst, bp); err != errShuttingDown {
		t.Fatalf("sb: %v", err)
	}
	if err := commitStagedFile(sp, dst, true); err != errShuttingDown {
		t.Fatalf("cs: %v", err)
	}
	if err := commitSingleFile(sp, dst, false); err != errShuttingDown {
		t.Fatalf("cg: %v", err)
	}
	var cr []string
	if err := ensureDirTracked(filepath.Join(tmp, "sub"), &cr); err != errShuttingDown {
		t.Fatalf("ed: %v", err)
	}
	if finalizeBundle(nil, nil, nil) {
		t.Fatal("fb should be false")
	}
	late := filepath.Join(tmp, "late.tmp")
	_ = os.WriteFile(late, []byte("x"), 0600)
	RegisterTempFile(late)
	if _, err := os.Lstat(late); err == nil {
		t.Fatal("late file left")
	}
	ld := filepath.Join(tmp, "latedir")
	_ = os.Mkdir(ld, 0700)
	RegisterTempDir(ld)
	if _, err := os.Lstat(ld); err == nil {
		t.Fatal("late dir left")
	}
	if got, err := os.ReadFile(dst); err != nil || string(got) != "OLD" {
		t.Fatalf("dst: %v %q", err, got)
	}
	if m, _ := filepath.Glob(filepath.Join(tmp, ".xqr-*")); len(m) != 0 {
		t.Fatalf("leaked: %v", m)
	}
}

func TestV2132ShutdownRace(t *testing.T) {
	defer resetShutdownForTest()
	for i := 0; i < 60; i++ {
		resetShutdownForTest()
		tmp := t.TempDir()
		dst := filepath.Join(tmp, "f.txt")
		_ = os.WriteFile(dst, []byte("OLD"), 0600)
		bf, err := createTempTracked(tmp, ".xqr-bak-*")
		if err != nil {
			t.Fatal(err)
		}
		bp := bf.Name()
		_ = bf.Close()
		sf, err := createTempTracked(tmp, ".xqr-dec-*")
		if err != nil {
			t.Fatal(err)
		}
		sp := sf.Name()
		_, _ = sf.WriteString("NEW")
		_ = sf.Close()
		done := make(chan struct{})
		go func() { defer close(done); ShutdownCleanup() }()
		bks := []backupEntry{{bak: bp, dst: dst}}
		if stageBackup(dst, bp) == nil {
			if commitStagedFile(sp, dst, true) == nil && finalizeBundle(bks, nil, nil) {
				_ = os.Remove(bp)
				UnregisterTempFile(bp)
			} else {
				rollbackBundle([]string{sp}, nil, bks, nil)
			}
		}
		<-done
		got, err := os.ReadFile(dst)
		if err != nil || (string(got) != "OLD" && string(got) != "NEW") {
			t.Fatalf("iter %d dst=%q err=%v", i, got, err)
		}
		if m, _ := filepath.Glob(filepath.Join(tmp, ".xqr-*")); len(m) != 0 {
			t.Fatalf("iter %d leaked: %v", i, m)
		}
	}
}

func TestV2132WriteSecretAndCommitDirs(t *testing.T) {
	tmp := t.TempDir()
	nest := filepath.Join(tmp, "x", "y")
	var c []string
	if err := ensureDirTracked(nest, &c); err != nil {
		t.Fatal(err)
	}
	s := filepath.Join(nest, "o.tmp")
	_ = os.WriteFile(s, []byte("ok"), 0600)
	if err := commitSingleFileTracked(s, filepath.Join(nest, "o.bin"), true, c); err != nil {
		t.Fatal(err)
	}
	activeTempMu.Lock()
	left := len(activeTempDirs)
	activeTempMu.Unlock()
	if left != 0 {
		t.Fatalf("activeTempDirs leaked: %d", left)
	}
	activeTempMu.Lock()
	shuttingDown = true
	activeTempMu.Unlock()
	defer func() {
		activeTempMu.Lock()
		shuttingDown = false
		activeTempMu.Unlock()
	}()
	sdOut := filepath.Join(tmp, "sd", "k.key")
	if err := WriteSecretFile(sdOut, []byte("s"), false); err != errShuttingDown {
		t.Fatalf("expected errShuttingDown, got %v", err)
	}
	if _, err := os.Lstat(filepath.Join(tmp, "sd")); !os.IsNotExist(err) {
		t.Fatal("WriteSecretFile created dir during shutdown")
	}
}

func TestV2132FsAndSecretGuards(t *testing.T) {
	tmp := t.TempDir()
	dst := filepath.Join(tmp, "dst.txt")
	src := filepath.Join(tmp, "src.tmp")
	_ = os.WriteFile(dst, []byte("keep"), 0600)
	_ = os.WriteFile(src, []byte("new"), 0600)
	if err := commitStagedFile(src, dst, false); err == nil {
		t.Fatal("commitStagedFile overwrote dst")
	}
	if err := commitSingleFileTracked(src, dst, true, nil); err == nil {
		t.Fatal("commitSingleFileTracked overwrote dst")
	}
	if b, _ := os.ReadFile(dst); string(b) != "keep" {
		t.Fatalf("dst mutated: %q", b)
	}
	fdir := filepath.Join(tmp, "file")
	_ = os.WriteFile(fdir, []byte("x"), 0600)
	var cd []string
	if err := ensureDirTracked(filepath.Join(fdir, "sub"), &cd); err == nil {
		t.Fatal("expected ENOTDIR")
	}
	nest := filepath.Join(tmp, "a", "b")
	if err := ensureDirTracked(nest, &cd); err != nil {
		t.Fatal(err)
	}
	rollbackDirs(cd)
	if _, err := os.Lstat(filepath.Join(tmp, "a")); !os.IsNotExist(err) {
		t.Fatal("rollbackDirs left dir")
	}
	if _, err := EncryptArchive(EncryptOptions{OutputPath: tmp, Overwrite: true}); err == nil || !strings.Contains(err.Error(), "directory") {
		t.Fatalf("expected dir err, got %v", err)
	}
}
