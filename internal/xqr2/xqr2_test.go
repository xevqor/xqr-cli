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
		EccEnabled:     true,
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
	for i := 0; i < 20; i++ {
		rawVault[10+i] ^= 0xFF
		rawVault[400+i] ^= 0xAA
	}
	_ = os.WriteFile(vault, rawVault, 0600)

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
	if decOuter.RepairedBytes == 0 || decOuter.VolumeKind != "OUTER" {
		t.Fatalf("expected RS-ECC repair > 0, got %+v", decOuter)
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
		EccEnabled:     true,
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
