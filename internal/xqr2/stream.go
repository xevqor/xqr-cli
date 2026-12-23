package xqr2

import (
	"bytes"
	"compress/flate"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

type backupEntry struct{ bak, dst string }

var (
	activeTempMu    sync.Mutex
	activeTempFiles = make(map[string]struct{})
	activeTempDirs  []string
	activeBackups   []backupEntry
	activeBundleNew []string
	shuttingDown    bool
	shutdownDone    chan struct{}
	errShuttingDown = errors.New("interrupted by shutdown")
)

func RegisterTempFile(path string) {
	if path == "" {
		return
	}
	activeTempMu.Lock()
	if shuttingDown {
		activeTempMu.Unlock()
		_ = os.Remove(path)
		return
	}
	activeTempFiles[path] = struct{}{}
	activeTempMu.Unlock()
}

func UnregisterTempFile(path string) {
	if path != "" {
		activeTempMu.Lock()
		delete(activeTempFiles, path)
		activeTempMu.Unlock()
	}
}

func RegisterTempDir(d string) {
	if d == "" {
		return
	}
	activeTempMu.Lock()
	if shuttingDown {
		activeTempMu.Unlock()
		_ = os.Remove(d)
		return
	}
	activeTempDirs = append(activeTempDirs, d)
	activeTempMu.Unlock()
}

func UnregisterTempDir(d string) {
	activeTempMu.Lock()
	for i := len(activeTempDirs) - 1; i >= 0; i-- {
		if activeTempDirs[i] == d {
			activeTempDirs = append(activeTempDirs[:i], activeTempDirs[i+1:]...)
			break
		}
	}
	activeTempMu.Unlock()
}

func SyncParentDir(dir string) { syncParentDir(dir) }

func syncParentDir(dir string) {
	if runtime.GOOS == "windows" {
		return
	}
	if df, err := os.Open(dir); err == nil {
		_ = df.Sync()
		_ = df.Close()
	}
}

func drainTempStateLocked() ([]string, []string, []backupEntry, []string) {
	var ps []string
	for k := range activeTempFiles {
		ps = append(ps, k)
	}
	activeTempFiles = make(map[string]struct{})
	ns := append([]string(nil), activeBundleNew...)
	activeBundleNew = nil
	bs := append([]backupEntry(nil), activeBackups...)
	activeBackups = nil
	ds := append([]string(nil), activeTempDirs...)
	activeTempDirs = nil
	return ps, ns, bs, ds
}

func removeAndRestore(ps, ns []string, bs []backupEntry, ds []string) {
	for _, k := range ps {
		_ = os.Remove(k)
	}
	for i := len(ns) - 1; i >= 0; i-- {
		_ = os.Remove(ns[i])
	}
	for i := len(bs) - 1; i >= 0; i-- {
		if runtime.GOOS == "windows" {
			_ = os.Remove(bs[i].dst)
		}
		_ = os.Rename(bs[i].bak, bs[i].dst)
	}
	for i := len(ds) - 1; i >= 0; i-- {
		_ = os.Remove(ds[i])
	}
}

func CleanupTempFiles() {
	activeTempMu.Lock()
	ps, ns, bs, ds := drainTempStateLocked()
	activeTempMu.Unlock()
	removeAndRestore(ps, ns, bs, ds)
}

func ShutdownCleanup() {
	activeTempMu.Lock()
	if shuttingDown {
		done := shutdownDone
		activeTempMu.Unlock()
		if done != nil {
			<-done
		}
		return
	}
	shuttingDown = true
	done := make(chan struct{})
	shutdownDone = done
	ps, ns, bs, ds := drainTempStateLocked()
	activeTempMu.Unlock()
	removeAndRestore(ps, ns, bs, ds)
	close(done)
}

func WaitIfShuttingDown() bool {
	activeTempMu.Lock()
	if !shuttingDown {
		activeTempMu.Unlock()
		return false
	}
	done := shutdownDone
	activeTempMu.Unlock()
	if done != nil {
		<-done
	}
	return true
}

func createTempTracked(dir, pattern string) (*os.File, error) {
	activeTempMu.Lock()
	defer activeTempMu.Unlock()
	if shuttingDown {
		return nil, errShuttingDown
	}
	f, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return nil, err
	}
	activeTempFiles[f.Name()] = struct{}{}
	return f, nil
}

func stageBackup(dst, bp string) error {
	activeTempMu.Lock()
	defer activeTempMu.Unlock()
	if shuttingDown {
		return errShuttingDown
	}
	if runtime.GOOS == "windows" {
		_ = os.Remove(bp)
	}
	if err := os.Rename(dst, bp); err != nil {
		delete(activeTempFiles, bp)
		_ = os.Remove(bp)
		return err
	}
	delete(activeTempFiles, bp)
	activeBackups = append(activeBackups, backupEntry{bak: bp, dst: dst})
	return nil
}

func commitStagedFile(tmp, dst string, hadBackup bool) error {
	activeTempMu.Lock()
	defer activeTempMu.Unlock()
	if shuttingDown {
		return errShuttingDown
	}
	if !hadBackup {
		if _, err := os.Lstat(dst); err == nil {
			return fmt.Errorf("output file %q already exists (use -f to overwrite)", dst)
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if err := os.Rename(tmp, dst); err != nil {
		return err
	}
	delete(activeTempFiles, tmp)
	if !hadBackup {
		activeBundleNew = append(activeBundleNew, dst)
	}
	return nil
}

func commitSingleFile(tmp, dst string, checkNoExist bool) error {
	return commitSingleFileTracked(tmp, dst, checkNoExist, nil)
}

func commitSingleFileTracked(tmp, dst string, checkNoExist bool, createdDirs []string) error {
	activeTempMu.Lock()
	defer activeTempMu.Unlock()
	if shuttingDown {
		return errShuttingDown
	}
	if checkNoExist {
		if _, err := os.Lstat(dst); err == nil {
			return fmt.Errorf("output file %q already exists (use -f to overwrite)", dst)
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if err := os.Rename(tmp, dst); err != nil {
		return err
	}
	delete(activeTempFiles, tmp)
	for _, cd := range createdDirs {
		removeStringRev(&activeTempDirs, cd)
	}
	return nil
}

func claimBackup(bak string) bool {
	activeTempMu.Lock()
	defer activeTempMu.Unlock()
	for i := len(activeBackups) - 1; i >= 0; i-- {
		if activeBackups[i].bak == bak {
			activeBackups = append(activeBackups[:i], activeBackups[i+1:]...)
			return true
		}
	}
	return false
}

func claimBundleNew(dst string) bool {
	activeTempMu.Lock()
	defer activeTempMu.Unlock()
	for i := len(activeBundleNew) - 1; i >= 0; i-- {
		if activeBundleNew[i] == dst {
			activeBundleNew = append(activeBundleNew[:i], activeBundleNew[i+1:]...)
			return true
		}
	}
	return false
}

func removeStringRev(xs *[]string, v string) bool {
	for i := len(*xs) - 1; i >= 0; i-- {
		if (*xs)[i] == v {
			*xs = append((*xs)[:i], (*xs)[i+1:]...)
			return true
		}
	}
	return false
}

func removeBackupRev(xs *[]backupEntry, bak string) bool {
	for i := len(*xs) - 1; i >= 0; i-- {
		if (*xs)[i].bak == bak {
			*xs = append((*xs)[:i], (*xs)[i+1:]...)
			return true
		}
	}
	return false
}

func finalizeBundle(backups []backupEntry, newFiles, createdDirs []string) bool {
	activeTempMu.Lock()
	defer activeTempMu.Unlock()
	if shuttingDown {
		return false
	}
	for _, nf := range newFiles {
		removeStringRev(&activeBundleNew, nf)
	}
	for _, cd := range createdDirs {
		removeStringRev(&activeTempDirs, cd)
	}
	for _, b := range backups {
		removeBackupRev(&activeBackups, b.bak)
		activeTempFiles[b.bak] = struct{}{}
	}
	return true
}

func rollbackBundle(staged, newFiles []string, backups []backupEntry, createdDirs []string) {
	activeTempMu.Lock()
	defer activeTempMu.Unlock()
	if shuttingDown {
		return
	}
	for _, tmp := range staged {
		delete(activeTempFiles, tmp)
		_ = os.Remove(tmp)
	}
	for j := len(newFiles) - 1; j >= 0; j-- {
		if removeStringRev(&activeBundleNew, newFiles[j]) {
			_ = os.Remove(newFiles[j])
		}
	}
	for j := len(backups) - 1; j >= 0; j-- {
		b := backups[j]
		if removeBackupRev(&activeBackups, b.bak) {
			if runtime.GOOS == "windows" {
				_ = os.Remove(b.dst)
			}
			_ = os.Rename(b.bak, b.dst)
		}
	}
	for j := len(createdDirs) - 1; j >= 0; j-- {
		if removeStringRev(&activeTempDirs, createdDirs[j]) {
			_ = os.Remove(createdDirs[j])
		}
	}
}

func rollbackDirs(ds []string) {
	if len(ds) == 0 {
		return
	}
	activeTempMu.Lock()
	defer activeTempMu.Unlock()
	if shuttingDown {
		return
	}
	for j := len(ds) - 1; j >= 0; j-- {
		if removeStringRev(&activeTempDirs, ds[j]) {
			_ = os.Remove(ds[j])
		}
	}
}

func ensureDirTracked(dir string, created *[]string) error {
	var missing []string
	for cur := filepath.Clean(dir); ; cur = filepath.Dir(cur) {
		if _, err := os.Lstat(cur); err == nil {
			break
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		missing = append(missing, cur)
		if filepath.Dir(cur) == cur {
			break
		}
	}
	for j := len(missing) - 1; j >= 0; j-- {
		activeTempMu.Lock()
		if shuttingDown {
			activeTempMu.Unlock()
			return errShuttingDown
		}
		err := os.Mkdir(missing[j], 0700)
		if err == nil {
			activeTempDirs = append(activeTempDirs, missing[j])
			*created = append(*created, missing[j])
			activeTempMu.Unlock()
			continue
		}
		activeTempMu.Unlock()
		if errors.Is(err, os.ErrExist) {
			if fi, le := os.Lstat(missing[j]); le == nil && fi.IsDir() {
				continue
			}
		}
		return err
	}
	return nil
}

func WriteSecretFile(outPath string, data []byte, overwrite bool) error {
	if outPath == "" || strings.HasSuffix(outPath, "/") || strings.HasSuffix(outPath, string(os.PathSeparator)) {
		return fmt.Errorf("invalid key file path %q", outPath)
	}
	if st, err := os.Lstat(outPath); err == nil {
		if st.IsDir() {
			return fmt.Errorf("cannot overwrite directory %q", outPath)
		}
		if !overwrite {
			return fmt.Errorf("key file %q already exists (refusing to overwrite; pass -f to force)", outPath)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	outDir := filepath.Dir(outPath)
	var createdDirs []string
	committed := false
	defer func() {
		if !committed {
			rollbackDirs(createdDirs)
		}
	}()
	if err := ensureDirTracked(outDir, &createdDirs); err != nil {
		return err
	}
	kf, err := createTempTracked(outDir, ".xqr-key-*")
	if err != nil {
		return err
	}
	tmpPath := kf.Name()
	defer func() {
		if kf != nil {
			_ = kf.Close()
		}
		if !committed {
			_ = os.Remove(tmpPath)
		}
		UnregisterTempFile(tmpPath)
	}()
	if _, err := kf.Write(data); err != nil {
		return err
	}
	if err := kf.Sync(); err != nil {
		return err
	}
	if err := kf.Close(); err != nil {
		kf = nil
		return err
	}
	kf = nil
	if err := commitSingleFileTracked(tmpPath, outPath, !overwrite, createdDirs); err != nil {
		return err
	}
	syncParentDir(outDir)
	committed = true
	return nil
}

type InputFile struct {
	DiskPath string
	RelPath  string
	Size     int64
}

type EncryptOptions struct {
	OuterFiles     []InputFile
	HiddenFiles    []InputFile
	OutputPath     string
	Overwrite      bool
	TempDir        string
	ModeCode       byte
	HiddenModeCode byte
	KdfCode        byte
	Compress       bool
	EccEnabled     bool
	BucketSize     int64
	OuterPassword  string
	HiddenPassword string
	KeyfilePath    string
	RecipientPubs  []string
	SignerPrivKey  string
	ProgressCb     func(stage string, done, total int64)
}

type EncryptResult struct {
	OutputPath      string
	VaultSize       int64
	PostSha256      string
	OuterMeta       *Manifest
	HiddenMeta      *Manifest
	CompAutoSkipped bool
	RepairedNotice  string
	EffectiveBucket int64
	AutoPadReason   string
	IndexNotice     string
}

type DecryptOptions struct {
	ArchivePath         string
	OutputPath          string
	Overwrite           bool
	MaxUncompressedSize int64
	MaxCompressedSize   int64 // 0 = unlimited for library callers (CLI defaults to 4 GiB)
	Password            string
	KeyfilePath         string
	PrivKeyStr          string
	TrustedSigner       string
	ProbeHidden         bool
	ProgressCb          func(stage string, done, total int64)
}

type DecryptResult struct {
	VolumeKind    string
	Meta          *Manifest
	VerifiedHex   string
	Signed        bool
	SignerPub     string
	TrustedMatch  *bool
	RepairedBytes int
	OutputFiles   []string
}

type InspectResult struct {
	Header        *Header
	FileSize      int64
	Unlocked      bool
	VolumeKind    string
	Meta          *Manifest
	Signed        bool
	SignerPub     string
	TrustedMatch  *bool
	RepairedBytes int
}

type countingWriter struct {
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	c.n += int64(len(p))
	return len(p), nil
}

type boundedReader struct {
	r    io.Reader
	max  int64
	read int64
}

func (b *boundedReader) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	b.read += int64(n)
	if b.read > b.max {
		return n, errors.New("decompressed stream exceeds declared manifest size")
	}
	return n, err
}

func SanitizeRelPath(raw string) string {
	norm := strings.ReplaceAll(raw, "\\", "/")
	parts := strings.Split(norm, "/")
	var clean []string
	for _, seg := range parts {
		if seg == "" || seg == "." || seg == ".." {
			continue
		}
		var b strings.Builder
		for _, r := range seg {
			if r < 0x20 || strings.ContainsRune(":*?\"<>|", r) {
				b.WriteByte('_')
			} else {
				b.WriteRune(r)
			}
		}
		s := strings.TrimLeft(b.String(), ".")
		if s != "" {
			clean = append(clean, s)
		}
	}
	if len(clean) == 0 {
		return "file.bin"
	}
	return strings.Join(clean, "/")
}

type preparedEntry struct {
	diskPath  string
	relPath   string
	pathBytes []byte
	size      int64
	preSha256 string
	modTime   time.Time
}

type volumeSource struct {
	entries         []preparedEntry
	meta            *Manifest
	effectiveComp   bool
	compAutoSkipped bool
	totalPlainBytes int64
	compMemBuf      []byte
	indexNotice     string
}

func (vs *volumeSource) cleanup() {
	if vs.compMemBuf != nil {
		Zeroize(vs.compMemBuf)
		vs.compMemBuf = nil
	}
}

func streamRawEntries(entries []preparedEntry, w io.Writer) error {
	buf := make([]byte, ChunkSize)
	defer Zeroize(buf)
	copyOne := func(x preparedEntry) error {
		f, err := os.Open(x.diskPath)
		if err != nil {
			return err
		}
		defer f.Close()
		st, err := f.Stat()
		if err != nil {
			return err
		}
		if !st.Mode().IsRegular() || st.Size() != x.size || !st.ModTime().Equal(x.modTime) {
			return fmt.Errorf("input file %q changed before encryption", x.relPath)
		}
		fh := sha256.New()
		var rb int64
		for {
			n, rErr := io.ReadFull(f, buf)
			if n > 0 {
				rb += int64(n)
				fh.Write(buf[:n])
				if _, wErr := w.Write(buf[:n]); wErr != nil {
					return wErr
				}
			}
			if rErr == io.EOF || rErr == io.ErrUnexpectedEOF {
				break
			}
			if rErr != nil {
				return rErr
			}
		}
		if rb != x.size || hex.EncodeToString(fh.Sum(nil)) != x.preSha256 {
			return fmt.Errorf("input file %q modified during encryption", x.relPath)
		}
		return nil
	}
	if len(entries) == 1 {
		return copyOne(entries[0])
	}
	for _, x := range entries {
		hdr := make([]byte, 4+len(x.pathBytes)+8)
		binary.LittleEndian.PutUint32(hdr[0:4], uint32(len(x.pathBytes)))
		copy(hdr[4:4+len(x.pathBytes)], x.pathBytes)
		binary.LittleEndian.PutUint64(hdr[4+len(x.pathBytes):], uint64(x.size))
		if _, err := w.Write(hdr); err != nil {
			return err
		}
		if err := copyOne(x); err != nil {
			return err
		}
	}
	return nil
}

func prepareVolumeSource(files []InputFile, useComp bool) (*volumeSource, error) {
	if len(files) == 0 {
		return nil, errors.New("no input files provided")
	}
	var entries []preparedEntry
	isBundle := len(files) > 1
	bundleHasher := sha256.New()
	seenRel := make(map[string]bool)
	buf := make([]byte, ChunkSize)
	defer Zeroize(buf)

	for _, in := range files {
		rel := SanitizeRelPath(in.RelPath)
		if rel == "file.bin" && in.RelPath == "" {
			rel = SanitizeRelPath(filepath.Base(in.DiskPath))
		}
		st, err := os.Lstat(in.DiskPath)
		if err != nil {
			return nil, err
		}
		if !st.Mode().IsRegular() {
			return nil, fmt.Errorf("non-regular input rejected: %s", in.DiskPath)
		}
		sz := st.Size()
		pb := []byte(rel)
		if len(pb) == 0 || len(pb) > 4096 {
			return nil, fmt.Errorf("bundle path length out of range (1..4096): %q", rel)
		}
		if isBundle {
			kl := strings.ToLower(rel)
			if seenRel[kl] {
				return nil, fmt.Errorf("duplicate bundle entry %q", rel)
			}
			seenRel[kl] = true
		}
		if isBundle {
			hdr := make([]byte, 4+len(pb)+8)
			binary.LittleEndian.PutUint32(hdr[0:4], uint32(len(pb)))
			copy(hdr[4:4+len(pb)], pb)
			binary.LittleEndian.PutUint64(hdr[4+len(pb):], uint64(sz))
			bundleHasher.Write(hdr)
		}
		f, err := os.Open(in.DiskPath)
		if err != nil {
			return nil, err
		}
		fh := sha256.New()
		for {
			n, rErr := io.ReadFull(f, buf)
			if n > 0 {
				fh.Write(buf[:n])
				if isBundle {
					bundleHasher.Write(buf[:n])
				}
			}
			if rErr == io.EOF || rErr == io.ErrUnexpectedEOF {
				break
			}
			if rErr != nil {
				f.Close()
				return nil, rErr
			}
		}
		f.Close()
		entries = append(entries, preparedEntry{
			diskPath:  in.DiskPath,
			relPath:   rel,
			pathBytes: pb,
			size:      sz,
			preSha256: hex.EncodeToString(fh.Sum(nil)),
			modTime:   st.ModTime(),
		})
	}

	var uncompTotal int64
	seekIndex := make([]ManifestEntry, 0, len(entries))
	if !isBundle {
		uncompTotal = entries[0].size
		seekIndex = append(seekIndex, ManifestEntry{
			Path:   entries[0].relPath,
			Offset: 0,
			Size:   entries[0].size,
			Sha256: entries[0].preSha256,
		})
	} else {
		for _, e := range entries {
			dataOff := uncompTotal + int64(4+len(e.pathBytes)+8)
			seekIndex = append(seekIndex, ManifestEntry{
				Path:   e.relPath,
				Offset: dataOff,
				Size:   e.size,
				Sha256: e.preSha256,
			})
			uncompTotal = dataOff + e.size
		}
	}

	effectiveComp := useComp
	compAutoSkipped := false
	if effectiveComp && uncompTotal > 4096 {
		pr, pw := io.Pipe()
		sampleDone := make(chan struct{})
		go func() {
			defer close(sampleDone)
			err := streamRawEntries(entries, pw)
			_ = pw.CloseWithError(err)
		}()
		sample := make([]byte, 65536)
		nSample, err := io.ReadFull(pr, sample)
		_ = pr.Close()
		<-sampleDone
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
			Zeroize(sample)
			return nil, err
		}
		var compSample bytes.Buffer
		fw, err := flate.NewWriter(&compSample, flate.DefaultCompression)
		if err != nil {
			Zeroize(sample)
			return nil, err
		}
		_, wErr := fw.Write(sample[:nSample])
		cErr := fw.Close()
		if wErr != nil || cErr != nil {
			Zeroize(sample)
			if wErr != nil {
				return nil, wErr
			}
			return nil, cErr
		}
		Zeroize(sample)
		if compSample.Len() >= (nSample*97)/100 {
			effectiveComp = false
			compAutoSkipped = true
		}
	}

	vs := &volumeSource{
		entries:         entries,
		effectiveComp:   effectiveComp,
		compAutoSkipped: compAutoSkipped,
		totalPlainBytes: uncompTotal,
	}

	if effectiveComp {
		if uncompTotal <= 67108864 {
			var cb bytes.Buffer
			fw, err := flate.NewWriter(&cb, flate.DefaultCompression)
			if err != nil {
				return nil, err
			}
			if err := streamRawEntries(entries, fw); err != nil {
				_ = fw.Close()
				return nil, err
			}
			if err := fw.Close(); err != nil {
				return nil, err
			}
			vs.compMemBuf = cb.Bytes()
			vs.totalPlainBytes = int64(len(vs.compMemBuf))
		} else {
			var cw countingWriter
			fw, err := flate.NewWriter(&cw, flate.DefaultCompression)
			if err != nil {
				return nil, err
			}
			if err := streamRawEntries(entries, fw); err != nil {
				_ = fw.Close()
				return nil, err
			}
			if err := fw.Close(); err != nil {
				return nil, err
			}
			vs.totalPlainBytes = cw.n
		}
	}

	if !isBundle {
		sz := vs.totalPlainBytes
		origSz := uncompTotal
		vs.meta = &Manifest{
			Fmt:        "XQR2",
			Mode:       "single",
			Name:       filepath.Base(entries[0].relPath),
			Size:       &sz,
			OrigSize:   &origSz,
			Compressed: effectiveComp,
			Sha256:     entries[0].preSha256,
		}
	} else {
		cnt := len(entries)
		totSz := vs.totalPlainBytes
		origTotSz := uncompTotal
		idx := seekIndex
		if effectiveComp {
			idx = []ManifestEntry{}
			vs.indexNotice = "bundle seek index omitted (compression enabled)"
		}
		vs.meta = &Manifest{
			Fmt:           "XQR2",
			Mode:          "bundle",
			Count:         &cnt,
			TotalSize:     &totSz,
			OrigTotalSize: &origTotSz,
			Compressed:    effectiveComp,
			Sha256:        hex.EncodeToString(bundleHasher.Sum(nil)),
			Index:         idx,
		}
		if !effectiveComp && len(vs.meta.Index) > 0 {
			if packed, err := PackFixedMetadata(vs.meta); err != nil {
				vs.meta.Index = []ManifestEntry{}
				vs.indexNotice = "bundle seek index omitted (metadata exceeds 16 KB limit)"
			} else {
				Zeroize(packed)
			}
		}
	}
	return vs, nil
}

type joinedPipeReader struct {
	*io.PipeReader
	done chan struct{}
}

func (j *joinedPipeReader) Close() error { err := j.PipeReader.Close(); <-j.done; return err }

func (vs *volumeSource) openStream() (io.ReadCloser, error) {
	if vs.effectiveComp {
		if vs.compMemBuf != nil {
			return io.NopCloser(bytes.NewReader(vs.compMemBuf)), nil
		}
		pr, pw := io.Pipe()
		done := make(chan struct{})
		go func() {
			defer close(done)
			fw, err := flate.NewWriter(pw, flate.DefaultCompression)
			if err != nil {
				_ = pw.CloseWithError(err)
				return
			}
			if err := streamRawEntries(vs.entries, fw); err != nil {
				_ = fw.Close()
				_ = pw.CloseWithError(err)
				return
			}
			_ = pw.CloseWithError(fw.Close())
		}()
		return &joinedPipeReader{PipeReader: pr, done: done}, nil
	}
	pr, pw := io.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		err := streamRawEntries(vs.entries, pw)
		_ = pw.CloseWithError(err)
	}()
	return &joinedPipeReader{PipeReader: pr, done: done}, nil
}

func encryptVolumeStream(vs *volumeSource, metaKey, dataKey []byte, metaAad, chunkPrefix string, eccEnabled bool, out io.Writer, stage string, cb func(string, int64, int64)) (int64, error) {
	metaPlain, err := PackFixedMetadata(vs.meta)
	if err != nil {
		return 0, err
	}
	var metaIv [12]byte
	if _, err := rand.Read(metaIv[:]); err != nil {
		Zeroize(metaPlain)
		return 0, err
	}
	metaEnc, err := gcmSeal(metaKey, metaIv[:], metaPlain, []byte(metaAad))
	Zeroize(metaPlain)
	if err != nil {
		return 0, err
	}
	metaRaw := make([]byte, 12+len(metaEnc))
	copy(metaRaw[0:12], metaIv[:])
	copy(metaRaw[12:], metaEnc)
	metaDisk := EncodeDiskBlock(metaRaw, eccEnabled)
	if _, err := out.Write(metaDisk); err != nil {
		Zeroize(metaRaw)
		return 0, err
	}
	written := int64(len(metaDisk))
	Zeroize(metaRaw)

	streamReader, err := vs.openStream()
	if err != nil {
		return written, err
	}
	defer streamReader.Close()

	buf := make([]byte, ChunkSize)
	defer Zeroize(buf)
	var processed int64
	var idx uint32

	for {
		n, rErr := io.ReadFull(streamReader, buf)
		if rErr != nil && !errors.Is(rErr, io.EOF) && !errors.Is(rErr, io.ErrUnexpectedEOF) {
			return written, rErr
		}
		if n == 0 && !(vs.totalPlainBytes == 0 && idx == 0) {
			break
		}
		processed += int64(n)
		isLast := processed >= vs.totalPlainBytes
		var iv [12]byte
		if _, err := rand.Read(iv[:]); err != nil {
			return written, err
		}
		ct, err := gcmSeal(dataKey, iv[:], buf[:n], MakeChunkAad(chunkPrefix, idx, isLast))
		idx++
		if err != nil {
			return written, err
		}
		rawChunk := make([]byte, 12+len(ct))
		copy(rawChunk[0:12], iv[:])
		copy(rawChunk[12:], ct)
		diskChunk := EncodeDiskBlock(rawChunk, eccEnabled)
		if _, err := out.Write(diskChunk); err != nil {
			Zeroize(rawChunk)
			return written, err
		}
		written += int64(len(diskChunk))
		Zeroize(rawChunk)
		if cb != nil {
			cb(stage, processed, vs.totalPlainBytes)
		}
		if isLast {
			break
		}
	}
	if processed != vs.totalPlainBytes {
		return written, fmt.Errorf("encrypted stream truncated (expected %d bytes, processed %d)", vs.totalPlainBytes, processed)
	}
	return written, nil
}

func writeRandomNoise(w io.Writer, count int64) error {
	if count <= 0 {
		return nil
	}
	buf := make([]byte, 65536)
	defer Zeroize(buf)
	rem := count
	for rem > 0 {
		step := int64(len(buf))
		if rem < step {
			step = rem
		}
		if _, err := rand.Read(buf[:step]); err != nil {
			return err
		}
		if _, err := w.Write(buf[:step]); err != nil {
			return err
		}
		rem -= step
	}
	return nil
}

func EncryptArchive(opts EncryptOptions) (*EncryptResult, error) {
	outClean := filepath.Clean(opts.OutputPath)
	outInfo, outErr := os.Stat(outClean)
	for _, inf := range append(append([]InputFile{}, opts.OuterFiles...), opts.HiddenFiles...) {
		inClean := filepath.Clean(inf.DiskPath)
		if outClean == inClean {
			return nil, fmt.Errorf("output path %q cannot overwrite input file %q", opts.OutputPath, inf.DiskPath)
		}
		if outErr == nil {
			if inInfo, inErr := os.Stat(inClean); inErr == nil && os.SameFile(outInfo, inInfo) {
				return nil, fmt.Errorf("output path %q points to input file %q", opts.OutputPath, inf.DiskPath)
			}
		}
	}
	if st, err := os.Lstat(opts.OutputPath); err == nil {
		if !opts.Overwrite {
			return nil, fmt.Errorf("output file %q already exists (use -f to overwrite)", opts.OutputPath)
		}
		if st.IsDir() {
			return nil, fmt.Errorf("cannot overwrite directory %q", opts.OutputPath)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	decoy := len(opts.HiddenFiles) > 0
	if opts.ModeCode == 0 {
		if len(opts.RecipientPubs) > 0 && opts.OuterPassword != "" {
			opts.ModeCode = 3
		} else if len(opts.RecipientPubs) > 0 {
			opts.ModeCode = 2
		} else {
			opts.ModeCode = 1
		}
	}
	if decoy && opts.EccEnabled {
		return nil, errors.New("hidden decoy volume cannot use RS-ECC (syndromes at 1 MB alignment leak decoy); pass --no-ecc")
	}
	if decoy && opts.HiddenModeCode == 0 {
		opts.HiddenModeCode = opts.ModeCode
	}
	if decoy && opts.HiddenModeCode == 2 && opts.HiddenPassword != "" {
		return nil, errors.New("hidden mode 2 (X25519-only) cannot use a hidden password; use mode 3 (hybrid)")
	}
	if opts.KdfCode == 0 {
		opts.KdfCode = 1
	}
	iter := KdfIterations(opts.KdfCode)

	var kfDigest []byte
	if opts.KeyfilePath != "" {
		kf, err := os.Open(opts.KeyfilePath)
		if err != nil {
			return nil, err
		}
		kfDigest, err = DeriveKeyfileDigest512(kf)
		kf.Close()
		if err != nil {
			return nil, err
		}
		defer Zeroize(kfDigest)
	}

	var outerSalt, hiddenSalt [16]byte
	if _, err := rand.Read(outerSalt[:]); err != nil {
		return nil, err
	}
	if _, err := rand.Read(hiddenSalt[:]); err != nil {
		return nil, err
	}

	outerSource, err := prepareVolumeSource(opts.OuterFiles, opts.Compress)
	if err != nil {
		return nil, err
	}
	defer outerSource.cleanup()

	actualComp := outerSource.effectiveComp
	var hiddenSource *volumeSource
	if decoy {
		hiddenSource, err = prepareVolumeSource(opts.HiddenFiles, opts.Compress)
		if err != nil {
			return nil, err
		}
		defer hiddenSource.cleanup()
	}

	hdr48, err := BuildHeader(opts.ModeCode, opts.KdfCode, actualComp, opts.EccEnabled, outerSalt, hiddenSalt)
	if err != nil {
		return nil, err
	}

	var outerFek [32]byte
	if _, err := rand.Read(outerFek[:]); err != nil {
		return nil, err
	}
	defer Zeroize(outerFek[:])

	outerKeyring, err := BuildKeyring(outerFek[:], opts.ModeCode, outerSalt[:], iter, opts.OuterPassword, kfDigest, opts.RecipientPubs, "OUT", hdr48)
	if err != nil {
		return nil, err
	}
	if opts.SignerPrivKey != "" {
		if err := SignManifest(opts.SignerPrivKey, hdr48, outerSource.meta); err != nil {
			return nil, err
		}
	}
	outerMetaKey, outerDataKey, err := ExpandFekKeys(outerFek[:], outerSalt[:])
	if err != nil {
		return nil, err
	}
	defer Zeroize(outerMetaKey)
	defer Zeroize(outerDataKey)

	outDir := filepath.Dir(opts.OutputPath)
	var createdDirs []string
	committed := false
	defer func() {
		if !committed {
			rollbackDirs(createdDirs)
		}
	}()
	if err := ensureDirTracked(outDir, &createdDirs); err != nil {
		return nil, err
	}
	tmpFile, err := createTempTracked(outDir, ".xqr-tmp-*")
	if err != nil {
		return nil, err
	}
	tmpPath := tmpFile.Name()
	defer func() {
		if tmpFile != nil {
			_ = tmpFile.Close()
		}
		if !committed {
			_ = os.Remove(tmpPath)
		}
		UnregisterTempFile(tmpPath)
	}()

	vaultHasher := sha256.New()
	teeOut := io.MultiWriter(tmpFile, vaultHasher)
	var totalWritten int64

	hdrDisk := EncodeHeaderBlock(hdr48, opts.EccEnabled)
	if _, err := teeOut.Write(hdrDisk); err != nil {
		return nil, err
	}
	totalWritten += int64(len(hdrDisk))

	outerKrDisk := EncodeDiskBlock(outerKeyring, opts.EccEnabled)
	if _, err := teeOut.Write(outerKrDisk); err != nil {
		return nil, err
	}
	totalWritten += int64(len(outerKrDisk))

	wOuter, err := encryptVolumeStream(outerSource, outerMetaKey, outerDataKey, "XQR2:OUTER-META", "XQR2:OUT:", opts.EccEnabled, teeOut, "OUTER", opts.ProgressCb)
	if err != nil {
		return nil, err
	}
	totalWritten += wOuter

	if decoy {
		remAlign := (HiddenAlign - (totalWritten % HiddenAlign)) % HiddenAlign
		if err := writeRandomNoise(teeOut, remAlign); err != nil {
			return nil, err
		}
		totalWritten += remAlign

		var hiddenFek [32]byte
		if _, err := rand.Read(hiddenFek[:]); err != nil {
			return nil, err
		}
		defer Zeroize(hiddenFek[:])

		hidRecips := opts.RecipientPubs
		if opts.HiddenModeCode == 1 {
			hidRecips = nil
		}
		hiddenKeyring, err := BuildKeyring(hiddenFek[:], opts.HiddenModeCode, hiddenSalt[:], iter, opts.HiddenPassword, kfDigest, hidRecips, "HID", hdr48)
		if err != nil {
			return nil, err
		}
		if opts.SignerPrivKey != "" {
			if err := SignManifest(opts.SignerPrivKey, hdr48, hiddenSource.meta); err != nil {
				return nil, err
			}
		}
		hiddenMetaKey, hiddenDataKey, err := ExpandFekKeys(hiddenFek[:], hiddenSalt[:])
		if err != nil {
			return nil, err
		}
		defer Zeroize(hiddenMetaKey)
		defer Zeroize(hiddenDataKey)

		hidKrDisk := EncodeDiskBlock(hiddenKeyring, opts.EccEnabled)
		if _, err := teeOut.Write(hidKrDisk); err != nil {
			return nil, err
		}
		totalWritten += int64(len(hidKrDisk))

		wHidden, err := encryptVolumeStream(hiddenSource, hiddenMetaKey, hiddenDataKey, "XQR2:HIDDEN-META", "XQR2:HID:", opts.EccEnabled, teeOut, "HIDDEN", opts.ProgressCb)
		if err != nil {
			return nil, err
		}
		totalWritten += wHidden
	}

	effBucket := opts.BucketSize
	var autoPadReason string
	if effBucket <= 0 {
		if decoy {
			effBucket = HiddenAlign
			autoPadReason = "auto 1 MB (hidden decoy plausibility shield)"
		} else if actualComp {
			effBucket = 65536
			autoPadReason = "auto 64 KB (compression oracle shield)"
		}
	}
	if effBucket > 0 {
		remBucket := (effBucket - (totalWritten % effBucket)) % effBucket
		if err := writeRandomNoise(teeOut, remBucket); err != nil {
			return nil, err
		}
		totalWritten += remBucket
	}

	if err := tmpFile.Sync(); err != nil {
		return nil, err
	}
	if err := tmpFile.Close(); err != nil {
		tmpFile = nil
		return nil, err
	}
	tmpFile = nil
	if err := commitSingleFileTracked(tmpPath, opts.OutputPath, !opts.Overwrite, createdDirs); err != nil {
		return nil, err
	}
	syncParentDir(filepath.Dir(opts.OutputPath))
	committed = true

	idxNotice := outerSource.indexNotice
	if hiddenSource != nil && hiddenSource.indexNotice != "" {
		if idxNotice != "" {
			idxNotice += "; "
		}
		idxNotice += "hidden: " + hiddenSource.indexNotice
	}
	res := &EncryptResult{
		OutputPath:      opts.OutputPath,
		VaultSize:       totalWritten,
		PostSha256:      hex.EncodeToString(vaultHasher.Sum(nil)),
		OuterMeta:       outerSource.meta,
		CompAutoSkipped: outerSource.compAutoSkipped,
		EffectiveBucket: effBucket,
		AutoPadReason:   autoPadReason,
		IndexNotice:     idxNotice,
	}
	if decoy {
		res.HiddenMeta = hiddenSource.meta
	}
	return res, nil
}

type unlockedVolume struct {
	hdr           *Header
	volumeKind    string
	meta          *Manifest
	metaKey       []byte
	dataKey       []byte
	chunkOffset   int64
	chunkPrefix   string
	compressed    bool
	signed        bool
	signerPub     string
	trustedMatch  *bool
	repairedBytes int
}

func (uv *unlockedVolume) zeroize() {
	Zeroize(uv.metaKey)
	Zeroize(uv.dataKey)
}

func readDiskBlockAt(f *os.File, fileSize, offset int64, expectedRawLen int, eccEnabled bool) ([]byte, int, error) {
	diskLen := int64(expectedRawLen)
	if eccEnabled {
		diskLen = int64(RsEncodedLen(expectedRawLen))
	}
	if offset+diskLen > fileSize {
		return nil, 0, errors.New("truncated .xqr envelope block")
	}
	raw := make([]byte, diskLen)
	if _, err := f.ReadAt(raw, offset); err != nil {
		return nil, 0, err
	}
	return DecodeDiskBlock(raw, expectedRawLen, eccEnabled)
}

func unwrapX25519Slots(keyring368 []byte, privKey *ecdh.PrivateKey, pkR32, hybridPass []byte, volumePrefix string, hdr48 [48]byte) []byte {
	for i := 0; i < V2SlotCount; i++ {
		base := i * V2SlotLen
		ephPub, err := ecdh.X25519().NewPublicKey(keyring368[base : base+32])
		if err != nil {
			continue
		}
		ss32, err := privKey.ECDH(ephPub)
		if err != nil {
			continue
		}
		kek, err := deriveX25519Kek(ss32, keyring368[base:base+32], pkR32, hybridPass)
		Zeroize(ss32)
		if err != nil {
			continue
		}
		fek, err := gcmOpen(kek, keyring368[base+32:base+44], keyring368[base+44:base+92], MakeSlotAad(volumePrefix, i, hdr48))
		Zeroize(kek)
		if err == nil {
			return fek
		}
	}
	return nil
}

func unlockVolume(f *os.File, fileSize int64, password string, kfDigest []byte, privKeyStr, trustedSigner string, probeHidden bool) (*unlockedVolume, error) {
	hdr, afterHdrOff, err := ReadArchiveHeader(f, fileSize)
	if err != nil {
		return nil, err
	}
	repaired := hdr.RepairedHdr
	krDiskLen := int64(V2KeyringLen)
	metaDiskLen := int64(12 + V2MetaCipherLen)
	if hdr.EccEnabled {
		krDiskLen = int64(RsEncodedLen(V2KeyringLen))
		metaDiskLen = int64(RsEncodedLen(12 + V2MetaCipherLen))
	}

	outerKr, repKr, outerErr := readDiskBlockAt(f, fileSize, afterHdrOff, V2KeyringLen, hdr.EccEnabled)
	if outerErr != nil && (!probeHidden || (password == "" && strings.TrimSpace(privKeyStr) == "")) {
		return nil, outerErr
	}
	if outerErr == nil {
		repaired += repKr
	}
	if !probeHidden && outerErr == nil {
		if fek, err := UnwrapKeyring(outerKr, hdr.ModeCode, hdr.OuterSalt[:], hdr.Iterations, password, kfDigest, privKeyStr, "OUT", hdr.Raw48); err == nil {
			defer Zeroize(fek)
			metaKey, dataKey, err := ExpandFekKeys(fek, hdr.OuterSalt[:])
			if err != nil {
				return nil, err
			}
			metaBlk, repMeta, err := readDiskBlockAt(f, fileSize, afterHdrOff+krDiskLen, 12+V2MetaCipherLen, hdr.EccEnabled)
			if err != nil {
				Zeroize(metaKey)
				Zeroize(dataKey)
				return nil, err
			}
			plainMeta, err := gcmOpen(metaKey, metaBlk[:12], metaBlk[12:], []byte("XQR2:OUTER-META"))
			if err != nil {
				Zeroize(metaKey)
				Zeroize(dataKey)
				return nil, err
			}
			meta, err := UnpackFixedMetadata(plainMeta)
			Zeroize(plainMeta)
			if err != nil {
				Zeroize(metaKey)
				Zeroize(dataKey)
				return nil, err
			}
			signed, sigPub, err := VerifyManifest(hdr.Raw48, meta)
			if err != nil {
				Zeroize(metaKey)
				Zeroize(dataKey)
				return nil, err
			}
			var trustedMatch *bool
			if signed && strings.TrimSpace(trustedSigner) != "" {
				m := strings.TrimSpace(trustedSigner) == sigPub
				trustedMatch = &m
			}
			return &unlockedVolume{
				hdr:           hdr,
				volumeKind:    "OUTER",
				meta:          meta,
				metaKey:       metaKey,
				dataKey:       dataKey,
				chunkOffset:   afterHdrOff + krDiskLen + metaDiskLen,
				chunkPrefix:   "XQR2:OUT:",
				compressed:    meta.Compressed,
				signed:        signed,
				signerPub:     sigPub,
				trustedMatch:  trustedMatch,
				repairedBytes: repaired + repMeta,
			}, nil
		}
	}

	if probeHidden && (password != "" || strings.TrimSpace(privKeyStr) != "") {
		var hidPassKek []byte
		if password != "" {
			hidPassKek, err = derivePassRaw(password, hdr.HiddenSalt[:], kfDigest, hdr.Iterations)
			if err != nil {
				return nil, err
			}
			defer Zeroize(hidPassKek)
		}
		var privKey *ecdh.PrivateKey
		var pkR32 []byte
		if strings.TrimSpace(privKeyStr) != "" {
			var pErr error
			privKey, pkR32, pErr = ParseX25519Priv(privKeyStr)
			if pErr != nil {
				return nil, pErr
			}
		}

		maxPos := fileSize - (krDiskLen + metaDiskLen)
		for pos := int64(HiddenAlign); pos <= maxPos; pos += HiddenAlign {
			hKr, hRepKr, err := readDiskBlockAt(f, fileSize, pos, V2KeyringLen, hdr.EccEnabled)
			if err != nil {
				continue
			}
			if len(hKr) < V2KeyringLen {
				continue
			}
			var hFek []byte
			if privKey != nil {
				if hidPassKek != nil {
					hFek = unwrapX25519Slots(hKr, privKey, pkR32, hidPassKek, "HID", hdr.Raw48)
				} else {
					hFek = unwrapX25519Slots(hKr, privKey, pkR32, nil, "HID", hdr.Raw48)
				}
			}
			if hFek == nil && hidPassKek != nil {
				if fek, oErr := gcmOpen(hidPassKek, hKr[32:44], hKr[44:92], MakeSlotAad("HID", 0, hdr.Raw48)); oErr == nil {
					hFek = fek
				}
			}
			if hFek == nil {
				continue
			}
			metaKey, dataKey, err := ExpandFekKeys(hFek, hdr.HiddenSalt[:])
			Zeroize(hFek)
			if err != nil {
				continue
			}
			hMetaBlk, hRepMeta, err := readDiskBlockAt(f, fileSize, pos+krDiskLen, 12+V2MetaCipherLen, hdr.EccEnabled)
			if err != nil {
				Zeroize(metaKey)
				Zeroize(dataKey)
				continue
			}
			plainMeta, err := gcmOpen(metaKey, hMetaBlk[:12], hMetaBlk[12:], []byte("XQR2:HIDDEN-META"))
			if err != nil {
				Zeroize(metaKey)
				Zeroize(dataKey)
				continue
			}
			meta, err := UnpackFixedMetadata(plainMeta)
			Zeroize(plainMeta)
			if err != nil {
				Zeroize(metaKey)
				Zeroize(dataKey)
				continue
			}
			signed, sigPub, err := VerifyManifest(hdr.Raw48, meta)
			if err != nil {
				Zeroize(metaKey)
				Zeroize(dataKey)
				return nil, err
			}
			var trustedMatch *bool
			if signed && strings.TrimSpace(trustedSigner) != "" {
				m := strings.TrimSpace(trustedSigner) == sigPub
				trustedMatch = &m
			}
			return &unlockedVolume{
				hdr:           hdr,
				volumeKind:    "HIDDEN",
				meta:          meta,
				metaKey:       metaKey,
				dataKey:       dataKey,
				chunkOffset:   pos + krDiskLen + metaDiskLen,
				chunkPrefix:   "XQR2:HID:",
				compressed:    meta.Compressed,
				signed:        signed,
				signerPub:     sigPub,
				trustedMatch:  trustedMatch,
				repairedBytes: hdr.RepairedHdr + hRepKr + hRepMeta,
			}, nil
		}
	}
	if outerErr != nil {
		return nil, outerErr
	}
	return nil, errors.New("decryption failed: invalid credentials or hidden probe disabled")
}

func InspectArchive(archivePath, password, keyfilePath, privKeyStr, trustedSigner string, probeHidden bool) (*InspectResult, error) {
	f, err := os.Open(archivePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	hdr, _, err := ReadArchiveHeader(f, st.Size())
	if err != nil {
		return nil, err
	}
	res := &InspectResult{
		Header:        hdr,
		FileSize:      st.Size(),
		RepairedBytes: hdr.RepairedHdr,
	}
	if password == "" && strings.TrimSpace(privKeyStr) == "" {
		return res, nil
	}
	var kfDigest []byte
	if keyfilePath != "" {
		kf, err := os.Open(keyfilePath)
		if err != nil {
			return nil, err
		}
		kfDigest, err = DeriveKeyfileDigest512(kf)
		kf.Close()
		if err != nil {
			return nil, err
		}
		defer Zeroize(kfDigest)
	}
	uv, err := unlockVolume(f, st.Size(), password, kfDigest, privKeyStr, trustedSigner, probeHidden)
	if err != nil {
		return nil, err
	}
	defer uv.zeroize()
	res.Unlocked = true
	res.VolumeKind = uv.volumeKind
	res.Meta = uv.meta
	res.Signed = uv.signed
	res.SignerPub = uv.signerPub
	res.TrustedMatch = uv.trustedMatch
	res.RepairedBytes = uv.repairedBytes
	return res, nil
}

type limitedWriter struct {
	w       io.Writer
	written int64
	max     int64
}

func (lw *limitedWriter) Write(p []byte) (int, error) {
	if lw.max < 0 {
		return 0, errors.New("invalid negative --max-size limit")
	}
	if lw.max > 0 && int64(len(p)) > lw.max-lw.written {
		return 0, fmt.Errorf("actual output exceeds --max-size (%d bytes)", lw.max)
	}
	n, err := lw.w.Write(p)
	lw.written += int64(n)
	return n, err
}

func DecryptArchive(opts DecryptOptions) (*DecryptResult, error) {
	f, err := os.Open(opts.ArchivePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	var kfDigest []byte
	if opts.KeyfilePath != "" {
		kf, err := os.Open(opts.KeyfilePath)
		if err != nil {
			return nil, err
		}
		kfDigest, err = DeriveKeyfileDigest512(kf)
		kf.Close()
		if err != nil {
			return nil, err
		}
		defer Zeroize(kfDigest)
	}

	uv, err := unlockVolume(f, st.Size(), opts.Password, kfDigest, opts.PrivKeyStr, opts.TrustedSigner, opts.ProbeHidden)
	if err != nil {
		return nil, err
	}
	defer uv.zeroize()

	if wantSigner := strings.TrimSpace(opts.TrustedSigner); wantSigner != "" {
		if !uv.signed {
			return nil, errors.New("trusted signer (-t) required, but archive is unsigned")
		}
		if uv.trustedMatch == nil || !*uv.trustedMatch {
			return nil, fmt.Errorf("trusted signer mismatch: signed by %s, expected %s", uv.signerPub, wantSigner)
		}
	}

	var expectedUncomp int64
	if uv.meta.Mode == "single" {
		if uv.meta.OrigSize == nil || *uv.meta.OrigSize < 0 {
			return nil, errors.New("corrupted single-file original size in manifest")
		}
		expectedUncomp = *uv.meta.OrigSize
	} else if uv.meta.Mode == "bundle" {
		if uv.meta.OrigTotalSize == nil || *uv.meta.OrigTotalSize < 0 {
			return nil, errors.New("corrupted bundle original size in manifest")
		}
		expectedUncomp = *uv.meta.OrigTotalSize
	} else {
		return nil, fmt.Errorf("unsupported volume mode: %s", uv.meta.Mode)
	}

	effectiveMax := opts.MaxUncompressedSize
	if effectiveMax == 0 && uv.compressed && opts.MaxCompressedSize > 0 {
		effectiveMax = opts.MaxCompressedSize
	}
	if !uv.compressed && expectedUncomp > st.Size() {
		return nil, fmt.Errorf("uncompressed manifest size (%d bytes) exceeds archive file size (%d bytes)", expectedUncomp, st.Size())
	}
	if effectiveMax > 0 && expectedUncomp > effectiveMax {
		if opts.MaxUncompressedSize == 0 && uv.compressed {
			return nil, fmt.Errorf("compressed volume uncompressed size (%d bytes) exceeds safety cap (%d bytes); re-run with --max-size <size> or --max-size 0", expectedUncomp, effectiveMax)
		}
		return nil, fmt.Errorf("uncompressed size (%d bytes) exceeds --max-size (%d bytes)", expectedUncomp, effectiveMax)
	}
	expectedCipherPlain := uv.meta.StreamBytes()
	if expectedCipherPlain < 0 {
		return nil, errors.New("corrupted encrypted stream size in manifest")
	}
	pr, pw := io.Pipe()
	decErrCh := make(chan error, 1)

	go func() {
		off := uv.chunkOffset
		var idx uint32
		var decTotal int64
		for decTotal < expectedCipherPlain || (expectedCipherPlain == 0 && idx == 0) {
			rem := expectedCipherPlain - decTotal
			plainLen := int64(ChunkSize)
			if rem < plainLen {
				plainLen = rem
			}
			rawChunkLen := int(12 + plainLen + 16)
			blk, rep, err := readDiskBlockAt(f, st.Size(), off, rawChunkLen, uv.hdr.EccEnabled)
			if err != nil {
				_ = pw.CloseWithError(err)
				decErrCh <- err
				return
			}
			uv.repairedBytes += rep
			diskLen := int64(rawChunkLen)
			if uv.hdr.EccEnabled {
				diskLen = int64(RsEncodedLen(rawChunkLen))
			}
			off += diskLen
			isLast := (decTotal + plainLen) >= expectedCipherPlain
			plain, err := gcmOpen(uv.dataKey, blk[:12], blk[12:], MakeChunkAad(uv.chunkPrefix, idx, isLast))
			Zeroize(blk)
			idx++
			if err != nil {
				_ = pw.CloseWithError(err)
				decErrCh <- err
				return
			}
			decTotal += int64(len(plain))
			if _, err := pw.Write(plain); err != nil {
				Zeroize(plain)
				decErrCh <- err
				return
			}
			Zeroize(plain)
			if opts.ProgressCb != nil {
				opts.ProgressCb(uv.volumeKind, decTotal, expectedCipherPlain)
			}
			if isLast {
				break
			}
		}
		_ = pw.Close()
		decErrCh <- nil
	}()

	var plainStream io.Reader = pr
	var flateReader io.ReadCloser
	var bReader *boundedReader
	if uv.compressed {
		flateReader = flate.NewReader(pr)
		bReader = &boundedReader{r: flateReader, max: expectedUncomp}
		plainStream = bReader
	}
	streamClosed := false
	var joinedErr error
	closeStream := func() error {
		if !streamClosed {
			streamClosed = true
			if flateReader != nil {
				_ = flateReader.Close()
			}
			_ = pr.Close()
			joinedErr = <-decErrCh
		}
		return joinedErr
	}
	defer closeStream()

	decHasher := sha256.New()
	teeStream := io.TeeReader(plainStream, decHasher)
	var writtenFiles []string

	if uv.meta.Mode == "single" {
		cleanName := filepath.Base(SanitizeRelPath(uv.meta.Name))
		targetPath := opts.OutputPath
		if targetPath == "" {
			targetPath = "xevqor." + cleanName
		} else if strings.HasSuffix(targetPath, "/") || strings.HasSuffix(targetPath, string(os.PathSeparator)) {
			targetPath = filepath.Join(targetPath, "xevqor."+cleanName)
		} else if stOut, err := os.Stat(targetPath); err == nil && stOut.IsDir() {
			targetPath = filepath.Join(targetPath, "xevqor."+cleanName)
		}
		if filepath.Clean(targetPath) == filepath.Clean(opts.ArchivePath) {
			_ = pr.Close()
			return nil, fmt.Errorf("output %q cannot overwrite input archive", targetPath)
		}
		if tInfo, tErr := os.Stat(targetPath); tErr == nil && os.SameFile(st, tInfo) {
			_ = pr.Close()
			return nil, fmt.Errorf("output %q points to input archive", targetPath)
		}
		if !opts.Overwrite {
			if _, err := os.Lstat(targetPath); err == nil {
				_ = pr.Close()
				return nil, fmt.Errorf("output file %q already exists (use -f to overwrite)", targetPath)
			}
		}
		outDir := filepath.Dir(targetPath)
		var createdDirs []string
		singleCommitted := false
		defer func() {
			if !singleCommitted {
				rollbackDirs(createdDirs)
			}
		}()
		if err := ensureDirTracked(outDir, &createdDirs); err != nil {
			_ = pr.Close()
			return nil, err
		}
		tmpOut, err := createTempTracked(outDir, ".xqr-dec-*")
		if err != nil {
			_ = pr.Close()
			return nil, err
		}
		tmpOutPath := tmpOut.Name()
		copyBuf := make([]byte, ChunkSize)
		lw := &limitedWriter{w: tmpOut, max: effectiveMax}
		_, copyErr := io.CopyBuffer(lw, teeStream, copyBuf)
		Zeroize(copyBuf)
		syncErr := tmpOut.Sync()
		closeErr := tmpOut.Close()
		streamErr := closeStream()
		if streamErr != nil && !errors.Is(streamErr, io.ErrClosedPipe) {
			_ = os.Remove(tmpOutPath)
			UnregisterTempFile(tmpOutPath)
			return nil, streamErr
		}
		for _, e := range []error{copyErr, syncErr, closeErr} {
			if e != nil {
				_ = os.Remove(tmpOutPath)
				UnregisterTempFile(tmpOutPath)
				return nil, e
			}
		}
		if bReader != nil && bReader.read != expectedUncomp {
			_ = os.Remove(tmpOutPath)
			UnregisterTempFile(tmpOutPath)
			return nil, errors.New("decompressed stream size mismatch with manifest")
		}
		verifiedHex := hex.EncodeToString(decHasher.Sum(nil))
		if uv.meta.Sha256 != "" && verifiedHex != uv.meta.Sha256 {
			_ = os.Remove(tmpOutPath)
			UnregisterTempFile(tmpOutPath)
			return nil, errors.New("internal sha-256 parity mismatch")
		}
		if err := commitSingleFileTracked(tmpOutPath, targetPath, !opts.Overwrite, createdDirs); err != nil {
			_ = os.Remove(tmpOutPath)
			UnregisterTempFile(tmpOutPath)
			return nil, err
		}
		syncParentDir(filepath.Dir(targetPath))
		singleCommitted = true
		writtenFiles = append(writtenFiles, targetPath)
	} else {
		if uv.meta.Count == nil || *uv.meta.Count <= 0 {
			return nil, errors.New("corrupted bundle count")
		}
		outDir := opts.OutputPath
		if outDir == "" {
			outDir = "xevqor.bundle.extracted"
		}
		bundleOK := false
		type stagedBundleFile struct{ tmp, dst string }
		var staged []stagedBundleFile
		var backups []backupEntry
		var newFiles []string
		var createdDirs []string
		defer func() {
			if bundleOK {
				for j := len(backups) - 1; j >= 0; j-- {
					_ = os.Remove(backups[j].bak)
					UnregisterTempFile(backups[j].bak)
				}
				return
			}
			var tmps []string
			for _, sf := range staged {
				tmps = append(tmps, sf.tmp)
			}
			rollbackBundle(tmps, newFiles, backups, createdDirs)
		}()
		ensureDir := func(dir string) error { return ensureDirTracked(dir, &createdDirs) }
		if err := ensureDir(outDir); err != nil {
			_ = pr.Close()
			return nil, err
		}
		absRoot, err := filepath.Abs(outDir)
		if err != nil {
			_ = pr.Close()
			return nil, err
		}
		var totalBundleWritten int64
		seenDst := make(map[string]bool)
		copyBuf := make([]byte, ChunkSize)
		defer Zeroize(copyBuf)

		for i := 0; i < *uv.meta.Count; i++ {
			var lenBuf [4]byte
			if _, err := io.ReadFull(teeStream, lenBuf[:]); err != nil {
				_ = pr.Close()
				return nil, err
			}
			pathLen := binary.LittleEndian.Uint32(lenBuf[:])
			if pathLen == 0 || pathLen > 4096 {
				_ = pr.Close()
				return nil, errors.New("invalid bundle path length")
			}
			pathBytes := make([]byte, pathLen)
			if _, err := io.ReadFull(teeStream, pathBytes); err != nil {
				_ = pr.Close()
				return nil, err
			}
			relPath := SanitizeRelPath(string(pathBytes))
			var szBuf [8]byte
			if _, err := io.ReadFull(teeStream, szBuf[:]); err != nil {
				_ = pr.Close()
				return nil, err
			}
			fSize := binary.LittleEndian.Uint64(szBuf[:])
			if fSize > math.MaxInt64 {
				return nil, errors.New("bundle entry size overflows int64")
			}
			targetPath := filepath.Join(absRoot, filepath.FromSlash(relPath))
			sep := string(os.PathSeparator)
			if absRoot != sep && !strings.HasPrefix(targetPath, absRoot+sep) && targetPath != absRoot {
				return nil, errors.New("blocked unsafe bundle path")
			}
			keyDst := strings.ToLower(targetPath)
			if seenDst[keyDst] {
				return nil, fmt.Errorf("duplicate bundle entry %q", relPath)
			}
			seenDst[keyDst] = true
			if filepath.Clean(targetPath) == filepath.Clean(opts.ArchivePath) {
				_ = pr.Close()
				return nil, fmt.Errorf("bundle entry %q cannot overwrite input archive", targetPath)
			}
			if tInfo, tErr := os.Stat(targetPath); tErr == nil && os.SameFile(st, tInfo) {
				_ = pr.Close()
				return nil, fmt.Errorf("bundle entry %q points to input archive", targetPath)
			}
			if !opts.Overwrite {
				if _, err := os.Lstat(targetPath); err == nil {
					_ = pr.Close()
					return nil, fmt.Errorf("output file %q already exists (use -f to overwrite)", targetPath)
				}
			}
			if err := ensureDir(filepath.Dir(targetPath)); err != nil {
				_ = pr.Close()
				return nil, err
			}
			tmpF, err := createTempTracked(filepath.Dir(targetPath), ".xqr-dec-*")
			if err != nil {
				_ = pr.Close()
				return nil, err
			}
			tmpPath := tmpF.Name()
			lw := &limitedWriter{w: tmpF, written: totalBundleWritten, max: effectiveMax}
			nCopied, copyErr := io.CopyBuffer(lw, io.LimitReader(teeStream, int64(fSize)), copyBuf)
			syncErr := tmpF.Sync()
			closeErr := tmpF.Close()
			if copyErr != nil {
				_ = os.Remove(tmpPath)
				UnregisterTempFile(tmpPath)
				if sErr := closeStream(); sErr != nil && !errors.Is(sErr, io.ErrClosedPipe) {
					return nil, sErr
				}
				return nil, copyErr
			}
			for _, e := range []error{syncErr, closeErr} {
				if e != nil {
					_ = os.Remove(tmpPath)
					UnregisterTempFile(tmpPath)
					return nil, e
				}
			}
			if uint64(nCopied) != fSize {
				_ = os.Remove(tmpPath)
				UnregisterTempFile(tmpPath)
				_ = pr.Close()
				return nil, fmt.Errorf("truncated bundle entry %q (expected %d bytes, got %d)", relPath, fSize, nCopied)
			}
			totalBundleWritten = lw.written
			staged = append(staged, stagedBundleFile{tmp: tmpPath, dst: targetPath})
		}
		if _, err := io.Copy(io.Discard, teeStream); err != nil {
			_ = pr.Close()
			return nil, err
		}
		if streamErr := closeStream(); streamErr != nil {
			return nil, streamErr
		}
		if bReader != nil && bReader.read != expectedUncomp {
			return nil, errors.New("decompressed bundle size mismatch with manifest")
		}
		verifiedHex := hex.EncodeToString(decHasher.Sum(nil))
		if uv.meta.Sha256 != "" && verifiedHex != uv.meta.Sha256 {
			return nil, errors.New("internal bundle sha-256 parity mismatch")
		}
		if opts.Overwrite {
			for _, sf := range staged {
				if ds, le := os.Lstat(sf.dst); le == nil && ds.IsDir() {
					return nil, fmt.Errorf("cannot overwrite directory %q", sf.dst)
				}
			}
		}
		syncDirs := make(map[string]bool)
		for _, sf := range staged {
			hadBackup := false
			if opts.Overwrite {
				if ds, le := os.Lstat(sf.dst); le == nil {
					if ds.IsDir() {
						return nil, fmt.Errorf("cannot overwrite directory %q", sf.dst)
					}
					bf, be := createTempTracked(filepath.Dir(sf.dst), ".xqr-bak-*")
					if be != nil {
						return nil, be
					}
					bp := bf.Name()
					_ = bf.Close()
					if re := stageBackup(sf.dst, bp); re != nil {
						return nil, re
					}
					backups = append(backups, backupEntry{bak: bp, dst: sf.dst})
					hadBackup = true
				}
			}
			if err := commitStagedFile(sf.tmp, sf.dst, hadBackup); err != nil {
				return nil, err
			}
			if !hadBackup {
				newFiles = append(newFiles, sf.dst)
			}
			syncDirs[filepath.Dir(sf.dst)] = true
			writtenFiles = append(writtenFiles, sf.dst)
		}
		for d := range syncDirs {
			syncParentDir(d)
		}
		if !finalizeBundle(backups, newFiles, createdDirs) {
			return nil, errShuttingDown
		}
		bundleOK = true
	}

	return &DecryptResult{
		VolumeKind:    uv.volumeKind,
		Meta:          uv.meta,
		VerifiedHex:   hex.EncodeToString(decHasher.Sum(nil)),
		Signed:        uv.signed,
		SignerPub:     uv.signerPub,
		TrustedMatch:  uv.trustedMatch,
		RepairedBytes: uv.repairedBytes,
		OutputFiles:   writtenFiles,
	}, nil
}
