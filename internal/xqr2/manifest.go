package xqr2

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"strings"
)

type ManifestEntry struct {
	Path   string `json:"p"`
	Offset int64  `json:"o"`
	Size   int64  `json:"s"`
	Sha256 string `json:"h"`
}

type Manifest struct {
	Fmt           string          `json:"fmt"`
	Mode          string          `json:"mode"`
	Name          string          `json:"name,omitempty"`
	Size          *int64          `json:"size,omitempty"`
	OrigSize      *int64          `json:"origSize,omitempty"`
	Count         *int            `json:"count,omitempty"`
	TotalSize     *int64          `json:"totalSize,omitempty"`
	OrigTotalSize *int64          `json:"origTotalSize,omitempty"`
	Compressed    bool            `json:"compressed"`
	Sha256        string          `json:"sha256"`
	Index         []ManifestEntry `json:"index,omitempty"`
	SigPub        string          `json:"sigPub,omitempty"`
	Sig           string          `json:"sig,omitempty"`
}

func (m *Manifest) StreamBytes() int64 {
	if m.Mode == "bundle" && m.TotalSize != nil {
		return *m.TotalSize
	}
	if m.Size != nil {
		return *m.Size
	}
	return 0
}

func BuildSenderTranscript(hdr48 [48]byte, payloadSha256 string) []byte {
	prefix := "XEVQOR-ED25519-SEALED-SENDER-V1"
	out := make([]byte, len(prefix)+37+len(payloadSha256))
	p := copy(out, prefix)
	p += copy(out[p:], hdr48[0:5])
	p += copy(out[p:], hdr48[8:40])
	copy(out[p:], payloadSha256)
	return out
}

func CanonicalizeManifest(m *Manifest) ([]byte, error) {
	if m == nil {
		return nil, errors.New("nil manifest")
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil {
		return nil, err
	}
	delete(obj, "sig")
	delete(obj, "sigPub")
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(obj); err != nil {
		return nil, err
	}
	return unescapeLineSeps(bytes.TrimSuffix(buf.Bytes(), []byte("\n"))), nil
}

func BuildSenderTranscriptV2(hdr48 [48]byte, m *Manifest) ([]byte, error) {
	canon, err := CanonicalizeManifest(m)
	if err != nil {
		return nil, err
	}
	if len(canon) > 1<<20 {
		return nil, errors.New("manifest transcript exceeds maximum size")
	}
	prefix := "XEVQOR-ED25519-SEALED-SENDER-V2"
	out := make([]byte, len(prefix)+37+len(canon))
	p := copy(out, prefix)
	p += copy(out[p:], hdr48[0:5])
	p += copy(out[p:], hdr48[8:40])
	copy(out[p:], canon)
	return out, nil
}

func SignManifest(privKeyStr string, hdr48 [48]byte, m *Manifest) error {
	clean := strings.TrimSpace(privKeyStr)
	if clean == "" {
		return nil
	}
	if !strings.HasPrefix(clean, "xqrsigsk1_") {
		return errors.New("signer private key must start with xqrsigsk1_")
	}
	seed, err := b64u.DecodeString(clean[10:])
	if err != nil || len(seed) != 32 {
		Zeroize(seed)
		return errors.New("invalid ed25519 signer key length")
	}
	transcript, err := BuildSenderTranscriptV2(hdr48, m)
	if err != nil {
		Zeroize(seed)
		return err
	}
	priv := ed25519.NewKeyFromSeed(seed)
	Zeroize(seed)
	defer Zeroize(priv)
	pub := priv.Public().(ed25519.PublicKey)
	sig := ed25519.Sign(priv, transcript)
	m.SigPub = "xqrsigpk1_" + b64u.EncodeToString(pub)
	m.Sig = b64u.EncodeToString(sig)
	return nil
}

func VerifyManifest(hdr48 [48]byte, m *Manifest) (bool, string, error) {
	if m.Sig == "" && m.SigPub == "" {
		return false, "", nil
	}
	if m.Sig == "" || !strings.HasPrefix(m.SigPub, "xqrsigpk1_") {
		return false, "", errors.New("corrupted sealed sender signature metadata")
	}
	pubRaw, err := b64u.DecodeString(m.SigPub[10:])
	if err != nil || len(pubRaw) != 32 {
		return false, "", errors.New("invalid ed25519 signer public key")
	}
	sigBytes, err := b64u.DecodeString(m.Sig)
	if err != nil || len(sigBytes) != 64 {
		return false, "", errors.New("invalid ed25519 signature length")
	}
	canonPub := "xqrsigpk1_" + b64u.EncodeToString(pubRaw)
	pub := ed25519.PublicKey(pubRaw)
	t2, err := BuildSenderTranscriptV2(hdr48, m)
	if err == nil && ed25519.Verify(pub, t2, sigBytes) {
		return true, canonPub, nil
	}
	if ed25519.Verify(pub, BuildSenderTranscript(hdr48, m.Sha256), sigBytes) {
		return true, canonPub, nil
	}
	return false, "", errors.New("ed25519 sender signature verification failed")
}

func PackFixedMetadata(m *Manifest) ([]byte, error) {
	jb, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	if len(jb)+2 > V2MetaFixedLen {
		return nil, errors.New("metadata exceeds 16384B limit")
	}
	block := make([]byte, V2MetaFixedLen)
	if _, err := rand.Read(block); err != nil {
		return nil, err
	}
	binary.LittleEndian.PutUint16(block[0:2], uint16(len(jb)))
	copy(block[2:2+len(jb)], jb)
	return block, nil
}

func UnpackFixedMetadata(plain []byte) (*Manifest, error) {
	if len(plain) != V2MetaFixedLen {
		return nil, errors.New("invalid meta block size")
	}
	n := int(binary.LittleEndian.Uint16(plain[0:2]))
	if n < 2 || n+2 > V2MetaFixedLen {
		return nil, errors.New("corrupted meta length")
	}
	raw := plain[2 : 2+n]
	top, err := checkStrictObj(raw, manifestKeys)
	if err != nil {
		return nil, err
	}
	if ir, ok := top["index"]; ok && string(bytes.TrimSpace(ir)) != "null" {
		var items []json.RawMessage
		if err := json.Unmarshal(ir, &items); err != nil {
			return nil, err
		}
		for _, it := range items {
			if _, err := checkStrictObj(it, entryKeys); err != nil {
				return nil, err
			}
		}
	}
	var m Manifest
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return nil, err
	}
	if err := validateManifest(&m); err != nil {
		return nil, err
	}
	return &m, nil
}

func MakeChunkAad(prefix string, index uint32, isLast bool) []byte {
	out := make([]byte, len(prefix)+5)
	copy(out, prefix)
	binary.LittleEndian.PutUint32(out[len(prefix):len(prefix)+4], index)
	if isLast {
		out[len(prefix)+4] = 1
	}
	return out
}

var manifestKeys = map[string]bool{
	"fmt": true, "mode": true, "name": true, "size": true, "origSize": true,
	"count": true, "totalSize": true, "origTotalSize": true, "compressed": true,
	"sha256": true, "index": true, "sigPub": true, "sig": true,
}
var entryKeys = map[string]bool{"p": true, "o": true, "s": true, "h": true}

func isValidHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func validateManifest(m *Manifest) error {
	if m.Fmt != "XQR2" || (m.Mode != "single" && m.Mode != "bundle") {
		return errors.New("invalid XQR2 metadata")
	}
	for _, v := range []*int64{m.Size, m.OrigSize, m.TotalSize, m.OrigTotalSize} {
		if v != nil && *v < 0 {
			return errors.New("negative manifest size")
		}
	}
	if m.Count != nil && *m.Count <= 0 {
		return errors.New("invalid manifest count")
	}
	if m.Sha256 != "" && !isValidHex64(m.Sha256) {
		return errors.New("invalid manifest sha256")
	}
	if m.Mode == "single" && !m.Compressed && m.Size != nil && m.OrigSize != nil && *m.Size != *m.OrigSize {
		return errors.New("uncompressed single size mismatch")
	}
	if m.Mode == "bundle" && !m.Compressed && m.TotalSize != nil && m.OrigTotalSize != nil && *m.TotalSize != *m.OrigTotalSize {
		return errors.New("uncompressed bundle size mismatch")
	}
	if m.Mode == "bundle" && len(m.Index) > 0 && m.Count != nil && len(m.Index) != *m.Count {
		return errors.New("manifest index count mismatch")
	}
	var prevEnd int64
	for _, x := range m.Index {
		if x.Offset < 0 || x.Size < 0 || (x.Sha256 != "" && !isValidHex64(x.Sha256)) {
			return errors.New("invalid manifest index entry")
		}
		if m.Mode == "bundle" {
			if x.Offset < prevEnd || x.Offset > math.MaxInt64-x.Size {
				return errors.New("invalid manifest index range")
			}
			end := x.Offset + x.Size
			if m.OrigTotalSize != nil && end > *m.OrigTotalSize {
				return errors.New("manifest index exceeds bundle size")
			}
			prevEnd = end
		}
	}
	return nil
}

func unescapeLineSeps(b []byte) []byte {
	out := make([]byte, 0, len(b))
	for i := 0; i < len(b); i++ {
		if b[i] == '\\' && i+1 < len(b) {
			if b[i+1] == '\\' {
				out = append(out, '\\', '\\')
				i++
				continue
			}
			if i+6 <= len(b) && b[i+1] == 'u' && string(b[i+2:i+5]) == "202" && (b[i+5] == '8' || b[i+5] == '9') {
				out = append(out, 0xe2, 0x80, 0xa8+(b[i+5]-'8'))
				i += 5
				continue
			}
		}
		out = append(out, b[i])
	}
	return out
}

func checkStrictObj(b []byte, allowed map[string]bool) (map[string]json.RawMessage, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, errors.New("invalid JSON object")
	}
	out := make(map[string]json.RawMessage)
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return nil, err
		}
		k, ok := kt.(string)
		if !ok || !allowed[k] {
			return nil, errors.New("unexpected manifest key")
		}
		if _, dup := out[k]; dup {
			return nil, errors.New("duplicate manifest key")
		}
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, err
		}
		out[k] = raw
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') {
		return nil, errors.New("unterminated JSON object")
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("trailing manifest data")
	}
	return out, nil
}
