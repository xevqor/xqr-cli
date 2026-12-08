package xqr2

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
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
	priv := ed25519.NewKeyFromSeed(seed)
	Zeroize(seed)
	defer Zeroize(priv)
	pub := priv.Public().(ed25519.PublicKey)
	sig := ed25519.Sign(priv, BuildSenderTranscript(hdr48, m.Sha256))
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
	if !ed25519.Verify(ed25519.PublicKey(pubRaw), BuildSenderTranscript(hdr48, m.Sha256), sigBytes) {
		return false, "", errors.New("ed25519 sender signature verification failed")
	}
	return true, m.SigPub, nil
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
	var m Manifest
	if err := json.Unmarshal(plain[2:2+n], &m); err != nil {
		return nil, err
	}
	if m.Fmt != "XQR2" {
		return nil, errors.New("invalid XQR2 metadata")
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
