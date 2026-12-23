package xqr2

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/sha512"
	"errors"
	"io"
)

const (
	ChunkSize       = 10 * 1024 * 1024
	V2HeaderLen     = 48
	V2SlotCount     = 4
	V2SlotLen       = 92
	V2KeyringLen    = V2SlotCount * V2SlotLen
	V2MetaFixedLen  = 16384
	V2MetaCipherLen = V2MetaFixedLen + 16
	HiddenAlign     = 1048576
)

type Header struct {
	Ver         byte
	ModeCode    byte
	KdfCode     byte
	Iterations  int
	EccEnabled  bool
	Compressed  bool
	SlotCount   int
	OuterSalt   [16]byte
	HiddenSalt  [16]byte
	Raw48       [48]byte
	RepairedHdr int
}

func Zeroize(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func KdfIterations(kdfCode byte) int {
	if kdfCode == 2 {
		return 3000000
	}
	return 1200000
}

func DeriveKeyfileDigest512(r io.Reader) ([]byte, error) {
	buf := make([]byte, ChunkSize)
	defer Zeroize(buf)
	var digests [][]byte
	for {
		n, err := io.ReadFull(r, buf)
		if n > 0 {
			sum := sha512.Sum512(buf[:n])
			d := make([]byte, 64)
			copy(d, sum[:])
			digests = append(digests, d)
		}
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			break
		}
		if err != nil {
			return nil, err
		}
	}
	if len(digests) == 0 {
		return nil, errors.New("keyfile is empty (0 bytes)")
	}
	if len(digests) == 1 {
		return digests[0], nil
	}
	h := sha512.New()
	for _, d := range digests {
		h.Write(d)
		Zeroize(d)
	}
	return h.Sum(nil), nil
}

func derivePassRaw(password string, salt []byte, kfDigest512 []byte, iter int) ([]byte, error) {
	ikm := []byte(password)
	if len(kfDigest512) > 0 {
		mac := hmac.New(sha512.New, kfDigest512)
		mac.Write(ikm)
		Zeroize(ikm)
		ikm = mac.Sum(nil)
	}
	defer Zeroize(ikm)
	return pbkdf2.Key(sha512.New, string(ikm), salt, iter, 32)
}

func deriveX25519Kek(ss32, pkE32, pkR32, hybridPass32 []byte) ([]byte, error) {
	ikm := make([]byte, 0, len(ss32)+len(hybridPass32))
	ikm = append(ikm, ss32...)
	info := "XQR2:X25519-KEK"
	if len(hybridPass32) > 0 {
		ikm = append(ikm, hybridPass32...)
		info = "XQR2:HYBRID-X25519-KEK"
	}
	defer Zeroize(ikm)
	var salt64 [64]byte
	copy(salt64[:32], pkE32)
	copy(salt64[32:], pkR32)
	return hkdf.Key(sha512.New, ikm, salt64[:], info, 32)
}

func ExpandFekKeys(fek32, salt []byte) (metaKey, dataKey []byte, err error) {
	metaKey, err = hkdf.Key(sha512.New, fek32, salt, "XQR2:META-KEY", 32)
	if err != nil {
		return nil, nil, err
	}
	dataKey, err = hkdf.Key(sha512.New, fek32, salt, "XQR2:DATA-KEY", 32)
	if err != nil {
		Zeroize(metaKey)
		return nil, nil, err
	}
	return metaKey, dataKey, nil
}
