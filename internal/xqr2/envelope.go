package xqr2

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
)

func RsEncodedLen(rawLen int) int {
	return rsEncodedLen(rawLen)
}

func EncodeDiskBlock(raw []byte, eccEnabled bool) []byte {
	if !eccEnabled {
		return raw
	}
	return rsEncodeInterleaved(raw)
}

func DecodeDiskBlock(disk []byte, expectedRawLen int, eccEnabled bool) ([]byte, int, error) {
	if !eccEnabled {
		if len(disk) != expectedRawLen {
			return nil, 0, errors.New("unexpected .xqr block size")
		}
		return disk, 0, nil
	}
	return rsDecodeInterleaved(disk, expectedRawLen)
}

func BuildHeader(modeCode, kdfCode byte, compFlag, eccFlag bool, outerSalt, hiddenSalt [16]byte) ([48]byte, error) {
	var hdr [48]byte
	copy(hdr[0:4], "XQR2")
	hdr[4] = 0x02
	hdr[5] = modeCode
	hdr[6] = kdfCode
	flags := byte(0x01) | ((4 & 0x07) << 5)
	if eccFlag {
		flags |= 0x02
	}
	if compFlag {
		flags |= 0x10
	}
	hdr[7] = flags
	copy(hdr[8:24], outerSalt[:])
	copy(hdr[24:40], hiddenSalt[:])
	crc := crc32.ChecksumIEEE(hdr[0:40])
	binary.LittleEndian.PutUint32(hdr[40:44], crc)
	if _, err := rand.Read(hdr[44:48]); err != nil {
		return hdr, err
	}
	return hdr, nil
}

func EncodeHeaderBlock(hdr48 [48]byte, eccEnabled bool) []byte {
	if !eccEnabled {
		out := make([]byte, 48)
		copy(out, hdr48[:])
		return out
	}
	return rsEncodeBlock(hdr48[:], 207, rsGen207)
}

func ParseHeader(hdr48 [48]byte) (*Header, error) {
	if string(hdr48[0:4]) != "XQR2" {
		return nil, errors.New("not a valid .xqr envelope header")
	}
	if hdr48[4] != 0x02 {
		return nil, fmt.Errorf("unsupported .xqr revision (%d)", hdr48[4])
	}
	expectedCrc := binary.LittleEndian.Uint32(hdr48[40:44])
	actualCrc := crc32.ChecksumIEEE(hdr48[0:40])
	if expectedCrc != actualCrc {
		return nil, errors.New("corrupted .xqr public header (crc32 mismatch)")
	}
	if hdr48[5] < 1 || hdr48[5] > 3 {
		return nil, fmt.Errorf("unsupported .xqr auth mode (0x%02x)", hdr48[5])
	}
	if hdr48[6] < 1 || hdr48[6] > 2 {
		return nil, fmt.Errorf("unsupported .xqr kdf profile (0x%02x)", hdr48[6])
	}
	flags := hdr48[7]
	slotCount := int((flags >> 5) & 0x07)
	if slotCount == 0 {
		slotCount = 1
	}
	h := &Header{
		Ver:        hdr48[4],
		ModeCode:   hdr48[5],
		KdfCode:    hdr48[6],
		Iterations: KdfIterations(hdr48[6]),
		EccEnabled: (flags & 0x02) != 0,
		Compressed: (flags & 0x10) != 0,
		SlotCount:  slotCount,
		Raw48:      hdr48,
	}
	copy(h.OuterSalt[:], hdr48[8:24])
	copy(h.HiddenSalt[:], hdr48[24:40])
	return h, nil
}

func minEnvelopeSize(eccEnabled bool) int64 {
	if eccEnabled {
		return int64(255 + RsEncodedLen(V2KeyringLen) + RsEncodedLen(12+V2MetaCipherLen))
	}
	return int64(48 + V2KeyringLen + 12 + V2MetaCipherLen)
}

func ReadArchiveHeader(rs io.ReadSeeker, fileSize int64) (*Header, int64, error) {
	if fileSize <= 0 {
		return nil, 0, errors.New("empty .xqr archive (0 bytes)")
	}
	if fileSize < 48 {
		return nil, 0, fmt.Errorf("truncated .xqr archive (%d bytes < 48-byte header)", fileSize)
	}
	var rsHdrErr error
	if fileSize >= 255 {
		if _, err := rs.Seek(0, io.SeekStart); err != nil {
			return nil, 0, err
		}
		first255 := make([]byte, 255)
		if _, err := io.ReadFull(rs, first255); err == nil {
			dec, rep, err := rsDecodeBlock(first255, 207)
			if err != nil {
				rsHdrErr = err
			} else if len(dec) == 48 {
				var hdr48 [48]byte
				copy(hdr48[:], dec)
				if h, err := ParseHeader(hdr48); err == nil && h.EccEnabled {
					if fileSize < minEnvelopeSize(true) {
						return nil, 0, errors.New("truncated rs-ecc .xqr envelope (missing keyring or metadata)")
					}
					h.RepairedHdr = rep
					return h, 255, nil
				} else if err != nil {
					rsHdrErr = err
				}
			}
		}
	}
	if _, err := rs.Seek(0, io.SeekStart); err != nil {
		return nil, 0, err
	}
	var hdr48 [48]byte
	if _, err := io.ReadFull(rs, hdr48[:]); err != nil {
		return nil, 0, err
	}
	if string(hdr48[0:4]) == "XQR!" {
		return nil, 48, errors.New("legacy XQR v1 archive detected")
	}
	h, err := ParseHeader(hdr48)
	if err != nil {
		if rsHdrErr != nil {
			return nil, 0, fmt.Errorf("%v (rs-ecc header recovery failed: %v)", err, rsHdrErr)
		}
		return nil, 0, err
	}
	if h.EccEnabled {
		return nil, 0, errors.New("truncated or unrecoverable rs-ecc .xqr header")
	}
	if fileSize < minEnvelopeSize(false) {
		return nil, 0, errors.New("truncated .xqr envelope (missing keyring or metadata)")
	}
	return h, 48, nil
}

func MakeSlotAad(volumePrefix string, slotIdx int, hdr48 [48]byte) []byte {
	prefix := fmt.Sprintf("XQR2:SLOT:%s:%d:", volumePrefix, slotIdx)
	out := make([]byte, len(prefix)+37)
	copy(out, prefix)
	copy(out[len(prefix):len(prefix)+5], hdr48[0:5])
	copy(out[len(prefix)+5:], hdr48[8:40])
	return out
}

func gcmSeal(key32, iv12, plain, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key32)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return aead.Seal(nil, iv12, plain, aad), nil
}

func gcmOpen(key32, iv12, ctWithTag, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key32)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return aead.Open(nil, iv12, ctWithTag, aad)
}

func BuildKeyring(fek32 []byte, modeCode byte, salt []byte, iter int, password string, kfDigest512 []byte, recipientPubs []string, volumePrefix string, hdr48 [48]byte) ([]byte, error) {
	keyring := make([]byte, V2KeyringLen)
	if _, err := rand.Read(keyring); err != nil {
		return nil, err
	}
	if modeCode == 1 {
		kek, err := derivePassRaw(password, salt, kfDigest512, iter)
		if err != nil {
			return nil, err
		}
		defer Zeroize(kek)
		var wrapIv [12]byte
		if _, err := rand.Read(wrapIv[:]); err != nil {
			return nil, err
		}
		wrapped, err := gcmSeal(kek, wrapIv[:], fek32, MakeSlotAad(volumePrefix, 0, hdr48))
		if err != nil {
			return nil, err
		}
		copy(keyring[32:44], wrapIv[:])
		copy(keyring[44:92], wrapped)
		return keyring, nil
	}
	if len(recipientPubs) == 0 || len(recipientPubs) > V2SlotCount {
		return nil, errors.New("recipient count must be 1..4")
	}
	var hybridPass []byte
	if modeCode == 3 {
		var err error
		hybridPass, err = derivePassRaw(password, salt, kfDigest512, iter)
		if err != nil {
			return nil, err
		}
		defer Zeroize(hybridPass)
	}
	for i, pubStr := range recipientPubs {
		pubKey, pkR32, err := ParseX25519Pub(pubStr)
		if err != nil {
			return nil, err
		}
		ephPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		pkE32 := ephPriv.PublicKey().Bytes()
		ss32, err := ephPriv.ECDH(pubKey)
		if err != nil {
			return nil, err
		}
		kek, err := deriveX25519Kek(ss32, pkE32, pkR32, hybridPass)
		Zeroize(ss32)
		if err != nil {
			return nil, err
		}
		var wrapIv [12]byte
		if _, err := rand.Read(wrapIv[:]); err != nil {
			Zeroize(kek)
			return nil, err
		}
		wrapped, err := gcmSeal(kek, wrapIv[:], fek32, MakeSlotAad(volumePrefix, i, hdr48))
		Zeroize(kek)
		if err != nil {
			return nil, err
		}
		base := i * V2SlotLen
		copy(keyring[base:base+32], pkE32)
		copy(keyring[base+32:base+44], wrapIv[:])
		copy(keyring[base+44:base+92], wrapped)
	}
	return keyring, nil
}
