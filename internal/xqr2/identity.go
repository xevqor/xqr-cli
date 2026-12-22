package xqr2

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"
)

var b64u = base64.RawURLEncoding.Strict()

func ParseX25519Pub(s string) (*ecdh.PublicKey, []byte, error) {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, "xqrpk1_") {
		return nil, nil, errors.New("public key must start with xqrpk1_")
	}
	raw, err := b64u.DecodeString(s[7:])
	if err != nil || len(raw) != 32 {
		return nil, nil, errors.New("invalid xqrpk1_ key length")
	}
	pub, err := ecdh.X25519().NewPublicKey(raw)
	return pub, raw, err
}

func ParseX25519Priv(s string) (*ecdh.PrivateKey, []byte, error) {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, "xqrsk1_") {
		return nil, nil, errors.New("private key must start with xqrsk1_")
	}
	seed, err := b64u.DecodeString(s[7:])
	if err != nil || len(seed) != 32 {
		Zeroize(seed)
		return nil, nil, errors.New("invalid xqrsk1_ key length")
	}
	defer Zeroize(seed)
	priv, err := ecdh.X25519().NewPrivateKey(seed)
	if err != nil {
		return nil, nil, err
	}
	return priv, priv.PublicKey().Bytes(), nil
}

func GenerateX25519Pair() (string, string, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	rawPriv := priv.Bytes()
	defer Zeroize(rawPriv)
	return "xqrpk1_" + b64u.EncodeToString(priv.PublicKey().Bytes()), "xqrsk1_" + b64u.EncodeToString(rawPriv), nil
}

func GenerateEd25519Pair() (string, string, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	defer Zeroize(priv)
	seed := priv.Seed()
	defer Zeroize(seed)
	return "xqrsigpk1_" + b64u.EncodeToString(pub), "xqrsigsk1_" + b64u.EncodeToString(seed), nil
}

func UnwrapKeyring(keyring368 []byte, modeCode byte, salt []byte, iter int, password string, kfDigest512 []byte, privKeyStr string, volumePrefix string, hdr48 [48]byte) ([]byte, error) {
	if len(keyring368) != V2KeyringLen {
		return nil, errors.New("invalid keyring length")
	}
	if modeCode == 1 {
		if password == "" {
			return nil, errors.New("passphrase required")
		}
		kek, err := derivePassRaw(password, salt, kfDigest512, iter)
		if err != nil {
			return nil, err
		}
		defer Zeroize(kek)
		return gcmOpen(kek, keyring368[32:44], keyring368[44:92], MakeSlotAad(volumePrefix, 0, hdr48))
	}
	if modeCode == 3 && password == "" {
		return nil, errors.New("passphrase required for hybrid mode")
	}
	privKey, pkR32, err := ParseX25519Priv(privKeyStr)
	if err != nil {
		return nil, err
	}
	var hybridPass []byte
	if modeCode == 3 {
		hybridPass, err = derivePassRaw(password, salt, kfDigest512, iter)
		if err != nil {
			return nil, err
		}
		defer Zeroize(hybridPass)
	}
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
			return fek, nil
		}
	}
	return nil, errors.New("decryption failed: invalid credentials or recipient key")
}
