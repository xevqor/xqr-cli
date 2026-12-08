# xqr — XEVQOR XQR2 Vault CLI

**Trust-No-One Client-Side Cryptography** — Standalone, zero-dependency Go CLI compatible with [xevqor.org/encrypt](https://xevqor.org/encrypt/).

## Features
- **Wire-Compatible `XQR2` (`v0x02`) & Legacy `XQR!` Read Support**: Interoperable between CLI and web PWA.
- **Zero-Leak Random Output Naming**: Defaults to `xevqorvault<6-digit-CSPRNG>.xqr` when `-o` is omitted; original filenames remain sealed inside the encrypted manifest.
- **Envelope-AEAD & Hybrid KDF**: `AES-256-GCM` (10 MB streaming chunks), `PBKDF2-SHA512` (1.2M / 3.0M `--max` iterations) + `HKDF-SHA512`, `X25519` (`xqrpk1_`/`xqrsk1_`) with UKS binding, optional keyfile `HMAC-SHA512`, and `Ed25519` Sealed Sender (`xqrsig1_`).
- **Plausible Deniability & ECC**: Dual-volume `--hidden`, fixed bucket `--pad`, and optional `RS(255,48)` + 256-way interleaved `RS(255,223)` self-healing error correction.

## Quick Start
```bash
xqr enc secret.pdf
xqr dec xevqorvault123456.xqr
xqr key -o my.key
xqr key sign -o sig.key
xqr enc decoy/ -r pub.key -s sig.key --hidden secret/ --pad 10M -o vault.xqr
xqr dec vault.xqr -i my.key -t sig_pub.key --hidden
```

## Reproducible Build & Verification
```bash
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o xqr ./cmd/xqr
sha256sum -c SHA256SUMS.txt
```

## License
MIT — see `LICENSE`.
