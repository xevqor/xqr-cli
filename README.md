# xqr - XEVQOR XQR2 Vault CLI

Standalone, zero-dependency Go CLI compatible with [xevqor.org/encrypt](https://xevqor.org/encrypt/).

## Quick Start
```bash
xqr enc secret.pdf
xqr dec xevqorvault123456.xqr
xqr key -o my.key
xqr key sign -o sig.key
xqr enc decoy/ -r my.key -s sig.key --hidden secret/ --pad 10M -o vault.xqr
xqr enc report.pdf -r my.key -p -o hybrid.xqr
xqr dec vault.xqr -i my.key -t sig.key --hidden --max-size 500M
```

## Security Hygiene & Environment
- Prefer key files (-i my.key) over passing raw xqrsk1_* tokens on the CLI.
- Environment variables: XQR_PASS, XQR_HIDDEN_PASS, and XQR_SK.

## Build & Verify
```bash
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o xqr ./cmd/xqr
sha256sum -c SHA256SUMS.txt
```
