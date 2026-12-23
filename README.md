# xqr — XEVQOR XQR2 Vault CLI

**Standalone, zero-dependency Go command-line vault engine wire-compatible with [xevqor.org/encrypt](https://xevqor.org/encrypt).**

`xqr` seals, inspects, and unlocks `.xqr` (`XQR2` v0x02) Envelope-AEAD archives directly from Linux, macOS, Windows, and Android (Termux) terminals using only the Go standard library—zero third-party dependencies, zero network sockets, and zero telemetry *(legacy `XQR!` v0x01 read support, `RE-KEY SLOTS`, and `O(1)` RAM browser viewing remain exclusive to [xevqor.org/encrypt](https://xevqor.org/encrypt))*.

---

## Cryptographic Architecture

| Layer | Primitive & Parameters | Security Function |
| :--- | :--- | :--- |
| **Symmetric AEAD** | `AES-256-GCM` (10 MB / `10,485,760 B` chunks) | Authenticated encryption with 96-bit random IVs and AAD bound to volume kind, chunk index (`uint32LE`), and `isLast` flag. |
| **Key Derivation** | `PBKDF2-HMAC-SHA512` (`1,200,000` / `3,000,000` `--max`) | Passphrase stretching with best-effort buffer zeroization (subject to Go stdlib `pbkdf2.Key` string GC), optionally mixed with a keyfile (`-k`) via `HMAC-SHA512`. |
| **Asymmetric & Hybrid** | `RFC 7748 X25519` + `HKDF-SHA512` (UKS-bound) | Multi-recipient sealing (1–4 `xqrpk1_*` slots) or `Hybrid` (`0x03`) binding passphrase + X25519 simultaneously. |
| **Sealed Sender** | `RFC 8032 Ed25519` (`xqrsigpk1_*` / `xqrsigsk1_*`) | Signs `prefix + 37 immutable header bytes + plaintext SHA-256` inside the encrypted manifest (survives web keyring re-keying); fail-closed via `-t`. |
| **Bit-Rot Resilience** | `RS(255,48)` Header + 256-way `RS(255,223)` Stream | Enabled by default (`+14.3%` overhead); heals up to 103 header bytes and 16 corrupted bytes per 255-byte codeword. |
| **Plausible Deniability** | Dual-Volume (`--hidden`) + Bucket Padding (`--pad`) | Embeds an independent hidden volume at a `1 MB` boundary inside a single uniform-entropy container. |

---

## Installation & Verification (`v2.1.32`)

Download the static binary for your platform from [GitHub Releases (`v2.1.32`)](https://github.com/xevqor/xqr-cli/releases/tag/v2.1.32) and verify its digest against `SHA256SUMS.txt`:

| Platform | Binary Asset | SHA-256 Checksum (`v2.1.32`) |
| :--- | :--- | :--- |
| **Android (Termux ARM64)** | `xqr-android-arm64` | `b7e7be907471c1ef2f46d8f21c5f861142581498a44d51a968907c4b356bcc3a` |
| **Linux (x86_64)** | `xqr-linux-amd64` | `aeb385647de0ad76d39c82f9023cd0cbfcffa95ce64cdaa296a27c09498f1ec4` |
| **Linux (ARM64)** | `xqr-linux-arm64` | `73bd1b7036e7eff49e3d808ac014bf2af2b8a6e37a5cc3d138373c6605a0ceda` |
| **macOS (Apple Silicon)** | `xqr-macos-arm64` | `770bd969bdb7b2518d9e5e1de82221b577c6e10099b617f412418e1f836d61c4` |
| **macOS (Intel x86_64)** | `xqr-macos-amd64` | `8fe0a1afa959738b05a8f4d9ab114fad17577813338c51e384b0c15cb2af374a` |
| **Windows (x86_64)** | `xqr-windows-amd64.exe` | `c978de77baf92f4282de32f4beda1fc0362cc3349e095f21029e02bff6bfc4ab` |

### Quick Install & Provenance Verification

```bash
# Android (Termux)
curl -fLO https://github.com/xevqor/xqr-cli/releases/download/v2.1.32/xqr-android-arm64 && chmod +x xqr-android-arm64 && mv xqr-android-arm64 "$PREFIX/bin/xqr"

# Linux (x86_64)
curl -fLO https://github.com/xevqor/xqr-cli/releases/download/v2.1.32/xqr-linux-amd64 && chmod +x xqr-linux-amd64 && sudo mv xqr-linux-amd64 /usr/local/bin/xqr

# macOS (Apple Silicon)
curl -fLO https://github.com/xevqor/xqr-cli/releases/download/v2.1.32/xqr-macos-arm64 && chmod +x xqr-macos-arm64 && xattr -cr xqr-macos-arm64 && sudo mv xqr-macos-arm64 /usr/local/bin/xqr

# Windows (PowerShell)
curl.exe -fL https://github.com/xevqor/xqr-cli/releases/download/v2.1.32/xqr-windows-amd64.exe -o xqr.exe

# Verify checksums & Ed25519 Git tag signature (SHA256:MgGinAzd0JMr1mHeWICPGL3gjBFSAjKoHeHnE5QwSSU)
sha256sum -c SHA256SUMS.txt
echo '273756228+xevqor@users.noreply.github.com namespaces="git" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIG2SwP3qJ6lV1fmE3l4a1v/Za0ulcueqDrCa7Fnh3pvT' > allowed_signers
git -c gpg.ssh.allowedSignersFile=allowed_signers verify-tag v2.1.32
```

---

## Command Reference & Flags

### Subcommands & Auto-Shortcuts

| Command | Aliases | Description |
| :--- | :--- | :--- |
| `xqr enc <file/folder...>` | `e`, `encrypt` | Encrypts files or recursive trees into `xevqorvault<100000..999999>.xqr` (or `-o <path>`). |
| `xqr dec <vault.xqr>` | `d`, `decrypt` | Decrypts outer or `--hidden` volume, verifies Ed25519 signature (`-t`), repairs RS-ECC, and checks SHA-256. |
| `xqr key [sign]` | `k`, `keygen` | Mints an `X25519` keypair (`xqrpk1_*`/`xqrsk1_*`) or `Ed25519` keypair (`xqrsigpk1_*`/`xqrsigsk1_*`) (`0600`). |
| `xqr info <vault.xqr>` | `i`, `inspect` | Audits header CRC-32 / RS-ECC health, lock mode, KDF rounds, and (when unlocked) manifest & sender key. |
| `xqr <file>` / `xqr <vault.xqr>` | Auto-Shortcut | Encrypts non-`.xqr` paths to a random vault name, or decrypts `.xqr` archives to `xevqor.<name>`. |

### Common Flags & Environment Variables

| Flag / Variable | Purpose & Behavior |
| :--- | :--- |
| `-o <path>` | Explicit output file or directory (omitting `-o` on `enc` emits CSPRNG `xevqorvault<6-digits>.xqr`). |
| `-f`, `--force` | Allow overwriting an existing target or key file (never allows overwriting the active input archive). |
| `-r <pub/file>` | Recipient `X25519` public key (`xqrpk1_*` string or key file path; repeatable up to 4 recipients; repeat `-r` instead of comma-separating so paths with commas work). |
| `-p`, `--pass` | Require passphrase (enables `Hybrid` mode `0x03` when combined with `-r`). |
| `-i <priv/file>` | Your `X25519` private key (`xqrsk1_*` or key file path) for decryption. |
| `-k <file>` | Optional binary keyfile mixed into key derivation via `HMAC-SHA512`. |
| `-s <priv/file>` | Sign encrypted manifest with an `Ed25519` private key (`xqrsigsk1_*` or key file path). |
| `-t <pub/file>` | Verify trusted `Ed25519` sender public key (`xqrsigpk1_*` or key file path; fail-closed). |
| `--hidden <path>` | Embed an independent hidden volume during `enc` (requires `--no-ecc`), or unlock it during `dec` / `info`. |
| `--pad <size>` | Pad output vault size to a uniform bucket (defaults to auto `64 KB` when compressed, `1 MB` for `--hidden` decoy vaults). |
| `--max` / `--max-size <n>` | Paranoid `3,000,000` KDF rounds (`--max`); cap extraction size (default `4G` for compressed vaults; `0` = unlimited). |
| `-u` | Prompt for passphrase to unlock and inspect encrypted manifest metadata during `xqr info`. |
| `--no-ecc` / `--no-zip` | Disable default `RS(255,48)`+`RS(255,223)` ECC or internal `DEFLATE-RAW` stream compression (not `.zip` bundling). |
| `XQR_PASS`, `XQR_HIDDEN_PASS`, `XQR_SK` | Non-interactive environment credentials (prefer `-i my.key` over raw secret tokens in CLI flags). |

---

## Usage Examples

```bash
# 1. Quick encrypt (emits random xevqorvault<6-digits>.xqr) & decrypt (emits xevqor.secret.pdf)
xqr enc secret.pdf
xqr dec xevqorvault482910.xqr

# 2. Mint X25519 encryption keypair & Ed25519 Sealed Sender keypair (0600 permissions)
xqr key -o my.key
xqr key sign -o sig.key

# 3. Hybrid X25519 + Passphrase + Ed25519 signature + Hidden Volume + 10 MB bucket padding
xqr enc decoy/ -r my.key -p -s sig.key --hidden secret/ --no-ecc --pad 10M -o vault.xqr

# 4. Unlock hidden volume with fail-closed trusted sender verification
xqr dec vault.xqr -i my.key -t sig.key --hidden -o ./recovered

# 5. Inspect archive header without keys, or unlock hybrid manifest metadata (-u + -i)
xqr info vault.xqr
xqr info vault.xqr -u -i my.key -t sig.key
```

---

## XQR2 Wire Container Layout

| Offset (Raw / RS-ECC) | Size (Raw / RS-ECC) | Structure & Cryptographic Binding |
| :--- | :--- | :--- |
| `0x00` / `0x00` | `48 B` / `255 B` | **Public Header:** `"XQR2"` magic, version `0x02`, `modeCode`, `kdfCode`, feature flags, `outerSalt` (16 B), `hiddenSalt` (16 B), `CRC-32`, and 4 B nonce (`RS(255,48)` when ECC is active). |
| `0x30` / `0xFF` | `368 B` / `432 B` | **4-Slot Keyring:** Four fixed `92 B` slots (`32 B` ephemeral `pk_E` + `12 B` IV + `48 B` GCM-wrapped 32-byte FEK). Unused slots contain CSPRNG noise. |
| `0x1A0` / `0x2AF` | `16,412 B` / `18,780 B` | **Encrypted Manifest:** `12 B` IV + `16,384 B` padded JSON metadata (filenames, sizes, SHA-256 digest, sealed Ed25519 signature) + `16 B` GCM tag. |
| `0x41BC+` / `0x4C0B+` | `12 + c + 16 B` / chunk | **Payload Stream:** Sequential `10 MB` AES-256-GCM chunks (optionally `DEFLATE-RAW` compressed), interleaved with `RS(255,223)` when ECC is enabled. |
| Next `1 MB` boundary | Aligned region | **Hidden Volume & Bucket Tail:** Optional hidden volume aligned at `1,048,576 B` boundaries, followed by CSPRNG bucket padding (`--pad`). |

---

## Security Hardening & Build from Source

* **Non-Wire Security Hardening (`v2.1.32`):** Adds `shuttingDown` registry guards and race-safe cleanup, switches `cmdKey` to atomic symlink-safe `xqr2.WriteSecretFile` (temp `0600` + `Sync` + `Close` + rename; rejects directories and trailing separators) and `defaultVaultName` to `os.Lstat`, enforces `os.Lstat` no-clobber and non-`ErrNotExist` error propagation in `commitStagedFile`, `commitSingleFileTracked`, `ensureDirTracked`, and single-file `DecryptArchive`, and adds fail-fast directory overwrite checks plus tracked directory rollback (`rollbackDirs`) in `EncryptArchive`/`DecryptArchive` while preserving `.XQR` v2 wire parity.
* **Non-Wire Security Hardening (`v2.1.31`):** Switches `cmdKey` to `buildValueFlags(fs)` (fixing `--o` reordering) and adds `SyncParentDir` on key writes, separates backup/new-file signal registries (`stageBackup`, `commitStagedFile`, `claimBackup`, `claimBundleNew`) so `SIGINT`/`SIGTERM` restores `.xqr-bak-*` targets safely, pre-checks directory collisions before backups, guards `ensureDirTracked` against `os.ErrExist` races, moves `-r` to `pathList` (drops unused `stringList`), notes library `MaxCompressedSize` defaults in code comments, and aligns `allowed_signers` email with commit signing identity while preserving `.XQR` v2 wire parity.
* **Non-Wire Security Hardening (`v2.1.3`):** Rejects duplicate case-folded/sanitized bundle paths and paths outside `1..4096 B`, rejects explicit symlinks/FIFOs (skips non-regular entries during folder walk with warning) and `0`-byte keyfiles, adds TOCTOU `(size, modTime)` + streaming SHA-256 checks during encryption, enforces a default `4 GiB` cap for compressed vaults (`--max-size 0` disables; uncompressed vaults check `expected <= fileSize` post-AEAD), isolates `probeHidden` from outer unlocks, backs up targets for atomic rollback on `Overwrite=true` bundle failures, tracks created dirs for signal cleanup, adds parent-dir `fsync`, hardens `reorderFlags` (`--`), `pathList` (`--hidden` commas), `cmdInfo` (`-u` gating), fail-closed echo errors, and manifest invariants while preserving `.XQR` v2 wire parity.
* **Threat Model Notes (`XQR2`):** Public header ECC flag and `1 MB` decoy alignment remain observable (`--hidden` requires `--no-ecc`); header bytes `5..7` are outside AAD/transcript for web re-key compatibility; Go `Zeroize` is best-effort under GC; Ed25519 V2 signatures bind canonical JSON manifest transcripts.
* **Non-Wire Security Hardening (`v2.1.2`):** Rejects `--hidden` + RS-ECC and mode 2 hidden passwords, aligns `hdr.Compressed` with the outer volume, joins enc/dec pipe goroutines with `Sync()`/close checks and bundle duplicate/overflow guards, enforces strict Base64URL keys (`1 MiB` cap), strict JSON manifests, canonical `SignerPub`, `safeTerm` ANSI/bidi escaping, bounds-checked `parseByteSize`, and symlink-safe `cmdKey -f` overwrites while preserving `.XQR` v2 wire parity.
* **Bounded Sender Transcript Allocation (`v2.0.12`):** Enforces an explicit `1 MiB` upper bound on canonical JSON manifest transcripts in `BuildSenderTranscriptV2` prior to slice allocation, eliminating integer overflow risk without altering `.XQR` wire parity.
* **Sealed Sender V2 Canonical Signing (`v2.0.11`):** Aligns Ed25519 sender signatures with `XEVQOR-ED25519-SEALED-SENDER-V2` canonical JSON manifest transcripts for full Web/CLI interoperability while preserving V1 verification fallback.
* **Auto-Padding Shields & Header Bounds Validation (`v2.0.10`):** Automatically aligns compressed vaults to `64 KB` and `--hidden` decoy containers to `1 MB` when `--pad` is omitted, enables X25519/Hybrid `--hidden` probing on passphrase outer vaults, and rejects out-of-range `modeCode`/`kdfCode` headers.
* **Cryptographic Negative-Branch & Multi-Stripe RS-ECC Verification (`v2.0.9`):** Exercises Ed25519 forged-signature rejection, re-key slot transcript invariance, multi-stripe `RS(255,223)` recovery above 57,088 B, and fail-fast keyfile validation prior to interactive prompts.
* **Explicit RS-ECC Header Diagnostics & Interop Suite (`v2.0.9`):** Surfaces explicit `rs-ecc header recovery failed` diagnostics when header corruption exceeds the 103-byte `RS(255,48)` correction ceiling, backed by embedded web-to-CLI golden vectors.
* **Atomic Staging & Rollback (`v2.0.5`):** Single-file and multi-file bundle extractions stream into temporary `.xqr-dec-*` files before atomic `os.Rename`, rolling back partial files and newly created directories on error or `SIGINT`/`SIGTERM`.
* **Safe Terminal Echo Restoration:** Interactive passphrase prompts restore terminal echo atomically prior to temporary file cleanup when interrupted (`Ctrl-C`).
* **Same-File & Path Traversal Defense:** `os.SameFile` guards prevent overwriting the source archive during `enc` or `dec` (including individual entries inside extracted bundles), while `SanitizeRelPath` blocks directory traversal.
* **Decompression Bomb Ceiling (`--max-size`):** Enforces both manifest pre-checks and a live running byte counter during stream decompression.
* **Trust-No-One Disclosure:** `xqr` contains zero recovery backdoors. Losing a passphrase, required keyfile (`-k`), or `my.key` private key renders the vault permanently unrecoverable.

```bash
go vet ./...
go test -v ./...
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o xqr ./cmd/xqr
```
