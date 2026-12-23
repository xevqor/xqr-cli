# Security Policy

## Scope & Architecture
`xqr` (`github.com/xevqor/xqr-cli`) is the standalone, zero-dependency Go CLI implementation of the XEVQOR `.XQR` (`XQR2` v0x02) Envelope-AEAD vault format (`https://xevqor.org/encrypt/`). All cryptographic operations run offline in local memory with zero network access.

## Cryptographic Release Verification
All commits in `xevqor/xqr-cli` are signed with an Ed25519 SSH key (`gpg.format = ssh`) in UTC (`+0000`). Verify release provenance offline:

```bash
echo '273756228+xevqor@users.noreply.github.com namespaces="git" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIG2SwP3qJ6lV1fmE3l4a1v/Za0ulcueqDrCa7Fnh3pvT' > allowed_signers
git -c gpg.ssh.allowedSignersFile=allowed_signers verify-commit HEAD
```

## Reporting a Vulnerability
Open a private security advisory at `https://github.com/xevqor/xqr-cli/security/advisories/new`.
