# 🔐 IronyKeys

[![CI](https://github.com/hexawulf/ironykeys/actions/workflows/ci.yml/badge.svg)](https://github.com/hexawulf/ironykeys/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/hexawulf/ironykeys?color=0f766e)](https://github.com/hexawulf/ironykeys/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-0f766e)](LICENSE)

**Your secrets in one fixed-size encrypted file.** A small Linux CLI that writes standard VeraCrypt
volumes, so VeraCrypt and `cryptsetup` can always open your vault, with or without IronyKeys.

> *Named for the irony of keeping your most private files (SSH keys, PGP keys, recovery codes) on someone else's cloud.*

```text
$ sudo ironykeys create ~/vaults/keys.vc
Created /home/you/vaults/keys.vc: 268435456 bytes, usable data area 268173312 bytes. Both headers verified.

$ sudo ironykeys open ~/vaults/keys.vc
Opened keys at /home/you/IronyKeys/keys (exfat, read-write). Close it with: sudo ironykeys close keys

$ sudo ironykeys close keys
Closed keys (/home/you/vaults/keys.vc).
```

## ✨ Why

- 📦 **One file, fixed size.** It never grows or shrinks and does not show how full it is. Back it up like any other file.
- 🤝 **No lock-in.** Standard VeraCrypt format: it opens in VeraCrypt on Linux, Windows and macOS, and in `cryptsetup`.
- ⚡ **Small.** About 1,900 lines of Go and one static binary. The kernel's `dm-crypt` encrypts the data.
- 🛡️ **Careful.** No password flags or environment variables, memory locked and wiped, the key goes to `dmsetup` on stdin, and nothing is left mapped when an `open` fails.

| Profile | |
|---|---|
| Cipher | AES-256-XTS |
| Key derivation | PBKDF2-HMAC-SHA512, 500,000 iterations (or a PIM) |
| Filesystem inside | exFAT (default) or ext4 |
| Not supported | hidden volumes, keyfiles, cascades, system encryption, TrueCrypt |

## 🧪 Try it in 60 seconds (no root)

```bash
curl -LO https://github.com/hexawulf/ironykeys/releases/latest/download/ironykeys-linux-arm64   # or -amd64
curl -LO https://github.com/hexawulf/ironykeys/releases/latest/download/SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing
gh attestation verify ironykeys-linux-arm64 --repo hexawulf/ironykeys

chmod +x ironykeys-linux-arm64
./ironykeys-linux-arm64 create /tmp/demo.vc --size 4M --fs none --password-fd 0 <<< "throwaway-demo-password"
./ironykeys-linux-arm64 verify /tmp/demo.vc --password-fd 0 <<< "throwaway-demo-password"
rm /tmp/demo.vc
```

## 📥 Install

```bash
sudo install -m 0755 ironykeys-linux-arm64 /usr/local/bin/ironykeys
ironykeys version
```

Every release ships binaries for `arm64` and `amd64`, a CycloneDX SBOM for each, `SHA256SUMS` and a
GitHub build attestation. Releases are built from signed tags, and only after the tests and a
`govulncheck` scan pass. You need Linux with `dm-crypt` and loop devices, plus `mkfs.exfat` or
`mkfs.ext4`. To build from source, see the [guide](docs/GUIDE.md#️-build-from-source).

## 🚀 Quick start

```bash
mkdir -m 700 -p ~/vaults
sudo ironykeys create ~/vaults/keys.vc        # 256 MiB, exFAT, owned by you
sudo ironykeys open ~/vaults/keys.vc          # mounted at ~/IronyKeys/keys
cp ~/.ssh/id_ed25519 ~/IronyKeys/keys/
sudo ironykeys close keys
ironykeys verify ~/vaults/keys.vc             # check the password, never mounts
```

> ⚠️ **Write the password down before you start.** There is no recovery key and no back door.

| Command | Does | Root |
|---|---|---|
| `create` | write a new vault (never overwrites) | to format |
| `open` / `close` | map and mount / unmount and lock | yes |
| `status` | list open vaults; `--quiet` exits 4 if open | no |
| `verify` | test the password on both headers | no |
| `passwd` | change the password or PIM in place | no |
| `header-restore` | repair a damaged header from the good copy | no |
| `info` | what is knowable without the password | no |

## 🛟 Without IronyKeys

```bash
sudo cryptsetup open --type tcrypt --veracrypt ~/vaults/keys.vc keys
sudo mount /dev/mapper/keys /mnt/keys
```

Or open it in the VeraCrypt app: **Select File → Mount**.

## 📚 More

- [Guide](docs/GUIDE.md): every command and flag, passwords under `sudo`, exit codes, backups, security model, troubleshooting, testing
- [SPEC.md](SPEC.md): byte layout and design
- [Security audit](docs/security/SECURITY_AUDIT_2026-12-04.md) · [SECURITY.md](SECURITY.md) · [CHANGELOG](CHANGELOG.md)

XTS encryption keeps the contents secret but does not detect tampering, so keep a checksum next to every backup.
No independent human has audited this code. Keep a second copy of anything you cannot afford to lose.

---

MIT licence. IronyKeys is independent: it is not affiliated with VeraCrypt, IDRIX or IronKey, and it contains no VeraCrypt or TrueCrypt code.

**IronyKeys `0.3.1`** · Erling Wulf Weinreich (0xWulf) · dev@0xwulf.dev · [releases](https://github.com/hexawulf/ironykeys/releases)
