# Quantum Readiness Scanner

Free, read-only scripts that show where your environment still depends on classical public-key cryptography, and whether your TLS and SSH services already negotiate hybrid post-quantum key exchange.

Released with the Tipton on Security out-of-band issue of December 3, 2026, after the NSA advisory urging an immediate move to post-quantum cryptography.

**Nothing here changes a system.** The scripts read configuration, parse certificates and open ordinary TLS and SSH handshakes. Run them only against systems you own or are authorized to test. SSH probes stop at key exchange and attempt no login, but they will show up in the target's logs as a failed connection.

## What's included

| File | Runs on | What it checks |
|---|---|---|
| `pqc-scan.sh` | macOS, Linux | Local OpenSSL and OpenSSH capability, local sshd key exchange and host keys, certificate files you point it at, the macOS System keychain, and remote TLS and SSH endpoints you list |
| `pqc-inventory.ps1` | Windows (PowerShell 5.1 or 7) | Machine and user certificate stores, certificate files in a folder, Schannel curve order and TLS 1.3 suites, Windows OpenSSH server, AD CS certificate templates, Kerberos accounts still allowing RC4 or DES |
| `targets.example.txt` | | Example target list for `pqc-scan.sh` |
| `SHA256SUMS` | | Checksums so you can verify the files before running them |

## Verify before you run

```
shasum -a 256 -c SHA256SUMS        # macOS
sha256sum -c SHA256SUMS            # Linux
Get-FileHash .\pqc-inventory.ps1   # Windows, compare with SHA256SUMS
```

Read the scripts first. They're short on purpose.

## macOS and Linux

TLS hybrid testing needs OpenSSL 3.5 or later. macOS ships LibreSSL, which can't do it.

```
brew install openssl@3                      # macOS, if needed
cp targets.example.txt targets.txt          # then edit targets.txt
chmod +x pqc-scan.sh
./pqc-scan.sh -t targets.txt -c /etc/ssl -c /path/to/your/certs -o ./results
```

Run with `sudo` to read the effective sshd settings. To force a specific OpenSSL build, set `OPENSSL=/path/to/openssl`.

## Windows

From an elevated PowerShell prompt:

```
powershell -ExecutionPolicy Bypass -File .\pqc-inventory.ps1 -OutDir C:\temp\pqc
.\pqc-inventory.ps1 -Path C:\exports\certs -IncludeADCS -IncludeKerberos -OutDir C:\temp\pqc
```

`-IncludeADCS` and `-IncludeKerberos` need the ActiveDirectory module (RSAT) on a domain-joined machine.

## Reading the results

Each script writes a CSV. The `priority` column is the one to sort on.

| Priority | Meaning | Typical fix |
|---|---|---|
| ACT | A live service negotiates classical-only key exchange, so traffic recorded today can be decrypted later. Or something is weak right now: RSA under 2048 bits, SHA-1 or MD5 signatures, RC4 or DES Kerberos. | Enable `X25519MLKEM768` on TLS 1.3 services, `mlkem768x25519-sha256` on SSH, reissue weak certificates |
| PLAN | Classical certificate keys and signatures (RSA, ECDSA, Ed25519). Not an emergency, but each needs a post-quantum or composite replacement on your roadmap. Keys on P-256 and Ed25519 are called out because the December 2026 NSA checklist flags curves below P-384. | Inventory owners and renewal dates, then plan ML-DSA or composite certificates as your PKI and vendors support them |
| OK | Post-quantum or hybrid is already in place | Keep it that way through upgrades |
| INFO | Context, such as a tool that can't run a test | Read the finding text |

## Quick reference

```
# Does this server negotiate hybrid PQ key exchange? (OpenSSL 3.5+)
openssl s_client -connect host:443 -groups X25519MLKEM768 -tls1_3 </dev/null 2>/dev/null | grep "Negotiated TLS1.3 group"

# Which PQ key exchanges does my SSH client support?
ssh -Q kex | grep -E 'mlkem|sntrup'

# What did this SSH server actually negotiate?
ssh -v user@host exit 2>&1 | grep "kex: algorithm"

# sshd_config (OpenSSH 9.9+), then: sudo sshd -t && reload sshd
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256

# nginx built against OpenSSL 3.5+
ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;

# Apache httpd built against OpenSSL 3.5+
SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:prime256v1
```

For internal links where you control both ends and want the classical half to meet the NSA's P-384 floor, OpenSSL 3.5 also supports the hybrid group `SecP384r1MLKEM1024`. It isn't in OpenSSL's default server list and browsers don't offer it, so enable it explicitly on both sides.

## Tested

- `pqc-scan.sh`: run against OpenSSL 3.5.0 and OpenSSH 10.0p2 test servers (hybrid and classical-only), and against certificates using RSA-1024, RSA-2048, SHA-1, P-256, P-384, Ed25519 and ML-DSA-65. Also run with OpenSSL 3.0 to confirm it degrades to INFO findings. Written for the bash 3.2 that ships on macOS.
- `pqc-inventory.ps1`: certificate analysis run on PowerShell 7.4 against the same certificate set, and parsed without errors. The Windows store, Schannel, AD CS and Kerberos sections use standard Windows cmdlets but were not exercised in that test environment. Please report anything that misbehaves.

## License and security

MIT licensed, no warranty. See `LICENSE`. To report a problem with these scripts, see `SECURITY.md`.

Tipton on Security publishes Mondays.
