# Post-quantum SSH on macOS

[繁體中文](README.zh-TW.md)

Some Macs offer classical ECDH first even when both ends of an SSH connection support hybrid post-quantum key exchange. This script checks Apple's SSH client and, when needed, adjusts the current user's `~/.ssh/config` to prefer ML-KEM or SNTRUP with X25519. Older servers can still negotiate a classical fallback.

## Check and apply

Run these commands on the Mac that initiates SSH connections, as the user who makes them. The client setup uses tools included with macOS.

```sh
git clone https://github.com/unstatusthequo/macos-ssh-pq.git
cd macos-ssh-pq
./macos-ssh-pq.sh --preview
./macos-ssh-pq.sh --apply
```

If the requested order is already effective and the managed block is current or absent, the script exits without editing the file. When an edit is needed, it backs up any existing config, writes a marked `Host *` block after your existing rules, and checks the installed preference with Apple's `ssh -G`. The new preference applies to future connections. The script stops if it detects a custom system key-exchange policy that the edit could override.

When both algorithms are available and enabled, the managed block uses this line.

```sshconfig
KexAlgorithms ^mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com
```

The `^` moves those algorithms to the front of OpenSSH's default list. The remaining defaults are available to older servers. To update an earlier installation, run `git pull --ff-only` and then `./macos-ssh-pq.sh --apply`.

## Verify a connection

Replace `my-server` with an SSH host or alias whose host key you already trust. The probe starts a fresh handshake and reports the algorithm both sides selected.

```sh
./macos-ssh-pq.sh --test-ssh my-server
```

A result such as `SSH my-server negotiated hybrid mlkem768x25519-sha256.` confirms hybrid key exchange for that connection. Use `--check` to inspect the generic client preference offline, or `--check-sshd` to inspect the local SSH server's configured algorithms. A failed check returns a nonzero exit status.

To see OpenSSH's own negotiation message, replace `yourserver` with your SSH destination.

```sh
ssh -v yourserver true 2>&1 | grep "kex: algorithm"
```

If SSH reuses an existing connection, add `-S none` before the hostname to force a fresh handshake.

## Check a TLS endpoint

The optional TLS check requires OpenSSL 3.5 or later with support for `X25519MLKEM768`. On a Mac with Homebrew, install it with `brew install openssl@3`. The check verifies the certificate and hostname as part of the TLS 1.3 handshake.

```sh
./macos-ssh-pq.sh --test-tls example.com
```

To check an origin behind a proxy, pass its address and port as a second argument. The DNS name still supplies SNI and the name to verify on the certificate.

```sh
./macos-ssh-pq.sh --test-tls example.com 192.0.2.10:443
```

## Undo the change

```sh
./macos-ssh-pq.sh --undo
```

Undo removes the script's managed preference. Backups of existing configurations are stored under `~/Library/Application Support/macos-ssh-pq/backups/`. Run undo before switching to a different system-wide key-exchange policy.

## Attribution

This script automates the macOS SSH client fix described by Cyris at Sudolabs in [Your Mac Is Quietly Turning Off Post-Quantum SSH. Here's the One-Line Fix.](https://sudolabs.nz/blog/macos-ssh-post-quantum-key-exchange-fix).
