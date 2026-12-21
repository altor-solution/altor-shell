# Altor Shell

A native desktop SSH client and terminal for Windows and macOS, with an encrypted vault and optional
end-to-end encrypted sync through a server you host yourself.

<a href="https://slint.dev"><picture><source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/slint-ui/slint/master/logo/MadeWithSlint-logo-dark.svg"><img alt="Made with Slint" src="https://raw.githubusercontent.com/slint-ui/slint/master/logo/MadeWithSlint-logo-light.svg" height="60"></picture></a>

## Why another SSH client

Altor Shell covers the same ground as [Tabby](https://tabby.sh) — tabs, saved hosts, keys, port
forwarding, sync — with different trade-offs:

| | Altor Shell | Tabby |
|---|---|---|
| UI stack | Native Rust + [Slint](https://slint.dev), GPU-rendered | Electron (Chromium + Node.js) |
| Footprint | One small executable, no bundled browser | Ships a full Chromium runtime |
| Sync | End-to-end encrypted, to **your own** `altor-server` | Config sync through the Tabby Web service or a plugin |
| Vietnamese input | Telex/VNI compose correctly in the terminal: pre-edit shown in place, text committed once | Browser text-input path of the embedded terminal |

## Features

- **Terminal** — `alacritty_terminal` VT engine, local shells (`portable-pty`) and SSH tabs side by side,
  tabs on top or in the sidebar, automatic reconnect, select-to-copy and right-click paste.
- **SSH** — pure-Rust `russh` client: password and key authentication, known-hosts verification with a
  blocking dialog when a host key changes.
- **Hosts, groups and keys** — kept in a local vault encrypted with your master password
  (Argon2id + XChaCha20-Poly1305); optionally remembered in the OS keychain.
- **Port forwarding** — local, remote and dynamic (SOCKS) rules per host.
- **Sync** — optional, end-to-end encrypted: the server only ever sees ciphertext. Run it yourself with
  [`altor-server`](docs/server-setup.md).
- **Accounts** — on a server in [accounts mode](docs/server-setup.md#accounts-mode) you sign in with a master
  password and a Secret Key that never leaves your devices: Emergency Kit (PDF with QR code), device list with
  remote sign-out, optional two-step verification.
- **Backup** — export the vault to one encrypted `.altorbackup` file with its own password; restore it by merging
  or replacing. A replaced vault is always kept next to the new one.
- **Look** — dark, light or system theme, terminal colour themes, bundled JetBrains Mono and
  Geist Mono or any installed monospace font.

## Install

Download from the [Releases](https://github.com/altor-solution/altor-shell/releases) page:

| Platform | File |
|---|---|
| Windows 10/11 (x64) | `altor-shell_<version>_x64_en-US.msi` or `altor-shell_<version>_x64-setup.exe` |
| macOS (Apple Silicon and Intel) | `altor-shell_<version>_universal.dmg` |
| Sync server (Linux, static) | `altor-server-<tag>-x86_64-unknown-linux-musl.tar.gz` / `…-aarch64-…` |
| Sync server (container) | `ghcr.io/altor-solution/altor-server:<version>` (amd64 + arm64) |

### First launch

- **Windows (SmartScreen)** — Windows builds are not code-signed yet: on "Windows protected your PC", click **More info**, then **Run anyway**.
- **macOS** — open the `.dmg`, drag *altor-shell* to Applications and launch it. From the first signed
  release on, the `.dmg` and the app are signed with an Apple Developer ID and notarized by Apple; any
  release published before that is unsigned and macOS blocks its first launch. Maintainers:
  [docs/macos-signing.md](docs/macos-signing.md).

### Verify a download

Every release carries `SHA256SUMS` and a build-provenance attestation for each file, proving it was
built by this repository's release workflow:

```bash
sha256sum -c SHA256SUMS --ignore-missing          # macOS: shasum -a 256 -c SHA256SUMS --ignore-missing
gh attestation verify altor-shell_0.1.0_universal.dmg --repo altor-solution/altor-shell
gh attestation verify oci://ghcr.io/altor-solution/altor-server:0.1.0 --repo altor-solution/altor-shell
```

## Sync server

`altor-server` is a single static binary with one SQLite file. Setup with Docker Compose + Caddy,
plain Docker or systemd: **[docs/server-setup.md](docs/server-setup.md)**.

## Build from source

Requires Rust 1.95 or newer (stable).

```bash
cargo build --release              # the app: target/release/altor-shell
cargo build --release -p altor-server
cargo test --workspace
```

### Installers

Packaging uses [cargo-packager](https://github.com/crabnebula-dev/cargo-packager) (config in
`[package.metadata.packager]` of `Cargo.toml`) and [cargo-about](https://github.com/EmbarkStudios/cargo-about),
which renders `THIRD-PARTY-NOTICES.html` from `about.toml` before every packaging run:

```bash
cargo install --locked cargo-packager@0.11.8
cargo install --locked cargo-about@0.9.3 --features cli

# Windows: MSI (WiX, downloaded by cargo-packager) + NSIS setup.exe
cargo packager --release --formats wix,nsis

# macOS universal: build both architectures, merge, then package
cargo build --release --target aarch64-apple-darwin
cargo build --release --target x86_64-apple-darwin
mkdir -p target/universal-apple-darwin/release
lipo -create -output target/universal-apple-darwin/release/altor-shell \
  target/aarch64-apple-darwin/release/altor-shell target/x86_64-apple-darwin/release/altor-shell
cargo packager --release --target universal-apple-darwin --formats app,dmg
```

Pushing a `v*` tag runs `.github/workflows/release.yml`, which builds all of the above plus the server
binaries and the multi-arch image, and publishes the GitHub Release.

### Release checklist

- [ ] **Replace the placeholder app icon** (`assets/icons/app-icon.png` + the generated `.ico` and
      `.icns`) with the real design before the first public release.
- [ ] The tag matches the workspace version in `Cargo.toml` (`v0.1.0` or `v0.1.0-rc.1` for `0.1.0`).

## License

The app, core and proto crates are MIT — see [LICENSE](LICENSE). The sync server (`server/`,
`altor-server`) is AGPL-3.0-only — see [server/LICENSE](server/LICENSE); to run your own, see
[docs/server-setup.md](docs/server-setup.md). Third-party components and their licences are listed in [NOTICE](NOTICE);
the full per-crate list ships with every installer as `THIRD-PARTY-NOTICES.html` (also attached to each
release, and opened from **Settings → About → Third-party notices**).

Altor Shell is made with [Slint](https://slint.dev), used under the Slint Royalty-free Desktop, Mobile, and
Web Applications License 2.0.
