# Rime Wallet (Desktop)

Native desktop wallet and node console for Rime, built with Tauri v2 and the shared Rust core (`rime-core`, `rime-chain`, `rime-cli`).

- **No local HTTP port**: the window talks to the local Rust process over Tauri IPC.
- **Keys stay local**: Argon2id + XChaCha20-Poly1305 encryption and ML-DSA-65 / SLH-DSA-128s signing happen inside the native binary.
- **Embedded node**: sync with `seed.rime.network:9333` and mine to Vault addresses directly from the app.
- **Shared data directory**: defaults to the OS application data directory (`<app-data>/testnet-t0r1`), or respects `RIME_DIR` if set.

## Build from source

Prerequisites:
- Rust 1.89+ and CMake
- Tauri CLI: `cargo install tauri-cli --version "^2"`
- On Linux: `libwebkit2gtk-4.1-dev`, `libgtk-3-dev`, `libayatana-appindicator3-dev`, `librsvg2-dev`, `patchelf`

Run in development mode:

```sh
cd desktop/src-tauri
cargo tauri dev
```

Build native installers (`.dmg` on macOS, `.msi` / `.exe` on Windows, `.AppImage` / `.deb` on Linux):

```sh
cd desktop/src-tauri
cargo tauri build
```
