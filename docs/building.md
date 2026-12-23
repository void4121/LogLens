# Build LogLens yourself

You only need this to change LogLens. To use it, [download a release](https://github.com/void4121/LogLens/releases).

## Windows

### Prerequisites

1. Install the Rust toolchain from [rustup.rs](https://rustup.rs/). Choose the **MSVC** toolchain (`x86_64-pc-windows-msvc`) when prompted. If Rust is already installed, verify it in PowerShell:

   ```powershell
   rustup show
   rustc --version
   cargo --version
   ```

2. Install [Visual Studio Build Tools](https://visualstudio.microsoft.com/visual-cpp-build-tools/) or Visual Studio Community. In the installer, select **Desktop development with C++** and include an MSVC x64/x86 build toolset and a Windows 10 or 11 SDK. LogLens needs the MSVC linker; `build.rs` also uses the SDK's `rc.exe` to embed the application icon.

3. Use a regular PowerShell window if the MSVC tools are on `PATH`. If `link.exe` or `rc.exe` cannot be found, open **Developer PowerShell for VS 2022** from the Start menu and run the build there.

On the first build, Cargo downloads the Rust dependencies listed in `Cargo.lock`, so an internet connection is needed. The first build takes a few minutes. Later builds only recompile LogLens.

### Compile and launch

From the repository folder:

```powershell
cargo test
cargo build --release
.\target\release\loglens.exe
```

To try changes often on your own computer, use `cargo build --profile local` instead. It rebuilds faster than a release build. The program is then `target/local/loglens.exe`.

The app runs at `http://127.0.0.1:8787` without opening a browser automatically. Keep the command window open while using it; press **Ctrl+C** there to stop the app.

Set `LOGLENS_PORT` to choose another port. The Windows executable embeds the icon at `assets/favicon.ico`.

### Common build errors

- **`link.exe` not found:** install the MSVC C++ build tools and build from Developer PowerShell for Visual Studio.
- **`rc.exe` not found:** add a Windows 10/11 SDK in Visual Studio Installer, then reopen the terminal.
- **Crate download errors:** verify network access and retry `cargo build --release`.

## Linux

Install Rust, then the libraries the folder window needs (`sudo apt-get install libwayland-dev pkg-config` on Ubuntu or Debian). Run `cargo build --release`, then `./target/release/loglens`.

## Publish a new version

To publish a new version, change `version` in `Cargo.toml`, run `cargo build` so `Cargo.lock` matches, and update `docs/release-notes.md`. Once that is merged to `main`, GitHub tests, builds and publishes it.
