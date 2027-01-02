<p align="center"><img src="assets/bitoxide-icon.svg" width="112" alt=""></p>
<h1 align="center">Bitoxide</h1>
<p align="center">A native desktop client for Bitwarden accounts on Windows, Linux and macOS, written in Rust.<br>No Electron, no web view, one file.</p>
<p align="center"><a href="https://roypara.com/bitoxide/">Website</a> · <b>English</b> · <a href="README.es.md">Español</a></p>

![The vault in Bitoxide, light theme](website/screenshot-light.png)

> [!IMPORTANT]
> Bitoxide is **unofficial**. It is not made, endorsed or supported by Bitwarden Inc.
>
> It is an early version and **no external security review has been done yet**. Until there is one, do not rely on it as your only way into your vault: keep the official app or the web vault at hand, and keep an encrypted backup.

## What it is

Bitoxide reads and writes your Bitwarden vault from a small native window. It talks to bitwarden.com, bitwarden.eu and self-hosted servers, including [Vaultwarden](https://github.com/dani-garcia/vaultwarden), and all the vault encryption is done by Bitwarden's own [open source SDK](https://github.com/bitwarden/sdk-internal). The goal is to work as a replacement for the official desktop app: same account, same menus and shortcuts, and the official browser extension connected to it.

| | Bitoxide 0.1.0 | Official desktop app |
|---|---|---|
| Disk space | about 50 MB, one `.exe` | 659 MB |
| Time to open | 0.14 to 0.56 s | 1.3 to 2.6 s |

Measured on one Windows 11 PC, with version 2026.5.0 of the official app for the opening time. The two were timed in different ways, so take them as a rough guide.

## Platforms

| System | Status |
|---|---|
| Windows 11, 64-bit | Supported |
| Windows 10, 64-bit | Should work, not tested |
| Linux, 64-bit Intel or AMD | Supported from glibc 2.35 (Ubuntu 22.04, Debian 12, Fedora 36). Tested on Ubuntu and Debian with X11, and the basics on Wayland (Sway). GNOME and KDE not tested |
| macOS 11 or later | Experimental: it builds, passes the tests that need no server and opens on macOS 15, but nobody has signed in to an account with it on a Mac yet |

What changes from one system to another:

| | Windows | Linux | macOS |
|---|---|---|---|
| Unlock with the system | Windows Hello | Your system password or fingerprint (polkit) | Touch ID or your password |
| Autotype into other programs | Yes | No, and neither does the official app | No, and neither does the official app |
| Block screenshots | Yes | Not possible | Yes |
| Install updates from the app | Yes | Opens the download page | Opens the download page |

## Features

**Vault**
- Logins, cards, identities, secure notes, SSH keys, bank accounts, driving licences and passports: create, edit, clone, archive, delete and restore.
- Folders, favourites, custom fields, password history and TOTP codes.
- A menu on every item with the right button, to copy any of its values, open its website or change it without opening it. Several items can be moved, archived or deleted at once.
- Checks whether a password has appeared in a known data breach, when you ask for it.
- Attachments, up to 500 MB each.
- Organizations and shared folders, following their permissions and policies.
- Live sync. If an item was changed on another device while you were editing it, Bitoxide warns you and does not overwrite it.
- Works offline for reading.
- Up to five accounts.

**Send:** text and files, with expiry, password and view limit.

**Generator:** passwords, passphrases, usernames and email aliases from six services.

**Signing in**
- Master password, personal API key, approval from another device, or single sign-on.
- Two-step login with an authenticator app, email, security key, Duo or a recovery code.
- Unlock with the master password, a PIN or your system (Windows Hello, Touch ID or polkit).

**Import and export**
- Import from Bitwarden, Chrome, Edge, Brave, Opera, Vivaldi, Firefox, Safari, LastPass, KeePass, KeePassXC, 1Password (CSV), Dashlane and Proton Pass (CSV).
- Export as JSON, CSV, encrypted JSON, or a ZIP with attachments.

**On your computer**
- Unlocks the official browser extension with your system, for Chrome, Edge, Firefox, Brave and other browsers.
- SSH agent that asks before every use, or only once until the vault locks.
- Autotype into other programs with a shortcut (Windows).
- Tray icon, start with your session, and lock when the computer locks or sleeps.
- Optional screen capture blocking.
- Light and dark themes, 62 languages and screen reader support.

![Bitoxide, dark theme](website/screenshot-dark.png)

## Install

**Windows**

- **`bitoxide-setup.exe`** installs it for your user only, without administrator rights. Remove it from *Settings > Apps* in Windows.
- **`bitoxide-portable.zip`** runs from any folder. It keeps everything in the `data` folder next to the program.

The program is not signed with a paid certificate, so Windows SmartScreen may show a warning the first time. Compare the file with the SHA-256 published with the release:

```powershell
Get-FileHash .\bitoxide-setup.exe
```

**Linux**

- **`bitoxide_0.1.0_amd64.deb`** for Debian, Ubuntu, Mint and similar: `sudo apt install ./bitoxide_0.1.0_amd64.deb`.
- **`bitoxide-x86_64.AppImage`** for the rest: allow it to run (`chmod +x`) and open it. To keep your data next to it, create a folder called `data` beside the file.

It needs a keyring, which GNOME, KDE and most desktops already have. On GNOME the tray icon only shows with the *AppIndicator* extension; without it, opening Bitoxide again brings its window back.

**macOS**

- **`bitoxide-macos.zip`** works on Apple and Intel chips. Unzip it and move Bitoxide to *Applications*. It is not signed by an Apple developer account, so the first time macOS blocks it: open *System Settings > Privacy & Security* and choose *Open Anyway*. After an update, macOS may ask again for permission to use its keychain entry.

The files are in [Releases](https://github.com/crazyro6/bitoxide/releases). You can also [build it yourself](#build).

## First sign-in on bitwarden.com

Choose the server your account is on: **bitwarden.com and bitwarden.eu do not share accounts**. Then sign in with your email and master password.

If bitwarden.com turns them away even though they are correct, use your **personal API key**. It happens with accounts that use Argon2id, the usual for the newest ones: bitwarden.com does not tell Bitoxide how each account is encrypted, and always answers with the older settings. On bitwarden.eu it does.

1. Open the web vault of your server and go to *Settings > Security > Keys > View API key*.
2. In Bitoxide choose *Log in with API key* and type the `client_id`, the `client_secret` and your master password.

You only do this once per computer. Self-hosted servers must use `https`.

## Use it instead of the official app

Nothing on your system changes until you ask for it. In *Settings* there is a button called **Use instead of Bitwarden**: the browser extension and the `bitwarden://` links then go to Bitoxide. It saves what was there before, and another button puts it back.

To unlock the browser extension, turn on the system unlock (Windows Hello, Touch ID or polkit) for that account in Bitoxide first. Keep the extension up to date: it has been tested with version 2026.11.3, and older ones may not connect.

On Linux, browsers installed as Flatpak cannot reach Bitoxide.

### SSH agent on Linux and macOS

Turn it on in *Settings* and add this line to your shell settings (`~/.bashrc`, `~/.zshrc`):

```sh
export SSH_AUTH_SOCK=$HOME/.bitoxide-ssh-agent.sock
```

## Shortcuts

On a Mac, use `Cmd` instead of `Ctrl`.

| Keys | Action |
|---|---|
| `Ctrl+N` | New login |
| `Ctrl+Shift+L` / `C` / `I` / `S` / `K` | New login, card, identity, note or SSH key |
| `Ctrl+F` | Search |
| `Ctrl+U` / `Ctrl+P` / `Ctrl+T` | Copy username, password or TOTP code |
| `Ctrl+G` | Generator |
| `Ctrl+L` | Lock |
| `Ctrl+,` | Settings |
| `Ctrl+=` / `Ctrl+-` / `Ctrl+0` | Zoom |
| `Ctrl+Shift+T` | Always on top |
| `F11` | Full screen |
| `Ctrl+Shift+M` | Hide next to the clock |

## Security

- **No home-made cryptography.** Encryption goes through Bitwarden's SDK, pinned to an exact version.
- **What it does not understand, it does not touch.** An item with unknown or damaged data becomes read-only.
- **On disk** the vault stays encrypted, and the local files are also locked with a key that only your user has: DPAPI on Windows, the keyring on Linux and macOS. Signing out deletes them.
- **On Linux, programs you run yourself can read the keyring.** That is why the system unlock asks for your master password when the app starts, unless you turn that off.
- **Clipboard:** copied secrets are cleared after one minute by default and stay out of the clipboard history, if your history program respects that mark. The exception is `Ctrl+C` on visible text, which may reach the history for an instant.
- **No telemetry.** It connects to your account's server, to that server's icon service if website icons are on, and to an alias service only when you use it. Checking a password for breaches asks [Have I Been Pwned](https://haveibeenpwned.com/Passwords) with the first five characters of its hash: neither the password nor its full hash leaves your computer.
- **It identifies itself honestly** to the server and does not pretend to be the official app.
- **Updates** are only accepted if they are newer and signed with the project's key. They are switched off in builds without that key.

To report a vulnerability, see [SECURITY.md](SECURITY.md).

Your data is in `%LOCALAPPDATA%\Bitoxide` on Windows, `~/.local/share/Bitoxide` on Linux and `~/Library/Application Support/Bitoxide` on macOS, or in `data` for the portable version.

## Known limits

- Company accounts without a master password (trusted devices or Key Connector) cannot be opened.
- Signing in with a passkey is not available, as in the official desktop app. Neither is acting as a Windows passkey provider, which needs a paid certificate.
- 1Password `.1pux`, NordPass and the less common importers are missing. Bitwarden ZIP backups can be exported but not imported.
- Arabic, Persian and Hebrew are missing, because the window cannot be laid out right to left yet.
- About a third of the texts are only in English and Spanish. Other languages show those in English.
- On Linux and macOS, security keys work without their PIN. Keys that only support the old U2F standard do not work there.
- On Linux, Bitoxide locks after a period without use on GNOME, KDE and any X11 desktop. On other Wayland desktops it only counts the time since you last touched its window.
- Not tried yet against the real thing: Duo, a physical security key, the alias services, and unlocking the extension in Edge and in Firefox itself (it works in Zen, which is made from it). Many features have only been tested against Vaultwarden.

The full list, with the reason for each one, is in [docs/design.md](docs/design.md).

## Build

You need [Rust](https://rustup.rs), which picks up the right version by itself, and:

- **Windows:** the *Desktop development with C++* workload of the Visual Studio Build Tools.
- **Linux:** `sudo apt install build-essential libfontconfig1-dev libudev-dev libxkbcommon-dev`, or the same in your distribution.
- **macOS:** `xcode-select --install`.

```sh
cd app
cargo build --release
```

The program is `app/target/release/bitoxide` (`bitoxide.exe` on Windows). To prepare the downloads, which end up in `dist/`:

| System | Command |
|---|---|
| Windows | `powershell -ExecutionPolicy Bypass -File packaging\windows\build.ps1` |
| Linux | `packaging/linux/build.sh` (also needs `squashfs-tools`) |
| macOS | `packaging/macos/build.sh` |

## Tests

```powershell
cd app
cargo test
```

That runs the tests that need no server. The rest use local Vaultwarden servers in Linux or WSL and made-up accounts: see [core/tests/README.md](core/tests/README.md) and [app/tests/README.md](app/tests/README.md).

## How it is organised

| Folder | Contents |
|---|---|
| `core/` | The core: account, encrypted vault, sync, browser bridge and SSH agent. The only part that handles secrets |
| `app/` | The window, made with [Slint](https://slint.dev), and everything that is specific to each system |
| `packaging/` | How the downloads for each system are made |
| `assets/` | Logo |
| `docs/` | [How it is designed](docs/design.md): rules, decisions and what is missing |
| `website/` | The website and the screenshots. The copy at roypara.com/bitoxide lives in the [roypara.com](https://github.com/crazyro6/roypara.com) repository |

## Contributing

Issues and pull requests are welcome, in English or Spanish. Code, comments and commit messages are in English. Read the [security rules](docs/design.md#security-rules) first, and before opening a pull request run `cargo fmt`, `cargo clippy --all-targets` and `cargo test` in the folder you changed. Use made-up data only, and never paste a real password, key or vault export.

## Licence

Bitoxide is free software under the [GNU GPL v3.0](LICENSE).

It includes Bitwarden's SDK and translations from [bitwarden/clients](https://github.com/bitwarden/clients), both under the GPL v3.0, and other libraries listed in [THIRD-PARTY-LICENSES.txt](THIRD-PARTY-LICENSES.txt). No code under the Bitwarden License is used.

Bitwarden is a trademark of Bitwarden Inc. Rust is a trademark of the Rust Foundation. Bitoxide is not affiliated with either of them.
