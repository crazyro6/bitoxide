# How Bitoxide is designed

What to know before changing the code: how it is built, the rules it follows, what has been checked and what is missing, with the reason. The code itself is described in [the README](../README.md#how-it-is-organised).

## Goal

A native app that can be installed in place of Bitwarden Desktop and used the same way: same account, same features, same menus and shortcuts, with the official browser extension connected to it. It counts as a replacement when:

- It reads and writes everything the official app does, without losing any data.
- It works with bitwarden.com, bitwarden.eu and self-hosted servers.
- The official extension unlocks through it.
- Going back to the official app takes one click and leaves nothing behind.

Out of scope: a browser extension of our own, the admin console for organizations, and anything Bitwarden publishes under `bitwarden_license`, which is not GPL.

## Architecture

```
window (app/, Slint)  ->  core (core/)  ->  Bitwarden's SDK  ->  server
        |                      |
        |                      +-> browser bridge  <-  official extension
        |                      +-> SSH agent
        +-> system: tray, clipboard, shortcuts, screen lock
```

- **Core:** session, locking, sync and storage. It is the only part that handles secrets. The window asks for one specific value when it needs it.
- **SDK:** pinned to an exact version and kept behind our own layer (`core/src/engine.rs`), because it changes without notice. Its operations need more stack than Windows gives the main thread, so they run on threads of 8 MB.
- **Window:** [Slint](https://slint.dev) with its software renderer. With 5,000 rows it used 9 MB against 54 MB with OpenGL, and opened in half the time.
- **Our code is 100 % Rust.** No Tauri, Electron, web view, HTML or JavaScript. Two dependencies of the SDK include C or assembly, SQLite and `ring`; we do not replace them with code of our own.

## Security rules

Every change has to keep these:

1. No cryptography of our own. Everything goes through the SDK.
2. If a field or an encryption type arrives that the app does not understand, that item becomes read-only. It is never half saved.
3. Before saving an edit, it checks that the item has not changed on another device.
4. Tests use made-up accounts and passwords.
5. No secrets in logs, error reports or program arguments.
6. Nothing in the official app's installation is touched until the user presses *Use instead of Bitwarden*. Tests use a separate data folder and never register `com.8bit.bitwarden` or `bitwarden://`.
7. The app identifies itself to the server as what it is, without posing as the official one.
8. It is not recommended as anyone's only way into their vault until somebody external has reviewed its security.

## Things that are easy to get wrong

- **bitwarden.com rejects a correct email and password on newer accounts.** In the first login step the server has to say how the account is encrypted. bitwarden.eu does. bitwarden.com always gives this app the same answer, PBKDF2 with 600,000 rounds and without `kdfSettings`, even for an address that does not exist (checked on 2 January 2027 with made-up ones). An older account with those settings gets in; one with Argon2id, the SDK's default for new accounts, is rejected. Most likely it is what the server tells programs it does not know. Vaultwarden does not do this, so testing only locally is not enough. The app does not try other settings by itself, because it would be getting around what the server hides: it points to the personal API key. The way out is to ask Bitwarden for a client identifier of our own.
- **What the server sees:** a name of our own in `User-Agent`, but `client_id=desktop` and the device type of the system, because the server only accepts identifiers it knows. The SDK also adds `Bitwarden-Client-Name: desktop`.
- **Dates when saving:** up to one second of difference is accepted if the content is identical. Without it, bitwarden.com gave false conflicts.
- **Notifications** need HTTP/1.1 for the WebSocket, and the SDK always offers HTTP/2.
- **Release builds only accept `https://` servers.** The SDK enforces it. Local test servers need the `tests` feature.
- **Clipboard:** what is copied stays out of the Windows history (Win+V). `Ctrl+C` on visible text goes through the normal clipboard for a tenth of a second, so the history may keep it.

## Decisions

- **Locking:** after 15 minutes without touching the computer, on sleep and when the system locks. "Never" is missing on purpose: it would mean keeping the key on disk.
- **PIN:** at least 4 characters. By default it only works while the program is open. If it is allowed on opening too, whoever copies the files within your user session can try to guess it. The fifth wrong attempt signs the account out, and attempts are counted even if the program is closed.
- **Windows Hello:** while the program is open, the key of a locked account stays in memory encrypted by Windows. If it works on opening too, the envelope is closed with a signature that Windows only gives after recognising you. PIN and Hello envelopes are the SDK's.
- **Local files** are locked with DPAPI on Windows and with a key from the system keyring on Linux and macOS.
- **Memory:** no other program of the same user can read this one's. On Linux, that is why the file dialog is opened by another copy without secrets.
- **Browser extension:** it asks for the key every time, and only gets it after the system unlock.
- **Importing a ZIP** (Bitwarden's, or 1Password's `.1pux`) never unpacks it to disk, and what it may take up once decompressed has a limit. The items go in first, in one request, and then the attachments one by one. The server does not say which new item is which, so each is recognised by its content. The ones that fail are named.
- **SSH agent:** by default it asks every time. If it is told to remember, the yes is for one program, one key and one kind of thing, and it is forgotten on locking. What another computer asks for through `ssh -A` always asks, even with "never", because it arrives in the name of the local `ssh`.
- **Single sign-on** comes back through `http://localhost`, one of the two ways the official app uses.
- **Installer and portable version** are the same program: it installs itself when its name contains `setup`, and it is portable when there is a `data` folder next to it.
- **Updates** must be newer, whole and signed with the project's key (`app/signing.pub`). While that file is empty they are off. They are looked for on opening and once a day, and announced in a gap of the sidebar that covers nothing. On Windows the program downloads the new one while it is still in use and restarts by itself, unless something is half done: then it waits to be told.
- **Known breaches** are checked by the SDK, only when the button is pressed. Have I Been Pwned gets five characters of the hash and nothing about the account. If it does not answer, the app says so and never that the password is safe.
- **Several items at once:** only what is in view can be ticked, and filtering unticks the rest. If one of them cannot be changed, nothing is done.
- **Site icons** are asked for without the account's token, never for addresses on the local network, and are not kept on disk.

## What has been checked

| What | How |
|---|---|
| All 8 item types, written here and read by the official extension, and the other way round | Extension 2026.11.3, with the old and the new encryption. Its export leaves out two login details (password date and autofill on load), so those were not compared |
| Writing on bitwarden.com and reading it on the official web vault | By hand, with a test account |
| A real account on bitwarden.eu | By somebody else: signing in with email and password, creating an item that showed up in their browser extension, and deleting it there |
| Login, two-step login, sync, organizations, Send, attachments, import and export | Automatic tests against Vaultwarden. See [core/tests](../core/tests/README.md) and [app/tests](../app/tests/README.md) |
| Encrypted exports | Opened with OpenSSL, and the ones made with OpenSSL opened here |
| Unlocking the extension | Unmodified, on a separate Chrome, in Windows and Linux |
| The extension with the real Windows Hello window | By hand on Windows 11, with *Use instead of Bitwarden* and extension 2026.11.3, in Zen (made from Firefox) and Helium (made from Chromium) |
| *Go back to the official app* | By hand on Windows 11: the registry ended up as it was before, and the files of Bitoxide for the browsers were gone |
| SSH agent | With the system's `ssh`, `ssh-add` and `ssh-keygen` |
| `.deb` | Install, sign in, unlock and remove on clean Debian 12 and Ubuntu 24.04 |
| macOS | On a GitHub machine with macOS 15: the tests that need no server, opening, the keychain and the second copy |

With 1,000 items on a local server: unlocking takes about 80 ms, decrypting them all 16 to 27 ms, and a change made on another device shows up in about 30 ms.

**Not checked yet:** Duo, a physical security key, the alias services, Sends for specific people, the extension in Edge and in Firefox itself, whole GNOME and KDE desktops, a computer that really goes to sleep, and signing in to an account on a Mac.

## What is missing, and why

| What | Why |
|---|---|
| Company accounts without a master password (trusted devices, Key Connector) | The test server does not support them, and writing this without being able to check it is a risk |
| Signing in with a passkey | The official desktop app does not have it either, only the web vault |
| Creating an account, the password hint, changing the master password and managing devices | Done on the web |
| Creating shared folders and choosing who gets in | Done on the web |
| Sorting by column and filtering by several folders | Not written |
| Importing straight from an installed browser | Not written: it needs its exported file |
| Acting as a Windows passkey provider | Windows requires a package signed with a trusted, paid certificate |
| Arabic, Persian and Hebrew | Slint cannot lay out the window from right to left |
| Our own texts in other languages | About a third of the texts are ours, and only in English and Spanish (`app/locales/en.json` and `es.json`). The rest come from the official app |
| The less common importers | Not written. Proton Pass cards and identities are left out, with a warning |
| KeePass key files | Not written |
| Editing a Send that shares a whole item | It can be copied and deleted, not changed |
| Importing, exporting or administering an organization's vault | Done on the web |
| Autotype on Linux and macOS | The official app does not have it either |
| Blocking screenshots on Linux | The system does not allow it |
| Updating itself on Linux and macOS | It opens the download page |
| `.rpm`, Snap and Flatpak | The AppImage covers those systems |
| Apple signature | It costs 99 dollars a year. Without it macOS warns the first time |

## Updating the SDK

Change the pinned version in `core/Cargo.toml`, then repeat every test, including the ones that need a server, before accepting it.
