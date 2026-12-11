# Bilkent Mail (terminal)

A small terminal mail reader for `mail.bilkent.edu.tr`, written in Rust. It replaces the earlier Electron app
and only reads mail: no sending and no AI.

## Install

Works on Linux, macOS and Windows. Needs [Rust](https://rustup.rs) and a C compiler (for the TLS library):
on macOS `xcode-select --install`, on Windows the Visual Studio Build Tools that rustup offers to install.

```bash
cargo install --path .    # puts `webmail` in ~/.cargo/bin, which rustup adds to PATH
```

Use a terminal with Unicode support (any Linux terminal, macOS Terminal or iTerm2, Windows Terminal).

## Use

```bash
webmail           # login screen, or straight into the inbox if a login is saved
webmail logout    # forget the saved login and its secret key
```

| Screen  | Keys |
| ------- | ---- |
| Login   | `Tab`/`↑↓` move · `Space` toggles *Remember me* · `Enter` sign in · `Esc` quit |
| Mailbox | `Tab`/`←→` switch pane · `↑↓`/`j k` move · `Enter` open folder or message · `n`/`p` older/newer page · `r` refresh · `q` quit |
| Message | `↑↓`/`j k` scroll · `Space`/`PgDn` page · `g`/`G` top/bottom · `Esc` back |

Opening a message marks it as read on the server, like the old app did.

## Remember me

When *Remember me* is checked, the login is encrypted with XChaCha20-Poly1305 under a random 256-bit secret key.
The encrypted login and the key are stored in different places:

| OS      | Encrypted login | Secret key |
| ------- | --------------- | ---------- |
| Linux   | `~/.config/webmail/credentials` (mode 0600) | `~/.local/share/webmail/secret.key` (mode 0600) |
| macOS   | `~/Library/Application Support/webmail/credentials` (mode 0600) | Keychain, item `webmail` |
| Windows | `%APPDATA%\webmail\credentials` | `%LOCALAPPDATA%\webmail\secret.key` (does not roam) |

On macOS the first run after each rebuild may ask whether `webmail` may use its Keychain item; choose *Always Allow*.

Later runs log in with it without asking. If the saved login stops working (for example after a password change),
the login screen comes back. Signing in with the box unchecked deletes the saved login.

A leak of one place (a dotfiles repo, a backup, a roaming profile) does not reveal the password. Someone who can read
both as your user can decrypt them.

## Code

| File | Role |
| ---- | ---- |
| `src/main.rs`  | argument handling, terminal setup |
| `src/ui.rs`    | login screen, folder/message list, reader (ratatui) |
| `src/mail.rs`  | IMAP over TLS (imap + rustls), message parsing (mail-parser) |
| `src/store.rs` | encrypted saved login |

## License

[MIT](LICENSE)
