# Bilkent Mail (terminal)

A small terminal mail reader for `mail.bilkent.edu.tr`, written in Rust. It replaces the earlier Electron app
and only reads mail: no sending and no AI.

## Install

```bash
cargo install --path . --root ~/.local    # puts `webmail` in ~/.local/bin
```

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

When *Remember me* is checked, the login is encrypted with XChaCha20-Poly1305 under a random 256-bit secret key:

| File | Content |
| ---- | ------- |
| `~/.local/share/webmail/secret.key` | the secret key (mode 0600) |
| `~/.config/webmail/credentials`     | nonce + encrypted `email, password` (mode 0600) |

Later runs log in with it without asking. If the saved login stops working (for example after a password change),
the login screen comes back. Signing in with the box unchecked deletes the saved login.

The two files live in different directories, so a leak of one (a dotfiles repo, a backup of `~/.config`) does not
reveal the password. Someone who can read both files as your user can decrypt them.

## Code

| File | Role |
| ---- | ---- |
| `src/main.rs`  | argument handling, terminal setup |
| `src/ui.rs`    | login screen, folder/message list, reader (ratatui) |
| `src/mail.rs`  | IMAP over TLS (imap + rustls), message parsing (mail-parser) |
| `src/store.rs` | encrypted saved login |

## License

[MIT](LICENSE)
