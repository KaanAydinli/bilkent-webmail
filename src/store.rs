//! "Remember me": the account's email and password, encrypted with a random secret key.
//!
//! - `~/.local/share/webmail/secret.key`: 32 random bytes, created on the first save (mode 0600).
//! - `~/.config/webmail/credentials`:     `MAGIC || nonce(24) || XChaCha20-Poly1305(email \0 password)`.
//!
//! The key and the ciphertext live in different directories, so copying one of them (a dotfiles
//! repo, a backup of ~/.config) does not leak the password. Anyone who can read both files as this
//! user can decrypt them: this protects against leaks of a single file, not against a compromised
//! account.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use chacha20poly1305::aead::{Aead, Generate, Key, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};

const MAGIC: &[u8] = b"WEBMAIL1";
const AAD: &[u8] = b"webmail credentials v1";
const NONCE_LEN: usize = 24;

pub struct Credentials {
    pub email: String,
    pub password: String,
}

/// Where the two files live. Tests point this at a temp dir.
struct Paths {
    key: PathBuf,
    credentials: PathBuf,
}

fn default_paths() -> Result<Paths> {
    let data = dirs::data_dir().context("no data directory (is $HOME set?)")?;
    let config = dirs::config_dir().context("no config directory (is $HOME set?)")?;
    Ok(Paths {
        key: data.join("webmail").join("secret.key"),
        credentials: config.join("webmail").join("credentials"),
    })
}

/// Writes `data` to `path` with mode 0600, via a temp file and rename so a crash never leaves a
/// half-written file behind.
fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    let dir = path.parent().context("path has no parent")?;
    fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    let tmp = path.with_extension("tmp");
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp).with_context(|| format!("writing {}", tmp.display()))?;
    f.write_all(data)?;
    f.sync_all()?;
    fs::rename(&tmp, path).with_context(|| format!("writing {}", path.display()))?;
    Ok(())
}

fn load_key(path: &Path) -> Result<Option<Key<XChaCha20Poly1305>>> {
    match fs::read(path) {
        Ok(bytes) => {
            let key = Key::<XChaCha20Poly1305>::try_from(bytes.as_slice())
                .map_err(|_| anyhow!("{} is corrupt (expected 32 bytes)", path.display()))?;
            Ok(Some(key))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
    }
}

fn load_or_create_key(path: &Path) -> Result<Key<XChaCha20Poly1305>> {
    if let Some(key) = load_key(path)? {
        return Ok(key);
    }
    let key = Key::<XChaCha20Poly1305>::generate();
    write_private(path, key.as_slice())?;
    Ok(key)
}

pub fn save(creds: &Credentials) -> Result<()> {
    save_at(&default_paths()?, creds)
}

fn save_at(paths: &Paths, creds: &Credentials) -> Result<()> {
    let cipher = XChaCha20Poly1305::new(&load_or_create_key(&paths.key)?);
    let nonce = XNonce::generate();
    let mut plain = Vec::with_capacity(creds.email.len() + 1 + creds.password.len());
    plain.extend_from_slice(creds.email.as_bytes());
    plain.push(0);
    plain.extend_from_slice(creds.password.as_bytes());
    let sealed = cipher
        .encrypt(&nonce, Payload { msg: &plain, aad: AAD })
        .map_err(|_| anyhow!("encryption failed"))?;
    plain.fill(0);

    let mut out = Vec::with_capacity(MAGIC.len() + NONCE_LEN + sealed.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(nonce.as_slice());
    out.extend_from_slice(&sealed);
    write_private(&paths.credentials, &out)
}

/// `Ok(None)` when nothing is saved.
pub fn load() -> Result<Option<Credentials>> {
    load_at(&default_paths()?)
}

fn load_at(paths: &Paths) -> Result<Option<Credentials>> {
    let path = &paths.credentials;
    let data = match fs::read(path) {
        Ok(d) => d,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
    };
    let Some(key) = load_key(&paths.key)? else {
        bail!("saved login found but the secret key is missing");
    };
    if data.len() < MAGIC.len() + NONCE_LEN || !data.starts_with(MAGIC) {
        bail!("{} is not a webmail credentials file", path.display());
    }
    let (nonce, sealed) = data[MAGIC.len()..].split_at(NONCE_LEN);
    let nonce = XNonce::try_from(nonce).map_err(|_| anyhow!("bad nonce"))?;
    let plain = XChaCha20Poly1305::new(&key)
        .decrypt(&nonce, Payload { msg: sealed, aad: AAD })
        .map_err(|_| anyhow!("saved login cannot be decrypted (wrong or changed secret key)"))?;
    let plain = String::from_utf8(plain).context("saved login is not UTF-8")?;
    let (email, password) = plain.split_once('\0').context("saved login is malformed")?;
    Ok(Some(Credentials { email: email.to_string(), password: password.to_string() }))
}

/// Deletes the saved login and the secret key. Returns whether anything was there.
pub fn forget() -> Result<bool> {
    forget_at(&default_paths()?)
}

fn forget_at(paths: &Paths) -> Result<bool> {
    let mut removed = false;
    for path in [&paths.credentials, &paths.key] {
        match fs::remove_file(path) {
            Ok(()) => removed = true,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e).with_context(|| format!("removing {}", path.display())),
        }
    }
    Ok(removed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_paths(name: &str) -> Paths {
        let dir = std::env::temp_dir().join(format!("webmail-test-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        Paths { key: dir.join("data/secret.key"), credentials: dir.join("config/credentials") }
    }

    #[test]
    fn save_load_forget() {
        let p = temp_paths("roundtrip");
        assert!(load_at(&p).unwrap().is_none());
        let creds = Credentials { email: "user@bilkent.edu.tr".into(), password: "p@ss wörd\0x".into() };
        save_at(&p, &creds).unwrap();

        let raw = fs::read(&p.credentials).unwrap();
        assert!(!raw.windows(4).any(|w| w == b"p@ss"), "password stored in clear");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&p.key).unwrap().permissions().mode() & 0o777, 0o600);
            assert_eq!(fs::metadata(&p.credentials).unwrap().permissions().mode() & 0o777, 0o600);
        }

        let back = load_at(&p).unwrap().unwrap();
        assert_eq!((back.email.as_str(), back.password.as_str()), (creds.email.as_str(), creds.password.as_str()));

        // Saving again reuses the key; a new nonce gives a different file.
        let key_before = fs::read(&p.key).unwrap();
        save_at(&p, &creds).unwrap();
        assert_eq!(fs::read(&p.key).unwrap(), key_before);
        assert_ne!(fs::read(&p.credentials).unwrap(), raw);

        assert!(forget_at(&p).unwrap());
        assert!(load_at(&p).unwrap().is_none());
        assert!(!forget_at(&p).unwrap());
    }

    #[test]
    fn wrong_key_or_tampering_is_rejected() {
        let p = temp_paths("tamper");
        save_at(&p, &Credentials { email: "a@b".into(), password: "x".into() }).unwrap();

        let mut data = fs::read(&p.credentials).unwrap();
        let last = data.len() - 1;
        data[last] ^= 1;
        fs::write(&p.credentials, &data).unwrap();
        assert!(load_at(&p).is_err());

        save_at(&p, &Credentials { email: "a@b".into(), password: "x".into() }).unwrap();
        fs::write(&p.key, [7u8; 32]).unwrap();
        assert!(load_at(&p).is_err());

        fs::remove_file(&p.key).unwrap();
        assert!(load_at(&p).is_err(), "credentials without key must be an error, not 'nothing saved'");
        forget_at(&p).unwrap();
    }
}
