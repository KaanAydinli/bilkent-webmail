//! IMAP access to mail.bilkent.edu.tr: log in, list folders, list a page of messages, read one.

use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use imap::types::Flag;
use imap_proto::NameAttribute;
use mail_parser::{DateTime, MessageParser};
use rustls_connector::{RustlsConnector, TlsStream};

pub const IMAP_HOST: &str = "mail.bilkent.edu.tr";
const IMAP_PORT: u16 = 993;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const IO_TIMEOUT: Duration = Duration::from_secs(60);

type Session = imap::Session<TlsStream<TcpStream>>;

pub struct Folder {
    /// Name as the server knows it (modified UTF-7), used in SELECT.
    pub raw: String,
    /// Decoded name for display.
    pub display: String,
}

pub struct Summary {
    pub uid: u32,
    pub seen: bool,
    pub date: String,
    pub from: String,
    pub subject: String,
}

pub struct Body {
    pub headers: Vec<(&'static str, String)>,
    pub text: String,
    pub attachments: Vec<String>,
}

pub struct Mail {
    session: Session,
    email: String,
    password: String,
    /// Folder currently SELECTed on `session`.
    selected: Option<String>,
}

fn connect(email: &str, password: &str) -> Result<Session> {
    let addrs = (IMAP_HOST, IMAP_PORT)
        .to_socket_addrs()
        .with_context(|| format!("cannot resolve {IMAP_HOST}"))?;
    let mut last_err = None;
    let mut tcp = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT) {
            Ok(s) => {
                tcp = Some(s);
                break;
            }
            Err(e) => last_err = Some(e),
        }
    }
    let tcp = match (tcp, last_err) {
        (Some(s), _) => s,
        (None, Some(e)) => return Err(e).with_context(|| format!("cannot reach {IMAP_HOST}")),
        (None, None) => bail!("{IMAP_HOST} has no addresses"),
    };
    tcp.set_read_timeout(Some(IO_TIMEOUT))?;
    tcp.set_write_timeout(Some(IO_TIMEOUT))?;

    let tls = RustlsConnector::new_with_native_certs()
        .context("loading system TLS certificates")?
        .connect(IMAP_HOST, tcp)
        .map_err(|e| anyhow!("TLS handshake with {IMAP_HOST} failed: {e}"))?;
    let mut client = imap::Client::new(tls);
    client.read_greeting().context("no IMAP greeting")?;
    client.login(email, password).map_err(|(e, _)| match e {
        imap::Error::No(_) | imap::Error::Bad(_) => anyhow!("Wrong email or password"),
        e => anyhow!("Login failed: {e}"),
    })
}

impl Mail {
    pub fn login(email: &str, password: &str) -> Result<Mail> {
        let session = connect(email, password)?;
        Ok(Mail { session, email: email.into(), password: password.into(), selected: None })
    }

    pub fn email(&self) -> &str {
        &self.email
    }

    /// Runs `op`; if it fails with a connection-level error (the server drops idle sessions),
    /// logs in again once and retries.
    fn retry<T>(&mut self, mut op: impl FnMut(&mut Mail) -> imap::Result<T>) -> Result<T> {
        match op(self) {
            Ok(v) => Ok(v),
            Err(imap::Error::No(r)) => Err(anyhow!("server refused: {r}")),
            Err(imap::Error::Bad(r)) => Err(anyhow!("server rejected command: {r}")),
            Err(_) => {
                self.session = connect(&self.email, &self.password).context("reconnecting")?;
                self.selected = None;
                op(self).map_err(|e| anyhow!("{e}"))
            }
        }
    }

    fn select(&mut self, folder: &str) -> imap::Result<u32> {
        let mb = self.session.select(folder)?;
        self.selected = Some(folder.to_string());
        Ok(mb.exists)
    }

    pub fn folders(&mut self) -> Result<Vec<Folder>> {
        let names = self.retry(|m| m.session.list(Some(""), Some("*")))?;
        let mut out: Vec<Folder> = names
            .iter()
            .filter(|n| !n.attributes().iter().any(|a| matches!(a, NameAttribute::NoSelect)))
            .map(|n| Folder { raw: n.name().to_string(), display: decode_utf7_imap(n.name()) })
            .collect();
        // INBOX first, then the rest alphabetically.
        out.sort_by_key(|f| (!f.raw.eq_ignore_ascii_case("INBOX"), f.display.to_lowercase()));
        Ok(out)
    }

    /// Page 0 is the newest `page_size` messages. Returns (messages newest first, total in folder).
    pub fn page(&mut self, folder: &str, page: u32, page_size: u32) -> Result<(Vec<Summary>, u32)> {
        let total = self.retry(|m| m.select(folder))?;
        if total == 0 || page * page_size >= total {
            return Ok((Vec::new(), total));
        }
        let end = total - page * page_size;
        let start = end.saturating_sub(page_size - 1).max(1);
        let range = format!("{start}:{end}");
        let fetches = self.retry(|m| {
            if m.selected.as_deref() != Some(folder) {
                m.select(folder)?;
            }
            m.session.fetch(&range, "(UID FLAGS BODY.PEEK[HEADER])")
        })?;

        let parser = MessageParser::default();
        let mut out = Vec::with_capacity(fetches.len());
        for f in fetches.iter() {
            let Some(uid) = f.uid else { continue };
            let seen = f.flags().iter().any(|fl| matches!(fl, Flag::Seen));
            let header = f.header().unwrap_or_default();
            let (date, from, subject) = match parser.parse_headers(header) {
                Some(msg) => (
                    msg.date().map(fmt_date).unwrap_or_default(),
                    msg.from()
                        .and_then(|l| l.first())
                        .map(|mb| mb.name().or(mb.address()).unwrap_or("").to_string())
                        .unwrap_or_default(),
                    msg.subject().unwrap_or("").to_string(),
                ),
                None => (String::new(), String::new(), String::new()),
            };
            let subject = if subject.trim().is_empty() { "(No Subject)".into() } else { subject };
            out.push(Summary { uid, seen, date, from: one_line(&from), subject: one_line(&subject) });
        }
        out.sort_by_key(|m| std::cmp::Reverse(m.uid));
        Ok((out, total))
    }

    /// Fetches the full message. `BODY[]` (not PEEK) marks it as read on the server.
    pub fn body(&mut self, folder: &str, uid: u32) -> Result<Body> {
        let fetches = self.retry(|m| {
            if m.selected.as_deref() != Some(folder) {
                m.select(folder)?;
            }
            m.session.uid_fetch(uid.to_string(), "BODY[]")
        })?;
        let raw = fetches
            .iter()
            .find_map(|f| f.body())
            .context("message is gone (deleted on the server?)")?;
        let msg = MessageParser::default().parse(raw).context("cannot parse message")?;

        let addrs = |list: Option<mail_parser::AddressList>| -> String {
            list.map(|l| {
                l.mailboxes()
                    .map(|mb| match (mb.name(), mb.address()) {
                        (Some(n), Some(a)) => format!("{n} <{a}>"),
                        (n, a) => a.or(n).unwrap_or("").to_string(),
                    })
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .unwrap_or_default()
        };
        let mut headers = vec![
            ("From", addrs(msg.from())),
            ("To", addrs(msg.to())),
            ("Cc", addrs(msg.cc())),
            ("Date", msg.date().map(fmt_date).unwrap_or_default()),
            ("Subject", msg.subject().unwrap_or("(No Subject)").to_string()),
        ];
        headers.retain(|(_, v)| !v.is_empty());

        let text = msg
            .body_text(0)
            .map(|t| t.replace("\r\n", "\n").replace('\r', "\n"))
            .unwrap_or_else(|| "(no text content)".into());
        let attachments = msg
            .attachments()
            .map(|p| p.attachment_name().unwrap_or("attachment").to_string())
            .collect();
        Ok(Body { headers, text, attachments })
    }

    pub fn logout(mut self) {
        let _ = self.session.logout();
    }
}

fn fmt_date(d: DateTime) -> String {
    format!("{:04}-{:02}-{:02} {:02}:{:02}", d.year, d.month, d.day, d.hour, d.minute)
}

fn one_line(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Decodes IMAP's modified UTF-7 folder names (RFC 3501 §5.1.3), e.g. "&APw-" -> "ü".
/// Returns the input unchanged if it is not valid modified UTF-7.
fn decode_utf7_imap(s: &str) -> String {
    fn b64(c: u8) -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b',' => 63,
            _ => return None,
        } as u32)
    }
    let mut out = String::new();
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        let after = &rest[i + 1..];
        let Some(j) = after.find('-') else { return s.to_string() };
        let enc = &after[..j];
        if enc.is_empty() {
            out.push('&');
        } else {
            let (mut bits, mut nbits, mut units) = (0u32, 0u32, Vec::new());
            for &c in enc.as_bytes() {
                let Some(v) = b64(c) else { return s.to_string() };
                bits = (bits << 6) | v;
                nbits += 6;
                if nbits >= 16 {
                    nbits -= 16;
                    units.push((bits >> nbits) as u16);
                    bits &= (1 << nbits) - 1;
                }
            }
            match String::from_utf16(&units) {
                Ok(t) => out.push_str(&t),
                Err(_) => return s.to_string(),
            }
        }
        rest = &after[j + 1..];
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::decode_utf7_imap;

    #[test]
    fn utf7_folder_names() {
        assert_eq!(decode_utf7_imap("INBOX"), "INBOX");
        assert_eq!(decode_utf7_imap("A&-B"), "A&B");
        assert_eq!(decode_utf7_imap("G&APY-nderilmi&AV8-"), "Gönderilmiş");
        assert_eq!(decode_utf7_imap("broken&AP"), "broken&AP");
    }
}
