//! Terminal UI: login screen, then folders + message list, then a message reader.
//! Network calls are blocking; a "Loading…" status is drawn before each one.

use anyhow::Result;
use ratatui::DefaultTerminal;
use ratatui::crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style, Stylize};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Clear, List, ListItem, ListState, Paragraph, Row, Table, TableState, Wrap};

use crate::mail::{Body, Folder, IMAP_HOST, Mail, Summary};
use crate::store::{self, Credentials};

const PAGE_SIZE: u32 = 50;
const ACCENT: Color = Color::Cyan;

// ── Login ───────────────────────────────────────────────────────────────────

#[derive(Clone, Copy, PartialEq)]
enum Field {
    Email,
    Password,
    Remember,
}

struct Login {
    email: String,
    password: String,
    remember: bool,
    focus: Field,
    error: Option<String>,
    busy: bool,
}

impl Login {
    fn new(email: String, remember: bool, error: Option<String>) -> Login {
        let focus = if email.is_empty() { Field::Email } else { Field::Password };
        Login { email, password: String::new(), remember, focus, error, busy: false }
    }

    fn draw(&self, f: &mut ratatui::Frame) {
        let area = centered(f.area(), 60, 14);
        f.render_widget(Clear, area);
        let block = Block::bordered()
            .title(Line::from(" Bilkent Mail ").bold().centered())
            .border_style(Style::new().fg(ACCENT));
        let inner = block.inner(area);
        f.render_widget(block, area);

        let rows = Layout::vertical([
            Constraint::Length(1), // subtitle
            Constraint::Length(1),
            Constraint::Length(1), // email
            Constraint::Length(1), // password
            Constraint::Length(1),
            Constraint::Length(1), // remember
            Constraint::Length(1),
            Constraint::Length(2), // status / error
            Constraint::Min(0),
            Constraint::Length(1), // help
        ])
        .horizontal_margin(2)
        .split(inner);

        f.render_widget(Paragraph::new(format!("Sign in to {IMAP_HOST}")).dark_gray(), rows[0]);

        let field = |label: &str, value: String, focused: bool, placeholder: &str| {
            let label = Span::styled(format!("{label:<10}"), Style::new().bold());
            let value = if value.is_empty() && !focused {
                Span::styled(placeholder.to_string(), Style::new().dark_gray())
            } else {
                Span::raw(value + if focused { "█" } else { "" })
            };
            let line = Line::from(vec![label, value]);
            if focused { line.style(Style::new().fg(ACCENT)) } else { line }
        };
        f.render_widget(
            field("Email", self.email.clone(), self.focus == Field::Email, "username@bilkent.edu.tr"),
            rows[2],
        );
        f.render_widget(
            field("Password", "•".repeat(self.password.chars().count()), self.focus == Field::Password, ""),
            rows[3],
        );
        let check = if self.remember { "[x]" } else { "[ ]" };
        let remember = Line::from(format!("{check} Remember me"));
        let remember = if self.focus == Field::Remember { remember.fg(ACCENT).bold() } else { remember };
        f.render_widget(remember, rows[5]);

        let status = if self.busy {
            Paragraph::new("Signing in…").fg(ACCENT)
        } else if let Some(e) = &self.error {
            Paragraph::new(e.as_str()).red().wrap(Wrap { trim: true })
        } else {
            Paragraph::new("")
        };
        f.render_widget(status, rows[7]);
        f.render_widget(
            Paragraph::new("Tab move · Space toggle · Enter sign in · Esc quit").dark_gray(),
            rows[9],
        );
    }

    /// Returns `Some(true)` to submit, `Some(false)` to quit, `None` to keep editing.
    fn key(&mut self, k: KeyEvent) -> Option<bool> {
        let order = [Field::Email, Field::Password, Field::Remember];
        let pos = order.iter().position(|&x| x == self.focus).unwrap();
        match k.code {
            KeyCode::Esc => return Some(false),
            KeyCode::Enter => return Some(true),
            KeyCode::Tab | KeyCode::Down => self.focus = order[(pos + 1) % 3],
            KeyCode::BackTab | KeyCode::Up => self.focus = order[(pos + 2) % 3],
            KeyCode::Char(' ') if self.focus == Field::Remember => self.remember = !self.remember,
            KeyCode::Char(c) => match self.focus {
                Field::Email => self.email.push(c),
                Field::Password => self.password.push(c),
                Field::Remember => {}
            },
            KeyCode::Backspace => match self.focus {
                Field::Email => drop(self.email.pop()),
                Field::Password => drop(self.password.pop()),
                Field::Remember => {}
            },
            _ => {}
        }
        None
    }
}

/// Shows the login screen until a login succeeds. `None` if the user quit.
fn login_screen(term: &mut DefaultTerminal, mut login: Login) -> Result<Option<Mail>> {
    loop {
        term.draw(|f| login.draw(f))?;
        let Some(k) = next_key()? else { continue };
        if is_ctrl_c(&k) {
            return Ok(None);
        }
        match login.key(k) {
            Some(false) => return Ok(None),
            Some(true) => {
                let email = login.email.trim().to_string();
                if email.is_empty() || login.password.is_empty() {
                    login.error = Some("Enter email and password".into());
                    continue;
                }
                login.busy = true;
                login.error = None;
                term.draw(|f| login.draw(f))?;
                login.busy = false;
                match Mail::login(&email, &login.password) {
                    Ok(mail) => {
                        let saved = if login.remember {
                            store::save(&Credentials { email, password: login.password.clone() })
                        } else {
                            store::forget().map(|_| ())
                        };
                        if let Err(e) = saved {
                            // Logged in anyway; the user sees why remembering failed.
                            login.error = Some(format!("Signed in, but could not save login: {e:#}"));
                            term.draw(|f| login.draw(f))?;
                            std::thread::sleep(std::time::Duration::from_secs(3));
                        }
                        login.password.clear();
                        return Ok(Some(mail));
                    }
                    Err(e) => {
                        login.error = Some(format!("{e:#}"));
                        login.password.clear();
                        login.focus = Field::Password;
                    }
                }
            }
            None => {}
        }
    }
}

// ── Mailbox ─────────────────────────────────────────────────────────────────

#[derive(PartialEq)]
enum Pane {
    Folders,
    Messages,
}

struct Reader {
    uid: u32,
    body: Body,
    scroll: u16,
}

struct App {
    mail: Mail,
    folders: Vec<Folder>,
    folder_state: ListState,
    /// Folder whose messages are shown (may differ from the highlighted one).
    open_folder: usize,
    messages: Vec<Summary>,
    msg_state: TableState,
    page: u32,
    total: u32,
    pane: Pane,
    reader: Option<Reader>,
    status: String,
    error: bool,
}

impl App {
    fn folder_name(&self) -> &str {
        self.folders.get(self.open_folder).map(|f| f.raw.as_str()).unwrap_or("INBOX")
    }

    fn set_status(&mut self, s: impl Into<String>, error: bool) {
        self.status = s.into();
        self.error = error;
    }

    fn load_folders(&mut self, term: &mut DefaultTerminal) -> Result<()> {
        self.set_status("Loading folders…", false);
        term.draw(|f| self.draw(f))?;
        match self.mail.folders() {
            Ok(folders) => {
                self.folders = folders;
                self.open_folder = 0;
                self.folder_state.select(Some(0));
                Ok(())
            }
            Err(e) => {
                self.set_status(format!("{e:#}"), true);
                Ok(())
            }
        }
    }

    fn load_page(&mut self, term: &mut DefaultTerminal) -> Result<()> {
        self.set_status("Loading messages…", false);
        term.draw(|f| self.draw(f))?;
        let folder = self.folder_name().to_string();
        match self.mail.page(&folder, self.page, PAGE_SIZE) {
            Ok((msgs, total)) => {
                self.messages = msgs;
                self.total = total;
                self.msg_state.select(if self.messages.is_empty() { None } else { Some(0) });
                self.set_status("", false);
            }
            Err(e) => self.set_status(format!("{e:#}"), true),
        }
        Ok(())
    }

    fn open_message(&mut self, term: &mut DefaultTerminal) -> Result<()> {
        let Some(i) = self.msg_state.selected() else { return Ok(()) };
        let uid = self.messages[i].uid;
        self.set_status("Opening message…", false);
        term.draw(|f| self.draw(f))?;
        let folder = self.folder_name().to_string();
        match self.mail.body(&folder, uid) {
            Ok(body) => {
                self.messages[i].seen = true;
                self.reader = Some(Reader { uid, body, scroll: 0 });
                self.set_status("", false);
            }
            Err(e) => self.set_status(format!("{e:#}"), true),
        }
        Ok(())
    }

    fn pages(&self) -> u32 {
        self.total.div_ceil(PAGE_SIZE).max(1)
    }

    /// Returns false to quit.
    fn key(&mut self, term: &mut DefaultTerminal, k: KeyEvent) -> Result<bool> {
        if let Some(r) = &mut self.reader {
            let page = term.size()?.height.saturating_sub(10).max(1);
            match k.code {
                KeyCode::Esc | KeyCode::Char('q') | KeyCode::Backspace | KeyCode::Left | KeyCode::Char('h') => {
                    self.reader = None
                }
                KeyCode::Down | KeyCode::Char('j') => r.scroll = r.scroll.saturating_add(1),
                KeyCode::Up | KeyCode::Char('k') => r.scroll = r.scroll.saturating_sub(1),
                KeyCode::PageDown | KeyCode::Char(' ') => r.scroll = r.scroll.saturating_add(page),
                KeyCode::PageUp => r.scroll = r.scroll.saturating_sub(page),
                KeyCode::Home | KeyCode::Char('g') => r.scroll = 0,
                KeyCode::End | KeyCode::Char('G') => r.scroll = u16::MAX,
                _ => {}
            }
            return Ok(true);
        }

        match k.code {
            KeyCode::Char('q') | KeyCode::Esc => return Ok(false),
            KeyCode::Tab | KeyCode::BackTab => {
                self.pane = if self.pane == Pane::Folders { Pane::Messages } else { Pane::Folders }
            }
            KeyCode::Left | KeyCode::Char('h') => self.pane = Pane::Folders,
            KeyCode::Right | KeyCode::Char('l') => self.pane = Pane::Messages,
            KeyCode::Char('r') => self.load_page(term)?,
            KeyCode::Char('n') | KeyCode::Char(']') if self.page + 1 < self.pages() => {
                self.page += 1;
                self.load_page(term)?;
            }
            KeyCode::Char('p') | KeyCode::Char('[') if self.page > 0 => {
                self.page -= 1;
                self.load_page(term)?;
            }
            KeyCode::Down | KeyCode::Char('j') => match self.pane {
                Pane::Folders => self.folder_state.select_next(),
                Pane::Messages => self.msg_state.select_next(),
            },
            KeyCode::Up | KeyCode::Char('k') => match self.pane {
                Pane::Folders => self.folder_state.select_previous(),
                Pane::Messages => self.msg_state.select_previous(),
            },
            KeyCode::Home | KeyCode::Char('g') => match self.pane {
                Pane::Folders => self.folder_state.select_first(),
                Pane::Messages => self.msg_state.select_first(),
            },
            KeyCode::End | KeyCode::Char('G') => match self.pane {
                Pane::Folders => self.folder_state.select_last(),
                Pane::Messages => self.msg_state.select_last(),
            },
            KeyCode::Enter => match self.pane {
                Pane::Folders => {
                    if let Some(i) = self.folder_state.selected().filter(|&i| i < self.folders.len()) {
                        self.open_folder = i;
                        self.page = 0;
                        self.pane = Pane::Messages;
                        self.load_page(term)?;
                    }
                }
                Pane::Messages => self.open_message(term)?,
            },
            _ => {}
        }
        Ok(true)
    }

    fn draw(&mut self, f: &mut ratatui::Frame) {
        let [header, main, footer] =
            Layout::vertical([Constraint::Length(1), Constraint::Min(0), Constraint::Length(1)]).areas(f.area());

        let folder_disp = self.folders.get(self.open_folder).map(|x| x.display.as_str()).unwrap_or("");
        f.render_widget(
            Line::from(vec![
                Span::styled(" Bilkent Mail ", Style::new().fg(Color::Black).bg(ACCENT).bold()),
                Span::raw(format!("  {}  ", self.mail.email())),
                Span::styled(
                    format!("{folder_disp} · page {}/{} · {} messages", self.page + 1, self.pages(), self.total),
                    Style::new().dark_gray(),
                ),
            ]),
            header,
        );

        let help = if self.reader.is_some() {
            "↑↓/j k scroll · Space/PgDn page · g/G top/bottom · Esc back"
        } else {
            "Tab/←→ pane · ↑↓ move · Enter open · n/p older/newer page · r refresh · q quit"
        };
        let foot = if self.status.is_empty() {
            Line::from(help).dark_gray()
        } else if self.error {
            Line::from(self.status.as_str()).red()
        } else {
            Line::from(self.status.as_str()).fg(ACCENT)
        };
        f.render_widget(foot, footer);

        if let Some(r) = &mut self.reader {
            draw_reader(f, main, r);
            return;
        }

        let [left, right] = Layout::horizontal([Constraint::Length(24), Constraint::Min(0)]).areas(main);
        let border = |active: bool| Style::new().fg(if active { ACCENT } else { Color::DarkGray });

        let items: Vec<ListItem> = self
            .folders
            .iter()
            .enumerate()
            .map(|(i, x)| {
                let item = ListItem::new(x.display.as_str());
                if i == self.open_folder { item.bold() } else { item }
            })
            .collect();
        let list = List::new(items)
            .block(Block::bordered().title(" Folders ").border_style(border(self.pane == Pane::Folders)))
            .highlight_style(Style::new().add_modifier(Modifier::REVERSED));
        f.render_stateful_widget(list, left, &mut self.folder_state);

        let rows: Vec<Row> = self
            .messages
            .iter()
            .map(|m| {
                let row = Row::new(vec![
                    if m.seen { " ".into() } else { "●".to_string() },
                    m.date.clone(),
                    m.from.clone(),
                    m.subject.clone(),
                ]);
                if m.seen { row.fg(Color::Gray) } else { row.bold() }
            })
            .collect();
        let empty = self.messages.is_empty();
        let table = Table::new(
            rows,
            [Constraint::Length(1), Constraint::Length(16), Constraint::Length(24), Constraint::Min(10)],
        )
        .column_spacing(2)
        .block(Block::bordered().title(" Messages ").border_style(border(self.pane == Pane::Messages)))
        .row_highlight_style(Style::new().add_modifier(Modifier::REVERSED));
        f.render_stateful_widget(table, right, &mut self.msg_state);
        if empty && self.status.is_empty() {
            let inner = Block::bordered().inner(right);
            f.render_widget(Paragraph::new("No messages").dark_gray().centered(), inner);
        }
    }
}

fn draw_reader(f: &mut ratatui::Frame, area: Rect, r: &mut Reader) {
    let mut lines: Vec<Line> = r
        .body
        .headers
        .iter()
        .map(|(k, v)| Line::from(vec![Span::styled(format!("{k:<8} "), Style::new().fg(ACCENT).bold()), Span::raw(v.clone())]))
        .collect();
    if !r.body.attachments.is_empty() {
        lines.push(Line::from(vec![
            Span::styled("Attach   ", Style::new().fg(ACCENT).bold()),
            Span::raw(r.body.attachments.join(", ")),
        ]));
    }
    lines.push(Line::from("─".repeat(area.width.saturating_sub(2) as usize)).dark_gray());
    lines.extend(r.body.text.lines().map(|l| Line::from(l.to_string())));

    let para = Paragraph::new(lines)
        .wrap(Wrap { trim: false })
        .block(Block::bordered().title(format!(" Message {} ", r.uid)).border_style(Style::new().fg(ACCENT)));
    // Clamp scrolling to the wrapped height so End and PgDn stop at the last line.
    let inner_h = area.height.saturating_sub(2);
    let total = para.line_count(area.width.saturating_sub(2)) as u16;
    r.scroll = r.scroll.min(total.saturating_sub(inner_h));
    f.render_widget(para.scroll((r.scroll, 0)), area);
}

// ── Entry ───────────────────────────────────────────────────────────────────

fn next_key() -> Result<Option<KeyEvent>> {
    match event::read()? {
        Event::Key(k) if k.kind == KeyEventKind::Press => Ok(Some(k)),
        _ => Ok(None),
    }
}

fn is_ctrl_c(k: &KeyEvent) -> bool {
    k.modifiers.contains(KeyModifiers::CONTROL) && k.code == KeyCode::Char('c')
}

fn centered(area: Rect, w: u16, h: u16) -> Rect {
    let [v] = Layout::vertical([Constraint::Length(h.min(area.height))]).flex(ratatui::layout::Flex::Center).areas(area);
    let [r] = Layout::horizontal([Constraint::Length(w.min(area.width))]).flex(ratatui::layout::Flex::Center).areas(v);
    r
}

pub fn run(term: &mut DefaultTerminal) -> Result<()> {
    // Saved login: use it without asking. If it no longer works, fall back to the login screen.
    let saved = store::load();
    let mail = match saved {
        Ok(Some(creds)) => {
            let mut login = Login::new(creds.email.clone(), true, None);
            login.busy = true;
            term.draw(|f| login.draw(f))?;
            match Mail::login(&creds.email, &creds.password) {
                Ok(mail) => Some(mail),
                Err(e) => {
                    let msg = format!("Saved login failed: {e:#}");
                    login_screen(term, Login::new(creds.email, true, Some(msg)))?
                }
            }
        }
        Ok(None) => login_screen(term, Login::new(String::new(), false, None))?,
        Err(e) => login_screen(term, Login::new(String::new(), true, Some(format!("{e:#}"))))?,
    };
    let Some(mail) = mail else { return Ok(()) };

    let mut app = App {
        mail,
        folders: Vec::new(),
        folder_state: ListState::default(),
        open_folder: 0,
        messages: Vec::new(),
        msg_state: TableState::default(),
        page: 0,
        total: 0,
        pane: Pane::Messages,
        reader: None,
        status: String::new(),
        error: false,
    };
    app.load_folders(term)?;
    app.load_page(term)?;
    loop {
        term.draw(|f| app.draw(f))?;
        let Some(k) = next_key()? else { continue };
        if is_ctrl_c(&k) || !app.key(term, k)? {
            break;
        }
    }
    app.mail.logout();
    Ok(())
}
