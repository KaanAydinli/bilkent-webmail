//! webmail: a terminal mail reader for mail.bilkent.edu.tr.

mod mail;
mod store;
mod ui;

use std::process::ExitCode;

const HELP: &str = "\
webmail: read your Bilkent mail in the terminal

USAGE:
    webmail           open the mail reader (asks for a password unless a login is saved)
    webmail logout    forget the saved login and its secret key
    webmail --help    show this help
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        [] => {}
        ["logout"] => {
            return match store::forget() {
                Ok(true) => {
                    println!("Saved login removed.");
                    ExitCode::SUCCESS
                }
                Ok(false) => {
                    println!("No saved login.");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("webmail: {e:#}");
                    ExitCode::FAILURE
                }
            };
        }
        ["-h" | "--help" | "help"] => {
            print!("{HELP}");
            return ExitCode::SUCCESS;
        }
        _ => {
            eprint!("webmail: unknown arguments\n\n{HELP}");
            return ExitCode::from(2);
        }
    }

    let mut term = ratatui::init();
    let result = ui::run(&mut term);
    ratatui::restore();
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("webmail: {e:#}");
            ExitCode::FAILURE
        }
    }
}
