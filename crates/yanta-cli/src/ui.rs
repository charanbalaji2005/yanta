//! Terminal output helpers: colour (NO_COLOR / --monochrome aware), tables,
//! width detection and the interactive prompter.

use std::io::{BufRead, IsTerminal, Write};
use yanta_core::Prompter;

#[derive(Clone, Copy)]
pub struct Ui {
    pub color: bool,
    pub quiet: bool,
    pub json: bool,
    pub interactive: bool,
    pub width: usize,
}

pub fn term_width() -> usize {
    if let Some(c) = std::env::var("COLUMNS").ok().and_then(|c| c.parse().ok()) {
        return c;
    }
    unsafe {
        let mut ws: libc::winsize = std::mem::zeroed();
        if libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &mut ws) == 0 && ws.ws_col > 0 {
            return ws.ws_col as usize;
        }
    }
    100
}

impl Ui {
    pub fn new(json: bool, quiet: bool, monochrome: bool, non_interactive: bool) -> Self {
        let tty_out = std::io::stdout().is_terminal();
        let tty_in = std::io::stdin().is_terminal();
        let ci = std::env::var_os("CI").is_some();
        let color = !monochrome
            && !json
            && tty_out
            && std::env::var_os("NO_COLOR").is_none()
            && std::env::var("TERM").map(|t| t != "dumb").unwrap_or(true);
        Ui {
            color,
            quiet,
            json,
            interactive: !json && !non_interactive && tty_in && tty_out && !ci,
            width: term_width().clamp(40, 200),
        }
    }

    fn paint(&self, code: &str, s: &str) -> String {
        if self.color {
            format!("\x1b[{code}m{s}\x1b[0m")
        } else {
            s.to_string()
        }
    }
    pub fn bold(&self, s: &str) -> String {
        self.paint("1", s)
    }
    pub fn green(&self, s: &str) -> String {
        self.paint("32", s)
    }
    pub fn red(&self, s: &str) -> String {
        self.paint("31", s)
    }
    pub fn yellow(&self, s: &str) -> String {
        self.paint("33", s)
    }
    pub fn cyan(&self, s: &str) -> String {
        self.paint("36", s)
    }
    pub fn dim(&self, s: &str) -> String {
        self.paint("2", s)
    }

    pub fn ok(&self, s: &str) {
        if !self.quiet && !self.json {
            println!("{} {s}", self.green(if self.color { "✓" } else { "[ok]" }));
        }
    }
    pub fn step(&self, s: &str) {
        if !self.quiet && !self.json {
            println!("{} {s}", self.cyan(if self.color { "›" } else { "-" }));
        }
    }
    pub fn warn(&self, s: &str) {
        if !self.json {
            eprintln!("{} {s}", self.yellow("warning:"));
        }
    }
    pub fn note(&self, s: &str) {
        if !self.quiet && !self.json {
            println!("{} {s}", self.dim("note:"));
        }
    }
    /// Informational line (suppressed by --quiet and --json).
    pub fn info(&self, s: &str) {
        if !self.quiet && !self.json {
            println!("{s}");
        }
    }
    pub fn line(&self, s: &str) {
        if !self.json {
            println!("{s}");
        }
    }

    /// Render a table; the last column is truncated to fit the terminal width.
    pub fn table(&self, headers: &[&str], rows: &[Vec<String>]) {
        if self.json || rows.is_empty() {
            return;
        }
        let n = headers.len();
        let mut w: Vec<usize> = headers.iter().map(|h| h.chars().count()).collect();
        for r in rows {
            for (i, c) in r.iter().enumerate().take(n) {
                w[i] = w[i].max(c.chars().count());
            }
        }
        let fixed: usize = w[..n - 1].iter().map(|x| x + 2).sum();
        w[n - 1] = w[n - 1].min(self.width.saturating_sub(fixed).max(10));
        let fmt_row = |cells: Vec<String>| -> String {
            cells
                .into_iter()
                .enumerate()
                .map(|(i, c)| {
                    let c = if c.chars().count() > w[i] {
                        format!(
                            "{}…",
                            c.chars().take(w[i].saturating_sub(1)).collect::<String>()
                        )
                    } else {
                        c
                    };
                    if i + 1 == n {
                        c
                    } else {
                        format!("{c:<width$}  ", width = w[i])
                    }
                })
                .collect::<String>()
        };
        println!(
            "{}",
            self.bold(fmt_row(headers.iter().map(|s| s.to_string()).collect()).trim_end())
        );
        for r in rows {
            println!("{}", fmt_row(r.clone()).trim_end());
        }
    }
}

pub struct TermPrompter {
    pub ui: Ui,
}

impl Prompter for TermPrompter {
    fn confirm(&self, question: &str, default: bool) -> bool {
        if !self.ui.interactive {
            return default;
        }
        let hint = if default { "[Y/n]" } else { "[y/N]" };
        print!("{} {hint} ", self.ui.bold(question));
        let _ = std::io::stdout().flush();
        let mut line = String::new();
        if std::io::stdin().lock().read_line(&mut line).is_err() {
            return false;
        }
        match line.trim().to_ascii_lowercase().as_str() {
            "" => default,
            "y" | "yes" => true,
            _ => false,
        }
    }
    fn notice(&self, text: &str) {
        if !self.ui.json {
            eprintln!("{text}");
        }
    }
}

pub fn read_line(prompt: &str) -> String {
    print!("{prompt}");
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    let _ = std::io::stdin().lock().read_line(&mut line);
    line.trim().to_string()
}
