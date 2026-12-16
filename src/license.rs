//! SPDX-like license expression check against the allow list (spec R1).

const ALLOWED: &[&str] = &[
    "MIT",
    "Apache-2.0",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "ISC",
    "Zlib",
    "CC0-1.0",
    "Unicode-3.0",
    "Unicode-DFS-2016",
];

#[derive(Debug, PartialEq)]
enum Tok {
    Open,
    Close,
    Or,
    And,
    With,
    Id(String),
}

fn lex(s: &str) -> Vec<Tok> {
    let mut out = Vec::new();
    let mut cur = String::new();
    fn flush(cur: &mut String, out: &mut Vec<Tok>) {
        if cur.is_empty() {
            return;
        }
        out.push(match cur.as_str() {
            "OR" | "/" => Tok::Or,
            "AND" => Tok::And,
            "WITH" => Tok::With,
            _ => Tok::Id(std::mem::take(cur)),
        });
        cur.clear();
    }
    for c in s.chars() {
        match c {
            '(' => {
                flush(&mut cur, &mut out);
                out.push(Tok::Open);
            }
            ')' => {
                flush(&mut cur, &mut out);
                out.push(Tok::Close);
            }
            '/' => {
                flush(&mut cur, &mut out);
                out.push(Tok::Or);
            }
            c if c.is_whitespace() => flush(&mut cur, &mut out),
            c => cur.push(c),
        }
    }
    flush(&mut cur, &mut out);
    out
}

struct Parser {
    toks: Vec<Tok>,
    pos: usize,
}

impl Parser {
    fn or(&mut self) -> Option<bool> {
        let mut v = self.and()?;
        while self.toks.get(self.pos) == Some(&Tok::Or) {
            self.pos += 1;
            let r = self.and()?;
            v = v || r;
        }
        Some(v)
    }

    fn and(&mut self) -> Option<bool> {
        let mut v = self.atom()?;
        while self.toks.get(self.pos) == Some(&Tok::And) {
            self.pos += 1;
            let r = self.atom()?;
            v = v && r;
        }
        Some(v)
    }

    fn atom(&mut self) -> Option<bool> {
        match self.toks.get(self.pos)? {
            Tok::Open => {
                self.pos += 1;
                let v = self.or()?;
                if self.toks.get(self.pos) != Some(&Tok::Close) {
                    return None;
                }
                self.pos += 1;
                Some(v)
            }
            Tok::Id(id) => {
                let ok = ALLOWED.contains(&id.as_str());
                self.pos += 1;
                if self.toks.get(self.pos) == Some(&Tok::With) {
                    self.pos += 1;
                    match self.toks.get(self.pos)? {
                        Tok::Id(_) => self.pos += 1,
                        _ => return None,
                    }
                }
                Some(ok)
            }
            _ => None,
        }
    }
}

/// True if the license expression can be satisfied using only allow-listed
/// licenses. `/` is OR, AND binds tighter than OR, `X WITH Y` counts as X.
/// Empty or malformed expressions are rejected.
pub fn allowed(expr: &str) -> bool {
    let mut p = Parser { toks: lex(expr), pos: 0 };
    match p.or() {
        Some(v) => p.pos == p.toks.len() && v,
        None => false,
    }
}
