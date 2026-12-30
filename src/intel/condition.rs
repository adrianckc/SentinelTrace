//! Sigma single-event conditions. Missing telemetry stays unknown through NOT.
use crate::store::invalid;
use std::io;

pub(super) type Truth = Option<bool>;

pub(super) fn combine(all: bool, terms: impl IntoIterator<Item = Truth>) -> Truth {
    let mut value = Some(all);
    for term in terms {
        if term == Some(!all) {
            return term;
        }
        if term.is_none() {
            value = None
        }
    }
    value
}

pub(super) enum Expr {
    Term(usize),
    Not(Box<Self>),
    Group(bool, Vec<Self>),
}

impl Expr {
    pub fn eval(&self, values: &[Truth]) -> Truth {
        match self {
            Self::Term(i) => values[*i],
            Self::Not(e) => e.eval(values).map(|v| !v),
            Self::Group(all, parts) => combine(*all, parts.iter().map(|p| p.eval(values))),
        }
    }
}

pub(super) fn name_ok(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && !matches!(
            name,
            "and" | "or" | "not" | "of" | "all" | "them" | "condition" | "timeframe"
        )
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && !name.bytes().all(|b| b.is_ascii_digit())
}

struct Parser<'a> {
    words: &'a [&'a str],
    names: &'a [&'a str],
    used: Vec<bool>,
}
impl<'a> Parser<'a> {
    fn take(&mut self) -> io::Result<&'a str> {
        let (first, rest) = self
            .words
            .split_first()
            .ok_or_else(|| invalid("condition 不完整。"))?;
        self.words = rest;
        Ok(first)
    }
    fn eat(&mut self, s: &str) -> bool {
        if self.words.first() == Some(&s) {
            self.words = &self.words[1..];
            true
        } else {
            false
        }
    }
    fn group(&mut self, all: bool, depth: u8) -> io::Result<Expr> {
        let mut parts = vec![];
        loop {
            parts.push(if all {
                self.atom(depth)?
            } else {
                self.group(true, depth)?
            });
            if !self.eat(if all { "and" } else { "or" }) {
                break;
            }
        }
        Ok(Expr::Group(all, parts))
    }
    fn atom(&mut self, depth: u8) -> io::Result<Expr> {
        if depth > 12 {
            return Err(invalid("condition 超過 12 層。"));
        }
        let name = self.take()?;
        match name {
            "(" => {
                let inner = self.group(false, depth + 1)?;
                if !self.eat(")") {
                    return Err(invalid("condition 缺少右括號。"));
                }
                Ok(inner)
            }
            "not" => Ok(Expr::Not(Box::new(self.atom(depth + 1)?))),
            "1" | "all" if self.eat("of") => {
                let pattern = self.take()?;
                let mut terms = Vec::new();
                for (i, k) in self.names.iter().enumerate() {
                    let ok = match pattern {
                        "them" => !k.starts_with('_'),
                        _ => pattern.strip_suffix('*').is_some_and(|p| k.starts_with(p)),
                    };
                    if ok {
                        self.used[i] = true;
                        terms.push(Expr::Term(i))
                    }
                }
                if terms.is_empty() {
                    return Err(invalid("of 只支援 them 或已定義的名稱前綴加 *。"));
                }
                Ok(Expr::Group(name == "all", terms))
            }
            _ => {
                let i = self
                    .names
                    .iter()
                    .position(|k| *k == name)
                    .ok_or_else(|| invalid(&format!("condition 找不到選擇條件 {name}。")))?;
                self.used[i] = true;
                Ok(Expr::Term(i))
            }
        }
    }
}

pub(super) fn parse(text: &str, names: &[&str]) -> io::Result<Expr> {
    let spaced = text.replace('(', " ( ").replace(')', " ) ");
    let words = spaced.split_whitespace().collect::<Vec<_>>();
    if text.len() > 1024
        || words.len() > 128
        || text
            .chars()
            .any(|c| c.is_control() && !c.is_ascii_whitespace())
    {
        return Err(invalid("condition 過長或含無效字元。"));
    }
    let mut p = Parser {
        words: &words,
        names,
        used: vec![false; names.len()],
    };
    let expr = p.group(false, 0)?;
    if !p.words.is_empty() {
        return Err(invalid(
            "condition 只支援 and、or、not、括號、1 of 及 all of。",
        ));
    }
    if let Some(i) = p.used.iter().position(|b| !b) {
        return Err(invalid(&format!("condition 未使用 {}。", names[i])));
    }
    Ok(expr)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn precedence_patterns_and_unknowns() {
        let e = parse("a or b and not c", &["a", "b", "c"]).unwrap();
        assert_eq!(e.eval(&[Some(true), Some(false), None]), Some(true));
        assert_eq!(e.eval(&[Some(false), Some(true), None]), None);
        let e = parse(
            "(1 of sel*) and not (all of ex*)",
            &["sel1", "sel2", "ex1", "ex2"],
        )
        .unwrap();
        assert_eq!(
            e.eval(&[Some(false), Some(true), None, Some(false)]),
            Some(true)
        );
        for q in [
            "a and",
            "(a",
            "a)",
            "a | count() > 2",
            "2 of them",
            "1 of z*",
            "b",
            "not not",
            "",
        ] {
            assert!(parse(q, &["a"]).is_err(), "{q}");
        }
        assert!(parse("a", &["a", "b"]).is_err());
        assert!(parse(&("not ".repeat(30) + "a"), &["a"]).is_err());
    }
}
