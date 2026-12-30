//! Two separate compilers prevent a user global rule from gating built-in rules.
use super::{digest, read_local};
use boreal::{Compiler, Scanner, compiler::CompilerParams, scanner::ScanParams};
use serde::{Deserialize, Serialize};
use std::{io, path::Path, time::Duration};

const BUILTIN: &[u8] = include_bytes!("builtin.yar");
const MAX_SOURCE: u64 = 64 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RuleSet {
    pub source: String,
    pub sha256: String,
    pub count: usize,
    pub warnings: usize,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Hit {
    pub source: String,
    pub rule: String,
    pub tags: Vec<String>,
    /// At most eight example string offsets per rule, never matched data.
    pub offsets: Vec<(String, usize)>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Yara {
    pub engine: String,
    pub sets: Vec<RuleSet>,
    pub matches: Vec<Hit>,
}

#[derive(Clone)]
pub struct Rules {
    scanner: Scanner,
    source_text: String,
    pub info: RuleSet,
}

impl Rules {
    pub fn load(path: &Path) -> io::Result<Self> {
        let (_, _, bytes) = read_local(path, MAX_SOURCE)?;
        Self::compile("custom", &bytes)
    }

    pub fn from_text(text: &str) -> io::Result<Self> {
        if text.len() > MAX_SOURCE as usize {
            return Err(io::Error::other("YARA file too large"));
        }
        Self::compile("custom", text.as_bytes())
    }
    pub fn source_text(&self) -> &str {
        &self.source_text
    }

    fn compile(source: &str, bytes: &[u8]) -> io::Result<Self> {
        let s = std::str::from_utf8(bytes)
            .map_err(|_| io::Error::other("YARA requires a UTF-8 file"))?;
        let mut compiler = Compiler::new();
        compiler.set_params(
            CompilerParams::default()
                .disable_includes(true)
                .max_condition_depth(32)
                .max_strings_per_rule(64),
        );
        let status = compiler
            .add_rules_str(s.trim_start_matches('\u{feff}'))
            .map_err(|e| {
                io::Error::other(format!(
                    "YARA ({source}): {}",
                    e.to_string().chars().take(300).collect::<String>()
                ))
            })?;
        let mut scanner = compiler.finalize();
        let count = scanner.rules().count();
        if !(1..=64).contains(&count)
            || !scanner.rules().any(|r| !r.is_private)
            || scanner.rules().any(|r| {
                r.name.len() > 128
                    || r.tags.len() > 16
                    || r.tags
                        .iter()
                        .any(|&t| scanner.get_string_symbol(t).len() > 64)
            })
        {
            return Err(io::Error::other(
                "YARA requires 1–64 rules, a public rule and short identifiers/tags",
            ));
        }
        scanner.set_scan_params(
            ScanParams::default()
                .match_max_length(0)
                .timeout_duration(Some(Duration::from_secs(3))),
        );
        Ok(Self {
            scanner,
            source_text: s.to_owned(),
            info: RuleSet {
                source: source.into(),
                sha256: digest(bytes),
                count,
                warnings: status.warnings().count(),
            },
        })
    }
    fn run(&self, input: &[u8], out: &mut Yara) -> io::Result<()> {
        let result = self.scanner.scan_mem(input).map_err(|(err, _)| {
            io::Error::other(format!("YARA incomplete ({}): {err}", self.info.source))
        })?;
        out.sets.push(self.info.clone());
        for rule in result.rules {
            out.matches.push(Hit {
                source: self.info.source.clone(),
                rule: rule.name.into(),
                tags: rule
                    .tags
                    .iter()
                    .map(|&tag| self.scanner.get_string_symbol(tag).into())
                    .collect(),
                offsets: rule
                    .matches
                    .iter()
                    .filter_map(|m| {
                        m.matches
                            .first()
                            .map(|x| (m.name.chars().take(128).collect(), x.offset))
                    })
                    .take(8)
                    .collect(),
            });
        }
        Ok(())
    }
}

pub(super) fn scan(input: &[u8], custom: Option<&Rules>) -> io::Result<Yara> {
    let mut out = Yara {
        engine: "Boreal 1.4.1".into(),
        sets: Vec::new(),
        matches: Vec::new(),
    };
    Rules::compile("builtin", BUILTIN)?.run(input, &mut out)?;
    if let Some(extra) = custom {
        extra.run(input, &mut out)?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn independent_sources_and_offsets() {
        let rules = Rules::compile("custom", include_bytes!("../../Example.yar")).unwrap();
        let data = include_bytes!("../../Example-marker.txt");
        let result = scan(data, Some(&rules)).unwrap();
        assert_eq!(result.matches.len(), 2);
        assert_eq!(result.matches[1].rule, "Example_Local_Tag");
        assert_eq!(result.matches[1].offsets[0].1, 0);
        assert!(!serde_json::to_string(&result).unwrap().contains("HARMLESS"));
        let veto = Rules::compile("custom", b"global rule silent { condition: false }").unwrap();
        assert_eq!(scan(data, Some(&veto)).unwrap().matches.len(), 1);
        assert!(
            scan(b"hello world", Some(&rules))
                .unwrap()
                .matches
                .is_empty()
        );
    }
    #[test]
    fn reviews_combinations_and_honors_rule_conditions() {
        let terms =
            b"literal terms for testing: FromBase64String, Invoke-Expression, DownloadString";
        let result = scan(terms, None).unwrap();
        assert_eq!(result.matches.len(), 1);
        assert_eq!(result.matches[0].rule, "ST_Script_Combination");
        assert!(scan(&terms[..48], None).unwrap().matches.is_empty());
        let rules = Rules::compile(
            "custom",
            br#"rule measured : lab {
            strings: $note={ 41 42 ?? 44 } $id=/audit[0-9]{2}/
            condition: uint16(0) == 0x4241 and #note == 2 and $id
        }"#,
        )
        .unwrap();
        let result = scan(b"ABCD ABxD audit07", Some(&rules)).unwrap();
        assert_eq!(result.matches[0].tags, ["lab"]);
        assert!(
            scan(b"ABCD audit07", Some(&rules))
                .unwrap()
                .matches
                .is_empty()
        );
    }
    #[test]
    fn invalid_includes_and_empty_sets_are_errors() {
        for text in [
            "",
            "rule broken {",
            "include \"Example.yar\"",
            "private rule only { condition: true }",
        ] {
            assert!(Rules::compile("custom", text.as_bytes()).is_err());
        }
    }
}
