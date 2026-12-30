//! Decode a single bounded Sigma document. Traverse events directly to reject
//! aliases, tags, merges and duplicate keys before constructing any mappings.
use crate::store::invalid;
use saphyr_parser::{Event, Parser, ScalarStyle};
use serde_json::{Map, Value};
use std::io;

pub(super) fn parse(text: &str) -> io::Result<Value> {
    if text.len() > 16 * 1024 || text.contains('\0') {
        return Err(invalid("Sigma 文件限 16 KiB，不能包含 NUL。"));
    }
    let mut tokens = Vec::new();
    for token in Parser::new_from_str(text.trim_start_matches('\u{feff}')) {
        let (event, span) = token.map_err(|e| {
            invalid(&format!(
                "YAML 語法錯誤，行 {}，欄 {}。",
                e.marker().line(),
                e.marker().col() + 1
            ))
        })?;
        if tokens.len() >= 2048 {
            return Err(invalid("YAML 超過 2,048 個節點。"));
        }
        tokens.push((event, span.start.line()));
    }
    let mut it = tokens.into_iter();
    if !matches!(it.next(), Some((Event::StreamStart, _)))
        || !matches!(it.next(), Some((Event::DocumentStart(_), _)))
    {
        return Err(invalid("請輸入一條 Sigma YAML 規則。"));
    }
    let value = node(&mut it, 0)?;
    if !matches!(it.next(), Some((Event::DocumentEnd, _)))
        || !matches!(it.next(), Some((Event::StreamEnd, _)))
        || it.next().is_some()
    {
        return Err(invalid("每份 YAML 只可包括一條規則。"));
    }
    Ok(value)
}

type Tokens<'a> = std::vec::IntoIter<(Event<'a>, usize)>;

fn node(tokens: &mut Tokens<'_>, depth: usize) -> io::Result<Value> {
    if depth > 10 {
        return Err(invalid("YAML 巢狀結構超過 10 層。"));
    }
    let (ev, line) = tokens.next().ok_or_else(|| invalid("YAML 內容不完整。"))?;
    match ev {
        Event::MappingStart(0, None) => {
            let mut map = Map::new();
            while !matches!(tokens.as_slice().first(), Some((Event::MappingEnd, _))) {
                let Some((Event::Scalar(key, _, 0, None), at)) = tokens.next() else {
                    return Err(invalid("YAML 需要簡單、沒有標籤的欄位名稱。"));
                };
                if key.is_empty()
                    || key.len() > 96
                    || key == "<<"
                    || key.chars().any(char::is_control)
                    || map.contains_key(key.as_ref())
                {
                    return Err(invalid(&format!("YAML 第 {at} 行有重複、合併或無效欄位。")));
                }
                map.insert(key.into_owned(), node(tokens, depth + 1)?);
            }
            tokens.next();
            Ok(Value::Object(map))
        }
        Event::SequenceStart(0, None) => {
            let mut list = Vec::new();
            while !matches!(tokens.as_slice().first(), Some((Event::SequenceEnd, _))) {
                list.push(node(tokens, depth + 1)?)
            }
            tokens.next();
            Ok(Value::Array(list))
        }
        Event::Scalar(s, style, 0, None) if !s.contains('\0') => {
            if style == ScalarStyle::Plain
                && matches!(s.as_ref(), "" | "~" | "null" | "NULL" | "Null")
            {
                Ok(Value::Null)
            } else {
                Ok(Value::String(s.into_owned()))
            }
        }
        _ => Err(invalid(&format!(
            "YAML 第 {line} 行不支援錨點、別名、標籤或此結構。"
        ))),
    }
}
