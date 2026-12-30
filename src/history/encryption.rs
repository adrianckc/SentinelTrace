//! Migrate one consistent read snapshot. Only copy values from the application's
//! known tables into a new locally defined schema. No source SQL is executed.
use super::*;
use rusqlite::types::ValueRef;

const TABLES: &[(&str, &str)] = &[
    ("sessions", "id"),
    ("records", "sid,pos"),
    ("events", "sid,pos"),
    ("indicators", "kind,value,sid,pos"),
    ("pairings", "sid,pos"),
    ("inspections", "sid"),
    ("sqlite_sequence", "name"),
];

fn tables(db: &Connection) -> Result<Vec<(&'static str, &'static str)>> {
    let mut stmt =
        db.prepare("SELECT type,name FROM sqlite_schema WHERE type IN ('table','view','trigger')")?;
    let mut count = 0;
    for entry in stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))? {
        let (kind, name) = entry?;
        if kind != "table" || !TABLES.iter().any(|(t, _)| *t == name) {
            return Err(invalid("資料庫包含不支援的資料表、檢視或觸發器，已停止複製。").into());
        }
        count += 1;
    }
    let has_reviews = review::available(db)?;
    let list: Vec<_> = TABLES
        .iter()
        .copied()
        .filter(|(t, _)| *t != "inspections" || has_reviews)
        .collect();
    if count != list.len() {
        return Err(invalid("資料庫缺少必需的資料表。").into());
    }
    Ok(list)
}

// Include type tags and lengths so NULL, empty strings, blobs and row
// boundaries cannot be mistaken for each other. Stream one row at a time.
fn snapshot(db: &Connection, target: Option<&Connection>) -> Result<String> {
    let mut hash = Sha256::new();
    for (table, order) in tables(db)? {
        feed(&mut hash, table, None);
        let mut stmt = db.prepare(&format!("SELECT * FROM {table} ORDER BY {order}"))?;
        let n = stmt.column_count();
        let mut out = if let Some(dst) = target {
            if table == "inspections" {
                dst.execute_batch(review::TABLE)?;
            }
            if table == "sqlite_sequence" {
                dst.execute("DELETE FROM sqlite_sequence", [])?;
            }
            if stmt.column_names().ne(dst
                .prepare(&format!("SELECT * FROM {table} LIMIT 0"))?
                .column_names())
            {
                return Err(invalid("資料庫欄位不相容，已停止複製。").into());
            }
            let placeholders = vec!["?"; n].join(",");
            Some(dst.prepare(&format!("INSERT INTO {table} VALUES({placeholders})"))?)
        } else {
            None
        };
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            hash.update([0xff]);
            for j in 0..n {
                let value = row.get_ref(j)?;
                match value {
                    ValueRef::Null => hash.update([0]),
                    ValueRef::Integer(x) => {
                        hash.update([1]);
                        hash.update(x.to_le_bytes())
                    }
                    ValueRef::Real(x) => {
                        hash.update([2]);
                        hash.update(x.to_le_bytes())
                    }
                    ValueRef::Text(bytes) | ValueRef::Blob(bytes) => {
                        hash.update([if matches!(value, ValueRef::Text(_)) {
                            3
                        } else {
                            4
                        }]);
                        hash.update((bytes.len() as u64).to_le_bytes());
                        hash.update(bytes);
                    }
                }
                if let Some(st) = out.as_mut() {
                    st.raw_bind_parameter(j + 1, value)?;
                }
            }
            if let Some(st) = out.as_mut() {
                st.raw_execute()?;
            }
        }
        hash.update([0xfe]);
    }
    Ok(digest(hash))
}

impl Database {
    pub fn create_encrypted(path: &Path, password: &Passphrase) -> Result<Value> {
        Self::write_encrypted(None, path, password)
    }
    pub fn encrypted_copy(&mut self, path: &Path, password: &Passphrase) -> Result<Value> {
        self.deadline()?;
        let src = self.db.transaction()?;
        Self::verify_records(&src)?;
        Self::write_encrypted(Some(&src), path, password)
    }
    fn write_encrypted(
        source: Option<&Connection>,
        path: &Path,
        key: &Passphrase,
    ) -> Result<Value> {
        vault::publish(path, |temp| {
            let expected = {
                let mut dest = Self::setup(vault::connect(temp, true, Some(key))?, true)?;
                if let Some(src) = source {
                    let tx = dest
                        .db
                        .transaction_with_behavior(TransactionBehavior::Immediate)?;
                    let fingerprint = snapshot(src, Some(&tx))?;
                    tx.commit()?;
                    Some(fingerprint)
                } else {
                    None
                }
            };
            // Validate after closing the writer. A failed reopen must never
            // leave a database at the requested destination.
            if vault::state(temp, false)? != "locked" {
                return Err(invalid("未能確認加密檔案格式。").into());
            }
            let mut check = Self::open_keyed(temp, false, Some(key))?;
            let mut result = check.verify()?;
            if let Some(expected) = expected
                && snapshot(&check.db, None)? != expected
            {
                return Err(invalid("資料表逐欄核對失敗，未有建立副本。").into());
            }
            result["encrypted"] = true.into();
            result["cipher"] = check
                .db
                .query_row("PRAGMA cipher_version", [], |row| row.get::<_, String>(0))?
                .into();
            result["copied"] = source.is_some().into();
            Ok(result)
        })
    }
}
