//! Keep compiled packs in this window. Only native pickers can provide paths.
use crate::store::{Shared, invalid};
use rfd::FileDialog;
use sentineltrace::{history::Result, intel::Pack};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    fs::File,
    io,
    path::Path,
    sync::{Arc, Mutex},
};
use tao::window::Window;

#[derive(Debug, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Action {
    Example,
    Load { merge: bool },
    Save,
    Apply { document: Value },
    Test { yaml: String },
    Hunt { sessions: Vec<i64> },
    Export { sessions: Vec<i64> },
}

#[derive(Clone, Default)]
pub struct Manager(Arc<Mutex<Option<Arc<Pack>>>>);

impl Manager {
    pub fn get(&self) -> Option<Arc<Pack>> {
        self.0.lock().unwrap().clone()
    }
    pub fn require(&self) -> io::Result<Arc<Pack>> {
        self.get().ok_or_else(|| {
            invalid(crate::locale::label(
                "請先載入情報包或新增規則。",
                "Load an intelligence package or add rules first.",
            ))
        })
    }
    pub fn replace(&self, pack: Pack) {
        *self.0.lock().unwrap() = (!pack.empty()).then(|| Arc::new(pack));
    }
    pub fn run(
        &self,
        action: Action,
        st: &Shared,
        path: Option<&Path>,
        db: &crate::library::Library,
    ) -> Result<Value> {
        let selected = || {
            path.ok_or_else(|| {
                invalid(crate::locale::label(
                    "請選擇檔案。",
                    "Please select a file.",
                ))
            })
        };
        let hunt = |ids: &[i64]| -> Result<Value> {
            let p = self.require()?;
            if ids.is_empty() {
                Ok(p.scan_store(st)?)
            } else {
                db.open(false)?.hunt(ids, &p)
            }
        };
        let mut modified = false;
        let pack = match action {
            Action::Example => Pack::example()?,
            Action::Load { merge } => {
                let new = Pack::load(selected()?)?;
                if merge && let Some(old) = self.get() {
                    modified = true;
                    old.merged(new)?
                } else {
                    new
                }
            }
            Action::Apply { document } => {
                modified = true;
                Pack::from_json(&document.to_string())?
            }
            Action::Test { yaml } => {
                let trial = Pack::from_yaml(&yaml)?;
                let data = if st.lock().unwrap().can_archive() {
                    Some(trial.scan_store(st)?)
                } else {
                    None
                };
                return Ok(
                    json!({"op":"test","rule":trial.describe(false)["rules"][0],"preview":data}),
                );
            }
            Action::Hunt { sessions } => {
                if sessions.is_empty() {
                    return Err(invalid(crate::locale::label(
                        "請選擇要比對的工作階段。",
                        "Please select a session to compare.",
                    ))
                    .into());
                }
                return Ok(json!({"op":"hunt","result":hunt(&sessions)?}));
            }
            Action::Save => {
                self.require()?.save(selected()?)?;
                return Ok(json!({"op":"save"}));
            }
            Action::Export { sessions } => {
                let file = selected()?;
                if !file
                    .extension()
                    .is_some_and(|s| s.eq_ignore_ascii_case("json"))
                {
                    return Err(invalid(crate::locale::label(
                        "請以新的 JSON 檔案儲存。",
                        "Please save as a new JSON file.",
                    ))
                    .into());
                }
                let data = hunt(&sessions)?;
                let out = File::create_new(file)?;
                serde_json::to_writer_pretty(&out, &data)?;
                out.sync_all()?;
                return Ok(json!({"op":"export","result":data}));
            }
        };
        let entry = (!pack.empty()).then(|| pack.describe(true));
        self.replace(pack);
        Ok(json!({"op":"update","pack":entry,"modified":modified}))
    }
}

pub fn dialog(window: &Window, action: &Action) -> Option<std::path::PathBuf> {
    let file = FileDialog::new().set_parent(window);
    match action {
        Action::Load { .. } => file
            .set_title(crate::locale::label(
                "載入本機威脅情報",
                "Load Local Threat Intelligence",
            ))
            .add_filter("IOC / Sigma", &["json", "csv", "yaml", "yml"])
            .pick_file(),
        Action::Save | Action::Export { .. } => {
            let name = if matches!(action, Action::Save) {
                "Intelligence.json"
            } else {
                "Hunt.json"
            };
            file.set_title(crate::locale::label(
                "另存情報檔案",
                "Save Intelligence File As",
            ))
            .set_file_name(name)
            .add_filter("JSON", &["json"])
            .save_file()
        }
        _ => None,
    }
}
