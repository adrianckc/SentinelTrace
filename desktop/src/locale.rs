use std::sync::atomic::{AtomicBool, Ordering};

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetUserDefaultUILanguage() -> u16;
}

static ENGLISH: AtomicBool = AtomicBool::new(false);

pub fn select(value: &str) {
    let en = match value {
        "zh-HK" => false,
        "en" => true,
        // SAFETY: no arguments or buffers. Windows returns a LANGID.
        _ => !matches!(
            unsafe { GetUserDefaultUILanguage() },
            0x0404 | 0x0c04 | 0x1404 | 0x7c04
        ),
    };
    ENGLISH.store(en, Ordering::Relaxed);
}

pub fn label(zh: &'static str, en: &'static str) -> &'static str {
    if ENGLISH.load(Ordering::Relaxed) {
        en
    } else {
        zh
    }
}
