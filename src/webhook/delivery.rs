use super::{Summary, test_payload};
use crate::store::invalid;
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::Value;
#[cfg(windows)]
use serde_json::json;
use std::{env, io};
use url::Url;

// Never implement Debug or Serialize on this type. Paths and queries may
// contain credentials even when the optional signing secret is unset.
pub struct Endpoint {
    url: Url,
    secret: Option<Vec<u8>>,
}

impl Endpoint {
    pub fn new(raw: &str, secret: &str) -> io::Result<Self> {
        let bad = || {
            invalid("請用完整 HTTPS 網址。HTTP 只限 127.0.0.1 或 [::1]，不可含帳戶資料、空白或 #。")
        };
        if raw.len() > 4096
            || raw
                .chars()
                .any(|c| c.is_control() || c.is_whitespace() || c == '\\')
        {
            return Err(bad());
        }
        let url = Url::parse(raw).map_err(|_| bad())?;
        let authority = raw
            .split_once("://")
            .filter(|(scheme, _)| scheme.eq_ignore_ascii_case(url.scheme()))
            .and_then(|(_, s)| s.split(['/', '?', '#']).next())
            .ok_or_else(bad)?;
        let plain = authority == "127.0.0.1"
            || authority.starts_with("127.0.0.1:")
            || authority == "[::1]"
            || authority.starts_with("[::1]:");
        if authority.is_empty()
            || authority.contains('@')
            || !url.username().is_empty()
            || url.password().is_some()
            || url.fragment().is_some()
            || url.host().is_none()
            || url.port() == Some(0)
            || !(url.scheme() == "https"
                || url.scheme() == "http"
                    && plain
                    && matches!(url.host_str(), Some("127.0.0.1" | "[::1]")))
        {
            return Err(bad());
        }
        let bad_key = || invalid("簽署密鑰須有 16 至 256 bytes，或使用 whsec_ 加 Base64 編碼。");
        let secret = if secret.is_empty() {
            None
        } else {
            if secret.len() > 400 || secret.chars().any(char::is_control) {
                return Err(bad_key());
            }
            let key = if let Some(b64) = secret.strip_prefix("whsec_") {
                STANDARD.decode(b64).map_err(|_| bad_key())?
            } else {
                secret.as_bytes().to_vec()
            };
            if !(16..=256).contains(&key.len()) {
                return Err(bad_key());
            }
            Some(key)
        };
        Ok(Self { url, secret })
    }
    pub fn from_env() -> io::Result<Self> {
        let url = env::var("SENTINELTRACE_WEBHOOK_URL")
            .map_err(|_| invalid("請先設定 SENTINELTRACE_WEBHOOK_URL。"))?;
        let secret = match env::var("SENTINELTRACE_WEBHOOK_SECRET") {
            Ok(s) => s,
            Err(env::VarError::NotPresent) => String::new(),
            Err(_) => return Err(invalid("SENTINELTRACE_WEBHOOK_SECRET 格式無效。")),
        };
        Self::new(&url, &secret)
    }
    pub fn origin(&self) -> String {
        self.url.origin().ascii_serialization()
    }
    pub fn signed(&self) -> bool {
        self.secret.is_some()
    }
    pub fn test(&self) -> io::Result<Value> {
        self.post(test_payload())
    }
    pub fn send(&self, summary: &Summary) -> io::Result<Value> {
        self.post(summary.payload())
    }

    #[cfg(any(windows, test))]
    pub(super) fn signature(&self, id: &str, ts: &str, body: &[u8]) -> Option<String> {
        use hmac::{Hmac, Mac};
        let mut mac = Hmac::<sha2::Sha256>::new_from_slice(self.secret.as_deref()?)
            .expect("HMAC accepts arbitrary keys");
        mac.update(format!("{id}.{ts}.").as_bytes());
        mac.update(body);
        Some(format!(
            "v1,{}",
            STANDARD.encode(mac.finalize().into_bytes())
        ))
    }
    #[cfg(not(windows))]
    fn post(&self, _payload: Value) -> io::Result<Value> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Webhook delivery requires Windows.",
        ))
    }
    #[cfg(windows)]
    fn post(&self, payload: Value) -> io::Result<Value> {
        use std::time::{Duration, SystemTime, UNIX_EPOCH};
        use ureq::tls::{RootCerts, TlsConfig, TlsProvider};
        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce).map_err(|_| invalid("無法產生訊息 ID。"))?;
        let id = format!("msg_{:032x}", u128::from_be_bytes(nonce));
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| invalid("系統時間無效。"))?
            .as_secs()
            .to_string();
        let body = serde_json::to_vec(&payload)?;
        let tls = TlsConfig::builder()
            .provider(TlsProvider::NativeTls)
            .root_certs(RootCerts::PlatformVerifier)
            .build();
        let agent = ureq::Agent::config_builder()
            .tls_config(tls)
            .proxy(None)
            .http_status_as_error(false)
            .max_redirects(0)
            .timeout_global(Some(Duration::from_secs(5)))
            .timeout_connect(Some(Duration::from_secs(3)))
            .user_agent(concat!("SentinelTrace/", env!("CARGO_PKG_VERSION")))
            .build()
            .new_agent();
        let mut req = agent
            .post(self.url.as_str())
            .header("content-type", "application/json")
            .header("webhook-id", &id)
            .header("webhook-timestamp", &ts);
        if let Some(sig) = self.signature(&id, &ts, &body) {
            req = req.header("webhook-signature", sig);
        }
        // No body read, error-chain logging, redirect, retry or proxy fallback.
        let response = req.send(body.as_slice()).map_err(|_| {
            io::Error::other("未能確認送達，請檢查網絡、TLS 及接收端記錄。沒有自動重試。")
        })?;
        let status = response.status();
        if !status.is_success() {
            return Err(io::Error::other(format!(
                "接收端回覆 HTTP {}。沒有跟隨重新導向或重試。",
                status.as_u16()
            )));
        }
        Ok(
            json!({"ok":true,"status":status.as_u16(),"id":id,"signed":self.signed(),"type":payload["type"]}),
        )
    }
}
