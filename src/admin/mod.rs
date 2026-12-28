//! 可选、独立于中继共享密钥的原生管理面。
use super::*;
use axum::{middleware::Next, response::Html};
use ring::hmac;
use serde_json::{Value, json};
use std::sync::Mutex;

mod access;
mod ingress;
mod metrics;
mod policy;
#[cfg(test)]
mod tests;
pub(crate) use access::{Limits, PeerAuth, guard};

#[derive(Clone, Copy)]
pub(crate) struct NativeTls;

#[derive(Default)]
struct Sessions {
    active: HashMap<[u8; 32], u64>,
    last_otp: u64,
}

pub(crate) struct Manager {
    pub(crate) ingress: ingress::Ingress,
    pub(crate) tls: RwLock<Option<tokio_rustls::TlsAcceptor>>,
    password: [u8; 32],
    otp: Option<hmac::Key>,
    ttl_ms: u64,
    sessions: Mutex<Sessions>,
    policy: RwLock<policy::Policy>,
    changed: watch::Sender<()>,
    usage: access::Usage,
    metrics: metrics::Metrics,
}

impl RelayState {
    pub fn configure_admin_from_env(&self) -> Result<(), String> {
        let setting = |key: &str, default: &str| -> Result<String, String> {
            match std::env::var(key) {
                Ok(v) if !v.is_empty() => Ok(v),
                Err(std::env::VarError::NotUnicode(_)) => Err(format!("invalid {key}")),
                _ => Ok(default.to_owned()),
            }
        };
        let key = setting("KUKU_ADMIN_KEY", "")?;
        let otp = setting("KUKU_ADMIN_TOTP_SECRET", "")?;
        let ingress = ingress::Ingress::from_env()?;
        if key.is_empty() && otp.is_empty() && ingress.address().is_none() {
            return Ok(());
        }
        self.enable_admin(
            &key,
            &otp,
            setting("KUKU_ADMIN_SESSION_SECONDS", "900")?
                .parse()
                .map_err(|_| "invalid KUKU_ADMIN_SESSION_SECONDS")?,
            setting("KUKU_ADMIN_STATE_FILE", "data/admin.json")?.into(),
            ingress,
        )
    }

    fn enable_admin(
        &self,
        key: &str,
        otp: &str,
        seconds: u64,
        path: PathBuf,
        ingress: ingress::Ingress,
    ) -> Result<(), String> {
        if self.config.contributed.is_some() {
            return Err("admin requires self-hosted mode".into());
        }
        if !(32..=256).contains(&key.len())
            || !key.bytes().all(|b| b.is_ascii_graphic())
            || self.verify_key_constant_time(key)
            || key.starts_with("krd_")
            || key.starts_with("krb_")
        {
            return Err(
                "KUKU_ADMIN_KEY must be independent, 32-256 printable non-space ASCII characters"
                    .into(),
            );
        }
        if !(60..=3600).contains(&seconds) {
            return Err("KUKU_ADMIN_SESSION_SECONDS must be 60..3600".into());
        }
        let otp = if otp.is_empty() {
            None
        } else {
            let raw = data_encoding::BASE32_NOPAD
                .decode(otp.trim_end_matches('=').to_ascii_uppercase().as_bytes())
                .map_err(|_| "invalid Base32 KUKU_ADMIN_TOTP_SECRET")?;
            if !(20..=64).contains(&raw.len()) {
                return Err("TOTP secret requires 20..64 random bytes".into());
            }
            Some(hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, &raw))
        };
        let manager = Manager {
            ingress,
            tls: RwLock::new(None),
            password: sha256_bytes(key.as_bytes()),
            otp,
            ttl_ms: seconds * 1000,
            sessions: Mutex::default(),
            policy: RwLock::new(policy::Policy::open(path)?),
            changed: watch::channel(()).0,
            usage: Default::default(),
            metrics: Default::default(),
        };
        self.admin
            .set(Arc::new(manager))
            .map_err(|_| "admin already configured".into())
    }
}

fn random_hex<const N: usize>() -> String {
    let mut bytes = [0; N];
    rand::rng().fill_bytes(&mut bytes);
    hex_encode(&bytes)
}

fn totp(key: &hmac::Key, step: u64) -> String {
    let tag = hmac::sign(key, &step.to_be_bytes());
    let bytes = tag.as_ref();
    let off = (bytes[19] & 15) as usize;
    let value = u32::from_be_bytes(bytes[off..off + 4].try_into().unwrap()) & 0x7fff_ffff;
    format!("{:06}", value % 1_000_000)
}

impl Manager {
    pub(super) fn valid_device(&self, token: &str) -> bool {
        self.policy.read().is_ok_and(|p| p.verify(token).is_some())
    }
    fn login(&self, key: &str, otp: &str, now: u64) -> Option<(String, u64)> {
        if !constant_time_eq(&sha256_bytes(key.as_bytes()), &self.password) {
            return None;
        }
        let mut sessions = self.sessions.lock().ok()?;
        sessions.active.retain(|_, exp| *exp > now);
        if sessions.active.len() >= 32 {
            return None;
        }
        if let Some(secret) = &self.otp {
            let tick = now / 30_000;
            let step = (tick.saturating_sub(1)..=tick + 1).find(|&step| {
                step > sessions.last_otp
                    && constant_time_eq(totp(secret, step).as_bytes(), otp.as_bytes())
            })?;
            sessions.last_otp = step;
        }
        let token = random_hex::<32>();
        let exp = now + self.ttl_ms;
        sessions.active.insert(sha256_bytes(token.as_bytes()), exp);
        Some((token, exp))
    }

    fn authorized(&self, auth: &str, logout: bool, now: u64) -> bool {
        let Some(token) = auth.strip_prefix("Session ") else {
            return false;
        };
        let digest = sha256_bytes(token.as_bytes());
        let Ok(mut sessions) = self.sessions.lock() else {
            return false;
        };
        sessions.active.retain(|_, exp| *exp > now);
        if logout {
            sessions.active.remove(&digest).is_some()
        } else {
            sessions.active.contains_key(&digest)
        }
    }

    async fn apply(
        self: &Arc<Self>,
        action: String,
        data: Value,
    ) -> Result<Json<Value>, StatusCode> {
        let manager = Arc::clone(self);
        tokio::task::spawn_blocking(move || {
            let mut policy = manager
                .policy
                .write()
                .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
            let reply = policy.apply(&action, &data).map_err(|e| {
                if e.starts_with("could not") {
                    StatusCode::SERVICE_UNAVAILABLE
                } else {
                    StatusCode::BAD_REQUEST
                }
            })?;
            if !matches!(
                action.as_str(),
                "login" | "login_failed" | "logout" | "issue"
            ) {
                manager.changed.send_replace(());
            }
            Ok(Json(reply))
        })
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
    }
}

fn header_text<'a>(headers: &'a HeaderMap, key: &str) -> &'a str {
    headers.get(key).and_then(|v| v.to_str().ok()).unwrap_or("")
}
fn secure(state: &RelayState, req: &Request) -> bool {
    if req.extensions().get::<NativeTls>().is_some() {
        return true;
    }
    let Some(ConnectInfo(peer)) = req.extensions().get::<ConnectInfo<SocketAddr>>() else {
        return false;
    };
    if state.trust_proxy && is_local_or_private_proxy(*peer) {
        return header_text(req.headers(), "x-forwarded-proto") == "https";
    }
    peer.ip().to_canonical().is_loopback()
        && [
            "x-forwarded-for",
            "x-real-ip",
            "forwarded",
            "x-forwarded-proto",
        ]
        .iter()
        .all(|h| !req.headers().contains_key(*h))
}

pub(super) fn router(state: Arc<RelayState>) -> Router<Arc<RelayState>> {
    Router::new()
        .route("/admin", get(page))
        .route("/admin/", get(page))
        .route("/admin/api/status", get(status))
        .route("/admin/api/{action}", post(change))
        .layer(DefaultBodyLimit::max(2048))
        .route_layer(axum::middleware::from_fn_with_state(state, admin_gate))
}

async fn admin_gate(
    State(state): State<Arc<RelayState>>,
    mut req: Request,
    next: Next,
) -> Response {
    let ingress = &state
        .admin
        .get()
        .expect("admin routes require manager")
        .ingress;
    // 独立端口不接受通用 RELAY_TRUST_PROXY 规则，域名模式仅信任本机代理。
    let allowed = if ingress.address().is_some() {
        ingress.authorize(&mut req)
    } else {
        secure(&state, &req)
    };
    if !allowed
        || req.uri().query().is_some()
        || matches!(
            header_text(req.headers(), "sec-fetch-site"),
            "cross-site" | "same-site"
        )
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    let mut response = next.run(req).await;
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    headers.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    response
}

async fn page(State(state): State<Arc<RelayState>>) -> Response {
    let nonce = random_hex::<16>();
    let otp = state.admin.get().unwrap().otp.is_some();
    let html = include_str!("ui.html")
        .replace("__NONCE__", &nonce)
        .replace("__TOTP__", &otp.to_string());
    let csp = format!(
        "default-src 'none'; style-src 'nonce-{nonce}'; script-src 'nonce-{nonce}'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
    );
    ([(header::CONTENT_SECURITY_POLICY, csp)], Html(html)).into_response()
}

async fn status(
    State(state): State<Arc<RelayState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, StatusCode> {
    let manager = state.admin.get().unwrap();
    let now = now_epoch_ms();
    if !manager.authorized(header_text(&headers, "authorization"), false, now) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let mut data = manager
        .policy
        .read()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?
        .status();
    let mut online = Vec::new();
    'shards: for shard in &state.peer_shards {
        for peer in shard.lock().await.values() {
            if peer.online && now.saturating_sub(peer.last_seen_ms) < PEER_TTL_MS {
                online.push(json!({"id":peer.device_id,"at":peer.last_seen_ms}));
                if online.len() >= 128 {
                    break 'shards;
                }
            }
        }
    }
    data["online"] = json!(online);
    data["now"] = json!(now);
    data["version"] = json!(relay_build_version());
    data["revision"] = json!(option_env!("KUKU_RELAY_REVISION").unwrap_or(""));
    data["metrics"] = manager.metrics.sample(&state);
    Ok(Json(data))
}

async fn change(
    State(state): State<Arc<RelayState>>,
    AxumPath(action): AxumPath<String>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(data): Json<Value>,
) -> Result<Json<Value>, StatusCode> {
    let manager = state.admin.get().unwrap();
    let auth = header_text(&headers, "authorization");
    let now = now_epoch_ms();
    if action == "login" {
        let ip = extract_peer_ip(state.trust_proxy, &headers, Some(peer)).0;
        if state.is_ip_rate_limited(&ip).await {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        let Some((session, expires)) = manager.login(
            auth.strip_prefix("Bearer ").unwrap_or(""),
            data["otp"].as_str().unwrap_or(""),
            now,
        ) else {
            state.record_ip_auth_failure(&ip).await;
            let _ = manager.apply("login_failed".into(), Value::Null).await;
            return Err(StatusCode::UNAUTHORIZED);
        };
        let _ = manager.apply(action, Value::Null).await.inspect_err(|_| {
            manager.authorized(&format!("Session {session}"), true, now);
        })?;
        return Ok(Json(
            json!({"ok":true,"session":session,"now":now,"expiresAt":expires}),
        ));
    }
    if !manager.authorized(auth, action == "logout", now) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    if !matches!(
        action.as_str(),
        "issue" | "rotate" | "limits" | "mode" | "block" | "unblock" | "revoke" | "logout"
    ) {
        return Err(StatusCode::NOT_FOUND);
    }
    manager.apply(action, data).await
}
