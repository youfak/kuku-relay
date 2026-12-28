use super::*;
use ed25519_dalek::{Signature, VerifyingKey};
use policy::Grant;

#[derive(Default)]
pub(super) struct Usage {
    devices: Mutex<HashMap<String, Arc<Counter>>>,
    nonces: Mutex<HashMap<(String, String), u64>>,
}

fn hex<const N: usize>(s: &str) -> Option<[u8; N]> {
    if s.len() != N * 2 {
        return None;
    }
    data_encoding::HEXLOWER
        .decode(s.as_bytes())
        .ok()?
        .try_into()
        .ok()
}

impl Manager {
    fn proof(&self, req: &Request, grant: &Grant, token: &str) -> Option<()> {
        if grant.public_key_hex.is_empty() {
            return Some(());
        }
        if header_text(req.headers(), "x-kuku-relay-key") != token {
            return None;
        }
        let mut parts = header_text(req.headers(), "x-kuku-device-proof").split('.');
        let stamp = parts.next()?;
        let nonce = parts.next()?;
        let sig = Signature::from_bytes(&hex(parts.next()?)?);
        let seconds = stamp.parse::<u64>().ok()?;
        let now = now_epoch_ms() / 1000;
        if parts.next().is_some() || stamp.len() != 10 || seconds.abs_diff(now) > 60 {
            return None;
        }
        hex::<16>(nonce)?;
        let host = req
            .uri()
            .authority()
            .map(|a| a.as_str())
            .unwrap_or_else(|| header_text(req.headers(), "host"))
            .to_ascii_lowercase();
        let host = host.strip_suffix(":443").unwrap_or(&host);
        if host.is_empty() {
            return None;
        }
        let query = req
            .uri()
            .query()
            .unwrap_or_default()
            .split('&')
            .filter(|pair| pair.split('=').next() != Some("token"))
            .collect::<Vec<_>>()
            .join("&");
        let text = format!(
            "kuku-device-v1\n{}\n{host}\n{}\n{query}\n{stamp}\n{nonce}\n{}",
            req.method(),
            req.uri().path(),
            hex_encode(&sha256_bytes(token.as_bytes()))
        );
        let pk = VerifyingKey::from_bytes(&hex(&grant.public_key_hex)?).ok()?;
        pk.verify_strict(text.as_bytes(), &sig).ok()?;
        let mut cache = self.usage.nonces.lock().ok()?;
        let key = (grant.id.clone(), nonce.to_owned());
        if cache.len() >= 16384 {
            cache.retain(|_, expires| *expires >= now)
        }
        if cache.len() >= 16384 || cache.get(&key).is_some_and(|expiry| *expiry >= now) {
            return None;
        }
        cache.insert(key, seconds + 60);
        Some(())
    }
}

// 先于 HTTP 隧道复用、WebSocket 升级及正文解析验证，防止旧会话绕过撤销。
pub(crate) async fn guard(
    State(state): State<Arc<RelayState>>,
    mut req: Request,
    next: Next,
) -> Response {
    let manager = state.admin.get().unwrap();
    // 专用 WSS 仅信任指定域名的回环代理，不放宽公网 WS 的代理信任范围。
    let forwarded = manager.ingress.relay_proxy_ip(&req);
    if let Some(ip) = forwarded {
        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::new(ip, 0)));
        for name in [
            "forwarded",
            "x-forwarded-for",
            "x-real-ip",
            "x-forwarded-proto",
            "x-forwarded-host",
        ] {
            req.headers_mut().remove(name);
        }
    }
    let path = req.uri().path();
    if req.method() == axum::http::Method::OPTIONS
        || !path.starts_with("/v1/")
        || matches!(
            path,
            "/v1/healthz" | "/v1/node/cert" | "/v1/relay/capabilities" | "/v1/diag/ping"
        )
    {
        return next.run(req).await;
    }
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|p| p.0);
    let ip = extract_peer_ip(state.trust_proxy, req.headers(), peer).0;
    if state.is_ip_rate_limited(&ip).await {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }
    let Ok(Query(q)) = Query::<TokenQuery>::try_from_uri(req.uri()) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let token = extract_request_token(req.headers(), &q.token);
    let valid = if state.verify_key_constant_time(token) {
        manager.policy.read().is_ok_and(|p| p.allows_shared())
    } else {
        let grant = manager.policy.read().ok().and_then(|p| p.verify(token));
        if let Some(grant) = grant {
            if (forwarded.is_none() && !secure(&state, &req))
                || path.starts_with("/v1/stream/")
                || path == "/v1/diag/speedtest"
            {
                return StatusCode::FORBIDDEN.into_response();
            }
            manager.proof(&req, &grant, token).is_some()
        } else {
            false
        }
    };
    if !valid {
        state.record_ip_auth_failure(&ip).await;
        return StatusCode::UNAUTHORIZED.into_response();
    }
    next.run(req).await
}

struct Counter {
    count: AtomicUsize,
    available: Mutex<Instant>,
}

struct Lease {
    manager: Arc<Manager>,
    device: Option<(Grant, Arc<Counter>)>,
}
impl Drop for Lease {
    fn drop(&mut self) {
        if let Some((_, counter)) = &self.device {
            counter.count.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

pub(crate) struct PeerAuth {
    pub(crate) token: String,
    lease: Option<Lease>,
}

impl From<String> for PeerAuth {
    fn from(token: String) -> Self {
        Self { token, lease: None }
    }
}

impl PeerAuth {
    pub(crate) fn reserve(state: &RelayState, token: String) -> Result<Self, StatusCode> {
        let Some(manager) = state.admin.get() else {
            return Ok(token.into());
        };
        let policy = manager
            .policy
            .read()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let device = if state.verify_key_constant_time(&token) && policy.allows_shared() {
            None
        } else {
            let grant = policy.verify(&token).ok_or(StatusCode::UNAUTHORIZED)?;
            let mut active = manager
                .usage
                .devices
                .lock()
                .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
            if active.len() >= 128 {
                active.retain(|_, c| {
                    c.count.load(Ordering::Acquire) > 0
                        || c.available.lock().is_ok_and(|t| *t > Instant::now())
                });
                if active.len() >= 256 && !active.contains_key(&grant.id) {
                    return Err(StatusCode::SERVICE_UNAVAILABLE);
                }
            }
            let counter = active.entry(grant.id.clone()).or_insert_with(|| {
                Arc::new(Counter {
                    count: AtomicUsize::new(0),
                    available: Mutex::new(Instant::now()),
                })
            });
            if grant.max_connections > 0
                && counter.count.load(Ordering::Acquire) >= grant.max_connections
            {
                return Err(StatusCode::TOO_MANY_REQUESTS);
            }
            counter.count.fetch_add(1, Ordering::AcqRel);
            Some((grant, counter.clone()))
        };
        Ok(Self {
            token,
            lease: Some(Lease {
                manager: manager.clone(),
                device,
            }),
        })
    }

    pub(crate) async fn cancelled(&self) {
        let Some(lease) = &self.lease else {
            return std::future::pending().await;
        };
        let mut changes = lease.manager.changed.subscribe();
        loop {
            let expiry = {
                let Ok(policy) = lease.manager.policy.read() else {
                    return;
                };
                if let Some((grant, _)) = &lease.device {
                    let Some(current) = policy.current(&grant.id, grant.rev) else {
                        return;
                    };
                    if current.rate_kbps != grant.rate_kbps
                        || current.max_connections != grant.max_connections
                    {
                        return;
                    }
                    current.expires_at
                } else if policy.allows_shared() {
                    0
                } else {
                    return;
                }
            };
            tokio::select! {
                _=changes.changed()=>{},
                _=tokio::time::sleep(Duration::from_millis(expiry.saturating_sub(now_epoch_ms()))), if expiry!=0=>{},
            }
        }
    }
}

// 同一设备所有会话、双向及 UDP 共用发送时钟。UDP 不等待，透支时丢弃。
#[derive(Clone, Default)]
pub(crate) struct Limits([Option<(Arc<Counter>, u64)>; 2]);

impl Limits {
    pub(crate) fn new(host: &PeerAuth, ctrl: &PeerAuth) -> Self {
        let mut limits = Self::default();
        for (i, peer) in [host, ctrl].iter().enumerate() {
            if let Some((grant, counter)) = peer.lease.as_ref().and_then(|l| l.device.as_ref())
                && grant.rate_kbps > 0
                && !limits.0[0]
                    .as_ref()
                    .is_some_and(|(c, _)| Arc::ptr_eq(c, counter))
            {
                limits.0[i] = Some((counter.clone(), grant.rate_kbps * 125));
            }
        }
        limits
    }
    pub(crate) fn limited(&self) -> bool {
        self.0.iter().any(Option::is_some)
    }
    fn schedule(&self, n: usize, udp: bool) -> Option<Duration> {
        let now = Instant::now();
        let mut delay = Duration::ZERO;
        for (counter, rate) in self.0.iter().flatten() {
            let mut time = counter.available.lock().ok()?;
            let cost = Duration::from_secs_f64(n as f64 / *rate as f64);
            let start = (*time).max(now.checked_sub(Duration::from_millis(250)).unwrap_or(now));
            if udp && start > now {
                return None;
            }
            let end = start + cost;
            let wait = end.saturating_duration_since(now);
            if !udp && wait > Duration::from_secs(30) {
                return None;
            }
            *time = end;
            delay = delay.max(wait);
        }
        Some(delay)
    }
    pub(crate) fn udp(&self, n: usize) -> bool {
        !self.limited() || self.schedule(n, true).is_some()
    }
    pub(crate) async fn pace(&self, n: usize) -> bool {
        let Some(delay) = self.schedule(n, false) else {
            return false;
        };
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        true
    }
}
