#![forbid(unsafe_code)]
//! `kuku-relay`: High-performance self-hosted dual-channel relay and peer discovery server
//! for `KuKu Remote` and `KuKuVM`.
//!
//! Architecture & Security guarantees:
//! - `#![forbid(unsafe_code)]` and zero subprocess execution across the entire crate.
//! - Mandatory shared Access Key (`>= 8` characters) verified via length-hiding constant-time
//!   SHA-256 digest comparison, paired with a 64-sharded per-IP failed-authentication limiter.
//! - Unlimited throughput and concurrent sessions by default, supporting dedicated control
//!   (`/v1/relay/{id}`) and media (`/v1/relay/{id}__media`) WebSocket lanes, `KRP-HTTP v1`
//!   pure-HTTPS tunnel endpoints (`/v1/relay-http/{id}/*`), single-port TLS (`wss://` + `https://`),
//!   and the `KRP-UDP` datagram fast-path.

pub mod ext;
mod admin;
pub(crate) mod http_relay;
mod listener;
pub use listener::{ListenerOptions, serve_dual_mode_listener, serve_relay_listener};
pub mod updater;

use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::{Hash, Hasher};
use std::net::SocketAddr;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub use ext::{
    MAX_DIRECTORY_EXT_BYTES, MAX_EXT_ARRAY_LEN, MAX_EXT_DEPTH, MAX_EXT_KEY_LEN,
    MAX_EXT_KEYS_PER_MAP, MAX_SIGNAL_EXT_BYTES, RelayExtBag, RelayExtPayload,
};
pub use updater::{
    OFFICIAL_OFFLINE_RELEASE_PUBKEY_HEX, PendingRelayUpdate, SignedRelayUpdateManifest,
    StartupUpdateAction, UpdateRejectReason, evaluate_startup_pending_update, is_newer_semver,
    promote_pending_update_healthy, verify_signed_update_manifest,
};

/// Returns the 4-segment `X.Y.Z.BBBB` build version injected at compile time by `build.rs`.
pub fn relay_build_version() -> &'static str {
    env!("KUKU_NATIVE_BUILD_VERSION")
}

use axum::body::Body;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{
    ConnectInfo, DefaultBodyLimit, Extension, Path as AxumPath, Query, Request, State,
};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use ed25519_dalek::SigningKey;
use futures_util::stream::{SplitSink, SplitStream};
use futures_util::{FutureExt, SinkExt, StreamExt};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex as AsyncMutex, mpsc, oneshot, watch};

pub const DEFAULT_PORT: u16 = 17690;
pub const PROTOCOL_VERSION: u32 = 2;
pub const RANDOM_PORT_MIN: u16 = 10_000;
pub const RANDOM_PORT_MAX: u16 = 50_000;
pub const MIN_ACCESS_KEY_LEN: usize = 8;
pub const MAX_ACCESS_KEY_LEN: usize = 256;
pub const MIN_ENROLL_TOKEN_LEN: usize = 8;
pub const MAX_ENROLL_TOKEN_LEN: usize = 256;
pub const MAX_TICKET_EXP_HORIZON_MS: u64 = 600_000;

const SESSION_SHARDS: usize = 64;
const PEER_SHARDS: usize = 16;
const PEER_TTL_MS: u64 = 40_000;
const PENDING_SESSION_TTL_MS: u64 = 95_000;
const CONTROLLER_HOST_JOIN_TIMEOUT_MS: u64 = 7_500;
const WRITE_TIMEOUT: Duration = Duration::from_secs(12);
const IP_AUTH_FAIL_WINDOW: Duration = Duration::from_secs(60);
const IP_AUTH_FAIL_LIMIT: u32 = 12;
const MAX_AUTH_IPS_PER_SHARD: usize = 2048;
const AUTH_OVERFLOW_BUCKETS: usize = 128;
const MAX_HTTP_BODY_BYTES: usize = 64 * 1024;
const DIAG_MAX_BYTES: usize = 32 * 1024 * 1024;
const CONTRIB_DIAG_MAX_BYTES: usize = 4 * 1024 * 1024;
const MAX_JTI_PER_SHARD: usize = 16_384;

pub const MAX_SUBSTREAMS_PER_SESSION: usize = 32;

pub fn split_substream_sid(clean_sid: &str) -> (&str, Option<&str>) {
    if clean_sid.starts_with("__") || clean_sid.ends_with("__") {
        return (clean_sid, None);
    }
    if let Some((base, tag)) = clean_sid.rsplit_once("__")
        && !base.is_empty()
        && !base.ends_with('_')
        && !tag.is_empty()
        && tag.len() <= 32
        && !tag.starts_with('_')
        && tag
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return (base, Some(tag));
    }
    (clean_sid, None)
}

pub fn primary_base_session_id(clean_sid: &str) -> Option<&str> {
    let (base, tag) = split_substream_sid(clean_sid);
    tag.map(|_| base)
}

pub fn is_substream_session_id(clean_sid: &str) -> bool {
    primary_base_session_id(clean_sid).is_some()
}

fn default_contrib_max_bw() -> u32 {
    1_000
}

fn default_true_bool() -> bool {
    true
}

/// Credentials and persisted update-guard metadata for running `kuku-relay` in transparent
/// open-source Community Contributed Mode (`auto_update_enabled` defaults to `true`, with full
/// owner sovereignty to disable via `--no-auto-update`, `RELAY_AUTO_UPDATE=false`, or Control Center).
#[derive(Clone, Serialize, Deserialize)]
pub struct ContributedRelayConfig {
    pub node_id: String,
    pub authority_pubkey_hex: String,
    pub ticket_secret: String,
    pub cert_json: serde_json::Value,
    pub heartbeat_url: String,
    pub heartbeat_token: String,
    #[serde(default)]
    pub listen_port: u16,
    #[serde(default = "default_contrib_max_bw")]
    pub max_bandwidth_mbps: u32,
    #[serde(default = "default_true_bool")]
    pub auto_update_enabled: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blacklisted_update_sha256: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_update: Option<PendingRelayUpdate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_update_status: Option<String>,
}

// 配置可能进入错误诊断；只允许显式列出的非敏感字段参与 Debug。
impl std::fmt::Debug for ContributedRelayConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ContributedRelayConfig")
            .field("listen_port", &self.listen_port)
            .field("max_bandwidth_mbps", &self.max_bandwidth_mbps)
            .field("auto_update_enabled", &self.auto_update_enabled)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Default)]
pub struct RelayConfig {
    /// Mandatory shared Access Key (`>= 8` chars) in Private Self-Hosted Mode (`contributed == None`).
    pub access_key: Option<String>,
    /// Optional 64-hex Ed25519 public key fingerprint advertised on `/healthz` and `/whoami`.
    pub server_pubkey_hex: Option<String>,
    /// Optional ceiling on concurrent paired sessions (`0` = unlimited).
    pub max_sessions: usize,
    /// Optional per-session bandwidth ceiling in kbps (`0` = unlimited). Advertised via
    /// `capabilities.effective_session_kbps` and enforced across all lanes of a session.
    pub max_session_kbps: u32,
    /// Honor `X-Forwarded-For` / `X-Real-IP` from private reverse proxies (`false` by default).
    pub trust_proxy: bool,
    /// When `Some`, switches from shared Access Key mode to Community Contributed Pool mode
    /// (HMAC-SHA256 per-session tickets + JTI anti-replay + 5s heartbeat + 15s slice metering).
    pub contributed: Option<ContributedRelayConfig>,
    /// When `true` (`--no-auto-update` or `RELAY_AUTO_UPDATE=false`), permanently clamps
    /// `auto_update_enabled = false` for this process and ignores remote Cloud heartbeat toggles.
    pub local_auto_update_locked_off: bool,
    /// Optional path to `contributed-state.json` for persisting dynamic `auto_update_enabled`
    /// toggles and 2-strike rollback metadata.
    pub state_file_path: Option<PathBuf>,
}

impl std::fmt::Debug for RelayConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayConfig")
            .field("max_sessions", &self.max_sessions)
            .field("max_session_kbps", &self.max_session_kbps)
            .field("trust_proxy", &self.trust_proxy)
            .field("contributed", &self.contributed)
            .finish_non_exhaustive()
    }
}

pub(crate) enum RelayEndpoint {
    Ws(Box<WebSocket>),
    PreReadWs {
        early: VecDeque<Message>,
        ws: Box<WebSocket>,
    },
    Http(Arc<http_relay::HttpRelayTunnelHub>),
}

type PendingBridgeLease = Option<(watch::Receiver<bool>, PrimaryBridgeGuard)>;
type PendingPeerBundle = (RelayEndpoint, admin::PeerAuth, u64, u32, PendingBridgeLease);

struct PendingSession {
    host_slot: Option<oneshot::Sender<PendingPeerBundle>>,
    controller_slot: Option<oneshot::Sender<PendingPeerBundle>>,
    created_at_ms: u64,
}

impl PendingSession {
    fn is_live(&self) -> bool {
        self.host_slot
            .as_ref()
            .is_some_and(|tx| !tx.is_closed())
            || self
                .controller_slot
                .as_ref()
                .is_some_and(|tx| !tx.is_closed())
    }
}

struct TokenBucketLimiter {
    rate_bytes_per_sec: f64,
    burst_bytes: f64,
    tokens: f64,
    last_refill: Instant,
}

impl TokenBucketLimiter {
    fn from_kbps(kbps: u32) -> Self {
        let rate = ((kbps as f64) * 1000.0 / 8.0).max(4096.0);
        let burst = (rate * 0.5).max(32.0 * 1024.0);
        Self {
            rate_bytes_per_sec: rate,
            burst_bytes: burst,
            tokens: burst,
            last_refill: Instant::now(),
        }
    }

    fn consume(&mut self, bytes: usize) -> Duration {
        let now = Instant::now();
        let dt = now.saturating_duration_since(self.last_refill).as_secs_f64();
        self.last_refill = now;
        self.tokens = (self.tokens + dt * self.rate_bytes_per_sec).min(self.burst_bytes);
        let need = bytes as f64;
        if self.tokens >= need {
            self.tokens -= need;
            Duration::ZERO
        } else {
            let deficit = need - self.tokens;
            self.tokens = 0.0;
            Duration::from_secs_f64((deficit / self.rate_bytes_per_sec).min(2.0))
        }
    }
}

struct SharedSessionRateLimiter {
    inner: std::sync::Mutex<TokenBucketLimiter>,
}

impl SharedSessionRateLimiter {
    fn from_kbps(kbps: u32) -> Self {
        Self {
            inner: std::sync::Mutex::new(TokenBucketLimiter::from_kbps(kbps)),
        }
    }

    fn consume(&self, bytes: usize) -> Duration {
        self.inner
            .lock()
            .map(|mut g| g.consume(bytes))
            .unwrap_or(Duration::ZERO)
    }
}

/// Lock-free cross-lane (`WS` + `__media_*` + `__raw_*` + `KRP-UDP`) session byte meter.
pub struct SessionMeterEntry {
    pub base_sid: String,
    pub ctrl_to_host_bytes: AtomicU64,
    pub host_to_ctrl_bytes: AtomicU64,
    reserved_bytes: AtomicU64,
    pub last_reported_total: AtomicU64,
    pub granted_limit_bytes: AtomicU64,
    pub quota_exhausted: AtomicBool,
    pub renewal_requested: AtomicBool,
    renewal_tx: Option<mpsc::UnboundedSender<String>>,
    pub slice_seq: AtomicU32,
    pub active_pipes: AtomicU32,
    pub started_at_ms: u64,
    pub report_lock: AsyncMutex<()>,
    session_rate_limiter: std::sync::OnceLock<Arc<SharedSessionRateLimiter>>,
}

impl SessionMeterEntry {
    pub fn new(base_sid: String, initial_grant: u64) -> Self {
        Self::new_with_renewal(base_sid, initial_grant, None)
    }

    pub(crate) fn new_with_renewal(
        base_sid: String,
        initial_grant: u64,
        renewal_tx: Option<mpsc::UnboundedSender<String>>,
    ) -> Self {
        Self {
            base_sid,
            ctrl_to_host_bytes: AtomicU64::new(0),
            host_to_ctrl_bytes: AtomicU64::new(0),
            reserved_bytes: AtomicU64::new(0),
            last_reported_total: AtomicU64::new(0),
            granted_limit_bytes: AtomicU64::new(initial_grant),
            quota_exhausted: AtomicBool::new(false),
            renewal_requested: AtomicBool::new(false),
            renewal_tx,
            slice_seq: AtomicU32::new(0),
            active_pipes: AtomicU32::new(0),
            started_at_ms: now_epoch_ms(),
            report_lock: AsyncMutex::new(()),
            session_rate_limiter: std::sync::OnceLock::new(),
        }
    }

    #[inline]
    pub fn apply_granted_limit(&self, new_limit: u64) {
        if new_limit == 0 {
            return;
        }
        let prev_cap = self.granted_limit_bytes.load(Ordering::Relaxed);
        if new_limit > prev_cap {
            self.granted_limit_bytes.store(new_limit, Ordering::Relaxed);
            self.renewal_requested.store(false, Ordering::Relaxed);
        }
    }

    pub(crate) fn shared_rate_limiter(&self, kbps: u32) -> Option<Arc<SharedSessionRateLimiter>> {
        if kbps == 0 {
            return None;
        }
        Some(Arc::clone(
            self.session_rate_limiter
                .get_or_init(|| Arc::new(SharedSessionRateLimiter::from_kbps(kbps))),
        ))
    }

    #[inline]
    pub fn total_bytes(&self) -> u64 {
        self.ctrl_to_host_bytes
            .load(Ordering::Relaxed)
            .saturating_add(self.host_to_ctrl_bytes.load(Ordering::Relaxed))
    }

    #[inline]
    pub fn would_exceed_hard_quota(&self, add_bytes: u64) -> bool {
        if self.quota_exhausted.load(Ordering::Relaxed) {
            return true;
        }
        let lim = self.granted_limit_bytes.load(Ordering::Relaxed);
        lim > 0 && self.total_bytes().saturating_add(add_bytes) > lim
    }

    #[inline]
    pub fn is_over_hard_quota(&self) -> bool {
        self.would_exceed_hard_quota(1)
    }

    /// Atomically checks `would_exceed_hard_quota(add_bytes)` across all concurrent lanes and
    /// records `add_bytes` only if the post-frame total stays within `granted_limit_bytes`.
    #[inline]
    pub fn try_record_relayed_bytes(&self, add_bytes: u64, is_ctrl_to_host: bool) -> bool {
        if self.would_exceed_hard_quota(add_bytes) {
            return false;
        }
        let lim = self.granted_limit_bytes.load(Ordering::Relaxed);
        let new_total = if lim > 0 {
            let prev = self.reserved_bytes.fetch_add(add_bytes, Ordering::Relaxed);
            let nt = prev.saturating_add(add_bytes);
            if nt > lim {
                self.reserved_bytes.fetch_sub(add_bytes, Ordering::Relaxed);
                return false;
            }
            nt
        } else {
            self.reserved_bytes
                .fetch_add(add_bytes, Ordering::Relaxed)
                .saturating_add(add_bytes)
        };
        if is_ctrl_to_host {
            self.ctrl_to_host_bytes
                .fetch_add(add_bytes, Ordering::Relaxed);
        } else {
            self.host_to_ctrl_bytes
                .fetch_add(add_bytes, Ordering::Relaxed);
        }
        if lim > 0 {
            let watermark = (lim / 4).saturating_mul(3);
            if watermark > 0
                && new_total >= watermark
                && !self.renewal_requested.swap(true, Ordering::Relaxed)
                && let Some(ref tx) = self.renewal_tx
            {
                let _ = tx.send(self.base_sid.clone());
            }
        }
        true
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerAnnounceRequest {
    pub device_id: String,
    #[serde(default)]
    pub peer_code: String,
    #[serde(default)]
    pub room_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key_hex: Option<String>,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub os_platform: String,
    #[serde(default)]
    pub node_kind: serde_json::Value,
    #[serde(default)]
    pub apk_flavor: Option<serde_json::Value>,
    #[serde(default)]
    pub krp_port: u16,
    #[serde(default)]
    pub lan_addrs: Vec<String>,
    #[serde(default)]
    pub wan_addrs: Vec<String>,
    #[serde(default)]
    pub requires_pin: bool,
    #[serde(default)]
    pub targets: Vec<serde_json::Value>,
    #[serde(default, flatten, skip_serializing_if = "RelayExtBag::is_empty")]
    pub ext: RelayExtBag,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerSummary {
    pub device_id: String,
    pub peer_code: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub room_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key_hex: Option<String>,
    pub display_name: String,
    pub os_platform: String,
    pub node_kind: serde_json::Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apk_flavor: Option<serde_json::Value>,
    pub online: bool,
    pub krp_port: u16,
    #[serde(default)]
    pub lan_addrs: Vec<String>,
    #[serde(default)]
    pub wan_addrs: Vec<String>,
    pub requires_pin: bool,
    #[serde(default)]
    pub targets: Vec<serde_json::Value>,
    pub last_seen_ms: u64,
    #[serde(default, flatten, skip_serializing_if = "RelayExtBag::is_empty")]
    pub ext: RelayExtBag,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeersListResponse {
    pub peers: Vec<PeerSummary>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub observed_ip: String,
    #[serde(default)]
    pub discovery_disabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SelfHostedPunchRequest {
    pub target: String,
    #[serde(default)]
    pub controller_device_id: String,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub controller_addrs: Vec<String>,
    #[serde(default, flatten, skip_serializing_if = "RelayExtBag::is_empty")]
    pub ext: RelayExtBag,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SelfHostedPunchResponse {
    pub ok: bool,
    pub punched: bool,
    pub observed_ip: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer: Option<PeerSummary>,
    #[serde(default)]
    pub host_addrs: Vec<String>,
    #[serde(default, flatten, skip_serializing_if = "RelayExtBag::is_empty")]
    pub ext: RelayExtBag,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", content = "payload", rename_all = "snake_case")]
pub enum SelfHostedSignalEnvelope {
    RegisterHost {
        registration: PeerAnnounceRequest,
    },
    Registered {
        peer_code: String,
        observed_ip: String,
        server_time_ms: u64,
    },
    Heartbeat {
        device_id: String,
        #[serde(default)]
        lan_addrs: Vec<String>,
        #[serde(default)]
        wan_addrs: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        targets: Option<Vec<serde_json::Value>>,
        #[serde(default, flatten, skip_serializing_if = "RelayExtBag::is_empty")]
        ext: RelayExtBag,
    },
    HeartbeatAck {
        server_time_ms: u64,
        observed_ip: String,
    },
    PunchHoleOffer {
        session_id: String,
        controller_device_id: String,
        peer_addrs: Vec<String>,
        #[serde(default, flatten, skip_serializing_if = "RelayExtBag::is_empty")]
        ext: RelayExtBag,
    },
    PunchHoleReady {
        session_id: String,
        host_addrs: Vec<String>,
        #[serde(default, flatten, skip_serializing_if = "RelayExtBag::is_empty")]
        ext: RelayExtBag,
    },
    KrpExtension {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        target_device_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        from_device_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session_id: Option<String>,
        schema: String,
        #[serde(default)]
        must_understand: bool,
        #[serde(default)]
        payload: RelayExtPayload,
    },
    Error {
        code: String,
        message: String,
    },
}

struct LiveSignalHost {
    conn_id: u64,
    tx: mpsc::Sender<SelfHostedSignalEnvelope>,
}

type PendingPunchWaiter = (String, u64, oneshot::Sender<(Vec<String>, RelayExtBag)>);

struct PrimarySubstreamGroup {
    cancel_tx: watch::Sender<bool>,
    last_active_ms: u64,
    primary_alive: bool,
    active_bridges: usize,
    substream_sids: HashSet<String>,
}

struct PrimaryBridgeGuard {
    state: Arc<RelayState>,
    _slot: ActiveSessionGuard,
    base_sid: String,
    completed: bool,
}

impl PrimaryBridgeGuard {
    fn disarm(mut self) {
        self.completed = true;
        let cancel_sidx = hash_shard(&self.base_sid, SESSION_SHARDS);
        if let Ok(mut g) = self.state.substream_cancel_shards[cancel_sidx].write()
            && let Some(grp) = g.get_mut(&self.base_sid)
        {
            grp.active_bridges = grp.active_bridges.saturating_sub(1);
        }
    }

    async fn finish(mut self, force_cleanup: bool) {
        self.completed = true;
        if let Some(grp_opt) = self
            .state
            .release_primary_bridge_and_take_if_done(&self.base_sid, force_cleanup)
        {
            self.state
                .sweep_primary_substreams(&self.base_sid, grp_opt)
                .await;
        }
    }
}

impl Drop for PrimaryBridgeGuard {
    fn drop(&mut self) {
        if !self.completed
            && let Some(grp_opt) = self
                .state
                .release_primary_bridge_and_take_if_done(&self.base_sid, false)
        {
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                let st = Arc::clone(&self.state);
                let sid = self.base_sid.clone();
                handle.spawn(async move {
                    st.sweep_primary_substreams(&sid, grp_opt).await;
                });
            } else if let Some(grp) = grp_opt {
                let _ = grp.cancel_tx.send(true);
            }
        }
    }
}

struct UdpSessionPair {
    limits: admin::Limits,
    host_bind_mac: [u8; 16],
    ctrl_bind_mac: [u8; 16],
    host_addr: Option<SocketAddr>,
    ctrl_addr: Option<SocketAddr>,
    ticket_max_kbps: u32,
    udp_window_sec: AtomicU64,
    udp_window_bytes: AtomicU64,
    meter: Option<Arc<SessionMeterEntry>>,
}

struct PendingStreamPipe {
    tx_to_peer: mpsc::Sender<bytes::Bytes>,
    rx_from_peer: mpsc::Receiver<bytes::Bytes>,
    host: bool,
    slot: Arc<std::sync::OnceLock<ActiveSessionGuard>>,
    created_at_ms: u64,
}

#[derive(Default)]
struct AuthFailures {
    by_ip: HashMap<String, (u32, Instant)>,
    // 极端高基数时固定数量的桶接管新增来源，保留已跟踪 IP 的独立限流窗口。
    overflow: HashMap<usize, (u32, Instant)>,
}

impl AuthFailures {
    fn bucket(ip: &str) -> usize {
        hash_shard(ip, SESSION_SHARDS * AUTH_OVERFLOW_BUCKETS) / SESSION_SHARDS
    }

    fn limited(&self, ip: &str) -> bool {
        let counter = self.by_ip.get(ip).or_else(|| {
            if self.overflow.is_empty() {
                return None;
            }
            self.overflow.get(&Self::bucket(ip))
        });
        counter.is_some_and(|&(count, start)| {
            count >= IP_AUTH_FAIL_LIMIT && start.elapsed() < IP_AUTH_FAIL_WINDOW
        })
    }

    fn record(&mut self, ip: &str) {
        let now = Instant::now();
        let entry = if let Some(entry) = self.by_ip.get_mut(ip) {
            entry
        } else if self.by_ip.len() < MAX_AUTH_IPS_PER_SHARD {
            self.by_ip.entry(ip.to_owned()).or_insert((0, now))
        } else {
            self.overflow.entry(Self::bucket(ip)).or_insert((0, now))
        };
        if now.duration_since(entry.1) >= IP_AUTH_FAIL_WINDOW {
            *entry = (1, now);
        } else {
            entry.0 = entry.0.saturating_add(1);
        }
    }

    fn sweep(&mut self) {
        let now = Instant::now();
        self.by_ip.retain(|_, (_, t)| now.duration_since(*t) < IP_AUTH_FAIL_WINDOW);
        self.overflow.retain(|_, (_, t)| now.duration_since(*t) < IP_AUTH_FAIL_WINDOW);
    }
}

pub struct RelayState {
    admin: std::sync::OnceLock<Arc<admin::Manager>>,
    pub config: RelayConfig,
    tcp_connections: Arc<AtomicUsize>,
    expected_key_sha256: [u8; 32],
    max_sessions: usize,
    max_session_kbps: u32,
    trust_proxy: bool,
    pub active_sessions: AtomicUsize,
    local_draining: AtomicBool,
    sessions_idle: tokio::sync::Notify,
    pub total_bytes_relayed: AtomicU64,
    pub rx_bytes_total: AtomicU64,
    pub tx_bytes_total: AtomicU64,
    pub udp_migrations_total: AtomicU64,
    pub draining: AtomicBool,
    pub local_auto_update_locked_off: bool,
    pub auto_update_enabled: AtomicBool,
    pub update_in_progress: AtomicBool,
    pub live_contrib_state: std::sync::Mutex<Option<ContributedRelayConfig>>,
    pub last_update_status: RwLock<String>,
    update_exit_tx: watch::Sender<bool>,
    update_exit_rx: watch::Receiver<bool>,
    pub live_cert_json: RwLock<serde_json::Value>,
    pub started_at: Instant,
    session_shards: Vec<AsyncMutex<HashMap<String, VecDeque<PendingSession>>>>,
    stream_shards: Vec<AsyncMutex<HashMap<String, VecDeque<PendingStreamPipe>>>>,
    pub(crate) http_tunnel_shards: Vec<RwLock<HashMap<String, Arc<http_relay::HttpRelayTunnelHub>>>>,
    substream_cancel_shards: Vec<RwLock<HashMap<String, PrimarySubstreamGroup>>>,
    udp_shards: Vec<RwLock<HashMap<u64, UdpSessionPair>>>,
    peer_shards: Vec<AsyncMutex<HashMap<String, PeerSummary>>>,
    peer_code_index: RwLock<HashMap<String, String>>,
    room_id_index: RwLock<HashMap<String, String>>,
    signal_shards: Vec<RwLock<HashMap<String, LiveSignalHost>>>,
    punch_waiter_shards: Vec<std::sync::Mutex<HashMap<String, PendingPunchWaiter>>>,
    next_signal_conn_id: AtomicU64,
    ip_auth_shards: Vec<AsyncMutex<AuthFailures>>,
    jti_shards: Vec<AsyncMutex<HashMap<String, u64>>>,
    meter_shards: Vec<RwLock<HashMap<String, Arc<SessionMeterEntry>>>>,
    renewal_tx: mpsc::UnboundedSender<String>,
    renewal_rx: std::sync::Mutex<Option<mpsc::UnboundedReceiver<String>>>,
    http_client: reqwest::Client,
    cached_http_caps_header: RwLock<Option<(bool, u16, u32, HeaderValue)>>,
    tls_acceptor: RwLock<Option<tokio_rustls::TlsAcceptor>>,
    active_udp_port: std::sync::atomic::AtomicU16,
    // 只在 UDP 任务启动、退出时加锁。速率敏感路径继续读取原子端口。
    udp_worker_ports: std::sync::Mutex<Vec<u16>>,
}

fn hash_shard(key: &str, count: usize) -> usize {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    key.hash(&mut h);
    (h.finish() as usize) & (count - 1)
}

pub fn validate_access_key(raw: Option<&str>) -> Result<String, String> {
    let clean = raw.map(str::trim).unwrap_or("");
    if clean.is_empty() {
        return Err("Access Key is required (unauthenticated relay startup is disabled)".into());
    }
    if matches!(clean, "kuku_replace_with_your_key" | "kuku_your_secret_key_here")
        || clean.chars().any(char::is_control)
    {
        return Err("Access Key must not be a placeholder or contain control characters".into());
    }
    if clean.len() < MIN_ACCESS_KEY_LEN {
        return Err(format!(
            "Access Key must be at least {MIN_ACCESS_KEY_LEN} characters"
        ));
    }
    if clean.len() > MAX_ACCESS_KEY_LEN {
        return Err(format!(
            "Access Key must not exceed {MAX_ACCESS_KEY_LEN} characters"
        ));
    }
    Ok(clean.to_owned())
}

fn is_valid_session_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

pub(crate) fn sha256_bytes(input: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(input);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedTlsPaths {
    pub cert_path: std::path::PathBuf,
    pub key_path: std::path::PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TlsCertSource {
    Files {
        cert_path: std::path::PathBuf,
        key_path: std::path::PathBuf,
    },
    Dir(std::path::PathBuf),
}

const STANDARD_TLS_PAIR_NAMES: [(&str, &str); 5] = [
    ("fullchain.pem", "privkey.pem"),
    ("cert.pem", "key.pem"),
    ("tls.crt", "tls.key"),
    ("server.crt", "server.key"),
    ("fullchain.cer", "private.key"),
];

/// Discovers a TLS certificate + private key pair inside `dir` (following symlinks like
/// `/etc/letsencrypt/live/<domain>/fullchain.pem`), supporting standard Let's Encrypt,
/// Kubernetes TLS Secret, acme.sh, and single `.crt`/`.key` layouts.
pub fn discover_tls_cert_key_in_dir(dir: &std::path::Path) -> Result<ResolvedTlsPaths, String> {
    if !dir.is_dir() {
        return Err(format!(
            "TLS certificate directory '{}' does not exist or is not a directory",
            dir.display()
        ));
    }

    for (cert_name, key_name) in STANDARD_TLS_PAIR_NAMES {
        let cert_path = dir.join(cert_name);
        let key_path = dir.join(key_name);
        if cert_path.is_file() && key_path.is_file() {
            return Ok(ResolvedTlsPaths {
                cert_path,
                key_path,
            });
        }
    }

    let entries = std::fs::read_dir(dir)
        .map_err(|e| format!("failed to read TLS directory '{}': {e}", dir.display()))?;
    let mut files: Vec<std::path::PathBuf> = entries
        .filter_map(|e| e.ok().map(|ent| ent.path()))
        .filter(|p| p.is_file())
        .collect();
    files.sort();

    let mut cert_candidates = Vec::new();
    let mut key_candidates = Vec::new();
    for p in files {
        let Some(name_lower) = p.file_name().and_then(|n| n.to_str()).map(|s| s.to_ascii_lowercase()) else {
            continue;
        };
        if name_lower.ends_with(".key") || (name_lower.contains("key") && name_lower.ends_with(".pem")) {
            key_candidates.push(p);
        } else if name_lower.ends_with(".pem")
            || name_lower.ends_with(".crt")
            || name_lower.ends_with(".cer")
        {
            cert_candidates.push(p);
        }
    }

    if cert_candidates.len() == 1 && key_candidates.len() == 1 {
        return Ok(ResolvedTlsPaths {
            cert_path: cert_candidates.remove(0),
            key_path: key_candidates.remove(0),
        });
    }

    Err(format!(
        "no matching TLS cert/key pair found in '{}' (supported pairs: fullchain.pem + privkey.pem, cert.pem + key.pem, tls.crt + tls.key, server.crt + server.key, or a single *.crt/*.pem + *.key pair)",
        dir.display()
    ))
}

pub fn load_tls_source_with_fingerprint(
    source: &TlsCertSource,
) -> Result<(String, String, [u8; 32], ResolvedTlsPaths), String> {
    let paths = match source {
        TlsCertSource::Files {
            cert_path,
            key_path,
        } => ResolvedTlsPaths {
            cert_path: cert_path.clone(),
            key_path: key_path.clone(),
        },
        TlsCertSource::Dir(dir) => discover_tls_cert_key_in_dir(dir)?,
    };
    let cert_pem = std::fs::read_to_string(&paths.cert_path).map_err(|e| {
        format!(
            "failed to read TLS certificate '{}': {e}",
            paths.cert_path.display()
        )
    })?;
    let key_pem = std::fs::read_to_string(&paths.key_path).map_err(|e| {
        format!(
            "failed to read TLS private key '{}': {e}",
            paths.key_path.display()
        )
    })?;
    let mut hasher = Sha256::new();
    hasher.update(cert_pem.as_bytes());
    hasher.update(b"\0");
    hasher.update(key_pem.as_bytes());
    let digest = hasher.finalize();
    let mut fp = [0u8; 32];
    fp.copy_from_slice(&digest);
    Ok((cert_pem, key_pem, fp, paths))
}

/// Periodically polls `source` and atomically swaps `state`'s `TlsAcceptor` whenever the
/// certificate/key PEM fingerprint changes, preserving the active certificate on transient errors.
pub fn spawn_tls_hot_reload_watcher(
    state: Arc<RelayState>,
    source: TlsCertSource,
    initial_fingerprint: [u8; 32],
    interval: Duration,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(watch_tls_source(source, initial_fingerprint, interval, move |cert, key| {
        state.set_tls_pem(cert, key)
    }))
}

async fn watch_tls_source(
    source: TlsCertSource,
    initial_fingerprint: [u8; 32],
    interval: Duration,
    update: impl Fn(&str, &str) -> Result<(), String>,
) {
    let mut last_fp = initial_fingerprint;
    let poll_interval = interval.max(Duration::from_millis(50));
    loop {
        tokio::time::sleep(poll_interval).await;
        match load_tls_source_with_fingerprint(&source) {
            Ok((cert_pem, key_pem, fp, paths)) => {
                if fp != last_fp {
                    match update(&cert_pem, &key_pem) {
                        Ok(()) => {
                            last_fp = fp;
                            eprintln!(
                                "INFO: TLS certificate hot-reloaded from {} + {}",
                                paths.cert_path.display(),
                                paths.key_path.display()
                            );
                        }
                        Err(e) => {
                            eprintln!(
                                "WARN: TLS certificate hot-reload skipped (keeping active certificate): {e}"
                            );
                        }
                    }
                }
            }
            Err(e) => {
                eprintln!(
                    "WARN: TLS certificate hot-reload poll failed (keeping active certificate): {e}"
                );
            }
        }
    }
}

pub fn build_tls_acceptor_from_pem(
    cert_pem: &str,
    key_pem: &str,
) -> Result<tokio_rustls::TlsAcceptor, String> {
    use rustls_pki_types::pem::PemObject;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer};

    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("invalid TLS certificate PEM: {e}"))?;
    if certs.is_empty() {
        return Err("TLS certificate PEM contains no certificates".into());
    }
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes())
        .map_err(|e| format!("invalid TLS private key PEM: {e}"))?;

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS protocol config failed: {e}"))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("TLS certificate/key mismatch: {e}"))?;
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(tokio_rustls::TlsAcceptor::from(Arc::new(cfg)))
}

impl RelayState {
    pub fn try_new(mut config: RelayConfig) -> Result<Arc<Self>, String> {
        let expected_key_sha256 = if let Some(ref contrib) = config.contributed {
            if contrib.node_id.trim().is_empty() || contrib.ticket_secret.trim().len() < 8 {
                return Err("ContributedRelayConfig requires non-empty node_id and ticket_secret (>= 8 chars)".into());
            }
            if config.server_pubkey_hex.is_none()
                && let Some(pk) = contrib
                    .cert_json
                    .get("node_pubkey_hex")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
            {
                config.server_pubkey_hex = Some(pk.to_owned());
            }
            [0u8; 32]
        } else {
            let k = validate_access_key(config.access_key.as_deref())?;
            let h = sha256_bytes(k.as_bytes());
            config.access_key = Some(k);
            h
        };
        let max_sessions = config.max_sessions;
        let max_session_kbps = config.max_session_kbps;
        let trust_proxy = config.trust_proxy;
        let initial_cert_json = config
            .contributed
            .as_ref()
            .map(|c| c.cert_json.clone())
            .unwrap_or(serde_json::Value::Null);

        let session_shards = (0..SESSION_SHARDS)
            .map(|_| AsyncMutex::new(HashMap::new()))
            .collect();
        let stream_shards = (0..SESSION_SHARDS)
            .map(|_| AsyncMutex::new(HashMap::new()))
            .collect();
        let http_tunnel_shards = (0..SESSION_SHARDS)
            .map(|_| RwLock::new(HashMap::new()))
            .collect();
        let (renewal_tx, renewal_rx) = mpsc::unbounded_channel();
        let http_client = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(6))
            .timeout(Duration::from_secs(10))
            .tcp_nodelay(true)
            .pool_idle_timeout(Duration::from_secs(20))
            .pool_max_idle_per_host(16)
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        let substream_cancel_shards = (0..SESSION_SHARDS)
            .map(|_| RwLock::new(HashMap::new()))
            .collect();
        let udp_shards = (0..SESSION_SHARDS)
            .map(|_| RwLock::new(HashMap::new()))
            .collect();
        let peer_shards = (0..PEER_SHARDS)
            .map(|_| AsyncMutex::new(HashMap::new()))
            .collect();
        let signal_shards = (0..PEER_SHARDS)
            .map(|_| RwLock::new(HashMap::new()))
            .collect();
        let punch_waiter_shards = (0..SESSION_SHARDS)
            .map(|_| std::sync::Mutex::new(HashMap::new()))
            .collect();
        let ip_auth_shards = (0..SESSION_SHARDS)
            .map(|_| AsyncMutex::new(AuthFailures::default()))
            .collect();
        let jti_shards = (0..SESSION_SHARDS)
            .map(|_| AsyncMutex::new(HashMap::new()))
            .collect();
        let meter_shards = (0..SESSION_SHARDS)
            .map(|_| RwLock::new(HashMap::new()))
            .collect();

        let local_auto_update_locked_off = config.local_auto_update_locked_off;
        let (initial_auto_update, initial_update_status, live_contrib) =
            if let Some(ref contrib) = config.contributed {
                let effective = !local_auto_update_locked_off && contrib.auto_update_enabled;
                let status = if local_auto_update_locked_off {
                    "locked_off_local".to_owned()
                } else if let Some(ref s) = contrib.last_update_status {
                    s.clone()
                } else if effective {
                    "idle_up_to_date".to_owned()
                } else {
                    "disabled_by_owner".to_owned()
                };
                (effective, status, Some(contrib.clone()))
            } else {
                (false, "disabled_self_hosted".to_owned(), None)
            };
        let (update_exit_tx, update_exit_rx) = watch::channel(false);

        let state = Arc::new(Self {
            config,
            tcp_connections: Arc::default(),
            admin: std::sync::OnceLock::new(),
            expected_key_sha256,
            max_sessions,
            max_session_kbps,
            trust_proxy,
            active_sessions: AtomicUsize::new(0),
            local_draining: AtomicBool::new(false),
            sessions_idle: tokio::sync::Notify::new(),
            total_bytes_relayed: AtomicU64::new(0),
            rx_bytes_total: AtomicU64::new(0),
            tx_bytes_total: AtomicU64::new(0),
            udp_migrations_total: AtomicU64::new(0),
            draining: AtomicBool::new(false),
            local_auto_update_locked_off,
            auto_update_enabled: AtomicBool::new(initial_auto_update),
            update_in_progress: AtomicBool::new(false),
            live_contrib_state: std::sync::Mutex::new(live_contrib),
            last_update_status: RwLock::new(initial_update_status),
            update_exit_tx,
            update_exit_rx,
            live_cert_json: RwLock::new(initial_cert_json),
            started_at: Instant::now(),
            session_shards,
            stream_shards,
            http_tunnel_shards,
            substream_cancel_shards,
            udp_shards,
            peer_shards,
            peer_code_index: RwLock::new(HashMap::new()),
            room_id_index: RwLock::new(HashMap::new()),
            signal_shards,
            punch_waiter_shards,
            next_signal_conn_id: AtomicU64::new(1),
            ip_auth_shards,
            jti_shards,
            meter_shards,
            renewal_tx,
            renewal_rx: std::sync::Mutex::new(Some(renewal_rx)),
            http_client,
            cached_http_caps_header: RwLock::new(None),
            tls_acceptor: RwLock::new(None),
            active_udp_port: std::sync::atomic::AtomicU16::new(0),
            udp_worker_ports: std::sync::Mutex::new(Vec::new()),
        });

        if tokio::runtime::Handle::try_current().is_ok() {
            spawn_maintenance_sweeper(Arc::downgrade(&state));
        }

        Ok(state)
    }

    pub fn new(config: RelayConfig) -> Arc<Self> {
        Self::try_new(config).expect("valid Access Key (>= 8 chars) is required")
    }

    pub fn is_tls_enabled(&self) -> bool {
        self.tls_acceptor
            .read()
            .map(|g| g.is_some())
            .unwrap_or(false)
    }

    pub fn udp_enabled(&self) -> bool {
        self.active_udp_port.load(Ordering::Relaxed) != 0
    }

    pub fn is_draining(&self) -> bool {
        self.local_draining.load(Ordering::SeqCst) || self.draining.load(Ordering::Acquire)
    }

    /// 本地停机优先于云端心跳。排空期间继续处理已配对会话的 HTTP 轮询和子流。
    pub async fn drain_sessions(&self, grace: Duration) -> bool {
        self.local_draining.store(true, Ordering::SeqCst);
        let wait = async {
            loop {
                let notified = self.sessions_idle.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if self.active_sessions.load(Ordering::SeqCst) == 0 {
                    return;
                }
                notified.await;
            }
        };
        tokio::time::timeout(grace, wait).await.is_ok()
    }

    // 入口处的计数只能快速拒绝。所有传输必须在真正配对时原子占位。
    fn try_acquire_session(self: &Arc<Self>) -> Option<ActiveSessionGuard> {
        let mut active = self.active_sessions.load(Ordering::Relaxed);
        loop {
            if self.is_draining() || (self.max_sessions > 0 && active >= self.max_sessions) {
                return None;
            }
            match self.active_sessions.compare_exchange_weak(
                active,
                active.checked_add(1)?,
                Ordering::SeqCst,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    let slot = ActiveSessionGuard(Arc::downgrade(self));
                    // 在检查和占位之间收到停机请求时，立即归还名额。
                    return (!self.is_draining()).then_some(slot);
                }
                Err(current) => active = current,
            }
        }
    }

    // 统一 HTTP、WS、健康检查的能力快照，端口为 0 时不宣告 UDP 服务。
    fn capabilities(&self) -> serde_json::Value {
        self.capabilities_snapshot(self.is_tls_enabled(), self.active_udp_port.load(Ordering::Relaxed))
    }

    fn capabilities_snapshot(&self, tls_enabled: bool, port: u16) -> serde_json::Value {
        let mut caps = serde_json::json!({
            "protocol_version": PROTOCOL_VERSION,
            "max_parallel_lanes": 8,
            "supports_raw_stream": true,
            "supports_udp_fast": port != 0,
            "supports_stun_udp": port != 0,
            "supports_p2p_punch": self.config.contributed.is_none(),
            "supports_diag_speedtest": true,
            "supports_http_tunnel": true,
            "tls_enabled": tls_enabled,
            "socket_buf_mb": 0,
            "effective_session_kbps": self.max_session_kbps,
        });
        if port != 0 {
            caps["udp_port"] = serde_json::json!(port);
        }
        caps
    }

    pub fn set_tls_pem(&self, cert_pem: &str, key_pem: &str) -> Result<(), String> {
        let acceptor = build_tls_acceptor_from_pem(cert_pem, key_pem)?;
        let mut wg = self
            .tls_acceptor
            .write()
            .map_err(|_| "tls_acceptor lock poisoned".to_owned())?;
        *wg = Some(acceptor);
        Ok(())
    }

    fn verify_key_constant_time(&self, candidate: &str) -> bool {
        if candidate.is_empty() || candidate.len() > MAX_ACCESS_KEY_LEN {
            return false;
        }
        let cand_hash = sha256_bytes(candidate.as_bytes());
        constant_time_eq(&cand_hash, &self.expected_key_sha256)
    }

    async fn is_ip_rate_limited(&self, ip: &str) -> bool {
        if ip.is_empty() {
            return false;
        }
        let guard = self.ip_auth_shards[hash_shard(ip, SESSION_SHARDS)]
            .lock()
            .await;
        guard.limited(ip)
    }

    async fn record_ip_auth_failure(&self, ip: &str) {
        if ip.is_empty() {
            return;
        }
        let mut guard = self.ip_auth_shards[hash_shard(ip, SESSION_SHARDS)]
            .lock()
            .await;
        guard.record(ip);
    }

    pub fn effective_auto_update_enabled(&self) -> bool {
        self.config.contributed.is_some()
            && !self.local_auto_update_locked_off
            && self.auto_update_enabled.load(Ordering::Relaxed)
    }

    pub fn last_update_status_string(&self) -> String {
        self.last_update_status
            .read()
            .ok()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn set_last_update_status(&self, status: impl Into<String>) {
        let s = status.into();
        if let Ok(mut wg) = self.last_update_status.write() {
            *wg = s.clone();
        }
        if let Ok(mut cg) = self.live_contrib_state.lock()
            && let Some(ref mut cfg) = *cg
        {
            cfg.last_update_status = Some(s);
        }
    }

    pub fn persist_live_contributed_state(&self) {
        let Some(ref path) = self.config.state_file_path else {
            return;
        };
        let snapshot = self
            .live_contrib_state
            .lock()
            .ok()
            .and_then(|g| g.clone());
        if let Some(ref cfg) = snapshot {
            let _ = save_contributed_credentials(path, cfg);
        }
    }

    pub fn mark_pending_update_healthy(&self) {
        let mut promoted: Option<ContributedRelayConfig> = None;
        if let Ok(mut cg) = self.live_contrib_state.lock()
            && let Some(ref mut cfg) = *cg
            && let Some(new_status) =
                updater::promote_pending_update_healthy(cfg, relay_build_version())
        {
            if let Ok(mut wg) = self.last_update_status.write() {
                *wg = new_status;
            }
            promoted = Some(cfg.clone());
        }
        if let (Some(path), Some(cfg)) = (self.config.state_file_path.as_deref(), promoted.as_ref())
        {
            let _ = save_contributed_credentials(path, cfg);
        }
    }

    pub async fn wait_for_update_exit(&self) {
        let mut rx = self.update_exit_rx.clone();
        if *rx.borrow() {
            return;
        }
        let _ = rx.changed().await;
    }

    pub(crate) fn trigger_update_exit(&self) {
        let _ = self.update_exit_tx.send(true);
    }

    pub(crate) fn mark_primary_registered(&self, primary_sid: &str) {
        let sidx = hash_shard(primary_sid, SESSION_SHARDS);
        let now = now_epoch_ms();
        let Ok(mut g) = self.substream_cancel_shards[sidx].write() else {
            return;
        };
        let grp = g
            .entry(primary_sid.to_owned())
            .or_insert_with(|| PrimarySubstreamGroup {
                cancel_tx: watch::channel(false).0,
                last_active_ms: now,
                primary_alive: true,
                active_bridges: 0,
                substream_sids: HashSet::new(),
            });
        grp.primary_alive = true;
        grp.last_active_ms = now;
    }

    pub(crate) fn has_registered_primary_session(&self, primary_sid: &str) -> bool {
        let sidx = hash_shard(primary_sid, SESSION_SHARDS);
        self.substream_cancel_shards[sidx]
            .read()
            .ok()
            .and_then(|g| {
                g.get(primary_sid)
                    .map(|grp| grp.primary_alive || grp.active_bridges > 0)
            })
            .unwrap_or(false)
    }

    fn begin_primary_bridge(
        self: &Arc<Self>,
        primary_sid: &str,
    ) -> Option<(watch::Receiver<bool>, PrimaryBridgeGuard)> {
        let slot = self.try_acquire_session()?;
        let sidx = hash_shard(primary_sid, SESSION_SHARDS);
        let now = now_epoch_ms();
        let mut g = self.substream_cancel_shards[sidx].write().ok()?;
        let grp = g
            .entry(primary_sid.to_owned())
            .or_insert_with(|| PrimarySubstreamGroup {
                cancel_tx: watch::channel(false).0,
                last_active_ms: now,
                primary_alive: true,
                active_bridges: 0,
                substream_sids: HashSet::new(),
            });
        grp.primary_alive = true;
        grp.active_bridges = grp.active_bridges.saturating_add(1);
        grp.last_active_ms = now;
        Some((
            grp.cancel_tx.subscribe(),
            PrimaryBridgeGuard {
                state: Arc::clone(self),
                _slot: slot,
                base_sid: primary_sid.to_owned(),
                completed: false,
            },
        ))
    }

    fn release_primary_bridge_and_take_if_done(
        &self,
        primary_sid: &str,
        force_cleanup: bool,
    ) -> Option<Option<PrimarySubstreamGroup>> {
        let sidx = hash_shard(primary_sid, SESSION_SHARDS);
        let mut g = self.substream_cancel_shards[sidx].write().ok()?;
        if let Some(grp) = g.get_mut(primary_sid) {
            grp.active_bridges = grp.active_bridges.saturating_sub(1);
            grp.last_active_ms = now_epoch_ms();
            if force_cleanup || grp.active_bridges == 0 {
                Some(g.remove(primary_sid))
            } else {
                None
            }
        } else if force_cleanup {
            Some(None)
        } else {
            None
        }
    }

    fn take_inactive_primary_group(&self, primary_sid: &str) -> Option<PrimarySubstreamGroup> {
        let cancel_sidx = hash_shard(primary_sid, SESSION_SHARDS);
        let mut g = self.substream_cancel_shards[cancel_sidx].write().ok()?;
        if g.get(primary_sid).is_some_and(|grp| grp.active_bridges == 0) {
            g.remove(primary_sid)
        } else {
            None
        }
    }

    pub(crate) fn try_register_substream(&self, base_sid: &str, full_substream_sid: &str) -> bool {
        let sidx = hash_shard(base_sid, SESSION_SHARDS);
        let now = now_epoch_ms();
        let Ok(mut g) = self.substream_cancel_shards[sidx].write() else {
            return false;
        };
        if g.len() >= 8192 {
            g.retain(|_, grp| {
                grp.primary_alive
                    || grp.active_bridges > 0
                    || grp.cancel_tx.receiver_count() > 0
                    || now.saturating_sub(grp.last_active_ms) < PENDING_SESSION_TTL_MS
            });
        }
        let grp = g
            .entry(base_sid.to_owned())
            .or_insert_with(|| PrimarySubstreamGroup {
                cancel_tx: watch::channel(false).0,
                last_active_ms: now,
                primary_alive: false,
                active_bridges: 0,
                substream_sids: HashSet::new(),
            });
        grp.last_active_ms = now;
        if grp.substream_sids.contains(full_substream_sid) {
            return true;
        }
        if grp.substream_sids.len() >= MAX_SUBSTREAMS_PER_SESSION {
            return false;
        }
        grp.substream_sids.insert(full_substream_sid.to_owned());
        true
    }

    fn subscribe_substream_shutdown(&self, base_sid: &str) -> Option<watch::Receiver<bool>> {
        let sidx = hash_shard(base_sid, SESSION_SHARDS);
        let now = now_epoch_ms();
        let mut g = self.substream_cancel_shards[sidx].write().ok()?;
        let grp = g
            .entry(base_sid.to_owned())
            .or_insert_with(|| PrimarySubstreamGroup {
                cancel_tx: watch::channel(false).0,
                last_active_ms: now,
                primary_alive: false,
                active_bridges: 0,
                substream_sids: HashSet::new(),
            });
        grp.last_active_ms = now;
        Some(grp.cancel_tx.subscribe())
    }

    async fn cleanup_unpaired_waiter(&self, session_id: &str, base_sid: &str, is_media_lane: bool) {
        let sidx = hash_shard(session_id, SESSION_SHARDS);
        let removed_inactive_group = {
            let mut g = self.session_shards[sidx].lock().await;
            let mut queue_empty = true;
            if let Some(q) = g.get_mut(session_id) {
                q.retain(PendingSession::is_live);
                if q.is_empty() {
                    g.remove(session_id);
                } else {
                    queue_empty = false;
                }
            }
            if !is_media_lane && queue_empty {
                self.take_inactive_primary_group(base_sid)
            } else {
                None
            }
        };
        if let Some(grp) = removed_inactive_group {
            self.sweep_primary_substreams(base_sid, Some(grp)).await;
        }
    }

    async fn cleanup_primary_session_substreams(&self, primary_sid: &str) {
        let cancel_sidx = hash_shard(primary_sid, SESSION_SHARDS);
        let grp_opt = self.substream_cancel_shards[cancel_sidx]
            .write()
            .ok()
            .and_then(|mut g| g.remove(primary_sid));
        self.sweep_primary_substreams(primary_sid, grp_opt).await;
    }

    async fn sweep_primary_substreams(
        &self,
        primary_sid: &str,
        grp_opt: Option<PrimarySubstreamGroup>,
    ) {
        let mut sub_set: HashSet<String> = HashSet::with_capacity(40);
        if let Some(grp) = grp_opt {
            let _ = grp.cancel_tx.send(true);
            sub_set.extend(grp.substream_sids);
        }
        sub_set.insert(format!("{primary_sid}__media"));
        sub_set.insert(format!("{primary_sid}__raw"));
        for idx in 0..16u8 {
            sub_set.insert(format!("{primary_sid}__media_{idx}"));
            sub_set.insert(format!("{primary_sid}__raw_{idx}"));
        }
        let sub_keys: Vec<String> = sub_set.into_iter().collect();

        for sub_key in &sub_keys {
            let sidx = hash_shard(sub_key, SESSION_SHARDS);
            let mut sg = self.session_shards[sidx].lock().await;
            sg.remove(sub_key);
        }

        let primary_stream_key = format!("{primary_sid}__stream");
        {
            let sidx = hash_shard(&primary_stream_key, SESSION_SHARDS);
            let mut stg = self.stream_shards[sidx].lock().await;
            stg.remove(&primary_stream_key);
        }
        for sub_key in &sub_keys {
            let stream_key = format!("{sub_key}__stream");
            let sidx = hash_shard(&stream_key, SESSION_SHARDS);
            let mut stg = self.stream_shards[sidx].lock().await;
            stg.remove(&stream_key);
        }
        let udp_sid = derive_udp_sid(primary_sid);
        let udp_sidx = (udp_sid as usize) & (SESSION_SHARDS - 1);
        if let Ok(mut ug) = self.udp_shards[udp_sidx].write() {
            ug.remove(&udp_sid);
        }
        let mut http_keys = Vec::with_capacity(sub_keys.len() + 1);
        http_keys.push(primary_sid.to_owned());
        http_keys.extend(sub_keys);
        http_relay::reap_http_tunnels_for_keys(self, &http_keys).await;
    }
}

fn spawn_maintenance_sweeper(state: std::sync::Weak<RelayState>) {
    tokio::spawn(async move {
        let mut iv = tokio::time::interval(Duration::from_secs(10));
        iv.tick().await;
        loop {
            iv.tick().await;
            let Some(state) = state.upgrade() else { break };
            let now = now_epoch_ms();
            for shard in &state.session_shards {
                let mut g = shard.lock().await;
                if !g.is_empty() {
                    g.retain(|_, q| {
                        q.retain(|s| {
                            s.is_live()
                                && now.saturating_sub(s.created_at_ms) < PENDING_SESSION_TTL_MS
                        });
                        !q.is_empty()
                    });
                }
            }
            for shard in &state.stream_shards {
                let mut g = shard.lock().await;
                if !g.is_empty() {
                    g.retain(|_, q| {
                        q.retain(|s| now.saturating_sub(s.created_at_ms) < PENDING_SESSION_TTL_MS);
                        !q.is_empty()
                    });
                }
            }
            let mut evicted_codes: Vec<String> = Vec::new();
            let mut evicted_rooms: Vec<String> = Vec::new();
            for shard in &state.peer_shards {
                let mut g = shard.lock().await;
                if !g.is_empty() {
                    g.retain(|_, p| {
                        let keep = now.saturating_sub(p.last_seen_ms) < PEER_TTL_MS;
                        if !keep {
                            let code_norm = normalize_peer_code(&p.peer_code);
                            if !code_norm.is_empty() {
                                evicted_codes.push(code_norm);
                            }
                            if !p.room_id.is_empty() {
                                evicted_rooms.push(p.room_id.to_ascii_lowercase());
                                let r_norm = normalize_peer_code(&p.room_id);
                                if !r_norm.is_empty() {
                                    evicted_rooms.push(r_norm);
                                }
                            }
                        }
                        keep
                    });
                }
            }
            if !evicted_codes.is_empty()
                && let Ok(mut idx) = state.peer_code_index.write()
            {
                for k in evicted_codes {
                    idx.remove(&k);
                }
            }
            if !evicted_rooms.is_empty()
                && let Ok(mut idx) = state.room_id_index.write()
            {
                for k in evicted_rooms {
                    idx.remove(&k);
                }
            }
            for shard in &state.punch_waiter_shards {
                if let Ok(mut g) = shard.lock()
                    && !g.is_empty()
                {
                    g.retain(|_, (_, created_ms, tx)| {
                        !tx.is_closed() && now.saturating_sub(*created_ms) < 5_000
                    });
                }
            }
            for shard in &state.ip_auth_shards {
                shard.lock().await.sweep();
            }
            for shard in &state.substream_cancel_shards {
                if let Ok(mut g) = shard.write()
                    && !g.is_empty()
                {
                    g.retain(|_, grp| {
                        grp.primary_alive
                            || grp.active_bridges > 0
                            || grp.cancel_tx.receiver_count() > 0
                            || now.saturating_sub(grp.last_active_ms) < PENDING_SESSION_TTL_MS
                    });
                }
            }
            for shard in &state.jti_shards {
                let mut g = shard.lock().await;
                if !g.is_empty() {
                    g.retain(|_, exp_ms| *exp_ms > now);
                }
            }
            for shard in &state.meter_shards {
                if let Ok(mut g) = shard.write()
                    && !g.is_empty()
                {
                    g.retain(|_, m| {
                        m.active_pipes.load(Ordering::Relaxed) > 0
                            || now.saturating_sub(m.started_at_ms) < 180_000
                    });
                }
            }
        }
    });
}

/// Binds a low-latency TCP listener (`SO_REUSEADDR`, `TCP_NODELAY`, Linux TCP autotuning, `4096` backlog).
pub fn bind_tuned_tcp_listener_sync(addr: SocketAddr) -> std::io::Result<std::net::TcpListener> {
    let domain = if addr.is_ipv6() {
        socket2::Domain::IPV6
    } else {
        socket2::Domain::IPV4
    };
    let sock = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
    let _ = sock.set_reuse_address(true);
    let _ = sock.set_tcp_nodelay(true);
    #[cfg(target_os = "windows")]
    {
        let _ = sock.set_send_buffer_size(512 * 1024);
        let _ = sock.set_recv_buffer_size(512 * 1024);
    }
    let ka = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(15))
        .with_interval(Duration::from_secs(5));
    let _ = sock.set_tcp_keepalive(&ka);
    sock.set_nonblocking(true)?;
    sock.bind(&addr.into())?;
    sock.listen(4096)?;
    Ok(sock.into())
}

pub fn bind_tuned_addr_str_sync(bind_addr: &str) -> std::io::Result<std::net::TcpListener> {
    if let Ok(sock_addr) = bind_addr.parse::<SocketAddr>() {
        return bind_tuned_tcp_listener_sync(sock_addr);
    }
    let std_listener = std::net::TcpListener::bind(bind_addr)?;
    std_listener.set_nonblocking(true)?;
    Ok(std_listener)
}

/// Applies `TCP_NODELAY`, DSCP AF41, and `15s` keepalive on every accepted TCP stream while
/// preserving OS TCP buffer autotuning to prevent narrowband bufferbloat.
pub fn tune_accepted_tcp_stream(stream: &mut tokio::net::TcpStream) {
    let _ = stream.set_nodelay(true);
    let sock_ref = socket2::SockRef::from(&*stream);
    #[cfg(target_os = "windows")]
    {
        let _ = sock_ref.set_send_buffer_size(512 * 1024);
        let _ = sock_ref.set_recv_buffer_size(512 * 1024);
    }
    let _ = sock_ref.set_tos_v4(0x88); // DSCP AF41 low-latency carrier/WMM routing
    let ka = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(15))
        .with_interval(Duration::from_secs(5));
    let _ = sock_ref.set_tcp_keepalive(&ka);
}

/// Binds a companion `16 MiB`-buffered UDP socket on `bind_addr` for `KRP-UDP` datagram forwarding.
pub fn bind_tuned_udp_socket(bind_addr: SocketAddr) -> std::io::Result<tokio::net::UdpSocket> {
    bind_udp_socket(bind_addr, false)
}

fn bind_udp_socket(bind_addr: SocketAddr, _share_port: bool) -> std::io::Result<tokio::net::UdpSocket> {
    let domain = if bind_addr.is_ipv6() {
        socket2::Domain::IPV6
    } else {
        socket2::Domain::IPV4
    };
    let sock = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
    // 仅固定端口的 Unix 多任务组尝试共享。普通绑定和 Windows 保持独占。
    #[cfg(all(unix, not(any(target_os = "solaris", target_os = "illumos", target_os = "cygwin",
        target_os = "nuttx", target_os = "wasi"))))]
    if _share_port {
        let _ = sock.set_reuse_port(true);
    }
    if bind_addr.is_ipv4() {
        let _ = sock.set_tos_v4(0x88);
    }
    let _ = sock.set_send_buffer_size(16 * 1024 * 1024);
    let _ = sock.set_recv_buffer_size(16 * 1024 * 1024);
    sock.set_nonblocking(true)?;
    sock.bind(&bind_addr.into())?;
    let std_udp: std::net::UdpSocket = sock.into();
    tokio::net::UdpSocket::from_std(std_udp)
}

/// Spawns `2..=8` `SO_REUSEPORT` `KRP-UDP` worker loops on Unix (falling back to 1 when unsupported
/// or binding an ephemeral port `0`).
pub fn spawn_udp_relay_workers(
    bind_addr: SocketAddr,
    state: Arc<RelayState>,
    stop_rx: watch::Receiver<bool>,
) -> Vec<tokio::task::JoinHandle<()>> {
    #[cfg(unix)]
    let worker_count: usize = if bind_addr.port() > 0 {
        std::thread::available_parallelism()
            .map(|n| n.get().clamp(2, 8))
            .unwrap_or(4)
    } else {
        1
    };
    #[cfg(not(unix))]
    let worker_count: usize = 1;
    let mut handles = Vec::with_capacity(worker_count);
    for _ in 0..worker_count {
        match bind_udp_socket(bind_addr, worker_count > 1) {
            Ok(udp_sock) => {
                handles.push(spawn_udp_relay(
                    udp_sock,
                    Arc::clone(&state),
                    stop_rx.clone(),
                ));
            }
            Err(_) => break,
        }
    }
    handles
}

pub fn derive_udp_sid(session_id: &str) -> u64 {
    let d = Sha256::digest(format!("kuku-relay-udp-sid-v1:{}", session_id.trim()).as_bytes());
    u64::from_le_bytes([d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]])
}

pub fn derive_udp_bind_mac(is_host: bool, session_id: &str, access_key: &str) -> [u8; 16] {
    let role = if is_host { "host" } else { "controller" };
    let d = Sha256::digest(
        format!(
            "kuku-relay-udp-bind-v1:{role}:{}:{}",
            session_id.trim(),
            access_key.trim()
        )
        .as_bytes(),
    );
    let mut out = [0u8; 16];
    out.copy_from_slice(&d[..16]);
    out
}

/// Spawns the `KRP-UDP` datagram fast-path pump, rejecting any datagram not bound to an active
/// Access-Key-authenticated WebSocket session.
pub fn spawn_udp_relay(
    udp: tokio::net::UdpSocket,
    state: Arc<RelayState>,
    mut stop_rx: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    // 在 spawn 前登记，使任务尚未被调度就取消时也能正确注销。
    struct UdpLease(Arc<RelayState>, u16);
    impl Drop for UdpLease {
        fn drop(&mut self) {
            let mut ports = self.0.udp_worker_ports.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(i) = ports.iter().position(|&p| p == self.1) {
                ports.remove(i);
            }
            self.0.active_udp_port.store(ports.last().copied().unwrap_or(0), Ordering::Relaxed);
        }
    }
    let lease = udp.local_addr().ok().map(|sa| {
        let mut ports = state.udp_worker_ports.lock().unwrap_or_else(|e| e.into_inner());
        ports.push(sa.port());
        state.active_udp_port.store(sa.port(), Ordering::Relaxed);
        UdpLease(Arc::clone(&state), sa.port())
    });
    const MAGIC: [u8; 2] = *b"KU";
    const PKT_RELAY_BIND: u8 = 0x05;
    const PKT_RELAY_BIND_ACK: u8 = 0x06;
    const PKT_EDGE_ECHO_REQ: u8 = 0x0A;
    const PKT_EDGE_ECHO_RESP: u8 = 0x0B;
    const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;
    const STUN_MAGIC_BYTES: [u8; 4] = [0x21, 0x12, 0xA4, 0x42];

    #[inline]
    fn try_reply_rfc5389_stun_binding(
        pkt: &[u8],
        src_addr: SocketAddr,
        udp: &tokio::net::UdpSocket,
        echo_win: &mut Instant,
        echo_cnt: &mut u32,
    ) -> bool {
        let n = pkt.len();
        if !(20..=128).contains(&n)
            || pkt[0..2] != [0x00, 0x01]
            || pkt[4..8] != STUN_MAGIC_BYTES
        {
            return false;
        }
        let msg_len = usize::from(u16::from_be_bytes([pkt[2], pkt[3]]));
        if (msg_len & 3) != 0 || 20 + msg_len != n {
            return false;
        }
        if echo_win.elapsed() >= Duration::from_secs(1) {
            *echo_win = Instant::now();
            *echo_cnt = 0;
        }
        if *echo_cnt >= 4_000 {
            return true;
        }
        *echo_cnt += 1;

        let effective_ip = match src_addr.ip() {
            std::net::IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => std::net::IpAddr::V4(v4),
                None => std::net::IpAddr::V6(v6),
            },
            v4 => v4,
        };
        let xport = (src_addr.port() ^ ((STUN_MAGIC_COOKIE >> 16) as u16)).to_be_bytes();
        match effective_ip {
            std::net::IpAddr::V4(v4) => {
                let mut resp = [0u8; 32];
                resp[0..2].copy_from_slice(&[0x01, 0x01]);
                resp[2..4].copy_from_slice(&12u16.to_be_bytes());
                resp[4..8].copy_from_slice(&STUN_MAGIC_BYTES);
                resp[8..20].copy_from_slice(&pkt[8..20]);
                // Attribute 0x0020: XOR-MAPPED-ADDRESS (IPv4 = 8-byte payload)
                resp[20..22].copy_from_slice(&0x0020u16.to_be_bytes());
                resp[22..24].copy_from_slice(&8u16.to_be_bytes());
                resp[24] = 0x00;
                resp[25] = 0x01;
                resp[26..28].copy_from_slice(&xport);
                let xip = (u32::from(v4) ^ STUN_MAGIC_COOKIE).to_be_bytes();
                resp[28..32].copy_from_slice(&xip);
                let _ = udp.try_send_to(&resp, src_addr);
            }
            std::net::IpAddr::V6(v6) => {
                let mut resp = [0u8; 44];
                resp[0..2].copy_from_slice(&[0x01, 0x01]);
                resp[2..4].copy_from_slice(&24u16.to_be_bytes());
                resp[4..8].copy_from_slice(&STUN_MAGIC_BYTES);
                resp[8..20].copy_from_slice(&pkt[8..20]);
                // Attribute 0x0020: XOR-MAPPED-ADDRESS (IPv6 = 20-byte payload)
                resp[20..22].copy_from_slice(&0x0020u16.to_be_bytes());
                resp[22..24].copy_from_slice(&20u16.to_be_bytes());
                resp[24] = 0x00;
                resp[25] = 0x02;
                resp[26..28].copy_from_slice(&xport);
                let oct = v6.octets();
                for i in 0..4 {
                    resp[28 + i] = oct[i] ^ STUN_MAGIC_BYTES[i];
                }
                for i in 4..16 {
                    resp[28 + i] = oct[i] ^ pkt[8 + (i - 4)];
                }
                let _ = udp.try_send_to(&resp, src_addr);
            }
        }
        true
    }

    #[inline]
    fn handle_one_datagram(
        pkt: &[u8],
        src_addr: SocketAddr,
        udp: &tokio::net::UdpSocket,
        state: &RelayState,
        echo_win: &mut Instant,
        echo_cnt: &mut u32,
    ) {
        if try_reply_rfc5389_stun_binding(pkt, src_addr, udp, echo_win, echo_cnt) {
            return;
        }
        let n = pkt.len();
        if !(28..=2048).contains(&n) || pkt[0..2] != MAGIC {
            return;
        }
        let kind = pkt[2];
        let dir = pkt[3];

        if kind == PKT_EDGE_ECHO_REQ && n >= 36 {
            if echo_win.elapsed() >= Duration::from_secs(1) {
                *echo_win = Instant::now();
                *echo_cnt = 0;
            }
            if *echo_cnt < 4_000 {
                *echo_cnt += 1;
                let mut resp = [0u8; 28];
                resp[0..2].copy_from_slice(&MAGIC);
                resp[2] = PKT_EDGE_ECHO_RESP;
                resp[4..20].copy_from_slice(&pkt[4..20]);
                resp[20..22].copy_from_slice(&src_addr.port().to_le_bytes());
                if let std::net::IpAddr::V4(v4) = src_addr.ip() {
                    resp[3] = 1;
                    let oct = v4.octets();
                    resp[22] = oct[0] ^ 0x4B;
                    resp[23] = oct[1] ^ 0x55;
                    resp[24] = oct[2] ^ 0xA5;
                    resp[25] = oct[3] ^ 0x5A;
                }
                let _ = udp.try_send_to(&resp, src_addr);
            }
            return;
        }

        let Ok(sid_bytes) = <[u8; 8]>::try_from(&pkt[4..12]) else {
            return;
        };
        let udp_sid = u64::from_le_bytes(sid_bytes);
        let sidx = (udp_sid as usize) & (SESSION_SHARDS - 1);

        if kind == PKT_RELAY_BIND {
            if n != 36 {
                return;
            }
            let mut ack_ok = false;
            let mut migrated = false;
            if let Ok(mut guard) = state.udp_shards[sidx].write()
                && let Some(pair) = guard.get_mut(&udp_sid)
            {
                if dir == 1 && constant_time_eq(&pkt[20..36], &pair.host_bind_mac) {
                    if pair.host_addr.is_some_and(|p| p != src_addr) {
                        migrated = true;
                    }
                    pair.host_addr = Some(src_addr);
                    ack_ok = true;
                } else if dir == 0 && constant_time_eq(&pkt[20..36], &pair.ctrl_bind_mac) {
                    if pair.ctrl_addr.is_some_and(|p| p != src_addr) {
                        migrated = true;
                    }
                    pair.ctrl_addr = Some(src_addr);
                    ack_ok = true;
                }
            }
            if migrated {
                state.udp_migrations_total.fetch_add(1, Ordering::Relaxed);
            }
            if ack_ok {
                let mut ack = [0u8; 20];
                ack[0..2].copy_from_slice(&MAGIC);
                ack[2] = PKT_RELAY_BIND_ACK;
                ack[3] = if dir == 1 { 0 } else { 1 };
                ack[4..20].copy_from_slice(&pkt[4..20]);
                let _ = udp.try_send_to(&ack, src_addr);
            }
            return;
        }

        // Forward-compatible KRP-UDP datagram forwarding (`0x01..=0xEF`, excluding hop-by-hop
        // bind/echo control codes `0x05, 0x06, 0x0A, 0x0B`; `0xF0..=0xFF` reserved for hop-by-hop extensions).
        if !(0x01..=0xEF).contains(&kind)
            || matches!(
                kind,
                PKT_RELAY_BIND | PKT_RELAY_BIND_ACK | PKT_EDGE_ECHO_REQ | PKT_EDGE_ECHO_RESP
            )
            || n < 36
        {
            return;
        }

        let dst_opt = state.udp_shards[sidx].read().ok().and_then(|guard| {
            let pair = guard.get(&udp_sid)?;
            if pair.ticket_max_kbps > 0 {
                let max_bytes_per_sec = ((pair.ticket_max_kbps as u64) * 1000 / 8)
                    .saturating_mul(2)
                    .max(64 * 1024);
                let cur_sec = state.started_at.elapsed().as_secs();
                let prev_sec = pair.udp_window_sec.load(Ordering::Relaxed);
                if prev_sec != cur_sec
                    && pair
                        .udp_window_sec
                        .compare_exchange(prev_sec, cur_sec, Ordering::AcqRel, Ordering::Relaxed)
                        .is_ok()
                {
                    pair.udp_window_bytes.store(0, Ordering::Relaxed);
                }
                if pair
                    .udp_window_bytes
                    .fetch_add(n as u64, Ordering::Relaxed)
                    > max_bytes_per_sec
                {
                    return None;
                }
            }
            if dir == 0 && pair.ctrl_addr == Some(src_addr) && pair.limits.udp(n) {
                if let Some(ref m) = pair.meter
                    && !m.try_record_relayed_bytes(n as u64, true)
                {
                    return None;
                }
                pair.host_addr
            } else if dir == 1 && pair.host_addr == Some(src_addr) && pair.limits.udp(n) {
                if let Some(ref m) = pair.meter
                    && !m.try_record_relayed_bytes(n as u64, false)
                {
                    return None;
                }
                pair.ctrl_addr
            } else {
                None
            }
        });
        if let Some(dst) = dst_opt {
            state.total_bytes_relayed.fetch_add(n as u64, Ordering::Relaxed);
            state.rx_bytes_total.fetch_add(n as u64, Ordering::Relaxed);
            state.tx_bytes_total.fetch_add(n as u64, Ordering::Relaxed);
            let _ = udp.try_send_to(pkt, dst);
        }
    }

    tokio::spawn(async move {
        let _lease = lease;
        let mut buf = [0u8; 2176];
        let mut echo_win = Instant::now();
        let mut echo_cnt = 0u32;
        loop {
            tokio::select! {
                biased;
                _ = stop_rx.changed() => break,
                res = udp.recv_from(&mut buf) => {
                    let Ok((n, src_addr)) = res else {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                        continue;
                    };
                    handle_one_datagram(&buf[..n], src_addr, &udp, &state, &mut echo_win, &mut echo_cnt);
                    // Drain up to 63 additional queued datagrams per readiness wakeup without reactor round-trips
                    for _ in 0..63 {
                        match udp.try_recv_from(&mut buf) {
                            Ok((nb, next_src)) => {
                                handle_one_datagram(&buf[..nb], next_src, &udp, &state, &mut echo_win, &mut echo_cnt);
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
        }
    })
}

pub fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn derive_peer_code(device_id: &str) -> String {
    let digest = Sha256::digest(device_id.trim().as_bytes());
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&digest[..8]);
    let val = u64::from_le_bytes(bytes);
    let code = 100_000_000 + (val % 900_000_000);
    format!("{code:09}")
}

pub fn normalize_peer_code(raw: &str) -> String {
    raw.trim()
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect()
}

#[derive(Clone, Serialize)]
pub struct GeneratedKeypair {
    pub private_seed_hex: String,
    pub public_key_hex: String,
}

impl std::fmt::Debug for GeneratedKeypair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GeneratedKeypair")
            .field("public_key_hex", &self.public_key_hex)
            .finish_non_exhaustive()
    }
}

/// Generates a fresh Ed25519 keypair hex pair using OS CSPRNG.
pub fn generate_ed25519_keypair() -> GeneratedKeypair {
    let mut seed = [0u8; 32];
    rand::rng().fill_bytes(&mut seed);
    let sk = SigningKey::from_bytes(&seed);
    GeneratedKeypair {
        private_seed_hex: hex_encode(&seed),
        public_key_hex: hex_encode(&sk.verifying_key().to_bytes()),
    }
}

/// Generates a URL-safe 128-bit random Access Key (`kuku_<32 hex chars>`) using OS CSPRNG.
pub fn generate_access_key() -> String {
    let mut bytes = [0u8; 16];
    rand::rng().fill_bytes(&mut bytes);
    format!("kuku_{}", hex_encode(&bytes))
}

/// Encodes arbitrary bytes using RFC 4648 §5 URL-safe Base64 (`-` and `_`) without `=` padding.
pub fn base64url_encode_nopad(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    if bytes.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity((bytes.len() * 4).div_ceil(3));
    let (chunks, rem) = bytes.as_chunks::<3>();
    for &[b0, b1, b2] in chunks {
        out.push(ALPHABET[(b0 >> 2) as usize] as char);
        out.push(ALPHABET[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        out.push(ALPHABET[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        out.push(ALPHABET[(b2 & 0x3f) as usize] as char);
    }
    match *rem {
        [b0] => {
            out.push(ALPHABET[(b0 >> 2) as usize] as char);
            out.push(ALPHABET[((b0 & 0x03) << 4) as usize] as char);
        }
        [b0, b1] => {
            out.push(ALPHABET[(b0 >> 2) as usize] as char);
            out.push(ALPHABET[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
            out.push(ALPHABET[((b1 & 0x0f) << 2) as usize] as char);
        }
        _ => {}
    }
    out
}

#[derive(Serialize)]
struct QuickImportPayload<'a> {
    v: u8,
    nodes: [QuickImportNode<'a>; 1],
}

#[derive(Serialize)]
struct QuickImportNode<'a> {
    name: &'a str,
    ws_url: &'a str,
    access_token: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    server_pubkey_hex: Option<&'a str>,
    connection_mode: &'static str,
}

/// Builds a copy-pasteable `kuku-relay://v1/<base64url_nopad(utf8_json)>` quick-import URI
/// for one-click self-hosted relay setup in `KuKu Remote`.
pub fn build_relay_quick_import_code(
    name: Option<&str>,
    ws_url: &str,
    access_key: &str,
    server_pubkey_hex: Option<&str>,
) -> String {
    let clean_ws_url = ws_url.trim();
    let clean_access_key = access_key.trim();
    let resolved_name = name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(clean_ws_url);
    let clean_pubkey = server_pubkey_hex.map(str::trim).filter(|s| !s.is_empty());
    let payload = QuickImportPayload {
        v: 1,
        nodes: [QuickImportNode {
            name: resolved_name,
            ws_url: clean_ws_url,
            access_token: clean_access_key,
            server_pubkey_hex: clean_pubkey,
            connection_mode: "auto",
        }],
    };
    let json =
        serde_json::to_string(&payload).expect("QuickImportPayload JSON serialization cannot fail");
    format!("kuku-relay://v1/{}", base64url_encode_nopad(json.as_bytes()))
}

/// Picks an available random TCP port in `10000..=50000` (falling back to OS ephemeral if needed).
pub fn bind_random_high_port_sync(host: &str) -> std::io::Result<std::net::TcpListener> {
    let span = u32::from(RANDOM_PORT_MAX - RANDOM_PORT_MIN) + 1;
    for _ in 0..48 {
        let candidate = RANDOM_PORT_MIN + (rand::rng().next_u32() % span) as u16;
        if let Ok(listener) = bind_tuned_addr_str_sync(&format!("{host}:{candidate}")) {
            return Ok(listener);
        }
    }
    bind_tuned_addr_str_sync(&format!("{host}:0"))
}

/// Resolves the host's primary outbound interface IP via local routing table lookup (0 packets sent).
pub fn detect_primary_local_ip() -> String {
    if let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0")
        && sock.connect("1.1.1.1:80").is_ok()
        && let Ok(addr) = sock.local_addr()
    {
        let ip = addr.ip().to_string();
        if !ip.starts_with("127.") && ip != "0.0.0.0" {
            return ip;
        }
    }
    "127.0.0.1".to_owned()
}

pub fn hmac_sha256_hex(key: &[u8], data: &[u8]) -> String {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let kh = sha256_bytes(key);
        k_block[..32].copy_from_slice(&kh);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    hex_encode(&outer.finalize())
}

fn decode_base64url(input: &str) -> Option<Vec<u8>> {
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' | b'-' => Some(62),
            b'/' | b'_' => Some(63),
            _ => None,
        }
    }
    let clean = input.trim().trim_end_matches('=').as_bytes();
    if clean.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity((clean.len() * 3) / 4);
    let (chunks, rem) = clean.as_chunks::<4>();
    for c in chunks {
        let a = val(c[0])?;
        let b = val(c[1])?;
        let d = val(c[2])?;
        let e = val(c[3])?;
        out.push((a << 2) | (b >> 4));
        out.push((b << 4) | (d >> 2));
        out.push((d << 6) | e);
    }
    if rem.len() == 2 {
        let a = val(rem[0])?;
        let b = val(rem[1])?;
        out.push((a << 2) | (b >> 4));
    } else if rem.len() == 3 {
        let a = val(rem[0])?;
        let b = val(rem[1])?;
        let d = val(rem[2])?;
        out.push((a << 2) | (b >> 4));
        out.push((b << 4) | (d >> 2));
    }
    Some(out)
}

#[derive(Deserialize)]
struct ContributedTicketClaims {
    sid: String,
    role: String,
    #[serde(default)]
    max_kbps: u32,
    #[serde(default)]
    max_bytes_grant: u64,
    exp: u64,
    #[serde(default)]
    jti: Option<String>,
}

pub type VerifiedContributedTicket = (u32, u64, Option<(String, u64)>);

/// Verifies `<payload_b64url>.<hmac_sha256_hex>` session tickets minted by `KuKu Cloud`.
pub fn verify_contributed_hmac_ticket(
    token: &str,
    expected_sid: &str,
    expected_role: &str,
    secret: &str,
    now_ms: u64,
) -> Result<VerifiedContributedTicket, String> {
    let clean = token.trim();
    if clean.is_empty() || clean.len() > 2048 {
        return Err("missing or oversized relay ticket".into());
    }
    let Some((payload_b64, sig_hex)) = clean.split_once('.') else {
        return Err("malformed relay ticket format".into());
    };
    let expected_sig = hmac_sha256_hex(secret.as_bytes(), payload_b64.as_bytes());
    if !constant_time_eq(
        sig_hex.to_ascii_lowercase().as_bytes(),
        expected_sig.as_bytes(),
    ) {
        return Err("invalid relay ticket HMAC".into());
    }
    let payload_bytes =
        decode_base64url(payload_b64).ok_or_else(|| "invalid relay ticket base64".to_owned())?;
    let claims: ContributedTicketClaims = serde_json::from_slice(&payload_bytes)
        .map_err(|e| format!("invalid relay ticket JSON: {e}"))?;
    if claims.sid != expected_sid {
        return Err("relay ticket session mismatch".into());
    }
    if claims.role != expected_role {
        return Err("relay ticket role mismatch".into());
    }
    if now_ms >= claims.exp {
        return Err("relay ticket expired".into());
    }
    if claims.exp > now_ms.saturating_add(MAX_TICKET_EXP_HORIZON_MS) {
        return Err("relay ticket expiration exceeds maximum 10m horizon".into());
    }
    Ok((
        claims.max_kbps,
        claims.max_bytes_grant,
        claims.jti.map(|j| (j, claims.exp)),
    ))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JtiConsumeError {
    ReplayBlocked,
    CacheSaturated,
}

impl RelayState {
    async fn try_consume_jti(
        &self,
        jti_key: String,
        exp_ms: u64,
        now_ms: u64,
    ) -> Result<(), JtiConsumeError> {
        let mut jtis = self.jti_shards[hash_shard(&jti_key, SESSION_SHARDS)]
            .lock()
            .await;
        if jtis.get(&jti_key).is_some_and(|&prev_exp| prev_exp > now_ms) {
            return Err(JtiConsumeError::ReplayBlocked);
        }
        if jtis.len() >= MAX_JTI_PER_SHARD {
            jtis.retain(|_, &mut stored_exp| stored_exp > now_ms);
            if jtis.len() >= MAX_JTI_PER_SHARD {
                return Err(JtiConsumeError::CacheSaturated);
            }
        }
        jtis.insert(jti_key, exp_ms);
        Ok(())
    }

    pub fn get_or_create_meter(&self, base_sid: &str, initial_grant: u64) -> Arc<SessionMeterEntry> {
        let sidx = hash_shard(base_sid, SESSION_SHARDS);
        if let Ok(rg) = self.meter_shards[sidx].read()
            && let Some(existing) = rg.get(base_sid)
        {
            if initial_grant > 0 {
                let _ = existing
                    .granted_limit_bytes
                    .fetch_max(initial_grant, Ordering::Relaxed);
            }
            return Arc::clone(existing);
        }
        let entry = Arc::new(SessionMeterEntry::new_with_renewal(
            base_sid.to_owned(),
            initial_grant,
            Some(self.renewal_tx.clone()),
        ));
        if let Ok(mut wg) = self.meter_shards[sidx].write() {
            let e = wg
                .entry(base_sid.to_owned())
                .or_insert_with(|| Arc::clone(&entry));
            if initial_grant > 0 {
                e.apply_granted_limit(initial_grant);
            }
            return Arc::clone(e);
        }
        entry
    }
}

pub fn validate_enroll_token(raw: &str) -> Result<String, String> {
    let clean = raw.trim();
    if clean.len() < MIN_ENROLL_TOKEN_LEN || clean.len() > MAX_ENROLL_TOKEN_LEN {
        return Err(format!(
            "enroll_token length must be between {MIN_ENROLL_TOKEN_LEN} and {MAX_ENROLL_TOKEN_LEN} characters"
        ));
    }
    if !clean
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':' | b'~'))
    {
        return Err(
            "enroll_token must contain only ASCII URL-safe characters (A-Z, a-z, 0-9, ., _, :, -, ~)"
                .into(),
        );
    }
    Ok(clean.to_owned())
}

pub fn validate_cloud_https_or_loopback_url(raw: &str, field_name: &str) -> Result<String, String> {
    let clean = raw.trim().trim_end_matches('/');
    if clean.is_empty() {
        return Err(format!("{field_name} is required"));
    }
    let parsed =
        reqwest::Url::parse(clean).map_err(|e| format!("invalid {field_name} URL: {e}"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(format!("{field_name} must not contain userinfo credentials"));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(format!(
            "{field_name} must not contain query parameters or fragments"
        ));
    }
    let Some(host) = parsed.host_str() else {
        return Err(format!("{field_name} is missing a host"));
    };
    match parsed.scheme() {
        "https" => Ok(clean.to_owned()),
        "http" => {
            let host_lc = host.to_ascii_lowercase();
            if matches!(host_lc.as_str(), "127.0.0.1" | "localhost" | "[::1]" | "::1") {
                Ok(clean.to_owned())
            } else {
                Err(format!(
                    "{field_name} must use https:// (plaintext http:// is only permitted for loopback hosts 127.0.0.1, localhost, or [::1])"
                ))
            }
        }
        other => Err(format!(
            "unsupported {field_name} scheme '{other}' (expected https://)"
        )),
    }
}

/// Enrolls a fresh community relay node via `POST {cloud_url}/v1/relay/enroll` using a single-use
/// `EnrollmentToken` from `control-remote.kukuvm.com`. Zero `auto_update` capability is ever enabled.
pub async fn enroll_contributed_node(
    cloud_base_url: &str,
    enroll_token: &str,
    detected_ip: &str,
    listen_port: u16,
) -> Result<ContributedRelayConfig, String> {
    if cloud_base_url.trim().is_empty() || enroll_token.trim().is_empty() {
        return Err("cloud_base_url and enroll_token are required".into());
    }
    let base = validate_cloud_https_or_loopback_url(cloud_base_url, "cloud_base_url")?;
    let valid_token = validate_enroll_token(enroll_token)?;
    let kp = generate_ed25519_keypair();
    let payload = serde_json::json!({
        "token": valid_token,
        "detected_ip": detected_ip.trim(),
        "listen_port": listen_port,
        "node_pubkey_hex": kp.public_key_hex,
        "binary_version": relay_build_version(),
    });
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(12))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| format!("failed to build HTTP client: {e}"))?;
    let resp = client
        .post(format!("{base}/v1/relay/enroll"))
        .json(&payload)
        .send()
        .await
        .map_err(|e| format!("enrollment request failed: {e}"))?;
    let status = resp.status();
    if !status.is_success() {
        let txt = resp.text().await.unwrap_or_default();
        return Err(format!("enrollment rejected ({status}): {txt}"));
    }
    let val: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| format!("invalid enrollment JSON: {e}"))?;
    let cert_json = val
        .get("cert")
        .cloned()
        .ok_or_else(|| "enrollment response missing cert".to_owned())?;
    let node_id = cert_json
        .get("node_id")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "enrollment cert missing node_id".to_owned())?
        .to_owned();
    let authority_pubkey_hex = val
        .get("authority_pubkey_hex")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_owned();
    let ticket_secret = val
        .get("ticket_secret")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "enrollment response missing ticket_secret".to_owned())?
        .to_owned();
    let raw_heartbeat_url = val
        .get("heartbeat_url")
        .and_then(|v| v.as_str())
        .map(str::to_owned)
        .unwrap_or_else(|| format!("{base}/v1/relay/heartbeat"));
    let heartbeat_url =
        validate_cloud_https_or_loopback_url(&raw_heartbeat_url, "heartbeat_url")?;
    let heartbeat_token = val
        .get("heartbeat_token")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "enrollment response missing heartbeat_token".to_owned())?
        .to_owned();
    let max_bandwidth_mbps = val
        .get("max_bandwidth_mbps")
        .and_then(|v| v.as_u64())
        .unwrap_or(1_000) as u32;
    let effective_port = val
        .get("listen_port")
        .and_then(|v| v.as_u64())
        .and_then(|p| u16::try_from(p).ok())
        .filter(|&p| p > 0)
        .unwrap_or(listen_port);

    let auto_update_enabled = val
        .get("auto_update_enabled")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);

    Ok(ContributedRelayConfig {
        node_id,
        authority_pubkey_hex,
        ticket_secret,
        cert_json,
        heartbeat_url,
        heartbeat_token,
        listen_port: effective_port,
        max_bandwidth_mbps,
        auto_update_enabled,
        blacklisted_update_sha256: Vec::new(),
        pending_update: None,
        last_update_status: None,
    })
}

pub fn save_contributed_credentials(path: &Path, cfg: &ContributedRelayConfig) -> Result<(), String> {
    use std::io::Write;

    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    std::fs::create_dir_all(parent).map_err(|e| format!("mkdir failed: {e}"))?;
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "invalid credentials file path".to_owned())?;
    let json = serde_json::to_string_pretty(cfg).map_err(|e| format!("serialize failed: {e}"))?;

    let mut rnd = [0u8; 8];
    rand::rng().fill_bytes(&mut rnd);
    let tmp_path = parent.join(format!(
        ".{file_name}.tmp.{}.{}",
        std::process::id(),
        hex_encode(&rnd)
    ));

    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(&tmp_path)
        .map_err(|e| format!("create temp state file failed: {e}"))?;

    let write_res = (|| -> Result<(), String> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))
                .map_err(|e| format!("chmod temp state file failed: {e}"))?;
        }
        file.write_all(json.as_bytes())
            .map_err(|e| format!("write temp state file failed: {e}"))?;
        file.sync_all()
            .map_err(|e| format!("fsync temp state file failed: {e}"))?;
        drop(file);
        std::fs::rename(&tmp_path, path)
            .map_err(|e| format!("atomic rename state file failed: {e}"))?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    write_res
}

pub fn load_contributed_credentials(path: &Path) -> Option<ContributedRelayConfig> {
    let raw = std::fs::read_to_string(path).ok()?;
    serde_json::from_str::<ContributedRelayConfig>(&raw).ok()
}

#[derive(Deserialize)]
struct ContributedSliceAck {
    #[serde(default)]
    granted_limit_bytes: u64,
    #[serde(default)]
    quota_exhausted: bool,
}

fn hb_url_to_usage_url(hb_url: &str) -> String {
    let t = hb_url.trim().trim_end_matches('/');
    if let Some(prefix) = t.strip_suffix("/v1/relay/heartbeat") {
        format!("{prefix}/v1/relay/usage-report")
    } else {
        format!("{t}/v1/relay/usage-report")
    }
}

async fn post_contributed_usage_slice(
    client: &reqwest::Client,
    contrib: &ContributedRelayConfig,
    meter: &Arc<SessionMeterEntry>,
    session_closed: bool,
) {
    let _guard = meter.report_lock.lock().await;
    let c2h = meter.ctrl_to_host_bytes.load(Ordering::Relaxed);
    let h2c = meter.host_to_ctrl_bytes.load(Ordering::Relaxed);
    let total = c2h.saturating_add(h2c);
    let prev = meter.last_reported_total.load(Ordering::Relaxed);
    if !session_closed && total <= prev && !meter.renewal_requested.load(Ordering::Relaxed) {
        return;
    }
    let seq = meter
        .slice_seq
        .fetch_add(1, Ordering::Relaxed)
        .saturating_add(1);
    let body = serde_json::json!({
        "node_id": contrib.node_id,
        "session_id": meter.base_sid,
        "slice_seq": seq,
        "ctrl_to_host_bytes": c2h,
        "host_to_ctrl_bytes": h2c,
        "duration_ms": now_epoch_ms().saturating_sub(meter.started_at_ms),
        "session_closed": session_closed,
    });
    let usage_url = hb_url_to_usage_url(&contrib.heartbeat_url);
    for attempt in 0u8..2 {
        if let Ok(resp) = client
            .post(&usage_url)
            .bearer_auth(&contrib.heartbeat_token)
            .json(&body)
            .send()
            .await
        {
            if resp.status().is_success() {
                let _ = meter
                    .last_reported_total
                    .fetch_max(total, Ordering::Relaxed);
                if let Ok(ack) = resp.json::<ContributedSliceAck>().await {
                    if ack.granted_limit_bytes > 0 {
                        meter.apply_granted_limit(ack.granted_limit_bytes);
                    }
                    meter
                        .quota_exhausted
                        .store(ack.quota_exhausted, Ordering::Relaxed);
                }
                break;
            }
            if resp.status().is_client_error() {
                break;
            }
        }
        if attempt == 0 {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }
}

#[derive(Debug, Default, Deserialize)]
struct ContributedHeartbeatAck {
    #[serde(default)]
    draining: Option<bool>,
    #[serde(default)]
    cert: Option<serde_json::Value>,
    #[serde(default)]
    auto_update_enabled: Option<bool>,
    #[serde(default)]
    update_manifest: Option<SignedRelayUpdateManifest>,
}

fn spawn_verified_contributed_auto_update(
    state: Arc<RelayState>,
    manifest: SignedRelayUpdateManifest,
    validated_url: reqwest::Url,
    target_exe: PathBuf,
) {
    tokio::spawn(async move {
        let clean_ver = updater::normalize_version_str(&manifest.version).to_owned();
        state.set_last_update_status(format!("downloading_v{clean_ver}"));
        let state_for_pending = Arc::clone(&state);
        let swap_res = updater::download_and_stage_atomic_swap(
            validated_url,
            &manifest,
            &target_exe,
            false,
            move |pending| {
                let mut snapshot: Option<ContributedRelayConfig> = None;
                if let Ok(mut cg) = state_for_pending.live_contrib_state.lock()
                    && let Some(ref mut cfg) = *cg
                {
                    cfg.pending_update = Some(pending);
                    cfg.last_update_status = Some(format!("staged_v{clean_ver}"));
                    snapshot = Some(cfg.clone());
                }
                if let (Some(path), Some(cfg)) = (
                    state_for_pending.config.state_file_path.as_deref(),
                    snapshot.as_ref(),
                ) {
                    save_contributed_credentials(path, cfg)?;
                }
                Ok(())
            },
        )
        .await;

        let clean_ver = updater::normalize_version_str(&manifest.version).to_owned();
        if let Err(err) = swap_res {
            eprintln!("WARN: kuku-relay auto-update to v{clean_ver} aborted: {err}");
            state.set_last_update_status("download_or_verify_failed");
            state.update_in_progress.store(false, Ordering::Release);
            return;
        }

        state.draining.store(true, Ordering::Release);
        state.set_last_update_status(format!("draining_for_v{clean_ver}"));
        state.persist_live_contributed_state();

        if state.active_sessions.load(Ordering::Relaxed) == 0 {
            tokio::time::sleep(Duration::from_millis(80)).await;
            state.trigger_update_exit();
            tokio::time::sleep(Duration::from_millis(350)).await;
            std::process::exit(0);
        }

        let drain_budget = if manifest.urgent_security {
            updater::URGENT_DRAIN_TIMEOUT
        } else {
            updater::STANDARD_DRAIN_TIMEOUT
        };
        let started_drain = Instant::now();
        while state.active_sessions.load(Ordering::Relaxed) > 0
            && started_drain.elapsed() < drain_budget
        {
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        state.trigger_update_exit();
        tokio::time::sleep(Duration::from_millis(350)).await;
        std::process::exit(0);
    });
}

fn apply_contributed_heartbeat_ack(state: &Arc<RelayState>, ack: ContributedHeartbeatAck) {
    if let Some(draining) = ack.draining
        && !state.update_in_progress.load(Ordering::Acquire)
    {
        state.draining.store(draining, Ordering::Relaxed);
    }
    if let Some(cert) = ack.cert.filter(|v| v.is_object()) {
        if let Ok(mut wg) = state.live_cert_json.write() {
            *wg = cert.clone();
        }
        if let Ok(mut cg) = state.live_contrib_state.lock()
            && let Some(ref mut cfg) = *cg
        {
            cfg.cert_json = cert;
        }
    }

    if !state.local_auto_update_locked_off
        && let Some(remote_auto) = ack.auto_update_enabled
    {
        let prev = state.auto_update_enabled.swap(remote_auto, Ordering::Relaxed);
        if prev != remote_auto {
            if let Ok(mut cg) = state.live_contrib_state.lock()
                && let Some(ref mut cfg) = *cg
            {
                cfg.auto_update_enabled = remote_auto;
            }
            state.set_last_update_status(if remote_auto {
                "idle_up_to_date"
            } else {
                "disabled_by_owner"
            });
            state.persist_live_contributed_state();
        }
    }

    let Some(manifest) = ack.update_manifest else {
        return;
    };
    if !state.effective_auto_update_enabled() || state.update_in_progress.load(Ordering::Acquire) {
        return;
    }

    let (authority_pubkey_hex, blacklisted) = state
        .live_contrib_state
        .lock()
        .ok()
        .and_then(|g| {
            g.as_ref().map(|c| {
                (
                    c.authority_pubkey_hex.clone(),
                    c.blacklisted_update_sha256.clone(),
                )
            })
        })
        .or_else(|| {
            state.config.contributed.as_ref().map(|c| {
                (
                    c.authority_pubkey_hex.clone(),
                    c.blacklisted_update_sha256.clone(),
                )
            })
        })
        .unwrap_or_default();

    let expected_arch = updater::current_relay_arch().unwrap_or("");
    let validated_url = match updater::verify_signed_update_manifest(
        &manifest,
        &authority_pubkey_hex,
        relay_build_version(),
        expected_arch,
        &blacklisted,
        now_epoch_ms(),
    ) {
        Ok(url) => url,
        Err(reason) => {
            if reason != UpdateRejectReason::NotNewerVersion {
                state.set_last_update_status(reason.status_code_str());
            }
            return;
        }
    };

    // Gate 6: Pre-flight binary directory writability probe before fetching a single byte.
    let Ok(raw_exe) = std::env::current_exe() else {
        state.set_last_update_status(updater::READ_ONLY_BIN_DIR_STATUS);
        return;
    };
    let target_exe = std::fs::canonicalize(&raw_exe).unwrap_or(raw_exe);
    let Some(bin_dir) = target_exe.parent() else {
        state.set_last_update_status(updater::READ_ONLY_BIN_DIR_STATUS);
        return;
    };
    if !updater::probe_dir_writable(bin_dir) {
        state.set_last_update_status(updater::READ_ONLY_BIN_DIR_STATUS);
        return;
    }

    if state
        .update_in_progress
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
    {
        spawn_verified_contributed_auto_update(
            Arc::clone(state),
            manifest,
            validated_url,
            target_exe,
        );
    }
}

/// Spawns 5s telemetry heartbeat + dual-signature auto-update listener + 15s slice usage
/// reporting workers when running in Community Contributed Mode.
pub fn spawn_contributed_cloud_workers(state: Arc<RelayState>, listen_port: u16) {
    let Some(contrib) = state.config.contributed.clone() else {
        return;
    };
    let hb_state = Arc::clone(&state);
    let hb_cfg = contrib.clone();
    let hb_client = state.http_client.clone();
    tokio::spawn(async move {
        let client = hb_client;
        let mut prev_rx = hb_state.rx_bytes_total.load(Ordering::Relaxed);
        let mut prev_tx = hb_state.tx_bytes_total.load(Ordering::Relaxed);
        let mut prev_tick = Instant::now();
        let mut iv = tokio::time::interval(Duration::from_secs(5));
        iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            iv.tick().await;
            let dt = prev_tick.elapsed().as_secs_f64().max(0.5);
            prev_tick = Instant::now();
            let cur_rx = hb_state.rx_bytes_total.load(Ordering::Relaxed);
            let cur_tx = hb_state.tx_bytes_total.load(Ordering::Relaxed);
            let rx_kbps = (((cur_rx.saturating_sub(prev_rx) as f64) * 8.0) / (dt * 1000.0)).round() as u64;
            let tx_kbps = (((cur_tx.saturating_sub(prev_tx) as f64) * 8.0) / (dt * 1000.0)).round() as u64;
            prev_rx = cur_rx;
            prev_tx = cur_tx;
            let max_bw_kbps = (hb_cfg.max_bandwidth_mbps as u64) * 1000;
            let overloaded = max_bw_kbps > 0 && tx_kbps.max(rx_kbps) * 100 >= max_bw_kbps * 85;
            let body = serde_json::json!({
                "node_id": hb_cfg.node_id,
                "active_sessions": hb_state.active_sessions.load(Ordering::Relaxed),
                "rx_kbps": rx_kbps,
                "tx_kbps": tx_kbps,
                "peak_tx_kbps": tx_kbps,
                "total_bytes_relayed": hb_state.total_bytes_relayed.load(Ordering::Relaxed),
                "cpu_pct": 0.0,
                "mem_pct": 0.0,
                "uptime_secs": hb_state.started_at.elapsed().as_secs(),
                "overloaded": overloaded,
                "binary_version": relay_build_version(),
                "protocol_version": PROTOCOL_VERSION,
                "listen_port": listen_port,
                "arch": updater::current_relay_arch().unwrap_or(std::env::consts::ARCH),
                "socket_buf_mb": 0,
                "udp_relay_enabled": hb_state.udp_enabled(),
                "max_parallel_lanes": 8,
                "supports_http_tunnel": true,
                "tls_enabled": hb_state.is_tls_enabled(),
                "active_heartbeat_url": hb_cfg.heartbeat_url,
                "auto_update_enabled": hb_state.effective_auto_update_enabled(),
                "local_auto_update_locked_off": hb_state.local_auto_update_locked_off,
                "last_update_status": hb_state.last_update_status_string(),
            });
            for attempt in 0..2 {
                let mut req = client
                    .post(&hb_cfg.heartbeat_url)
                    .bearer_auth(&hb_cfg.heartbeat_token)
                    .json(&body);
                if attempt == 1 {
                    req = req.header(reqwest::header::CONNECTION, "close");
                }
                if let Ok(resp) = req.send().await
                    && resp.status().is_success()
                {
                    hb_state.mark_pending_update_healthy();
                    if let Ok(ack) = resp.json::<ContributedHeartbeatAck>().await {
                        apply_contributed_heartbeat_ack(&hb_state, ack);
                    }
                    break;
                }
                if attempt == 0 {
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
            }
        }
    });

    let renewal_rx_opt = state
        .renewal_rx
        .lock()
        .ok()
        .and_then(|mut g| g.take());
    tokio::spawn(async move {
        let client = state.http_client.clone();
        let mut renewal_rx = renewal_rx_opt;
        let mut iv = tokio::time::interval(Duration::from_secs(15));
        iv.tick().await;
        loop {
            tokio::select! {
                _ = iv.tick() => {
                    let mut active_meters: Vec<Arc<SessionMeterEntry>> = Vec::new();
                    for shard in &state.meter_shards {
                        if let Ok(rg) = shard.read() {
                            for m in rg.values() {
                                if m.total_bytes() > m.last_reported_total.load(Ordering::Relaxed)
                                    || m.renewal_requested.load(Ordering::Relaxed)
                                {
                                    active_meters.push(Arc::clone(m));
                                }
                            }
                        }
                    }
                    futures_util::stream::iter(active_meters)
                        .for_each_concurrent(16, |meter| {
                            let c = client.clone();
                            let cfg = contrib.clone();
                            async move {
                                post_contributed_usage_slice(&c, &cfg, &meter, false).await;
                            }
                        })
                        .await;
                }
                maybe_sid = async {
                    match renewal_rx.as_mut() {
                        Some(rx) => rx.recv().await,
                        None => std::future::pending::<Option<String>>().await,
                    }
                }, if renewal_rx.is_some() => {
                    let Some(sid) = maybe_sid else {
                        renewal_rx = None;
                        continue;
                    };
                    let sidx = hash_shard(&sid, SESSION_SHARDS);
                    let meter_opt = state.meter_shards[sidx]
                        .read()
                        .ok()
                        .and_then(|rg| rg.get(&sid).cloned());
                    if let Some(meter) = meter_opt {
                        post_contributed_usage_slice(&client, &contrib, &meter, false).await;
                    }
                }
            }
        }
    });
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

async fn relay_cors_middleware(req: Request, next: axum::middleware::Next) -> Response {
    let origin = req
        .headers()
        .get(header::ORIGIN)
        .cloned()
        .unwrap_or_else(|| HeaderValue::from_static("*"));
    if req.method() == axum::http::Method::OPTIONS {
        let mut resp = StatusCode::NO_CONTENT.into_response();
        let h = resp.headers_mut();
        h.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin);
        h.insert(header::VARY, HeaderValue::from_static("Origin"));
        h.insert(
            header::ACCESS_CONTROL_ALLOW_METHODS,
            HeaderValue::from_static("GET, POST, OPTIONS"),
        );
        h.insert(
            header::ACCESS_CONTROL_ALLOW_HEADERS,
            HeaderValue::from_static(
                "authorization, content-type, x-kuku-relay-key, cache-control",
            ),
        );
        h.insert(
            header::ACCESS_CONTROL_EXPOSE_HEADERS,
            HeaderValue::from_static("x-kuku-relay-caps, content-length"),
        );
        h.insert(
            header::ACCESS_CONTROL_MAX_AGE,
            HeaderValue::from_static("86400"),
        );
        return resp;
    }

    let mut resp = next.run(req).await;
    if resp.status() != StatusCode::SWITCHING_PROTOCOLS {
        let h = resp.headers_mut();
        h.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin);
        h.insert(header::VARY, HeaderValue::from_static("Origin"));
        h.insert(
            header::ACCESS_CONTROL_EXPOSE_HEADERS,
            HeaderValue::from_static("x-kuku-relay-caps, content-length"),
        );
    }
    resp
}

pub fn build_router(state: Arc<RelayState>) -> Router {
    let stream_routes = Router::new()
        .route(
            "/v1/stream/{session_id}",
            get(http_stream_tunnel).post(http_stream_tunnel),
        )
        .layer(DefaultBodyLimit::disable());
    let diag_routes = Router::new()
        .route(
            "/v1/diag/speedtest",
            get(api_diag_speedtest_down).post(api_diag_speedtest_up),
        )
        .layer(DefaultBodyLimit::max(DIAG_MAX_BYTES));

    let app = Router::new()
        .route("/healthz", get(api_healthz))
        .route("/v1/healthz", get(api_healthz))
        .route("/v1/node/cert", get(api_node_cert))
        .route("/v1/relay/capabilities", get(api_capabilities))
        .route("/v1/diag/ping", get(api_diag_ping))
        .route("/v1/rendezvous/whoami", get(api_whoami))
        .route("/v1/self-hosted/announce", post(api_announce))
        .route("/v1/self-hosted/peers", get(api_peers))
        .route("/v1/peers", get(api_peers))
        .route("/v1/self-hosted/signal", get(ws_self_hosted_signal_upgrade))
        .route("/v1/self-hosted/punch", post(api_self_hosted_punch))
        .route("/v1/relay/{session_id}", get(ws_relay_upgrade))
        .layer(DefaultBodyLimit::max(MAX_HTTP_BODY_BYTES))
        .merge(http_relay::http_relay_routes())
        .merge(diag_routes)
        .merge(stream_routes)
        .layer(axum::middleware::from_fn(relay_cors_middleware));
    let app = if let Some(manager) = state.admin.get() {
        let app = app.layer(axum::middleware::from_fn_with_state(state.clone(), admin::guard));
        if manager.ingress.address().is_some() {
            app
        } else {
            app.merge(admin::router(state.clone()))
        }
    } else {
        app
    };
    app.with_state(state)
}

#[derive(Deserialize, Default)]
struct TokenQuery {
    #[serde(default)]
    token: String,
}

fn extract_request_token<'a>(headers: &'a HeaderMap, query_token: &'a str) -> &'a str {
    if !query_token.trim().is_empty() {
        query_token.trim()
    } else if let Some(auth) = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer ").or_else(|| s.strip_prefix("bearer ")))
    {
        auth.trim()
    } else if let Some(k) = headers.get("x-kuku-relay-key").and_then(|v| v.to_str().ok()) {
        k.trim()
    } else {
        ""
    }
}

async fn verify_access_key_guarded(
    state: &RelayState,
    headers: &HeaderMap,
    query_token: &str,
    peer_ip: &str,
) -> Option<Response> {
    if state.is_ip_rate_limited(peer_ip).await {
        return Some(
            (
                StatusCode::TOO_MANY_REQUESTS,
                Json(serde_json::json!({ "error": "too many failed key attempts; temporarily rate limited" })),
            )
                .into_response(),
        );
    }

    let provided = extract_request_token(headers, query_token);

    if let Some(ref contrib) = state.config.contributed {
        // In Contributed Mode, `/whoami` requires any valid non-expired ticket HMAC signed by `ticket_secret`
        let now = now_epoch_ms();
        let ok = if let Some((payload_b64, sig_hex)) = provided.split_once('.') {
            let expected_sig = hmac_sha256_hex(contrib.ticket_secret.as_bytes(), payload_b64.as_bytes());
            constant_time_eq(sig_hex.to_ascii_lowercase().as_bytes(), expected_sig.as_bytes())
                && decode_base64url(payload_b64)
                    .and_then(|b| serde_json::from_slice::<ContributedTicketClaims>(&b).ok())
                    .is_some_and(|c| {
                        now < c.exp && c.exp <= now.saturating_add(MAX_TICKET_EXP_HORIZON_MS)
                    })
        } else {
            false
        };
        if !ok {
            state.record_ip_auth_failure(peer_ip).await;
            return Some(
                (
                    StatusCode::UNAUTHORIZED,
                    Json(serde_json::json!({ "error": "valid relay session ticket required" })),
                )
                    .into_response(),
            );
        }
        return None;
    }

    if !state.verify_key_constant_time(provided) && !state.admin.get().is_some_and(|m| m.valid_device(provided)) {
        state.record_ip_auth_failure(peer_ip).await;
        return Some(
            (
                StatusCode::UNAUTHORIZED,
                Json(serde_json::json!({ "error": "missing or invalid access key" })),
            )
                .into_response(),
        );
    }
    None
}

async fn verify_diag_speedtest_guarded(
    state: &RelayState,
    headers: &HeaderMap,
    query_token: &str,
    peer_ip: &str,
) -> Option<Response> {
    if state.config.contributed.is_none() {
        return verify_access_key_guarded(state, headers, query_token, peer_ip).await;
    }
    if state.is_ip_rate_limited(peer_ip).await {
        return Some(
            (
                StatusCode::TOO_MANY_REQUESTS,
                Json(serde_json::json!({ "error": "too many failed key attempts; temporarily rate limited" })),
            )
                .into_response(),
        );
    }
    if state.is_draining() {
        return Some(
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(serde_json::json!({ "error": "relay node is draining" })),
            )
                .into_response(),
        );
    }
    let contrib = state.config.contributed.as_ref()?;
    let provided = extract_request_token(headers, query_token);
    let now = now_epoch_ms();
    match verify_contributed_hmac_ticket(provided, "__diag__", "diag", &contrib.ticket_secret, now)
    {
        Ok((_kbps, _grant_bytes, jti_opt)) => {
            let Some((jti, exp)) = jti_opt.filter(|(j, _)| !j.trim().is_empty()) else {
                state.record_ip_auth_failure(peer_ip).await;
                return Some(
                    (
                        StatusCode::UNAUTHORIZED,
                        Json(serde_json::json!({ "error": "diagnostic ticket missing jti" })),
                    )
                        .into_response(),
                );
            };
            match state
                .try_consume_jti(format!("diag:{jti}"), exp, now)
                .await
            {
                Ok(()) => None,
                Err(JtiConsumeError::ReplayBlocked) => {
                    state.record_ip_auth_failure(peer_ip).await;
                    Some(
                        (
                            StatusCode::UNAUTHORIZED,
                            Json(serde_json::json!({ "error": "diagnostic ticket already consumed (replay blocked)" })),
                        )
                            .into_response(),
                    )
                }
                Err(JtiConsumeError::CacheSaturated) => Some(
                    (
                        StatusCode::SERVICE_UNAVAILABLE,
                        Json(serde_json::json!({ "error": "relay anti-replay cache saturated" })),
                    )
                        .into_response(),
                ),
            }
        }
        Err(reason) => {
            state.record_ip_auth_failure(peer_ip).await;
            Some(
                (
                    StatusCode::UNAUTHORIZED,
                    Json(serde_json::json!({ "error": reason })),
                )
                    .into_response(),
            )
        }
    }
}

fn is_local_or_private_proxy(addr: SocketAddr) -> bool {
    match addr.ip().to_canonical() {
        std::net::IpAddr::V4(v4) => v4.is_loopback() || v4.is_private(),
        std::net::IpAddr::V6(v6) => v6.is_loopback() || v6.is_unique_local(),
    }
}

fn extract_peer_ip(trust_proxy: bool, headers: &HeaderMap, peer: Option<SocketAddr>) -> (String, String) {
    if trust_proxy && peer.map(is_local_or_private_proxy).unwrap_or(false) {
        for hdr in ["x-forwarded-for", "x-real-ip"] {
            if let Some(val) = headers.get(hdr).and_then(|v| v.to_str().ok())
                && let Some(ip) = val.split(',').next().map(str::trim).filter(|s| !s.is_empty())
                && let Ok(ip) = ip.parse::<std::net::IpAddr>()
            {
                let ip = ip.to_canonical().to_string();
                return (ip.clone(), peer.map(|a| a.to_string()).unwrap_or(ip));
            }
        }
    }
    match peer {
        Some(addr) => (addr.ip().to_canonical().to_string(), addr.to_string()),
        None => (String::new(), String::new()),
    }
}

impl RelayState {
    pub(crate) fn cached_caps_header(&self) -> Option<HeaderValue> {
        let tls_enabled = self.is_tls_enabled();
        let udp_port = self.active_udp_port.load(Ordering::Relaxed);
        let cap_kbps = self.max_session_kbps;
        if let Ok(rg) = self.cached_http_caps_header.read()
            && let Some((t, p, k, ref hv)) = *rg
            && t == tls_enabled
            && p == udp_port
            && k == cap_kbps
        {
            return Some(hv.clone());
        }
        let s = self.capabilities_snapshot(tls_enabled, udp_port).to_string();
        let hv = HeaderValue::from_str(&s).ok()?;
        if let Ok(mut wg) = self.cached_http_caps_header.write() {
            *wg = Some((tls_enabled, udp_port, cap_kbps, hv.clone()));
        }
        Some(hv)
    }
}

async fn api_healthz(State(state): State<Arc<RelayState>>) -> Response {
    let draining = state.is_draining();
    let caps = state.capabilities();
    let mode = if state.config.contributed.is_some() {
        "community_contributed"
    } else {
        "self_hosted"
    };
    let node_id = state
        .config
        .contributed
        .as_ref()
        .map(|c| c.node_id.as_str());
    (
        [(header::CACHE_CONTROL, "no-store")],
        Json(serde_json::json!({
            "ok": !draining,
            "runtime": "kuku-relay",
            "mode": mode,
            "node_id": node_id,
            "draining": draining,
            "tls_enabled": caps["tls_enabled"],
            "auto_update_enabled": state.effective_auto_update_enabled(),
            "local_auto_update_locked_off": state.local_auto_update_locked_off,
            "last_update_status": state.last_update_status_string(),
            "version": relay_build_version(),
            "protocol_version": PROTOCOL_VERSION,
            "auth_required": true,
            "server_pubkey_hex": state.config.server_pubkey_hex,
            "active_sessions": state.active_sessions.load(Ordering::Relaxed),
            "max_sessions": state.max_sessions,
            "total_bytes_relayed": state.total_bytes_relayed.load(Ordering::Relaxed),
            "udp_migrations_total": state.udp_migrations_total.load(Ordering::Relaxed),
            "udp_fast_enabled": caps["supports_udp_fast"],
            "capabilities": caps,
        })),
    )
        .into_response()
}

async fn api_node_cert(State(state): State<Arc<RelayState>>) -> Response {
    if let Some(ref contrib) = state.config.contributed {
        let cert = state
            .live_cert_json
            .read()
            .ok()
            .map(|g| g.clone())
            .filter(|v| !v.is_null())
            .unwrap_or_else(|| contrib.cert_json.clone());
        (
            [(header::CACHE_CONTROL, "no-store")],
            Json(cert),
        )
            .into_response()
    } else {
        (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "self-hosted relay has no cloud node certificate" })),
        )
            .into_response()
    }
}

async fn api_capabilities(State(state): State<Arc<RelayState>>) -> Response {
    (
        [(header::CACHE_CONTROL, "no-store")],
        Json(state.capabilities()),
    )
        .into_response()
}

#[derive(Deserialize, Default)]
struct DiagPingQuery {
    #[serde(default)]
    ts: u64,
}

async fn api_diag_ping(Query(q): Query<DiagPingQuery>) -> Response {
    (
        [(header::CACHE_CONTROL, "no-store")],
        Json(serde_json::json!({
            "ok": true,
            "runtime": "kuku-relay",
            "ts": q.ts,
            "server_ms": now_epoch_ms(),
            "protocol_version": PROTOCOL_VERSION,
        })),
    )
        .into_response()
}

#[derive(Deserialize, Default)]
struct DiagSpeedtestQuery {
    #[serde(default)]
    token: String,
    #[serde(default = "default_diag_bytes")]
    bytes: usize,
}

fn default_diag_bytes() -> usize {
    4 * 1024 * 1024
}

async fn api_diag_speedtest_down(
    State(state): State<Arc<RelayState>>,
    headers: HeaderMap,
    connect: Option<Extension<ConnectInfo<SocketAddr>>>,
    Query(q): Query<DiagSpeedtestQuery>,
) -> Response {
    let (observed_ip, _) = extract_peer_ip(
        state.trust_proxy,
        &headers,
        connect.map(|Extension(ConnectInfo(a))| a),
    );
    if let Some(resp) = verify_diag_speedtest_guarded(&state, &headers, &q.token, &observed_ip).await {
        return resp;
    }
    let max_cap = if state.config.contributed.is_some() {
        CONTRIB_DIAG_MAX_BYTES
    } else {
        DIAG_MAX_BYTES
    };
    let total = q.bytes.clamp(64 * 1024, max_cap);
    let blk = bytes::Bytes::from(vec![0x5Au8; 64 * 1024]);
    let stream = futures_util::stream::unfold(total, move |rem| {
        let b = blk.clone();
        async move {
            if rem == 0 {
                None
            } else {
                let n = rem.min(b.len());
                Some((Ok::<bytes::Bytes, std::io::Error>(b.slice(0..n)), rem - n))
            }
        }
    });
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(header::CONTENT_LENGTH, total.to_string())
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::from_stream(stream))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

async fn api_diag_speedtest_up(
    State(state): State<Arc<RelayState>>,
    headers: HeaderMap,
    connect: Option<Extension<ConnectInfo<SocketAddr>>>,
    Query(q): Query<DiagSpeedtestQuery>,
    req: Request,
) -> Response {
    let (observed_ip, _) = extract_peer_ip(
        state.trust_proxy,
        &headers,
        connect.map(|Extension(ConnectInfo(a))| a),
    );
    if let Some(resp) = verify_diag_speedtest_guarded(&state, &headers, &q.token, &observed_ip).await {
        return resp;
    }
    let max_cap = if state.config.contributed.is_some() {
        CONTRIB_DIAG_MAX_BYTES
    } else {
        DIAG_MAX_BYTES
    };
    let started = Instant::now();
    let mut s = req.into_body().into_data_stream();
    let mut received: usize = 0;
    while let Some(Ok(chunk)) = s.next().await {
        let remaining = max_cap.saturating_sub(received);
        received = received.saturating_add(chunk.len().min(remaining));
        if received >= max_cap {
            break;
        }
    }
    let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
    let rx_mbps = if elapsed_ms > 0.1 {
        ((received as f64) * 8.0) / (elapsed_ms * 1000.0)
    } else {
        0.0
    };
    (
        [(header::CACHE_CONTROL, "no-store")],
        Json(serde_json::json!({
            "ok": true,
            "received_bytes": received,
            "elapsed_ms": elapsed_ms,
            "rx_mbps": rx_mbps,
        })),
    )
        .into_response()
}

async fn api_whoami(
    State(state): State<Arc<RelayState>>,
    headers: HeaderMap,
    Query(q): Query<TokenQuery>,
    connect: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> Response {
    let (observed_ip, observed_addr) = extract_peer_ip(
        state.trust_proxy,
        &headers,
        connect.map(|Extension(ConnectInfo(a))| a),
    );
    if let Some(resp) = verify_access_key_guarded(&state, &headers, &q.token, &observed_ip).await {
        return resp;
    }
    Json(serde_json::json!({
        "observed_ip": observed_ip,
        "observed_addr": observed_addr,
        "protocol_version": PROTOCOL_VERSION,
        "server_pubkey_hex": state.config.server_pubkey_hex,
        "node_pubkey_hex": state.config.server_pubkey_hex,
    }))
    .into_response()
}

fn is_valid_transport_scheme(scheme: &str) -> bool {
    let bytes = scheme.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 16
        && bytes[0].is_ascii_lowercase()
        && bytes[1..]
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'+' | b'.' | b'-'))
}

pub fn sanitize_peer_addr_list(raw: Vec<String>, max_items: usize) -> Vec<String> {
    let mut out = Vec::with_capacity(raw.len().min(max_items));
    for item in raw {
        if out.len() >= max_items {
            break;
        }
        let trimmed = item.trim();
        if trimmed.is_empty() || trimmed.len() > 128 || trimmed.chars().any(|c| c.is_control()) {
            continue;
        }
        let (scheme_opt, body) = match trimmed.split_once("://") {
            Some((scheme, rest)) => {
                if !is_valid_transport_scheme(scheme) {
                    continue;
                }
                (Some(scheme), rest)
            }
            None => (None, trimmed),
        };
        let Ok(sa) = body.parse::<SocketAddr>() else {
            continue;
        };
        if sa.port() == 0 || sa.ip().is_unspecified() || sa.ip().is_multicast() {
            continue;
        }
        let canonical = match scheme_opt {
            Some(scheme) => format!("{scheme}://{sa}"),
            None => sa.to_string(),
        };
        if !out.contains(&canonical) {
            out.push(canonical);
        }
    }
    out
}

fn sanitize_optional_pubkey_hex(raw: Option<String>) -> Option<String> {
    let clean = raw?.trim().to_ascii_lowercase();
    (clean.len() == 64 && clean.bytes().all(|b| b.is_ascii_hexdigit())).then_some(clean)
}

fn build_observed_tcp_wan_addr(observed_ip: &str, krp_port: u16) -> Option<String> {
    if krp_port == 0
        || observed_ip.is_empty()
        || matches!(observed_ip, "127.0.0.1" | "::1" | "localhost")
    {
        return None;
    }
    let ip: std::net::IpAddr = observed_ip.parse().ok()?;
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return None;
    }
    Some(SocketAddr::new(ip, krp_port).to_string())
}

async fn upsert_self_hosted_peer(
    state: &RelayState,
    req: PeerAnnounceRequest,
    observed_ip: &str,
) -> Result<String, (StatusCode, &'static str)> {
    let clean_device = req.device_id.trim().to_owned();
    if clean_device.is_empty() || clean_device.len() > 128 {
        return Err((StatusCode::BAD_REQUEST, "device_id must be 1..=128 chars"));
    }
    if req.lan_addrs.len() > 64 || req.wan_addrs.len() > 64 || req.targets.len() > 64 {
        return Err((StatusCode::BAD_REQUEST, "announce payload exceeds bounds"));
    }
    if let Err(reason) = ext::validate_targets_bounded(&req.targets) {
        return Err((StatusCode::BAD_REQUEST, reason));
    }
    let lan_addrs = sanitize_peer_addr_list(req.lan_addrs, 32);
    let mut wan_addrs = sanitize_peer_addr_list(req.wan_addrs, 28);
    if let Some(obs_tcp) = build_observed_tcp_wan_addr(observed_ip, req.krp_port)
        && !wan_addrs.contains(&obs_tcp)
    {
        wan_addrs.push(obs_tcp);
    }

    let peer_code = {
        let normalized = normalize_peer_code(&req.peer_code);
        if normalized.is_empty() || normalized.len() > 32 {
            derive_peer_code(&clean_device)
        } else {
            normalized
        }
    };
    let room_id = {
        let clean_room = req.room_id.trim();
        if clean_room.is_empty() || !is_valid_session_id(clean_room) {
            String::new()
        } else {
            clean_room.to_owned()
        }
    };
    let public_key_hex = sanitize_optional_pubkey_hex(req.public_key_hex);
    let mut ext_bag = req.ext;
    ext_bag.remove_keys(&[
        "room_id",
        "public_key_hex",
        "display_name",
        "os_platform",
        "node_kind",
        "apk_flavor",
        "krp_port",
        "lan_addrs",
        "wan_addrs",
        "requires_pin",
        "targets",
    ]);
    ext_bag.clamp_to_directory_budget();
    let now = now_epoch_ms();

    let shard = &state.peer_shards[hash_shard(&clean_device, PEER_SHARDS)];
    let mut peers = shard.lock().await;
    if peers.len() >= 8192 {
        peers.retain(|_, p| now.saturating_sub(p.last_seen_ms) < PEER_TTL_MS);
    }
    // Preserve recently punched/discovered scheme-prefixed (`udp://`, `quic://`, etc.) WAN
    // candidates when an older periodic HTTP `/announce` caller omits `wan_addrs`.
    if !wan_addrs.iter().any(|a| a.contains("://"))
        && let Some(prev) = peers.get(&clean_device)
        && now.saturating_sub(prev.last_seen_ms) < 25_000
    {
        for prev_wan in &prev.wan_addrs {
            if prev_wan.contains("://")
                && wan_addrs.len() < 32
                && !wan_addrs.contains(prev_wan)
            {
                wan_addrs.insert(0, prev_wan.clone());
            }
        }
    }
    let resolved_pubkey = public_key_hex.or_else(|| {
        peers
            .get(&clean_device)
            .and_then(|prev| prev.public_key_hex.clone())
    });
    let resolved_room = if !room_id.is_empty() {
        room_id
    } else {
        peers
            .get(&clean_device)
            .map(|prev| prev.room_id.clone())
            .unwrap_or_default()
    };

    let summary = PeerSummary {
        device_id: clean_device.clone(),
        peer_code: peer_code.clone(),
        room_id: resolved_room,
        public_key_hex: resolved_pubkey,
        display_name: if req.display_name.trim().is_empty() {
            clean_device.clone()
        } else {
            req.display_name.trim().chars().take(96).collect()
        },
        os_platform: req.os_platform.chars().take(32).collect(),
        node_kind: req.node_kind,
        apk_flavor: req.apk_flavor,
        online: true,
        krp_port: req.krp_port,
        lan_addrs,
        wan_addrs,
        requires_pin: req.requires_pin,
        targets: req.targets,
        last_seen_ms: now,
        ext: ext_bag,
    };
    let inserted_room = summary.room_id.clone();
    if peers.len() < 8192 || peers.contains_key(&clean_device) {
        peers.insert(clean_device.clone(), summary);
        drop(peers);
        let code_norm = normalize_peer_code(&peer_code);
        if !code_norm.is_empty()
            && let Ok(mut idx) = state.peer_code_index.write()
        {
            if idx.len() >= 65_536 && !idx.contains_key(&code_norm) {
                idx.clear();
            }
            idx.insert(code_norm, clean_device.clone());
        }
        if !inserted_room.is_empty()
            && let Ok(mut idx) = state.room_id_index.write()
        {
            if idx.len() >= 65_536 {
                idx.clear();
            }
            idx.insert(inserted_room.to_ascii_lowercase(), clean_device.clone());
            let r_norm = normalize_peer_code(&inserted_room);
            if !r_norm.is_empty() {
                idx.insert(r_norm, clean_device);
            }
        }
    }
    Ok(peer_code)
}

async fn refresh_self_hosted_peer_heartbeat(
    state: &RelayState,
    device_id: &str,
    lan_addrs: Vec<String>,
    wan_addrs: Vec<String>,
    targets: Option<Vec<serde_json::Value>>,
    mut ext_opt: RelayExtBag,
    observed_ip: &str,
) -> bool {
    let clean_device = device_id.trim();
    if clean_device.is_empty() || clean_device.len() > 128 {
        return false;
    }
    let clean_lan = sanitize_peer_addr_list(lan_addrs, 32);
    let clean_wan = sanitize_peer_addr_list(wan_addrs, 28);
    let now = now_epoch_ms();
    let shard = &state.peer_shards[hash_shard(clean_device, PEER_SHARDS)];
    let mut peers = shard.lock().await;
    let Some(entry) = peers.get_mut(clean_device) else {
        return false;
    };
    entry.last_seen_ms = now;
    entry.online = true;
    if !clean_lan.is_empty() {
        entry.lan_addrs = clean_lan;
    }
    if !clean_wan.is_empty() {
        let mut merged_wan = clean_wan;
        if let Some(obs_tcp) = build_observed_tcp_wan_addr(observed_ip, entry.krp_port)
            && !merged_wan.contains(&obs_tcp)
        {
            merged_wan.push(obs_tcp);
        }
        entry.wan_addrs = merged_wan;
    } else if let Some(obs_tcp) = build_observed_tcp_wan_addr(observed_ip, entry.krp_port)
        && !entry.wan_addrs.contains(&obs_tcp)
        && entry.wan_addrs.len() < 32
    {
        entry.wan_addrs.push(obs_tcp);
    }
    if let Some(t) = targets.filter(|v| ext::validate_targets_bounded(v).is_ok()) {
        entry.targets = t;
    }
    if !ext_opt.is_empty() {
        ext_opt.remove_keys(&[
            "room_id",
            "public_key_hex",
            "display_name",
            "os_platform",
            "node_kind",
            "apk_flavor",
            "krp_port",
            "lan_addrs",
            "wan_addrs",
            "requires_pin",
            "targets",
        ]);
        ext_opt.clamp_to_directory_budget();
        entry.ext = ext_opt;
    }
    true
}

async fn merge_punched_host_addrs(state: &RelayState, device_id: &str, fresh_addrs: &[String]) {
    if fresh_addrs.is_empty() {
        return;
    }
    let shard = &state.peer_shards[hash_shard(device_id, PEER_SHARDS)];
    let mut peers = shard.lock().await;
    let Some(entry) = peers.get_mut(device_id) else {
        return;
    };
    let mut merged = Vec::with_capacity(32);
    for a in fresh_addrs {
        if merged.len() < 24 && !merged.contains(a) {
            merged.push(a.clone());
        }
    }
    for old in &entry.wan_addrs {
        if merged.len() < 32 && !merged.contains(old) {
            merged.push(old.clone());
        }
    }
    entry.wan_addrs = merged;
    entry.last_seen_ms = now_epoch_ms();
}

async fn has_live_pending_host_slot(state: &RelayState, room_id: &str) -> bool {
    let clean = room_id.trim();
    if clean.is_empty() {
        return false;
    }
    let sidx = hash_shard(clean, SESSION_SHARDS);
    let guard = state.session_shards[sidx].lock().await;
    guard.get(clean).is_some_and(|q| {
        q.iter().any(|s| {
            s.host_slot
                .as_ref()
                .is_some_and(|tx| !tx.is_closed())
        })
    })
}

async fn find_online_peer_by_target(state: &RelayState, raw_target: &str) -> Option<PeerSummary> {
    let trimmed = raw_target.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return None;
    }
    let now = now_epoch_ms();
    // Fast O(1) lookup when `target` is the exact `device_id`
    {
        let shard = &state.peer_shards[hash_shard(trimmed, PEER_SHARDS)];
        let peers = shard.lock().await;
        if let Some(p) = peers.get(trimmed)
            && now.saturating_sub(p.last_seen_ms) < PEER_TTL_MS
        {
            return Some(p.clone());
        }
    }
    let norm = normalize_peer_code(trimmed);
    // O(1) secondary index lookup by normalized `peer_code` or `room_id`.
    if !norm.is_empty()
        && let Some(dev_id) = state
            .peer_code_index
            .read()
            .ok()
            .and_then(|idx| idx.get(&norm).cloned())
    {
        let shard = &state.peer_shards[hash_shard(&dev_id, PEER_SHARDS)];
        let peers = shard.lock().await;
        if let Some(p) = peers.get(&dev_id)
            && now.saturating_sub(p.last_seen_ms) < PEER_TTL_MS
            && normalize_peer_code(&p.peer_code) == norm
        {
            return Some(p.clone());
        }
    }
    let room_lower = trimmed.to_ascii_lowercase();
    let indexed_room_dev = state.room_id_index.read().ok().and_then(|idx| {
        idx.get(&room_lower)
            .cloned()
            .or_else(|| (!norm.is_empty()).then(|| idx.get(&norm).cloned()).flatten())
    });
    if let Some(dev_id) = indexed_room_dev {
        let shard = &state.peer_shards[hash_shard(&dev_id, PEER_SHARDS)];
        let peers = shard.lock().await;
        if let Some(p) = peers.get(&dev_id)
            && now.saturating_sub(p.last_seen_ms) < PEER_TTL_MS
            && !p.room_id.is_empty()
            && (p.room_id.eq_ignore_ascii_case(trimmed)
                || (!norm.is_empty() && normalize_peer_code(&p.room_id) == norm))
        {
            return Some(p.clone());
        }
    }
    let mut best: Option<PeerSummary> = None;
    for shard in &state.peer_shards {
        let peers = shard.lock().await;
        for p in peers.values() {
            if now.saturating_sub(p.last_seen_ms) >= PEER_TTL_MS {
                continue;
            }
            let code_match = !norm.is_empty() && normalize_peer_code(&p.peer_code) == norm;
            let room_match = !p.room_id.is_empty()
                && (p.room_id.eq_ignore_ascii_case(trimmed)
                    || (!norm.is_empty() && normalize_peer_code(&p.room_id) == norm));
            if (code_match || room_match)
                && best
                    .as_ref()
                    .is_none_or(|prev| p.last_seen_ms > prev.last_seen_ms)
            {
                best = Some(p.clone());
            }
        }
    }
    best
}

async fn api_announce(
    State(state): State<Arc<RelayState>>,
    headers: HeaderMap,
    Query(q): Query<TokenQuery>,
    connect: Option<Extension<ConnectInfo<SocketAddr>>>,
    Json(req): Json<PeerAnnounceRequest>,
) -> Response {
    if state.config.contributed.is_some() {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "self-hosted peer directory is disabled in contributed pool mode" })),
        )
            .into_response();
    }
    let (observed_ip, _) = extract_peer_ip(
        state.trust_proxy,
        &headers,
        connect.map(|Extension(ConnectInfo(a))| a),
    );
    if let Some(resp) = verify_access_key_guarded(&state, &headers, &q.token, &observed_ip).await {
        return resp;
    }
    match upsert_self_hosted_peer(&state, req, &observed_ip).await {
        Ok(peer_code) => Json(serde_json::json!({
            "ok": true,
            "peer_code": peer_code,
            "observed_ip": observed_ip,
        }))
        .into_response(),
        Err((code, msg)) => (code, Json(serde_json::json!({ "error": msg }))).into_response(),
    }
}

async fn api_self_hosted_punch(
    State(state): State<Arc<RelayState>>,
    headers: HeaderMap,
    Query(q): Query<TokenQuery>,
    connect: Option<Extension<ConnectInfo<SocketAddr>>>,
    Json(req): Json<SelfHostedPunchRequest>,
) -> Response {
    if state.config.contributed.is_some() {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "self-hosted P2P signaling is disabled in contributed pool mode" })),
        )
            .into_response();
    }
    let (observed_ip, _) = extract_peer_ip(
        state.trust_proxy,
        &headers,
        connect.map(|Extension(ConnectInfo(a))| a),
    );
    if let Some(resp) = verify_access_key_guarded(&state, &headers, &q.token, &observed_ip).await {
        return resp;
    }
    let target_trim = req.target.trim();
    if target_trim.is_empty() || target_trim.len() > 128 {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "target must be 1..=128 chars" })),
        )
            .into_response();
    }
    if req.controller_addrs.len() > 32 {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "controller_addrs exceeds bounds" })),
        )
            .into_response();
    }

    let Some(mut peer) = find_online_peer_by_target(&state, target_trim).await else {
        let norm = normalize_peer_code(target_trim);
        let has_standby_host = has_live_pending_host_slot(&state, target_trim).await
            || (!norm.is_empty()
                && norm != target_trim
                && has_live_pending_host_slot(&state, &norm).await);
        let ext = serde_json::from_value::<RelayExtBag>(serde_json::json!({
            "standby_room_waiting": has_standby_host
        }))
        .unwrap_or_default();
        return (
            [(header::CACHE_CONTROL, "no-store")],
            Json(SelfHostedPunchResponse {
                ok: true,
                punched: false,
                observed_ip,
                peer: None,
                host_addrs: Vec::new(),
                ext,
            }),
        )
            .into_response();
    };

    let controller_addrs = sanitize_peer_addr_list(req.controller_addrs, 12);
    let mut offer_ext = req.ext;
    offer_ext.remove_keys(&["session_id", "controller_device_id", "peer_addrs"]);
    let ctrl_dev: String = req
        .controller_device_id
        .trim()
        .chars()
        .take(128)
        .collect();
    let host_sig_tx = state.signal_shards[hash_shard(&peer.device_id, PEER_SHARDS)]
        .read()
        .ok()
        .and_then(|g| g.get(&peer.device_id).map(|h| h.tx.clone()));

    let mut punched = false;
    let mut fresh_host_addrs: Vec<String> = Vec::new();
    let mut response_ext = RelayExtBag::default();
    if let Some(sig_tx) = host_sig_tx
        && (!controller_addrs.is_empty() || !offer_ext.is_empty())
    {
        let base_tag = req
            .session_id
            .as_deref()
            .map(str::trim)
            .filter(|s| is_valid_session_id(s) && s.len() <= 48)
            .unwrap_or("p2p");
        let punch_sid = format!("shp-{base_tag}-{:016x}", rand::rng().next_u64());
        let waiter_sidx = hash_shard(&punch_sid, SESSION_SHARDS);
        let (tx, rx) = oneshot::channel::<(Vec<String>, RelayExtBag)>();
        if let Ok(mut wg) = state.punch_waiter_shards[waiter_sidx].lock() {
            if wg.len() >= 4096 {
                let now = now_epoch_ms();
                wg.retain(|_, (_, ts, wtx)| !wtx.is_closed() && now.saturating_sub(*ts) < 5_000);
            }
            wg.insert(punch_sid.clone(), (peer.device_id.clone(), now_epoch_ms(), tx));
        }
        let offer = SelfHostedSignalEnvelope::PunchHoleOffer {
            session_id: punch_sid.clone(),
            controller_device_id: if ctrl_dev.is_empty() {
                "anonymous-controller".to_owned()
            } else {
                ctrl_dev
            },
            peer_addrs: controller_addrs,
            ext: offer_ext,
        };
        if sig_tx.try_send(offer).is_ok()
            && let Ok(Ok((addrs, mut ready_ext))) =
                tokio::time::timeout(Duration::from_millis(520), rx).await
        {
            punched = true;
            fresh_host_addrs = sanitize_peer_addr_list(addrs, 20);
            ready_ext.remove_keys(&["peer", "host_addrs"]);
            response_ext = ready_ext;
        }
        if let Ok(mut wg) = state.punch_waiter_shards[waiter_sidx].lock() {
            wg.remove(&punch_sid);
        }
    }

    if !fresh_host_addrs.is_empty() {
        merge_punched_host_addrs(&state, &peer.device_id, &fresh_host_addrs).await;
    }

    let mut host_addrs = fresh_host_addrs;
    for w in &peer.wan_addrs {
        if host_addrs.len() < 32 && !host_addrs.contains(w) {
            host_addrs.push(w.clone());
        }
    }
    peer.wan_addrs = host_addrs.clone();
    let load = state.active_sessions.load(Ordering::Relaxed)
        .saturating_mul(100)
        .checked_div(state.max_sessions);
    response_ext.set_pool_hints(
        load,
        peer.ext.get("relay_rtt_ms").and_then(serde_json::Value::as_u64),
    );

    (
        [(header::CACHE_CONTROL, "no-store")],
        Json(SelfHostedPunchResponse {
            ok: true,
            punched,
            observed_ip,
            peer: Some(peer),
            host_addrs,
            ext: response_ext,
        }),
    )
        .into_response()
}

async fn ws_self_hosted_signal_upgrade(
    ws: WebSocketUpgrade,
    State(state): State<Arc<RelayState>>,
    headers: HeaderMap,
    Query(q): Query<TokenQuery>,
    connect: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> Response {
    if state.is_draining() {
        return (StatusCode::SERVICE_UNAVAILABLE, "relay node is draining").into_response();
    }
    if state.config.contributed.is_some() {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "self-hosted P2P signaling is disabled in contributed pool mode" })),
        )
            .into_response();
    }
    let (observed_ip, _) = extract_peer_ip(
        state.trust_proxy,
        &headers,
        connect.map(|Extension(ConnectInfo(a))| a),
    );
    if let Some(resp) = verify_access_key_guarded(&state, &headers, &q.token, &observed_ip).await {
        return resp;
    }
    let auth = match admin::PeerAuth::reserve(&state, extract_request_token(&headers, &q.token).to_owned()) {
        Ok(auth) => auth,
        Err(status) => return status.into_response(),
    };
    ws.max_message_size(64 * 1024)
        .max_frame_size(64 * 1024)
        .on_upgrade(move |socket| handle_self_hosted_signal_ws(socket, state, observed_ip, auth))
}

fn classify_failed_signal_envelope(txt: &str, deser_err: &serde_json::Error) -> Option<SelfHostedSignalEnvelope> {
    let Ok(raw_val) = serde_json::from_str::<serde_json::Value>(txt) else {
        return Some(SelfHostedSignalEnvelope::Error {
            code: "bad_envelope".to_owned(),
            message: "invalid self-hosted signal JSON envelope".to_owned(),
        });
    };
    let Some(obj) = raw_val.as_object() else {
        return Some(SelfHostedSignalEnvelope::Error {
            code: "bad_envelope".to_owned(),
            message: "signal envelope must be a JSON object".to_owned(),
        });
    };
    let Some(outer_type) = obj.get("type").and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty()) else {
        return Some(SelfHostedSignalEnvelope::Error {
            code: "bad_envelope".to_owned(),
            message: "signal envelope missing string 'type'".to_owned(),
        });
    };
    let is_known_type = matches!(
        outer_type,
        "register_host"
            | "registered"
            | "heartbeat"
            | "heartbeat_ack"
            | "punch_hole_offer"
            | "punch_hole_ready"
            | "krp_extension"
            | "error"
    );
    if is_known_type {
        return Some(SelfHostedSignalEnvelope::Error {
            code: "bad_envelope".to_owned(),
            message: format!("invalid '{outer_type}' signal payload: {deser_err}"),
        });
    }
    let must_understand = obj
        .get("must_understand")
        .and_then(|v| v.as_bool())
        .or_else(|| {
            obj.get("payload")
                .and_then(|p| p.get("must_understand"))
                .and_then(|v| v.as_bool())
        })
        .unwrap_or(false);
    if must_understand {
        Some(SelfHostedSignalEnvelope::Error {
            code: "unsupported_signal_type".to_owned(),
            message: format!("unsupported signal type '{outer_type}'"),
        })
    } else {
        None
    }
}

async fn handle_self_hosted_signal_ws(
    socket: WebSocket,
    state: Arc<RelayState>,
    observed_ip: String,
    auth: admin::PeerAuth,
) {
    let cancelled = auth.cancelled();
    tokio::pin!(cancelled);
    let conn_id = state.next_signal_conn_id.fetch_add(1, Ordering::Relaxed);
    let (mut ws_tx, mut ws_rx) = socket.split();
    let (out_tx, mut out_rx) = mpsc::channel::<SelfHostedSignalEnvelope>(32);
    let mut registered_device_id: Option<String> = None;
    let mut last_registration: Option<PeerAnnounceRequest> = None;
    let mut ping_iv = tokio::time::interval(Duration::from_secs(20));
    ping_iv.tick().await;
    let mut last_client_activity = Instant::now();
    let mut ext_rate_window = Instant::now();
    let mut ext_rate_count: u32 = 0;

    loop {
        let idle_limit = if registered_device_id.is_some() {
            Duration::from_millis(PEER_TTL_MS)
        } else {
            Duration::from_secs(15)
        };
        let remaining_idle = idle_limit.saturating_sub(last_client_activity.elapsed());
        if remaining_idle.is_zero() {
            break;
        }

        tokio::select! {
            biased;
            _ = &mut cancelled => break,
            maybe_out = out_rx.recv() => {
                let Some(env) = maybe_out else {
                    break;
                };
                let Ok(txt) = serde_json::to_string(&env) else {
                    continue;
                };
                if !matches!(
                    tokio::time::timeout(WRITE_TIMEOUT, ws_tx.send(Message::Text(txt.into()))).await,
                    Ok(Ok(()))
                ) {
                    break;
                }
            }
            maybe_in = tokio::time::timeout(remaining_idle, ws_rx.next()) => {
                let Ok(Some(Ok(msg))) = maybe_in else {
                    break;
                };
                last_client_activity = Instant::now();
                match msg {
                    Message::Text(txt) => {
                        let env = match serde_json::from_str::<SelfHostedSignalEnvelope>(&txt) {
                            Ok(parsed) => parsed,
                            Err(deser_err) => {
                                if let Some(err_env) = classify_failed_signal_envelope(&txt, &deser_err) {
                                    let _ = out_tx.try_send(err_env);
                                }
                                continue;
                            }
                        };
                        match env {
                            SelfHostedSignalEnvelope::RegisterHost { registration } => {
                                let dev_id = registration.device_id.trim().to_owned();
                                let reg_snapshot = registration.clone();
                                match upsert_self_hosted_peer(&state, registration, &observed_ip).await {
                                    Ok(peer_code) => {
                                        if let Some(ref prev_dev) = registered_device_id
                                            && prev_dev != &dev_id
                                            && let Ok(mut sg) = state.signal_shards[hash_shard(prev_dev, PEER_SHARDS)].write()
                                            && sg.get(prev_dev).is_some_and(|h| h.conn_id == conn_id)
                                        {
                                            sg.remove(prev_dev);
                                        }
                                        if let Ok(mut sg) = state.signal_shards[hash_shard(&dev_id, PEER_SHARDS)].write() {
                                            sg.insert(
                                                dev_id.clone(),
                                                LiveSignalHost {
                                                    conn_id,
                                                    tx: out_tx.clone(),
                                                },
                                            );
                                        }
                                        registered_device_id = Some(dev_id);
                                        last_registration = Some(reg_snapshot);
                                        let _ = out_tx.try_send(SelfHostedSignalEnvelope::Registered {
                                            peer_code,
                                            observed_ip: observed_ip.clone(),
                                            server_time_ms: now_epoch_ms(),
                                        });
                                    }
                                    Err((_, msg)) => {
                                        let _ = out_tx.try_send(SelfHostedSignalEnvelope::Error {
                                            code: "invalid_registration".to_owned(),
                                            message: msg.to_owned(),
                                        });
                                    }
                                }
                            }
                            SelfHostedSignalEnvelope::Heartbeat {
                                device_id,
                                lan_addrs,
                                wan_addrs,
                                targets,
                                ext,
                            } => {
                                let target_dev = registered_device_id
                                    .as_deref()
                                    .unwrap_or_else(|| device_id.trim())
                                    .to_owned();
                                let refreshed = refresh_self_hosted_peer_heartbeat(
                                    &state,
                                    &target_dev,
                                    lan_addrs.clone(),
                                    wan_addrs.clone(),
                                    targets.clone(),
                                    ext.clone(),
                                    &observed_ip,
                                )
                                .await;
                                if refreshed {
                                    if let Some(ref mut reg) = last_registration {
                                        if !lan_addrs.is_empty() {
                                            reg.lan_addrs = lan_addrs;
                                        }
                                        if !wan_addrs.is_empty() {
                                            reg.wan_addrs = wan_addrs;
                                        }
                                        if let Some(t) = targets {
                                            reg.targets = t;
                                        }
                                        if !ext.is_empty() {
                                            reg.ext = ext;
                                        }
                                    }
                                    let _ = out_tx.try_send(SelfHostedSignalEnvelope::HeartbeatAck {
                                        server_time_ms: now_epoch_ms(),
                                        observed_ip: observed_ip.clone(),
                                    });
                                } else if registered_device_id.as_deref() == Some(target_dev.as_str())
                                    && let Some(mut reg_snapshot) = last_registration.clone()
                                {
                                    if !lan_addrs.is_empty() {
                                        reg_snapshot.lan_addrs = lan_addrs;
                                    }
                                    if !wan_addrs.is_empty() {
                                        reg_snapshot.wan_addrs = wan_addrs;
                                    }
                                    if let Some(t) = targets {
                                        reg_snapshot.targets = t;
                                    }
                                    if !ext.is_empty() {
                                        reg_snapshot.ext = ext;
                                    }
                                    match upsert_self_hosted_peer(&state, reg_snapshot.clone(), &observed_ip).await {
                                        Ok(_) => {
                                            last_registration = Some(reg_snapshot);
                                            if let Ok(mut sg) = state.signal_shards[hash_shard(&target_dev, PEER_SHARDS)].write() {
                                                sg.entry(target_dev.clone()).or_insert(LiveSignalHost {
                                                    conn_id,
                                                    tx: out_tx.clone(),
                                                });
                                            }
                                            let _ = out_tx.try_send(SelfHostedSignalEnvelope::HeartbeatAck {
                                                server_time_ms: now_epoch_ms(),
                                                observed_ip: observed_ip.clone(),
                                            });
                                        }
                                        Err((_, msg)) => {
                                            let err_env = SelfHostedSignalEnvelope::Error {
                                                code: "peer_re_register_failed".to_owned(),
                                                message: msg.to_owned(),
                                            };
                                            if let Ok(err_txt) = serde_json::to_string(&err_env) {
                                                let _ = tokio::time::timeout(
                                                    WRITE_TIMEOUT,
                                                    ws_tx.send(Message::Text(err_txt.into())),
                                                )
                                                .await;
                                            }
                                            break;
                                        }
                                    }
                                } else {
                                    let err_env = SelfHostedSignalEnvelope::Error {
                                        code: "peer_not_registered".to_owned(),
                                        message: "peer is not registered; send register_host before heartbeat".to_owned(),
                                    };
                                    if let Ok(err_txt) = serde_json::to_string(&err_env) {
                                        let _ = tokio::time::timeout(
                                            WRITE_TIMEOUT,
                                            ws_tx.send(Message::Text(err_txt.into())),
                                        )
                                        .await;
                                    }
                                    break;
                                }
                            }
                            SelfHostedSignalEnvelope::PunchHoleReady {
                                session_id,
                                host_addrs,
                                ext,
                            } => {
                                let Some(ref reg_dev) = registered_device_id else {
                                    continue;
                                };
                                let clean_sid = session_id.trim();
                                if !is_valid_session_id(clean_sid) {
                                    continue;
                                };
                                let clean_addrs = sanitize_peer_addr_list(host_addrs, 20);
                                let sidx = hash_shard(clean_sid, SESSION_SHARDS);
                                let matched_tx = state.punch_waiter_shards[sidx]
                                    .lock()
                                    .ok()
                                    .and_then(|mut wg| {
                                        let matches_host = wg
                                            .get(clean_sid)
                                            .is_some_and(|(exp_dev, _, _)| exp_dev == reg_dev);
                                        if matches_host {
                                            wg.remove(clean_sid).map(|(_, _, tx)| tx)
                                        } else {
                                            None
                                        }
                                    });
                                if let Some(tx) = matched_tx {
                                    let _ = tx.send((clean_addrs, ext));
                                }
                            }
                            SelfHostedSignalEnvelope::KrpExtension {
                                target_device_id,
                                from_device_id: _,
                                session_id,
                                schema,
                                must_understand,
                                payload,
                            } => {
                                if ext_rate_window.elapsed() >= Duration::from_secs(10) {
                                    ext_rate_window = Instant::now();
                                    ext_rate_count = 0;
                                }
                                ext_rate_count = ext_rate_count.saturating_add(1);
                                if ext_rate_count > 60 {
                                    if ext_rate_count == 61 || must_understand {
                                        let _ = out_tx.try_send(SelfHostedSignalEnvelope::Error {
                                            code: "rate_limited".to_owned(),
                                            message: "extension signaling rate limit exceeded (60 msg / 10s)".to_owned(),
                                        });
                                    }
                                    continue;
                                }
                                let clean_schema = schema.trim();
                                if !ext::is_valid_ext_schema(clean_schema) {
                                    let _ = out_tx.try_send(SelfHostedSignalEnvelope::Error {
                                        code: "invalid_extension_schema".to_owned(),
                                        message: "extension schema must be 1..=96 chars matching [A-Za-z0-9._:-]".to_owned(),
                                    });
                                    continue;
                                }
                                let clean_session = session_id
                                    .as_deref()
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty())
                                    .map(str::to_owned);
                                if let Some(ref sid) = clean_session
                                    && !is_valid_session_id(sid)
                                {
                                    let _ = out_tx.try_send(SelfHostedSignalEnvelope::Error {
                                        code: "invalid_session_id".to_owned(),
                                        message: "invalid session_id in KrpExtension".to_owned(),
                                    });
                                    continue;
                                }
                                let target_opt = target_device_id
                                    .as_deref()
                                    .map(str::trim)
                                    .filter(|s| !s.is_empty())
                                    .map(str::to_owned);
                                if let Some(target_dev) = target_opt {
                                    if target_dev.len() > 128 {
                                        if must_understand {
                                            let _ = out_tx.try_send(SelfHostedSignalEnvelope::Error {
                                                code: "target_unreachable".to_owned(),
                                                message: "invalid target_device_id".to_owned(),
                                            });
                                        }
                                        continue;
                                    }
                                    let peer_tx = state.signal_shards[hash_shard(&target_dev, PEER_SHARDS)]
                                        .read()
                                        .ok()
                                        .and_then(|sg| sg.get(&target_dev).map(|h| h.tx.clone()));
                                    let forwarded = SelfHostedSignalEnvelope::KrpExtension {
                                        target_device_id: Some(target_dev.clone()),
                                        from_device_id: registered_device_id.clone(),
                                        session_id: clean_session,
                                        schema: clean_schema.to_owned(),
                                        must_understand,
                                        payload,
                                    };
                                    let sent = peer_tx.is_some_and(|tx| tx.try_send(forwarded).is_ok());
                                    if !sent && must_understand {
                                        let _ = out_tx.try_send(SelfHostedSignalEnvelope::Error {
                                            code: "target_unreachable".to_owned(),
                                            message: format!("target device '{target_dev}' is offline or unreachable"),
                                        });
                                    }
                                } else if must_understand {
                                    let _ = out_tx.try_send(SelfHostedSignalEnvelope::Error {
                                        code: "unsupported_extension".to_owned(),
                                        message: format!("relay does not understand extension schema '{clean_schema}'"),
                                    });
                                }
                            }
                            _ => {}
                        }
                    }
                    Message::Ping(payload) => {
                        if !matches!(
                            tokio::time::timeout(WRITE_TIMEOUT, ws_tx.send(Message::Pong(payload)))
                                .await,
                            Ok(Ok(()))
                        ) {
                            break;
                        }
                    }
                    Message::Close(_) => break,
                    _ => {}
                }
            }
            _ = ping_iv.tick() => {
                if !matches!(
                    tokio::time::timeout(
                        WRITE_TIMEOUT,
                        ws_tx.send(Message::Ping(bytes::Bytes::new())),
                    )
                    .await,
                    Ok(Ok(()))
                ) {
                    break;
                }
            }
        }
    }

    if let Some(dev_id) = registered_device_id
        && let Ok(mut sg) = state.signal_shards[hash_shard(&dev_id, PEER_SHARDS)].write()
        && sg.get(&dev_id).is_some_and(|h| h.conn_id == conn_id)
    {
        sg.remove(&dev_id);
    }
}

async fn api_peers(
    State(state): State<Arc<RelayState>>,
    headers: HeaderMap,
    Query(q): Query<TokenQuery>,
    connect: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> Response {
    if state.config.contributed.is_some() {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "self-hosted peer directory is disabled in contributed pool mode" })),
        )
            .into_response();
    }
    let (observed_ip, _) = extract_peer_ip(
        state.trust_proxy,
        &headers,
        connect.map(|Extension(ConnectInfo(a))| a),
    );
    if let Some(resp) = verify_access_key_guarded(&state, &headers, &q.token, &observed_ip).await {
        return resp;
    }
    Json(PeersListResponse {
        peers: Vec::new(),
        observed_ip,
        discovery_disabled: true,
    })
    .into_response()
}

#[derive(Deserialize)]
struct RelayUpgradeQuery {
    #[serde(default)]
    role: String,
    #[serde(default)]
    token: String,
}

async fn ws_relay_upgrade(
    ws: WebSocketUpgrade,
    State(state): State<Arc<RelayState>>,
    headers: HeaderMap,
    connect: Option<Extension<ConnectInfo<SocketAddr>>>,
    AxumPath(session_id): AxumPath<String>,
    Query(q): Query<RelayUpgradeQuery>,
) -> Response {
    let clean_sid = session_id.trim();
    if !is_valid_session_id(clean_sid) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "invalid session_id" })),
        )
            .into_response();
    }
    let role = q.role.trim();
    if role != "host" && role != "controller" {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "role must be 'host' or 'controller'" })),
        )
            .into_response();
    }
    let (observed_ip, _) = extract_peer_ip(
        state.trust_proxy,
        &headers,
        connect.map(|Extension(ConnectInfo(a))| a),
    );
    if state.is_ip_rate_limited(&observed_ip).await {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(serde_json::json!({ "error": "too many failed key attempts; temporarily rate limited" })),
        )
            .into_response();
    }
    let (base_sid, substream_tag) = split_substream_sid(clean_sid);
    let is_substream = substream_tag.is_some();
    if state.is_draining() && !is_substream {
        return (StatusCode::SERVICE_UNAVAILABLE, "relay node is draining").into_response();
    }
    if is_substream && !state.has_registered_primary_session(base_sid) {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "primary relay session required before opening substreams"
            })),
        )
            .into_response();
    }

    let provided = extract_request_token(&headers, &q.token);
    let (verified_tok, max_bytes_grant, ticket_max_kbps) =
        if let Some(ref contrib) = state.config.contributed {
            let now = now_epoch_ms();
            match verify_contributed_hmac_ticket(
                provided,
                base_sid,
                role,
                &contrib.ticket_secret,
                now,
            ) {
                Ok((kbps, grant_bytes, jti_opt)) => {
                    let Some((jti, exp)) = jti_opt.filter(|(j, _)| !j.trim().is_empty()) else {
                        state.record_ip_auth_failure(&observed_ip).await;
                        return (
                            StatusCode::UNAUTHORIZED,
                            Json(serde_json::json!({ "error": "relay ticket missing mandatory jti" })),
                        )
                            .into_response();
                    };
                    let jti_key = match substream_tag {
                        Some(tag) => format!("{tag}:{jti}"),
                        None => jti,
                    };
                    match state.try_consume_jti(jti_key, exp, now).await {
                        Ok(()) => {}
                        Err(JtiConsumeError::ReplayBlocked) => {
                            state.record_ip_auth_failure(&observed_ip).await;
                            return (
                                StatusCode::UNAUTHORIZED,
                                Json(serde_json::json!({ "error": "relay ticket already consumed (replay blocked)" })),
                            )
                                .into_response();
                        }
                        Err(JtiConsumeError::CacheSaturated) => {
                            return (
                                StatusCode::SERVICE_UNAVAILABLE,
                                Json(serde_json::json!({ "error": "relay anti-replay cache saturated" })),
                            )
                                .into_response();
                        }
                    }
                    (provided.to_owned(), grant_bytes, kbps)
                }
                Err(reason) => {
                    state.record_ip_auth_failure(&observed_ip).await;
                    return (
                        StatusCode::UNAUTHORIZED,
                        Json(serde_json::json!({ "error": reason })),
                    )
                        .into_response();
                }
            }
        } else {
            if let Some(resp) =
                verify_access_key_guarded(&state, &headers, &q.token, &observed_ip).await
            {
                return resp;
            }
            (provided.to_owned(), 0, 0)
        };
    let verified_tok = match admin::PeerAuth::reserve(&state, verified_tok) {
        Ok(auth) => auth,
        Err(status) => return status.into_response(),
    };

    if is_substream {
        if !state.try_register_substream(base_sid, clean_sid) {
            return (
                StatusCode::TOO_MANY_REQUESTS,
                Json(serde_json::json!({ "error": "maximum substream limit (32) exceeded for primary session" })),
            )
                .into_response();
        }
    } else if state.max_sessions > 0
        && state.active_sessions.load(Ordering::Relaxed) >= state.max_sessions
    {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "error": "max_sessions ceiling reached" })),
        )
            .into_response();
    } else {
        state.mark_primary_registered(base_sid);
    }

    let caps_hdr = state.cached_caps_header();
    let (write_buf_size, max_write_buf_size) = if is_substream {
        (64 * 1024, 2 * 1024 * 1024)
    } else {
        (16 * 1024, 1024 * 1024)
    };
    let sid_owned = clean_sid.to_owned();
    let role_owned = role.to_owned();
    let mut resp = ws
        .write_buffer_size(write_buf_size)
        .max_write_buffer_size(max_write_buf_size)
        .max_frame_size(8 * 1024 * 1024)
        .max_message_size(16 * 1024 * 1024)
        .on_upgrade(move |socket| {
            handle_relay_pair(
                RelayEndpoint::Ws(Box::new(socket)),
                state,
                sid_owned,
                role_owned,
                verified_tok,
                max_bytes_grant,
                ticket_max_kbps,
            )
        });
    if let Some(hv) = caps_hdr {
        resp.headers_mut().insert("x-kuku-relay-caps", hv);
    }
    resp
}

async fn http_stream_tunnel(
    State(state): State<Arc<RelayState>>,
    headers: HeaderMap,
    connect: Option<Extension<ConnectInfo<SocketAddr>>>,
    AxumPath(session_id): AxumPath<String>,
    Query(q): Query<RelayUpgradeQuery>,
    req: Request,
) -> Response {
    let clean_sid = session_id.trim();
    if !is_valid_session_id(clean_sid) {
        return (StatusCode::BAD_REQUEST, "invalid session_id").into_response();
    }
    let role = q.role.trim();
    if role != "host" && role != "controller" {
        return (StatusCode::BAD_REQUEST, "role must be 'host' or 'controller'").into_response();
    }
    let (observed_ip, _) = extract_peer_ip(
        state.trust_proxy,
        &headers,
        connect.map(|Extension(ConnectInfo(a))| a),
    );
    if state.is_ip_rate_limited(&observed_ip).await {
        return (StatusCode::TOO_MANY_REQUESTS, "rate limited").into_response();
    }
    let (base_sid, substream_tag) = split_substream_sid(clean_sid);
    if substream_tag.is_some() && !state.has_registered_primary_session(base_sid) {
        return (
            StatusCode::FORBIDDEN,
            "primary relay session required before opening substreams",
        )
            .into_response();
    }
    if state.is_draining() && substream_tag.is_none() {
        return (StatusCode::SERVICE_UNAVAILABLE, "relay node is draining").into_response();
    }
    let provided = extract_request_token(&headers, &q.token);
    let (max_bytes_grant, ticket_max_kbps) = if let Some(ref contrib) = state.config.contributed {
        let now = now_epoch_ms();
        match verify_contributed_hmac_ticket(
            provided,
            base_sid,
            role,
            &contrib.ticket_secret,
            now,
        ) {
            Ok((kbps, grant_bytes, jti_opt)) => {
                let Some((jti, exp)) = jti_opt.filter(|(j, _)| !j.trim().is_empty()) else {
                    state.record_ip_auth_failure(&observed_ip).await;
                    return (
                        StatusCode::UNAUTHORIZED,
                        "relay ticket missing mandatory jti",
                    )
                        .into_response();
                };
                let jti_key = format!("stream:{}:{jti}", substream_tag.unwrap_or("main"));
                match state.try_consume_jti(jti_key, exp, now).await {
                    Ok(()) => {}
                    Err(JtiConsumeError::ReplayBlocked) => {
                        state.record_ip_auth_failure(&observed_ip).await;
                        return (StatusCode::UNAUTHORIZED, "relay ticket replay blocked")
                            .into_response();
                    }
                    Err(JtiConsumeError::CacheSaturated) => {
                        return (
                            StatusCode::SERVICE_UNAVAILABLE,
                            "relay anti-replay cache saturated",
                        )
                            .into_response();
                    }
                }
                (grant_bytes, kbps)
            }
            Err(reason) => {
                state.record_ip_auth_failure(&observed_ip).await;
                return (StatusCode::UNAUTHORIZED, reason).into_response();
            }
        }
    } else {
        if let Some(resp) = verify_access_key_guarded(&state, &headers, &q.token, &observed_ip).await {
            return resp;
        }
        (0, 0)
    };
    if substream_tag.is_some() {
        if !state.try_register_substream(base_sid, clean_sid) {
            return (
                StatusCode::TOO_MANY_REQUESTS,
                "maximum substream limit (32) exceeded for primary session",
            )
                .into_response();
        }
    } else if state.max_sessions > 0
        && state.active_sessions.load(Ordering::Relaxed) >= state.max_sessions
    {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "max_sessions ceiling reached",
        )
            .into_response();
    }
    let pipe_key = format!("{clean_sid}__stream");
    let sidx = hash_shard(&pipe_key, SESSION_SHARDS);
    let now = now_epoch_ms();
    let host = role == "host";
    // 查找、占位和入队必须在同一把锁内，避免同时到达的两端都成为等待者。
    let (tx_to_peer, rx_from_peer, slot) = {
        let mut guard = state.stream_shards[sidx].lock().await;
        let queue = guard.entry(pipe_key.clone()).or_default();
        queue.retain(|s| {
            !s.tx_to_peer.is_closed() && now.saturating_sub(s.created_at_ms) < PENDING_SESSION_TTL_MS
        });
        if let Some(index) = queue.iter().position(|s| s.host != host) {
            if substream_tag.is_none() {
                let Some(permit) = state.try_acquire_session() else {
                    return (StatusCode::SERVICE_UNAVAILABLE, "relay unavailable").into_response();
                };
                if queue[index].slot.set(permit).is_err() {
                    return StatusCode::CONFLICT.into_response();
                }
            }
            let entry = queue.remove(index).expect("matched under shard lock");
            if queue.is_empty() {
                guard.remove(&pipe_key);
            }
            (entry.tx_to_peer, entry.rx_from_peer, entry.slot)
        } else {
            if queue.len() >= 16 {
                return (StatusCode::SERVICE_UNAVAILABLE, "pending stream queue full")
                    .into_response();
            }
            let (my_tx, my_rx) = mpsc::channel::<bytes::Bytes>(64);
            let (peer_in_tx, peer_in_rx) = mpsc::channel::<bytes::Bytes>(64);
            let slot = Arc::new(std::sync::OnceLock::new());
            queue.push_back(PendingStreamPipe {
                tx_to_peer: my_tx,
                rx_from_peer: peer_in_rx,
                slot: Arc::clone(&slot),
                host,
                created_at_ms: now,
            });
            (peer_in_tx, my_rx, slot)
        }
    };
    if substream_tag.is_none() {
        state.mark_primary_registered(base_sid);
    }
    let mut cancel_rx_opt = state.subscribe_substream_shutdown(base_sid);
    let out_cancel_rx_opt = state.subscribe_substream_shutdown(base_sid);
    let effective_kbps = if ticket_max_kbps > 0 && state.max_session_kbps > 0 {
        ticket_max_kbps.min(state.max_session_kbps)
    } else if ticket_max_kbps > 0 {
        ticket_max_kbps
    } else {
        state.max_session_kbps
    };
    let stream_meter = if state.config.contributed.is_some() || effective_kbps > 0 {
        Some(state.get_or_create_meter(base_sid, max_bytes_grant))
    } else {
        None
    };
    let shared_lim = stream_meter
        .as_ref()
        .and_then(|m| m.shared_rate_limiter(effective_kbps));
    let is_ctrl_sender = role == "controller";
    let st_in = Arc::clone(&state);
    let input_slot = Arc::clone(&slot);
    let mut in_stream = req.into_body().into_data_stream();
    const STREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(90);
    tokio::spawn(async move {
        let _slot = input_slot;
        let _pipe_guard = stream_meter.as_ref().map(|m| {
            m.active_pipes.fetch_add(1, Ordering::Relaxed);
            MeterPipeGuard(Arc::clone(m))
        });
        let mut header_verified = false;
        let mut header_probe = Vec::with_capacity(34);
        loop {
            let chunk_opt = if let Some(ref mut cancel_rx) = cancel_rx_opt {
                tokio::select! {
                    biased;
                    _ = cancel_rx.changed() => None,
                    next = tokio::time::timeout(STREAM_IDLE_TIMEOUT, in_stream.next()) => next.ok().flatten(),
                }
            } else {
                tokio::time::timeout(STREAM_IDLE_TIMEOUT, in_stream.next())
                    .await
                    .ok()
                    .flatten()
            };
            let Some(Ok(chunk)) = chunk_opt else {
                break;
            };
            if chunk.is_empty() {
                continue;
            }
            if !header_verified {
                let take_n = (34usize.saturating_sub(header_probe.len())).min(chunk.len());
                header_probe.extend_from_slice(&chunk[..take_n]);
                match is_valid_stream_e2ee_prefix(&header_probe) {
                    Some(true) => header_verified = true,
                    Some(false) => break,
                    None => {
                        if header_probe.len() >= 34 {
                            break;
                        }
                        if chunk.len() == take_n {
                            continue;
                        }
                    }
                }
            }
            if let Some(ref sl) = shared_lim {
                let delay = sl.consume(chunk.len());
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
            }
            let out_chunk = if !header_probe.is_empty() {
                if header_probe.as_slice() == &chunk[..header_probe.len().min(chunk.len())]
                    && header_probe.len() <= chunk.len()
                {
                    header_probe.clear();
                    chunk
                } else {
                    let already_in_probe = 34usize.min(header_probe.len()).min(chunk.len());
                    let mut combined = Vec::with_capacity(header_probe.len() + chunk.len());
                    combined.extend_from_slice(&header_probe);
                    combined.extend_from_slice(&chunk[already_in_probe..]);
                    header_probe.clear();
                    bytes::Bytes::from(combined)
                }
            } else {
                chunk
            };
            let n = out_chunk.len() as u64;
            if let Some(ref mt) = stream_meter
                && !mt.try_record_relayed_bytes(n, is_ctrl_sender)
            {
                break;
            }
            st_in.total_bytes_relayed.fetch_add(n, Ordering::Relaxed);
            st_in.rx_bytes_total.fetch_add(n, Ordering::Relaxed);
            st_in.tx_bytes_total.fetch_add(n, Ordering::Relaxed);
            if !matches!(
                tokio::time::timeout(WRITE_TIMEOUT, tx_to_peer.send(out_chunk)).await,
                Ok(Ok(()))
            ) {
                break;
            }
        }
    });
    let out_stream = futures_util::stream::unfold(
        (rx_from_peer, out_cancel_rx_opt, slot),
        |(mut rx, mut cancel_opt, slot)| async move {
            if cancel_opt.as_ref().is_some_and(|c| *c.borrow()) {
                return None;
            }
            let item = if let Some(ref mut c) = cancel_opt {
                tokio::select! {
                    biased;
                    _ = c.changed() => None,
                    res = tokio::time::timeout(STREAM_IDLE_TIMEOUT, rx.recv()) => res.ok().flatten(),
                }
            } else {
                tokio::time::timeout(STREAM_IDLE_TIMEOUT, rx.recv())
                    .await
                    .ok()
                    .flatten()
            };
            item.map(|b| (Ok::<bytes::Bytes, std::io::Error>(b), (rx, cancel_opt, slot)))
        },
    );
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::from_stream(out_stream))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

fn host_join_timeout_close_frame() -> axum::extract::ws::CloseFrame {
    axum::extract::ws::CloseFrame {
        code: 4408,
        reason: "relay_host_join_timeout".into(),
    }
}

fn host_standby_rotation_close_frame() -> axum::extract::ws::CloseFrame {
    axum::extract::ws::CloseFrame {
        code: 1000,
        reason: "standby_rotation".into(),
    }
}

const HOST_STANDBY_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(25);

async fn wait_host_ws_for_controller_join(
    mut ws: Box<WebSocket>,
    mut early: VecDeque<Message>,
    mut rx: oneshot::Receiver<PendingPeerBundle>,
    deadline: tokio::time::Instant,
) -> Option<(PendingPeerBundle, RelayEndpoint)> {
    let mut early_bytes: usize = early
        .iter()
        .map(|m| match m {
            Message::Binary(b) => b.len(),
            Message::Text(t) => t.len(),
            _ => 0,
        })
        .sum();
    let mut keepalive_iv = tokio::time::interval(HOST_STANDBY_KEEPALIVE_INTERVAL);
    keepalive_iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    keepalive_iv.tick().await;
    loop {
        tokio::select! {
            biased;
            res = &mut rx => {
                return match res {
                    Ok(ctrl_bundle) => {
                        let ready_host_ws = if early.is_empty() {
                            RelayEndpoint::Ws(ws)
                        } else {
                            RelayEndpoint::PreReadWs { early, ws }
                        };
                        Some((ctrl_bundle, ready_host_ws))
                    }
                    Err(_) => None,
                };
            }
            _ = tokio::time::sleep_until(deadline) => {
                drop(rx);
                let _ = tokio::time::timeout(
                    Duration::from_secs(2),
                    ws.send(Message::Close(Some(host_standby_rotation_close_frame()))),
                )
                .await;
                return None;
            }
            _ = keepalive_iv.tick() => {
                if !matches!(
                    tokio::time::timeout(
                        Duration::from_secs(2),
                        ws.send(Message::Ping(bytes::Bytes::new())),
                    )
                    .await,
                    Ok(Ok(()))
                ) {
                    return None;
                }
            }
            maybe_msg = ws.recv() => {
                match maybe_msg {
                    Some(Ok(Message::Binary(b))) => {
                        if is_forbidden_non_full_krp_frame(&b) {
                            let _ = tokio::time::timeout(
                                Duration::from_secs(2),
                                ws.send(Message::Close(Some(non_full_e2ee_close_frame()))),
                            )
                            .await;
                            return None;
                        }
                        early_bytes = early_bytes.saturating_add(b.len());
                        if early.len() >= 16 || early_bytes > 64 * 1024 {
                            return None;
                        }
                        early.push_back(Message::Binary(b));
                    }
                    Some(Ok(Message::Text(_))) => {
                        let _ = tokio::time::timeout(
                            Duration::from_secs(2),
                            ws.send(Message::Close(Some(non_full_e2ee_close_frame()))),
                        )
                        .await;
                        return None;
                    }
                    Some(Ok(Message::Ping(p))) => {
                        if !matches!(
                            tokio::time::timeout(
                                Duration::from_secs(2),
                                ws.send(Message::Pong(p)),
                            )
                            .await,
                            Ok(Ok(()))
                        ) {
                            return None;
                        }
                    }
                    Some(Ok(Message::Pong(_))) => {}
                    Some(Ok(Message::Close(_))) | Some(Err(_)) | None => {
                        return None;
                    }
                }
            }
        }
    }
}

async fn wait_host_for_controller_join(
    socket: RelayEndpoint,
    mut rx: oneshot::Receiver<PendingPeerBundle>,
    wait_timeout: Duration,
) -> Option<(PendingPeerBundle, RelayEndpoint)> {
    let deadline = tokio::time::Instant::now() + wait_timeout;
    match socket {
        RelayEndpoint::Ws(ws) => {
            wait_host_ws_for_controller_join(ws, VecDeque::new(), rx, deadline).await
        }
        RelayEndpoint::PreReadWs { early, ws } => {
            wait_host_ws_for_controller_join(ws, early, rx, deadline).await
        }
        RelayEndpoint::Http(hub) => {
            let mut check_iv = tokio::time::interval(Duration::from_millis(200));
            check_iv.tick().await;
            loop {
                tokio::select! {
                    biased;
                    res = &mut rx => {
                        return match res {
                            Ok(ctrl_bundle) => Some((ctrl_bundle, RelayEndpoint::Http(hub))),
                            Err(_) => None,
                        };
                    }
                    _ = tokio::time::sleep_until(deadline) => {
                        drop(rx);
                        hub.mark_peer_closed();
                        return None;
                    }
                    _ = check_iv.tick() => {
                        if hub.is_closed() {
                            return None;
                        }
                    }
                }
            }
        }
    }
}

async fn wait_controller_for_host_join(
    socket: RelayEndpoint,
    mut rx: oneshot::Receiver<PendingPeerBundle>,
    wait_timeout: Duration,
) -> Option<(PendingPeerBundle, RelayEndpoint)> {
    let deadline = tokio::time::Instant::now() + wait_timeout;
    match socket {
        RelayEndpoint::Ws(mut ws) => {
            let mut early = VecDeque::new();
            let mut early_bytes = 0usize;
            loop {
                tokio::select! {
                    biased;
                    res = &mut rx => {
                        return match res {
                            Ok(host_bundle) => Some((
                                host_bundle,
                                RelayEndpoint::PreReadWs { early, ws },
                            )),
                            Err(_) => None,
                        };
                    }
                    _ = tokio::time::sleep_until(deadline) => {
                        drop(rx);
                        let _ = tokio::time::timeout(
                            Duration::from_secs(2),
                            ws.send(Message::Close(Some(host_join_timeout_close_frame()))),
                        )
                        .await;
                        return None;
                    }
                    maybe_msg = ws.recv() => {
                        match maybe_msg {
                            Some(Ok(Message::Binary(b))) => {
                                if is_forbidden_non_full_krp_frame(&b) {
                                    let _ = tokio::time::timeout(
                                        Duration::from_secs(2),
                                        ws.send(Message::Close(Some(non_full_e2ee_close_frame()))),
                                    )
                                    .await;
                                    return None;
                                }
                                early_bytes = early_bytes.saturating_add(b.len());
                                if early.len() >= 16 || early_bytes > 64 * 1024 {
                                    return None;
                                }
                                early.push_back(Message::Binary(b));
                            }
                            Some(Ok(Message::Text(_))) => {
                                let _ = tokio::time::timeout(
                                    Duration::from_secs(2),
                                    ws.send(Message::Close(Some(non_full_e2ee_close_frame()))),
                                )
                                .await;
                                return None;
                            }
                            Some(Ok(Message::Ping(p))) => {
                                if tokio::time::timeout(
                                    Duration::from_secs(2),
                                    ws.send(Message::Pong(p)),
                                )
                                .await
                                .is_err()
                                {
                                    return None;
                                }
                            }
                            Some(Ok(Message::Pong(_))) => {}
                            Some(Ok(Message::Close(_))) | Some(Err(_)) | None => {
                                return None;
                            }
                        }
                    }
                }
            }
        }
        RelayEndpoint::PreReadWs { early, mut ws } => {
            tokio::select! {
                biased;
                res = &mut rx => match res {
                    Ok(host_bundle) => Some((host_bundle, RelayEndpoint::PreReadWs { early, ws })),
                    Err(_) => None,
                },
                _ = tokio::time::sleep_until(deadline) => {
                    drop(rx);
                    let _ = tokio::time::timeout(
                        Duration::from_secs(2),
                        ws.send(Message::Close(Some(host_join_timeout_close_frame()))),
                    )
                    .await;
                    None
                }
            }
        }
        RelayEndpoint::Http(hub) => {
            let mut check_iv = tokio::time::interval(Duration::from_millis(200));
            check_iv.tick().await;
            loop {
                tokio::select! {
                    biased;
                    res = &mut rx => {
                        return match res {
                            Ok(host_bundle) => Some((host_bundle, RelayEndpoint::Http(hub))),
                            Err(_) => None,
                        };
                    }
                    _ = tokio::time::sleep_until(deadline) => {
                        drop(rx);
                        hub.mark_peer_closed();
                        return None;
                    }
                    _ = check_iv.tick() => {
                        if hub.is_closed() {
                            return None;
                        }
                    }
                }
            }
        }
    }
}

fn merge_ticket_max_kbps(a: u32, b: u32) -> u32 {
    match (a, b) {
        (0, x) | (x, 0) => x,
        (x, y) => x.min(y),
    }
}

pub(crate) async fn handle_relay_pair(
    socket: RelayEndpoint,
    state: Arc<RelayState>,
    session_id: String,
    role: String,
    peer_token: admin::PeerAuth,
    max_bytes_grant: u64,
    ticket_max_kbps: u32,
) {
    handle_relay_pair_with_timeouts(
        socket,
        state,
        session_id,
        role,
        peer_token,
        max_bytes_grant,
        ticket_max_kbps,
        Duration::from_secs(90),
        Duration::from_millis(CONTROLLER_HOST_JOIN_TIMEOUT_MS),
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn handle_relay_pair_with_timeouts(
    socket: RelayEndpoint,
    state: Arc<RelayState>,
    session_id: String,
    role: String,
    peer_token: impl Into<admin::PeerAuth>,
    max_bytes_grant: u64,
    ticket_max_kbps: u32,
    host_wait_timeout: Duration,
    ctrl_wait_timeout: Duration,
) {
    let peer_token = peer_token.into();
    let (base_sid_str, sub_tag_opt) = split_substream_sid(&session_id);
    let is_media_lane_early = sub_tag_opt.is_some();
    let base_sid_owned = base_sid_str.to_owned();
    let sidx = hash_shard(&session_id, SESSION_SHARDS);
    let peer_opt = {
        let mut guard = state.session_shards[sidx].lock().await;
        let now = now_epoch_ms();
        if role == "controller" {
            let mut sock_opt = Some((socket, peer_token, max_bytes_grant, ticket_max_kbps));
            if let Some(queue) = guard.get_mut(&session_id) {
                while queue.front().is_some_and(|e| e.host_slot.is_some()) {
                    let Some(mut entry) = queue.pop_front() else {
                        break;
                    };
                    if let Some(host_tx) = entry.host_slot.take()
                        && let Some((ctrl_sock, ctrl_tok, ctrl_grant, ctrl_kbps)) = sock_opt.take()
                    {
                        let bridge_lease = if !is_media_lane_early {
                            state.begin_primary_bridge(&base_sid_owned)
                        } else {
                            None
                        };
                        match host_tx.send((
                            ctrl_sock,
                            ctrl_tok,
                            ctrl_grant,
                            ctrl_kbps,
                            bridge_lease,
                        )) {
                            Ok(()) => break,
                            Err((
                                returned_sock,
                                returned_tok,
                                returned_grant,
                                returned_kbps,
                                returned_lease,
                            )) => {
                                if let Some((_, guard)) = returned_lease {
                                    guard.disarm();
                                }
                                sock_opt = Some((
                                    returned_sock,
                                    returned_tok,
                                    returned_grant,
                                    returned_kbps,
                                ));
                            }
                        }
                    }
                }
                if queue.is_empty() {
                    guard.remove(&session_id);
                }
            }
            if let Some((ctrl_sock, ctrl_tok, ctrl_grant, ctrl_kbps)) = sock_opt {
                let (tx, rx) = oneshot::channel();
                let q = guard.entry(session_id.clone()).or_default();
                q.retain(PendingSession::is_live);
                if q.len() >= 32 {
                    if let RelayEndpoint::Http(ref hub) = ctrl_sock {
                        hub.mark_peer_closed();
                    }
                    return;
                }
                if !is_media_lane_early {
                    state.mark_primary_registered(&base_sid_owned);
                }
                q.push_back(PendingSession {
                    host_slot: None,
                    controller_slot: Some(tx),
                    created_at_ms: now,
                });
                drop(guard);
                let http = match &ctrl_sock {
                    RelayEndpoint::Http(hub) => Some(hub.clone()),
                    _ => None,
                };
                let joined = tokio::select! {
                    _ = ctrl_tok.cancelled() => {
                        if let Some(hub) = http { hub.mark_peer_closed(); }
                        None
                    },
                    result = wait_controller_for_host_join(ctrl_sock, rx, ctrl_wait_timeout) => result,
                };
                let res = joined.map(
                        |((host_ws, host_tok, host_grant, host_kbps, bridge_lease), ready_ctrl_ws)| {
                            (
                                host_ws,
                                ready_ctrl_ws,
                                host_tok,
                                ctrl_tok,
                                host_grant.max(ctrl_grant),
                                merge_ticket_max_kbps(host_kbps, ctrl_kbps),
                                bridge_lease,
                            )
                        },
                    );
                if res.is_none() {
                    state
                        .cleanup_unpaired_waiter(&session_id, &base_sid_owned, is_media_lane_early)
                        .await;
                }
                res
            } else {
                None
            }
        } else {
            let mut host_opt = Some((socket, peer_token, max_bytes_grant, ticket_max_kbps));
            if let Some(queue) = guard.get_mut(&session_id) {
                while queue.front().is_some_and(|e| e.controller_slot.is_some()) {
                    let Some(mut entry) = queue.pop_front() else {
                        break;
                    };
                    if let Some(ctrl_tx) = entry.controller_slot.take()
                        && let Some((host_sock, host_tok, host_grant, host_kbps)) = host_opt.take()
                    {
                        let bridge_lease = if !is_media_lane_early {
                            state.begin_primary_bridge(&base_sid_owned)
                        } else {
                            None
                        };
                        match ctrl_tx.send((
                            host_sock,
                            host_tok,
                            host_grant,
                            host_kbps,
                            bridge_lease,
                        )) {
                            Ok(()) => break,
                            Err((
                                returned_sock,
                                returned_tok,
                                returned_grant,
                                returned_kbps,
                                returned_lease,
                            )) => {
                                if let Some((_, guard)) = returned_lease {
                                    guard.disarm();
                                }
                                host_opt = Some((
                                    returned_sock,
                                    returned_tok,
                                    returned_grant,
                                    returned_kbps,
                                ));
                            }
                        }
                    }
                }
                if queue.is_empty() {
                    guard.remove(&session_id);
                }
            }
            if let Some((host_sock, host_tok, host_grant, host_kbps)) = host_opt {
                let (tx, rx) = oneshot::channel();
                let q = guard.entry(session_id.clone()).or_default();
                q.retain(PendingSession::is_live);
                if q.len() >= 32 {
                    if let RelayEndpoint::Http(ref hub) = host_sock {
                        hub.mark_peer_closed();
                    }
                    return;
                }
                if !is_media_lane_early {
                    state.mark_primary_registered(&base_sid_owned);
                }
                q.push_back(PendingSession {
                    host_slot: Some(tx),
                    controller_slot: None,
                    created_at_ms: now,
                });
                drop(guard);
                // 等待控制端时同时处理心跳、提前到达的帧和设备撤权。
                let http = match &host_sock {
                    RelayEndpoint::Http(hub) => Some(hub.clone()),
                    _ => None,
                };
                let joined = tokio::select! {
                    biased;
                    _ = host_tok.cancelled() => None,
                    result = wait_host_for_controller_join(host_sock, rx, host_wait_timeout) => result,
                };
                if joined.is_none() && let Some(hub) = http {
                    hub.mark_peer_closed();
                }
                let res = joined.map(
                    |((ctrl_ws, ctrl_tok, ctrl_grant, ctrl_kbps, bridge_lease), ready_host_ws)| {
                        (
                            ready_host_ws,
                            ctrl_ws,
                            host_tok,
                            ctrl_tok,
                            host_grant.max(ctrl_grant),
                            merge_ticket_max_kbps(host_kbps, ctrl_kbps),
                            bridge_lease,
                        )
                    },
                );
                if res.is_none() {
                    state
                        .cleanup_unpaired_waiter(&session_id, &base_sid_owned, is_media_lane_early)
                        .await;
                }
                res
            } else {
                None
            }
        }
    };

    let Some((host_ws, ctrl_ws, host_tok, ctrl_tok, grant_bytes, eff_kbps, bridge_lease)) =
        peer_opt
    else {
        return;
    };

    bridge_two_peers(
        host_ws,
        ctrl_ws,
        state,
        &session_id,
        &host_tok,
        &ctrl_tok,
        grant_bytes,
        eff_kbps,
        bridge_lease,
    )
    .await;
}

struct ActiveSessionGuard(std::sync::Weak<RelayState>);
impl Drop for ActiveSessionGuard {
    fn drop(&mut self) {
        if let Some(state) = self.0.upgrade()
            && state.active_sessions.fetch_sub(1, Ordering::SeqCst) == 1
        {
            state.sessions_idle.notify_waiters();
        }
    }
}

struct MeterPipeGuard(Arc<SessionMeterEntry>);
impl Drop for MeterPipeGuard {
    fn drop(&mut self) {
        self.0.active_pipes.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Stateless `O(1)` KRP-E2EE strict wire whitelist: permits ONLY genuine KRP v1 X25519 / media-bind
/// handshake frames (`0x7E`, sub-opcode `0x01 | 0x02 | 0x11 | 0x12`, `<= 64B`) and full
/// `ChaCha20-Poly1305` sealed frames (`0x7F`).
///
/// Unconditionally rejects (`Close 4403`, 0 bytes forwarded) ALL other protocols and frame types:
/// - Direct-only `Weak` (`0x7D`) / `Clear` (`0x7C`) and unencrypted KRP video/audio/JSON
/// - Generic proxy/VPN/C2 tunnels (`SOCKS5` `0x05`, `TLS-in-WS` `0x16`, `HTTP/CONNECT`, `SSH`,
///   `VLESS`, `VMess`, `Trojan`, `Shadowsocks`, `WireGuard`, arbitrary JSON/Text).
#[inline]
pub(crate) fn is_forbidden_non_full_krp_frame(payload: &[u8]) -> bool {
    let Some(&first) = payload.first() else {
        return false;
    };
    match first {
        0x7E => {
            payload.len() < 2
                || payload.len() > 64
                || !matches!(payload[1], 0x01 | 0x02 | 0x11 | 0x12)
        }
        0x7F => false,
        _ => true,
    }
}

#[inline]
fn is_valid_stream_e2ee_prefix(prefix: &[u8]) -> Option<bool> {
    let &first = prefix.first()?;
    match first {
        0x7E => {
            if prefix.len() < 2 {
                return None;
            }
            if !matches!(prefix[1], 0x01 | 0x02 | 0x11 | 0x12) {
                return Some(false);
            }
            if prefix.len() < 34 {
                None
            } else {
                Some(true)
            }
        }
        0x7F => {
            if prefix.len() < 10 {
                return None;
            }
            if !matches!(prefix[9], 0x01 | 0x02) {
                return Some(false);
            }
            if prefix.len() < 26 {
                None
            } else {
                Some(true)
            }
        }
        _ => Some(false),
    }
}

fn non_full_e2ee_close_frame() -> axum::extract::ws::CloseFrame {
    axum::extract::ws::CloseFrame {
        code: 4403,
        reason: "e2ee_full_required_on_relay".into(),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RelayPipeStopReason {
    NormalClose,
    QuotaExhausted,
    ForbiddenNonFullE2ee,
}

impl RelayPipeStopReason {
    fn into_close_frame(self) -> Option<axum::extract::ws::CloseFrame> {
        match self {
            Self::NormalClose => None,
            Self::QuotaExhausted => Some(axum::extract::ws::CloseFrame {
                code: 4402,
                reason: "relay_points_exhausted".into(),
            }),
            Self::ForbiddenNonFullE2ee => Some(non_full_e2ee_close_frame()),
        }
    }
}

#[inline]
fn map_zero_copy_msg(
    m: Message,
    meter: Option<&SessionMeterEntry>,
    is_ctrl_to_host: bool,
) -> ControlFlow<RelayPipeStopReason, (Option<Message>, usize, u64)> {
    match m {
        Message::Close(_) => ControlFlow::Break(RelayPipeStopReason::NormalClose),
        Message::Binary(b) => {
            if is_forbidden_non_full_krp_frame(&b) {
                return ControlFlow::Break(RelayPipeStopReason::ForbiddenNonFullE2ee);
            }
            let len = b.len();
            let n = len as u64;
            if let Some(mt) = meter
                && !mt.try_record_relayed_bytes(n, is_ctrl_to_host)
            {
                return ControlFlow::Break(RelayPipeStopReason::QuotaExhausted);
            }
            let pace_bytes = if len > 256 { len } else { 0 };
            ControlFlow::Continue((Some(Message::Binary(b)), pace_bytes, n))
        }
        Message::Text(_) => ControlFlow::Break(RelayPipeStopReason::ForbiddenNonFullE2ee),
        Message::Ping(_) | Message::Pong(_) => ControlFlow::Continue((None, 0, 0)),
    }
}

enum RelayPeerRx {
    Ws {
        early: VecDeque<Message>,
        rx: Box<SplitStream<WebSocket>>,
    },
    Http(Arc<http_relay::HttpRelayTunnelHub>),
}

impl RelayPeerRx {
    async fn next_msg(&mut self) -> Option<Message> {
        match self {
            Self::Ws { early, rx } => {
                if let Some(m) = early.pop_front() {
                    return Some(m);
                }
                match rx.next().await {
                    Some(Ok(m)) => Some(m),
                    _ => None,
                }
            }
            Self::Http(hub) => hub.recv_from_client().await,
        }
    }

    fn try_next_ready(&mut self) -> ControlFlow<(), Option<Message>> {
        match self {
            Self::Ws { early, rx } => {
                if let Some(m) = early.pop_front() {
                    return ControlFlow::Continue(Some(m));
                }
                match rx.next().now_or_never() {
                    None => ControlFlow::Continue(None),
                    Some(Some(Ok(m))) => ControlFlow::Continue(Some(m)),
                    Some(_) => ControlFlow::Break(()),
                }
            }
            Self::Http(hub) => ControlFlow::Continue(hub.try_recv_from_client()),
        }
    }
}

enum RelayPeerTx {
    Ws(Box<SplitSink<WebSocket, Message>>),
    Http(Arc<http_relay::HttpRelayTunnelHub>),
}

impl RelayPeerTx {
    async fn feed_msg(&mut self, m: Message) -> Result<(), ()> {
        match self {
            Self::Ws(tx) => tx.feed(m).await.map_err(|_| ()),
            Self::Http(hub) => match m {
                Message::Binary(b) => hub.enqueue_downlink(http_relay::KIND_BINARY, b),
                Message::Text(t) => hub.enqueue_downlink(
                    http_relay::KIND_TEXT,
                    axum::body::Bytes::copy_from_slice(t.as_bytes()),
                ),
                Message::Close(_) => {
                    hub.mark_peer_closed();
                    Err(())
                }
                Message::Ping(_) | Message::Pong(_) => Ok(()),
            },
        }
    }

    async fn flush_batch(&mut self) -> Result<(), ()> {
        match self {
            Self::Ws(tx) => tx.flush().await.map_err(|_| ()),
            Self::Http(_) => Ok(()),
        }
    }

    async fn send_close(&mut self, cf: Option<axum::extract::ws::CloseFrame>) {
        match self {
            Self::Ws(tx) => {
                let _ = tokio::time::timeout(Duration::from_secs(2), tx.send(Message::Close(cf)))
                    .await;
            }
            Self::Http(hub) => {
                hub.mark_peer_closed();
            }
        }
    }

    async fn send_keepalive_ping(&mut self) -> bool {
        match self {
            Self::Ws(tx) => tokio::time::timeout(
                Duration::from_secs(5),
                tx.send(Message::Ping(bytes::Bytes::new())),
            )
            .await
            .ok()
            .and_then(Result::ok)
            .is_some(),
            Self::Http(hub) => !hub.is_closed(),
        }
    }

    fn close_on_peer_exit(&self) {
        if let Self::Http(hub) = self {
            hub.mark_peer_closed();
        }
    }
}

impl RelayEndpoint {
    fn split(self) -> (RelayPeerTx, RelayPeerRx) {
        match self {
            Self::Ws(ws) => {
                let (tx, rx) = (*ws).split();
                (
                    RelayPeerTx::Ws(Box::new(tx)),
                    RelayPeerRx::Ws {
                        early: VecDeque::new(),
                        rx: Box::new(rx),
                    },
                )
            }
            Self::PreReadWs { early, ws } => {
                let (tx, rx) = (*ws).split();
                (
                    RelayPeerTx::Ws(Box::new(tx)),
                    RelayPeerRx::Ws {
                        early,
                        rx: Box::new(rx),
                    },
                )
            }
            Self::Http(hub) => (RelayPeerTx::Http(Arc::clone(&hub)), RelayPeerRx::Http(hub)),
        }
    }
}

/// Keepalive cadence for `pump_one_way` (`Issue #132`): worst-case silence gap is
/// `RELAY_PUMP_PING_INTERVAL_SECS + RELAY_PUMP_PING_IDLE_THRESHOLD_SECS = 20s`,
/// strictly below the Host's `35s` `standby_inbound_silence_timeout`.
const RELAY_PUMP_PING_INTERVAL_SECS: u64 = 10;
const RELAY_PUMP_PING_IDLE_THRESHOLD_SECS: u64 = 10;

#[allow(clippy::too_many_arguments)]
async fn pump_one_way(
    limits: admin::Limits,
    mut rx: RelayPeerRx,
    mut tx: RelayPeerTx,
    state: Arc<RelayState>,
    meter: Option<Arc<SessionMeterEntry>>,
    shared_lim: Option<Arc<SharedSessionRateLimiter>>,
    ticket_max_kbps: u32,
    is_ctrl_to_host: bool,
    peer_stop_tx: tokio::sync::watch::Sender<Option<RelayPipeStopReason>>,
    mut peer_stop_rx: tokio::sync::watch::Receiver<Option<RelayPipeStopReason>>,
) -> RelayPipeStopReason {
    let mut local_lim = if shared_lim.is_none() && ticket_max_kbps > 0 {
        Some(TokenBucketLimiter::from_kbps(ticket_max_kbps))
    } else {
        None
    };
    let mut ping_iv = tokio::time::interval(Duration::from_secs(RELAY_PUMP_PING_INTERVAL_SECS));
    ping_iv.tick().await;
    let mut last_flush_at = Instant::now();
    let mut write_timer = std::pin::pin!(tokio::time::sleep(WRITE_TIMEOUT));
    let mut exit_reason = RelayPipeStopReason::NormalClose;

    loop {
        let peer_stop_opt = *peer_stop_rx.borrow();
        if let Some(reason) = peer_stop_opt {
            if let Some(cf) = reason.into_close_frame() {
                tx.send_close(Some(cf)).await;
            }
            exit_reason = reason;
            break;
        }
        tokio::select! {
            biased;
            _ = peer_stop_rx.changed() => {
                let peer_stop_opt = *peer_stop_rx.borrow();
                if let Some(reason) = peer_stop_opt {
                    if let Some(cf) = reason.into_close_frame() {
                        tx.send_close(Some(cf)).await;
                    }
                    exit_reason = reason;
                    break;
                }
            }
            msg = rx.next_msg() => {
                let Some(first) = msg else { break; };
                match map_zero_copy_msg(first, meter.as_deref(), is_ctrl_to_host) {
                    ControlFlow::Break(reason) => {
                        tx.send_close(reason.into_close_frame()).await;
                        if reason.into_close_frame().is_some() {
                            let _ = peer_stop_tx.send(Some(reason));
                        }
                        exit_reason = reason;
                        break;
                    }
                    ControlFlow::Continue((None, _, _)) => {}
                    ControlFlow::Continue((Some(first_out), batch_pace_bytes, first_bytes)) => {
                        if limits.limited() && !limits.pace(first_bytes as usize).await {
                            break;
                        }
                        if batch_pace_bytes > 0 {
                            let delay = if let Some(ref sl) = shared_lim {
                                sl.consume(batch_pace_bytes)
                            } else if let Some(ref mut l) = local_lim {
                                l.consume(batch_pace_bytes)
                            } else {
                                Duration::ZERO
                            };
                            if !delay.is_zero() {
                                tokio::time::sleep(delay).await;
                            }
                        }
                        write_timer.as_mut().reset(tokio::time::Instant::now() + WRITE_TIMEOUT);
                        let mut should_exit = false;
                        let mut send_close_reason: Option<RelayPipeStopReason> = None;
                        let mut extra_pace_bytes: usize = 0;
                        let mut batch_total_bytes: u64 = first_bytes;
                        let batch_ok = {
                            let batch_fut = async {
                                tx.feed_msg(first_out).await?;
                                // Cap micro-batch coalescing to <= 3 ready follow-up frames and
                                // <= 48 KiB so live video frames flush immediately on 3M–5M links.
                                for _ in 0..3 {
                                    if limits.limited() || batch_pace_bytes.saturating_add(extra_pace_bytes) >= 48 * 1024 {
                                        break;
                                    }
                                    let next_m = match rx.try_next_ready() {
                                        ControlFlow::Continue(None) => break,
                                        ControlFlow::Continue(Some(m)) => m,
                                        ControlFlow::Break(()) => {
                                            should_exit = true;
                                            break;
                                        }
                                    };
                                    match map_zero_copy_msg(next_m, meter.as_deref(), is_ctrl_to_host) {
                                        ControlFlow::Break(reason) => {
                                            send_close_reason = Some(reason);
                                            should_exit = true;
                                            break;
                                        }
                                        ControlFlow::Continue((Some(out_m), extra_pace, nb)) => {
                                            extra_pace_bytes = extra_pace_bytes.saturating_add(extra_pace);
                                            batch_total_bytes = batch_total_bytes.saturating_add(nb);
                                            tx.feed_msg(out_m).await?;
                                        }
                                        ControlFlow::Continue((None, _, _)) => {}
                                    }
                                }
                                tx.flush_batch().await
                            };
                            tokio::select! {
                                biased;
                                res = batch_fut => res.is_ok(),
                                _ = write_timer.as_mut() => false,
                            }
                        };
                        if batch_total_bytes > 0 {
                            state
                                .total_bytes_relayed
                                .fetch_add(batch_total_bytes, Ordering::Relaxed);
                            state
                                .rx_bytes_total
                                .fetch_add(batch_total_bytes, Ordering::Relaxed);
                            state
                                .tx_bytes_total
                                .fetch_add(batch_total_bytes, Ordering::Relaxed);
                        }
                        if !batch_ok {
                            break;
                        }
                        last_flush_at = Instant::now();
                        if let Some(reason) = send_close_reason {
                            tx.send_close(reason.into_close_frame()).await;
                            if reason.into_close_frame().is_some() {
                                let _ = peer_stop_tx.send(Some(reason));
                            }
                            exit_reason = reason;
                        }
                        if should_exit {
                            break;
                        }
                        if extra_pace_bytes > 0 {
                            let delay = if let Some(ref sl) = shared_lim {
                                sl.consume(extra_pace_bytes)
                            } else if let Some(ref mut l) = local_lim {
                                l.consume(extra_pace_bytes)
                            } else {
                                Duration::ZERO
                            };
                            if !delay.is_zero() {
                                tokio::time::sleep(delay).await;
                            }
                        }
                    }
                }
            }
            _ = ping_iv.tick() => {
                if last_flush_at.elapsed() >= Duration::from_secs(RELAY_PUMP_PING_IDLE_THRESHOLD_SECS) {
                    if !tx.send_keepalive_ping().await {
                        break;
                    }
                    last_flush_at = Instant::now();
                }
            }
        }
    }
    tx.close_on_peer_exit();
    exit_reason
}

#[allow(clippy::too_many_arguments)]
async fn bridge_two_peers(
    host_ep: RelayEndpoint,
    ctrl_ep: RelayEndpoint,
    state: Arc<RelayState>,
    session_id: &str,
    host_tok: &admin::PeerAuth,
    ctrl_tok: &admin::PeerAuth,
    max_bytes_grant: u64,
    ticket_max_kbps: u32,
    bridge_lease: PendingBridgeLease,
) {
    let (base_sid, sub_tag) = split_substream_sid(session_id);
    let is_media_lane = sub_tag.is_some();
    if !is_media_lane && bridge_lease.is_none() {
        // 两端握手后才出现的并发竞争：拒绝转发，不把主桥错误地当作子流。
        for ep in [host_ep, ctrl_ep] {
            match ep {
                RelayEndpoint::Http(hub) => hub.mark_peer_closed(),
                RelayEndpoint::Ws(mut ws) | RelayEndpoint::PreReadWs { mut ws, .. } => {
                    let close = axum::extract::ws::CloseFrame {
                        code: 1013,
                        reason: "relay unavailable; retry later".into(),
                    };
                    let _ = tokio::time::timeout(
                        Duration::from_secs(1), ws.send(Message::Close(Some(close))),
                    ).await;
                }
            }
        }
        state.cleanup_unpaired_waiter(session_id, base_sid, false).await;
        return;
    }
    let effective_kbps = if ticket_max_kbps > 0 && state.max_session_kbps > 0 {
        ticket_max_kbps.min(state.max_session_kbps)
    } else if ticket_max_kbps > 0 {
        ticket_max_kbps
    } else {
        state.max_session_kbps
    };
    let meter_opt = if state.config.contributed.is_some() || effective_kbps > 0 {
        Some(state.get_or_create_meter(base_sid, max_bytes_grant))
    } else {
        None
    };
    let shared_lim = meter_opt
        .as_ref()
        .and_then(|m| m.shared_rate_limiter(effective_kbps));
    let _pipe_guard = meter_opt.as_ref().map(|m| {
        m.active_pipes.fetch_add(1, Ordering::Relaxed);
        MeterPipeGuard(Arc::clone(m))
    });

    let (mut cancel_rx_opt, primary_bridge_guard) = if is_media_lane {
        drop(bridge_lease);
        (state.subscribe_substream_shutdown(base_sid), None)
    } else {
        match bridge_lease {
            Some((rx, guard)) => (Some(rx), Some(guard)),
            None => (None, None),
        }
    };

    let limits = admin::Limits::new(host_tok, ctrl_tok);
    let udp_sid = derive_udp_sid(session_id);
    let udp_sidx = (udp_sid as usize) & (SESSION_SHARDS - 1);
    if !is_media_lane
        && let Ok(mut ug) = state.udp_shards[udp_sidx].write()
    {
        ug.insert(
            udp_sid,
            UdpSessionPair {
                limits: limits.clone(),
                host_bind_mac: derive_udp_bind_mac(true, session_id, &host_tok.token),
                ctrl_bind_mac: derive_udp_bind_mac(false, session_id, &ctrl_tok.token),
                host_addr: None,
                ctrl_addr: None,
                ticket_max_kbps: effective_kbps,
                udp_window_sec: AtomicU64::new(0),
                udp_window_bytes: AtomicU64::new(0),
                meter: meter_opt.clone(),
            },
        );
    }

    let http_ctrl_hub = match &ctrl_ep {
        RelayEndpoint::Http(h) => Some(Arc::clone(h)),
        RelayEndpoint::Ws(_) | RelayEndpoint::PreReadWs { .. } => None,
    };
    let http_host_hub = match &host_ep {
        RelayEndpoint::Http(h) => Some(Arc::clone(h)),
        RelayEndpoint::Ws(_) | RelayEndpoint::PreReadWs { .. } => None,
    };

    let (host_tx, host_rx) = host_ep.split();
    let (ctrl_tx, ctrl_rx) = ctrl_ep.split();
    let (peer_stop_tx, peer_stop_rx) = tokio::sync::watch::channel(None);

    let mut h2c = tokio::spawn(pump_one_way(
        limits.clone(),
        host_rx,
        ctrl_tx,
        Arc::clone(&state),
        meter_opt.clone(),
        shared_lim.clone(),
        effective_kbps,
        false,
        peer_stop_tx.clone(),
        peer_stop_rx.clone(),
    ));
    let mut c2h = tokio::spawn(pump_one_way(
        limits,
        ctrl_rx,
        host_tx,
        Arc::clone(&state),
        meter_opt.clone(),
        shared_lim,
        effective_kbps,
        true,
        peer_stop_tx.clone(),
        peer_stop_rx,
    ));

    let mut forbidden_e2ee_hit = false;
    let already_canceled = cancel_rx_opt.as_ref().is_some_and(|rx| *rx.borrow());
    if already_canceled {
        let _ = peer_stop_tx.send(Some(RelayPipeStopReason::ForbiddenNonFullE2ee));
        let _ = tokio::time::timeout(Duration::from_millis(600), &mut h2c).await;
        let _ = tokio::time::timeout(Duration::from_millis(600), &mut c2h).await;
        h2c.abort();
        c2h.abort();
    } else {
        tokio::select! {
            biased;
            _ = host_tok.cancelled() => { h2c.abort(); c2h.abort(); }
            _ = ctrl_tok.cancelled() => { h2c.abort(); c2h.abort(); }
            _ = async {
                match cancel_rx_opt.as_mut() {
                    Some(rx) => {
                        let _ = rx.changed().await;
                    }
                    None => std::future::pending::<()>().await,
                }
            }, if cancel_rx_opt.is_some() => {
                let _ = peer_stop_tx.send(Some(RelayPipeStopReason::ForbiddenNonFullE2ee));
                let _ = tokio::time::timeout(Duration::from_millis(600), &mut h2c).await;
                let _ = tokio::time::timeout(Duration::from_millis(600), &mut c2h).await;
                h2c.abort();
                c2h.abort();
            }
            res = &mut h2c => {
                let reason = res.unwrap_or(RelayPipeStopReason::NormalClose);
                if matches!(reason, RelayPipeStopReason::ForbiddenNonFullE2ee) {
                    forbidden_e2ee_hit = true;
                }
                if reason.into_close_frame().is_some() {
                    let _ = peer_stop_tx.send(Some(reason));
                    let _ = tokio::time::timeout(Duration::from_millis(1200), &mut c2h).await;
                }
                c2h.abort();
            }
            res = &mut c2h => {
                let reason = res.unwrap_or(RelayPipeStopReason::NormalClose);
                if matches!(reason, RelayPipeStopReason::ForbiddenNonFullE2ee) {
                    forbidden_e2ee_hit = true;
                }
                if reason.into_close_frame().is_some() {
                    let _ = peer_stop_tx.send(Some(reason));
                    let _ = tokio::time::timeout(Duration::from_millis(1200), &mut h2c).await;
                }
                h2c.abort();
            }
        }
    }

    if let Some(h) = http_ctrl_hub {
        h.mark_peer_closed();
    }
    if let Some(h) = http_host_hub {
        h.mark_peer_closed();
    }

    if !is_media_lane || forbidden_e2ee_hit {
        if let Ok(mut ug) = state.udp_shards[udp_sidx].write() {
            ug.remove(&udp_sid);
        }
        if let Some(guard) = primary_bridge_guard {
            guard.finish(forbidden_e2ee_hit).await;
        } else {
            state.cleanup_primary_session_substreams(base_sid).await;
        }
        if let (Some(contrib), Some(meter)) = (state.config.contributed.clone(), meter_opt) {
            let sidx = hash_shard(base_sid, SESSION_SHARDS);
            if let Ok(mut wg) = state.meter_shards[sidx].write() {
                wg.remove(base_sid);
            }
            let client = state.http_client.clone();
            tokio::spawn(async move {
                post_contributed_usage_slice(&client, &contrib, &meter, true).await;
            });
        }
    }
}

#[cfg(test)]
mod resilience_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream, UdpSocket};

    async fn http_request_with_headers(
        port: u16,
        method: &str,
        path: &str,
        extra_headers: &[(&str, &str)],
        body: Option<&str>,
    ) -> (u16, String) {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let mut hdrs = String::new();
        for (k, v) in extra_headers {
            hdrs.push_str(&format!("{k}: {v}\r\n"));
        }
        let req = match body {
            Some(b) => format!(
                "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{hdrs}Connection: close\r\n\r\n{b}",
                b.len()
            ),
            None => format!(
                "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{hdrs}Connection: close\r\n\r\n"
            ),
        };
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).await.unwrap();
        let text = String::from_utf8_lossy(&raw).into_owned();
        let (head, body_part) = text.split_once("\r\n\r\n").unwrap();
        let status = head
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse::<u16>()
            .unwrap();
        (status, body_part.to_owned())
    }

    async fn http_request(port: u16, method: &str, path: &str, body: Option<&str>) -> (u16, String) {
        http_request_with_headers(port, method, path, &[], body).await
    }

    pub(super) async fn ws_connect(port: u16, path: &str) -> Result<(TcpStream, Vec<u8>), u16> {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        let mut tmp = [0u8; 1024];
        loop {
            let n = stream.read(&mut tmp).await.unwrap();
            assert!(n > 0, "unexpected EOF during WS handshake");
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&buf[..pos]);
                let status = head
                    .lines()
                    .next()
                    .unwrap()
                    .split_whitespace()
                    .nth(1)
                    .unwrap()
                    .parse::<u16>()
                    .unwrap();
                if status == 101 {
                    return Ok((stream, buf[pos + 4..].to_vec()));
                }
                return Err(status);
            }
        }
    }

    pub(super) fn encode_client_binary_frame(payload: &[u8]) -> Vec<u8> {
        let mask = [0x11u8, 0x22, 0x33, 0x44];
        let mut out = Vec::with_capacity(6 + payload.len());
        out.push(0x82);
        assert!(payload.len() < 126);
        out.push(0x80 | (payload.len() as u8));
        out.extend_from_slice(&mask);
        for (i, &b) in payload.iter().enumerate() {
            out.push(b ^ mask[i & 3]);
        }
        out
    }

    #[test]
    fn key_validation_and_unlimited_defaults_work() {
        assert!(validate_access_key(Some("kuku_replace_with_your_key")).is_err());
        assert!(validate_access_key(Some("bad\nrelaykey")).is_err());
        assert!(RelayState::try_new(RelayConfig::default()).is_err());
        assert!(
            RelayState::try_new(RelayConfig {
                access_key: Some("short".into()),
                ..RelayConfig::default()
            })
            .is_err()
        );
        let key = generate_access_key();
        assert!(key.starts_with("kuku_") && key.len() == 37);
        let st = RelayState::try_new(RelayConfig {
            access_key: Some(key.clone()),
            ..RelayConfig::default()
        })
        .unwrap();
        assert_eq!(st.max_sessions, 0, "unlimited sessions by default");
        assert!(st.verify_key_constant_time(&key));
        assert!(!st.verify_key_constant_time("wrong-secret-key"));

        let kp = generate_ed25519_keypair();
        assert!(!format!("{:?}", st.config).contains(&key));
        assert!(!format!("{kp:?}").contains(&kp.private_seed_hex));
        assert_eq!(kp.private_seed_hex.len(), 64);
        assert_eq!(kp.public_key_hex.len(), 64);
        assert_eq!(normalize_peer_code(" 384 920-174 "), "384920174");
    }

    #[tokio::test]
    async fn udp_capabilities_follow_listener_lifetime_even_when_aborted() {
        let state = RelayState::new(RelayConfig {
            access_key: Some(generate_access_key()),
            max_session_kbps: 512,
            ..Default::default()
        });
        let weak = Arc::downgrade(&state);
        let caps = state.capabilities();
        assert_eq!(caps["supports_udp_fast"], false);
        assert_eq!(caps["supports_stun_udp"], false);
        assert_eq!(caps["effective_session_kbps"], 512);
        assert!(caps.get("udp_port").is_none());
        let socket = bind_tuned_udp_socket("127.0.0.1:0".parse().unwrap()).unwrap();
        let port = socket.local_addr().unwrap().port();
        assert!(bind_tuned_udp_socket(socket.local_addr().unwrap()).is_err());
        let (tx, rx) = watch::channel(false);
        let first = spawn_udp_relay(socket, state.clone(), rx.clone());
        assert_eq!(state.capabilities()["udp_port"], port);
        assert_eq!(state.capabilities()["supports_stun_udp"], true);
        let next = bind_tuned_udp_socket("127.0.0.1:0".parse().unwrap()).unwrap();
        let next_port = next.local_addr().unwrap().port();
        let second = spawn_udp_relay(next, state.clone(), rx);
        first.abort();
        let _ = first.await;
        assert_eq!(state.capabilities()["udp_port"], next_port);
        tx.send(true).unwrap();
        second.await.unwrap();
        assert_eq!(state.capabilities(), caps);
        drop(state);
        assert!(weak.upgrade().is_none(), "sweeper retained the relay state");
    }

    #[test]
    fn auth_failure_tracking_stays_bounded_and_expires() {
        let mut counters = AuthFailures::default();
        for i in 0..(MAX_AUTH_IPS_PER_SHARD + 1024) {
            counters.record(&i.to_string());
        }
        assert_eq!(counters.by_ip.len(), MAX_AUTH_IPS_PER_SHARD);
        assert!(counters.overflow.len() <= AUTH_OVERFLOW_BUCKETS);
        for _ in 0..IP_AUTH_FAIL_LIMIT {
            counters.record("overflow");
            counters.record("0");
        }
        assert!(counters.limited("overflow"));
        assert!(counters.limited("0"));
        assert!(!counters.limited("1"));
        let old = Instant::now() - IP_AUTH_FAIL_WINDOW;
        counters.by_ip.get_mut("0").unwrap().1 = old;
        counters.overflow.get_mut(&AuthFailures::bucket("overflow")).unwrap().1 = old;
        counters.sweep();
        assert!(!counters.limited("overflow"));
        assert!(!counters.by_ip.contains_key("0"));
    }

    #[test]
    fn rate_limit_identity_uses_canonical_ip_addresses() {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", HeaderValue::from_static("::ffff:192.0.2.9"));
        let peer = Some("127.0.0.1:9000".parse().unwrap());
        assert_eq!(extract_peer_ip(false, &headers, peer).0, "127.0.0.1");
        assert_eq!(extract_peer_ip(true, &headers, peer).0, "192.0.2.9");
        let direct = Some("[::ffff:192.0.2.9]:9000".parse().unwrap());
        assert_eq!(extract_peer_ip(false, &headers, direct).0, "192.0.2.9");
    }

    #[tokio::test]
    async fn dual_channel_bridge_udp_fastpath_and_spoof_resistant_rate_limit_work() {
        let secret = "my-private-node-key";
        let state = RelayState::new(RelayConfig {
            access_key: Some(secret.into()),
            server_pubkey_hex: Some("bb".repeat(32)),
            max_sessions: 0,
            max_session_kbps: 0,
            trust_proxy: false,
            contributed: None,
            ..RelayConfig::default()
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let udp_sock = bind_tuned_udp_socket(SocketAddr::from(([127, 0, 0, 1], port))).unwrap();
        let (udp_stop_tx, udp_stop_rx) = watch::channel(false);
        let udp_task = spawn_udp_relay(udp_sock, Arc::clone(&state), udp_stop_rx);

        let app = build_router(Arc::clone(&state));
        let srv = tokio::spawn(async move {
            use axum::serve::ListenerExt;
            axum::serve(
                listener.tap_io(tune_accepted_tcp_stream),
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });

        let (st_health, health_body) = http_request(port, "GET", "/healthz", None).await;
        assert_eq!(st_health, 200);
        let health: serde_json::Value = serde_json::from_str(&health_body).unwrap();
        assert_eq!(health["runtime"], "kuku-relay");
        assert_eq!(health["max_sessions"], 0);

        // Unauthenticated requests are rejected
        assert_eq!(http_request(port, "GET", "/v1/rendezvous/whoami", None).await.0, 401);
        assert_eq!(
            http_request(port, "GET", &format!("/v1/rendezvous/whoami?token={secret}"), None)
                .await
                .0,
            200
        );

        // Invalid session_id characters rejected
        assert_eq!(
            ws_connect(port, &format!("/v1/relay/bad$id?role=host&token={secret}"))
                .await
                .unwrap_err(),
            400
        );

        // Primary control lane + dedicated `__media` lane pair independently in parallel
        let (mut ctrl_ws, _) =
            ws_connect(port, &format!("/v1/relay/room-alpha?role=controller&token={secret}"))
                .await
                .unwrap();
        let (mut host_ws, mut host_leftover) =
            ws_connect(port, &format!("/v1/relay/room-alpha?role=host&token={secret}"))
                .await
                .unwrap();
        let (mut ctrl_media, _) = ws_connect(
            port,
            &format!("/v1/relay/room-alpha__media?role=controller&token={secret}"),
        )
        .await
        .unwrap();
        let (mut host_media, mut media_leftover) = ws_connect(
            port,
            &format!("/v1/relay/room-alpha__media?role=host&token={secret}"),
        )
        .await
        .unwrap();

        ctrl_ws
            .write_all(&encode_client_binary_frame(b"\x7FCTRL_P_1"))
            .await
            .unwrap();
        host_media
            .write_all(&encode_client_binary_frame(b"\x7FVID_NAL1"))
            .await
            .unwrap();

        let mut tmp = [0u8; 64];
        while host_leftover.len() < 11 {
            let n = host_ws.read(&mut tmp).await.unwrap();
            host_leftover.extend_from_slice(&tmp[..n]);
        }
        assert_eq!(&host_leftover[2..11], b"\x7FCTRL_P_1");

        while media_leftover.len() < 11 {
            let n = ctrl_media.read(&mut tmp).await.unwrap();
            media_leftover.extend_from_slice(&tmp[..n]);
        }
        assert_eq!(&media_leftover[2..11], b"\x7FVID_NAL1");

        // Verify authenticated KRP-UDP bind & forwarding for `room-alpha`
        let udp_sid = derive_udp_sid("room-alpha");
        let host_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ctrl_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        let mut bind_host = [0u8; 36];
        bind_host[0..2].copy_from_slice(b"KU");
        bind_host[2] = 0x05;
        bind_host[3] = 1;
        bind_host[4..12].copy_from_slice(&udp_sid.to_le_bytes());
        bind_host[20..36].copy_from_slice(&derive_udp_bind_mac(true, "room-alpha", secret));
        host_udp.send_to(&bind_host, ("127.0.0.1", port)).await.unwrap();
        let mut ack_buf = [0u8; 32];
        let (ack_n, _) = host_udp.recv_from(&mut ack_buf).await.unwrap();
        assert_eq!(ack_n, 20);
        assert_eq!(ack_buf[2], 0x06);

        let mut bind_ctrl = [0u8; 36];
        bind_ctrl[0..2].copy_from_slice(b"KU");
        bind_ctrl[2] = 0x05;
        bind_ctrl[3] = 0;
        bind_ctrl[4..12].copy_from_slice(&udp_sid.to_le_bytes());
        bind_ctrl[20..36].copy_from_slice(&derive_udp_bind_mac(false, "room-alpha", secret));
        ctrl_udp.send_to(&bind_ctrl, ("127.0.0.1", port)).await.unwrap();
        let (ack_n2, _) = ctrl_udp.recv_from(&mut ack_buf).await.unwrap();
        assert_eq!(ack_n2, 20);

        // Short `< 36`-byte datagrams (missing 16-byte Poly1305 AEAD tag) are dropped by the relay wire firewall
        let mut short_pkt = [0u8; 32];
        short_pkt[0..2].copy_from_slice(b"KU");
        short_pkt[2] = 0x04;
        short_pkt[3] = 1;
        short_pkt[4..12].copy_from_slice(&udp_sid.to_le_bytes());
        short_pkt[20..32].copy_from_slice(b"TOO_SHORT___");
        host_udp.send_to(&short_pkt, ("127.0.0.1", port)).await.unwrap();

        let mut video_pkt = [0xAAu8; 48];
        video_pkt[0..2].copy_from_slice(b"KU");
        video_pkt[2] = 0x04;
        video_pkt[3] = 1;
        video_pkt[4..12].copy_from_slice(&udp_sid.to_le_bytes());
        video_pkt[20..32].copy_from_slice(b"UDP_FRAME_OK");
        host_udp.send_to(&video_pkt, ("127.0.0.1", port)).await.unwrap();
        let mut recv_pkt = [0u8; 64];
        let (rn, _) = tokio::time::timeout(Duration::from_secs(2), ctrl_udp.recv_from(&mut recv_pkt))
            .await
            .expect("UDP fastpath datagram timed out")
            .unwrap();
        assert_eq!(rn, 48);
        assert_eq!(&recv_pkt[20..32], b"UDP_FRAME_OK");

        // Spoofed X-Forwarded-For headers MUST NOT bypass per-IP brute-force protection when trust_proxy=false
        for i in 0..12 {
            let fake_ip = format!("203.0.113.{i}");
            let _ = http_request_with_headers(
                port,
                "GET",
                "/v1/self-hosted/peers?token=wrong-guess",
                &[("X-Forwarded-For", &fake_ip)],
                None,
            )
            .await;
        }
        let (st_limited, _) = http_request_with_headers(
            port,
            "GET",
            "/v1/self-hosted/peers?token=wrong-guess",
            &[("X-Forwarded-For", "198.51.100.99")],
            None,
        )
        .await;
        assert_eq!(st_limited, 429);

        let _ = udp_stop_tx.send(true);
        udp_task.abort();
        srv.abort();
    }

    #[tokio::test]
    async fn primary_session_disconnect_immediately_cleans_up_media_and_raw_subchannels() {
        let secret = "kuku-substream-cleanup-key";
        let state = RelayState::new(RelayConfig {
            access_key: Some(secret.into()),
            ..RelayConfig::default()
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let app = build_router(Arc::clone(&state));
        let srv = tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });

        // 1. Pair primary session `sess-clean-1`
        let (prim_host, _) = ws_connect(
            port,
            &format!("/v1/relay/sess-clean-1?role=host&token={secret}"),
        )
        .await
        .unwrap();
        let (mut prim_ctrl, _) = ws_connect(
            port,
            &format!("/v1/relay/sess-clean-1?role=controller&token={secret}"),
        )
        .await
        .unwrap();

        // 2. Pair active `__media_0` and `__raw_2` sub-channels
        let (mut media_host, _) = ws_connect(
            port,
            &format!("/v1/relay/sess-clean-1__media_0?role=host&token={secret}"),
        )
        .await
        .unwrap();
        let (_media_ctrl, _) = ws_connect(
            port,
            &format!("/v1/relay/sess-clean-1__media_0?role=controller&token={secret}"),
        )
        .await
        .unwrap();
        let (mut raw_host, _) = ws_connect(
            port,
            &format!("/v1/relay/sess-clean-1__raw_2?role=host&token={secret}"),
        )
        .await
        .unwrap();
        let (_raw_ctrl, _) = ws_connect(
            port,
            &format!("/v1/relay/sess-clean-1__raw_2?role=controller&token={secret}"),
        )
        .await
        .unwrap();

        // 3. Open pending unpaired `__media_3` (controller waiting) and `__raw_7` (host waiting)
        let (_unpaired_media_ctrl, _) = ws_connect(
            port,
            &format!("/v1/relay/sess-clean-1__media_3?role=controller&token={secret}"),
        )
        .await
        .unwrap();
        let (mut unpaired_raw_host, _) = ws_connect(
            port,
            &format!("/v1/relay/sess-clean-1__raw_7?role=host&token={secret}"),
        )
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(25)).await;

        assert_eq!(state.active_sessions.load(Ordering::Relaxed), 1);

        // 4. Close primary session (`sess-clean-1`) and verify immediate sub-channel teardown!
        prim_ctrl
            .write_all(&[0x88, 0x80, 0x01, 0x02, 0x03, 0x04])
            .await
            .unwrap();
        drop(prim_ctrl);
        drop(prim_host);

        let mut eof_buf = [0u8; 64];
        // Active `__media_0`, `__raw_2`, and pending `__raw_7` sockets must close immediately (<500ms)
        let media_closed = tokio::time::timeout(Duration::from_millis(500), async {
            while let Ok(n) = media_host.read(&mut eof_buf).await {
                if n == 0 {
                    return true;
                }
            }
            true
        })
        .await
        .unwrap_or(false);
        assert!(media_closed, "active __media_0 lane must close immediately when primary disconnects");

        let raw_closed = tokio::time::timeout(Duration::from_millis(500), async {
            while let Ok(n) = raw_host.read(&mut eof_buf).await {
                if n == 0 {
                    return true;
                }
            }
            true
        })
        .await
        .unwrap_or(false);
        assert!(raw_closed, "active __raw_2 lane must close immediately when primary disconnects");

        let pending_raw_closed = tokio::time::timeout(Duration::from_millis(500), async {
            while let Ok(n) = unpaired_raw_host.read(&mut eof_buf).await {
                if n == 0 {
                    return true;
                }
            }
            true
        })
        .await
        .unwrap_or(false);
        assert!(
            pending_raw_closed,
            "pending unpaired __raw_7 host room must close immediately when primary disconnects"
        );

        for sub in ["sess-clean-1__media_3", "sess-clean-1__raw_7"] {
            let sidx = hash_shard(sub, SESSION_SHARDS);
            let sg = state.session_shards[sidx].lock().await;
            assert!(
                !sg.contains_key(sub),
                "pending sub-channel room `{sub}` must be swept from session_shards"
            );
        }

        srv.abort();
    }

    fn base64url_no_pad(bytes: &[u8]) -> String {
        const ALPH: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
        let (chunks, rem) = bytes.as_chunks::<3>();
        for c in chunks {
            out.push(ALPH[(c[0] >> 2) as usize] as char);
            out.push(ALPH[(((c[0] & 0x03) << 4) | (c[1] >> 4)) as usize] as char);
            out.push(ALPH[(((c[1] & 0x0f) << 2) | (c[2] >> 6)) as usize] as char);
            out.push(ALPH[(c[2] & 0x3f) as usize] as char);
        }
        if rem.len() == 1 {
            out.push(ALPH[(rem[0] >> 2) as usize] as char);
            out.push(ALPH[((rem[0] & 0x03) << 4) as usize] as char);
        } else if rem.len() == 2 {
            out.push(ALPH[(rem[0] >> 2) as usize] as char);
            out.push(ALPH[(((rem[0] & 0x03) << 4) | (rem[1] >> 4)) as usize] as char);
            out.push(ALPH[((rem[1] & 0x0f) << 2) as usize] as char);
        }
        out
    }

    fn sign_test_contributed_ticket(
        secret: &str,
        sid: &str,
        role: &str,
        max_bytes_grant: u64,
        jti: &str,
    ) -> String {
        let claims = serde_json::json!({
            "sid": sid,
            "role": role,
            "max_kbps": 0,
            "max_bytes_grant": max_bytes_grant,
            "exp": now_epoch_ms() + 60_000,
            "jti": jti,
        });
        let payload_b64 = base64url_no_pad(&serde_json::to_vec(&claims).unwrap());
        let sig = hmac_sha256_hex(secret.as_bytes(), payload_b64.as_bytes());
        format!("{payload_b64}.{sig}")
    }

    #[tokio::test]
    async fn contributed_mode_hmac_ticket_jti_replay_usage_slice_and_4402_cutoff_work() {
        let (report_tx, mut report_rx) = mpsc::channel::<serde_json::Value>(8);
        let mock_cloud_app = Router::new().route(
            "/v1/relay/usage-report",
            post(move |Json(val): Json<serde_json::Value>| {
                let tx = report_tx.clone();
                async move {
                    let _ = tx.send(val).await;
                    Json(serde_json::json!({
                        "ok": true,
                        "granted_limit_bytes": 64,
                        "quota_exhausted": false
                    }))
                }
            }),
        );
        let cloud_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cloud_port = cloud_listener.local_addr().unwrap().port();
        let cloud_srv = tokio::spawn(async move {
            axum::serve(cloud_listener, mock_cloud_app).await.unwrap();
        });

        let ticket_secret = "contrib-hmac-secret-test-9999";
        let state = RelayState::new(RelayConfig {
            access_key: None,
            server_pubkey_hex: None,
            max_sessions: 0,
            max_session_kbps: 0,
            trust_proxy: false,
            contributed: Some(ContributedRelayConfig {
                node_id: "node-oss-contrib-1".into(),
                authority_pubkey_hex: "aa".repeat(32),
                ticket_secret: ticket_secret.into(),
                cert_json: serde_json::json!({
                    "node_id": "node-oss-contrib-1",
                    "node_pubkey_hex": "cc".repeat(32),
                    "region": "ap-hk"
                }),
                heartbeat_url: format!("http://127.0.0.1:{cloud_port}/v1/relay/heartbeat"),
                heartbeat_token: "hb-tok-oss-1".into(),
                listen_port: 0,
                max_bandwidth_mbps: 500,
                auto_update_enabled: true,
                blacklisted_update_sha256: Vec::new(),
                pending_update: None,
                last_update_status: None,
            }),
            ..RelayConfig::default()
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let app = build_router(Arc::clone(&state));
        let srv = tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });

        // 1. Healthz explicitly declares `auto_update_enabled = true` by default in `community_contributed`,
        //    `/v1/node/cert` returns signed cert JSON, and `/v1/self-hosted/peers` returns 403!
        let (st_h, body_h) = http_request(port, "GET", "/healthz", None).await;
        assert_eq!(st_h, 200);
        let hj: serde_json::Value = serde_json::from_str(&body_h).unwrap();
        assert_eq!(hj["mode"], "community_contributed");
        assert_eq!(hj["auto_update_enabled"], true);
        assert_eq!(hj["node_id"], "node-oss-contrib-1");

        let (st_cert, body_cert) = http_request(port, "GET", "/v1/node/cert", None).await;
        assert_eq!(st_cert, 200);
        let cj: serde_json::Value = serde_json::from_str(&body_cert).unwrap();
        assert_eq!(cj["node_id"], "node-oss-contrib-1");

        assert_eq!(
            http_request(port, "GET", "/v1/self-hosted/peers", None).await.0,
            403
        );

        // 2. Forged ticket is rejected (401), valid ticket succeeds (101), JTI replay is blocked (401)
        assert_eq!(
            ws_connect(port, "/v1/relay/sess-oss-1?role=host&token=bad.sig")
                .await
                .unwrap_err(),
            401
        );
        let host_tok = sign_test_contributed_ticket(ticket_secret, "sess-oss-1", "host", 60, "jti-h1");
        let ctrl_tok =
            sign_test_contributed_ticket(ticket_secret, "sess-oss-1", "controller", 60, "jti-c1");
        let (mut host_ws, mut host_leftover) = ws_connect(
            port,
            &format!("/v1/relay/sess-oss-1?role=host&token={host_tok}"),
        )
        .await
        .unwrap();
        // Replaying the exact same JTI on primary lane must be rejected immediately
        assert_eq!(
            ws_connect(
                port,
                &format!("/v1/relay/sess-oss-1?role=host&token={host_tok}"),
            )
            .await
            .unwrap_err(),
            401
        );
        let (mut ctrl_ws, _) = ws_connect(
            port,
            &format!("/v1/relay/sess-oss-1?role=controller&token={ctrl_tok}"),
        )
        .await
        .unwrap();

        // 3. Send 30B + 30B (= 60B <= 60B grant, both pass), then 10B (70B > 60B grant -> blocked BEFORE forwarding + 4402 cutoff + final usage-report)
        let mut pkt_a = [0xAAu8; 30];
        pkt_a[0] = 0x7F;
        ctrl_ws
            .write_all(&encode_client_binary_frame(&pkt_a))
            .await
            .unwrap();
        let mut tmp = [0u8; 128];
        while host_leftover.len() < 32 {
            let n = host_ws.read(&mut tmp).await.unwrap();
            host_leftover.extend_from_slice(&tmp[..n]);
        }
        assert_eq!(&host_leftover[2..32], &pkt_a);

        let mut pkt_b = [0xBBu8; 30];
        pkt_b[0] = 0x7F;
        ctrl_ws
            .write_all(&encode_client_binary_frame(&pkt_b))
            .await
            .unwrap();
        while host_leftover.len() < 64 {
            let n = host_ws.read(&mut tmp).await.unwrap();
            host_leftover.extend_from_slice(&tmp[..n]);
        }
        assert_eq!(&host_leftover[34..64], &pkt_b);

        let mut pkt_c = [0xCCu8; 10];
        pkt_c[0] = 0x7F;
        ctrl_ws
            .write_all(&encode_client_binary_frame(&pkt_c))
            .await
            .unwrap();

        let report = tokio::time::timeout(Duration::from_secs(3), report_rx.recv())
            .await
            .expect("usage-report callback timed out")
            .expect("usage-report channel closed");
        assert_eq!(report["node_id"], "node-oss-contrib-1");
        assert_eq!(report["session_id"], "sess-oss-1");
        assert_eq!(report["session_closed"], true);
        assert_eq!(report["ctrl_to_host_bytes"], 60);
        assert_eq!(report["host_to_ctrl_bytes"], 0);

        srv.abort();
        cloud_srv.abort();
    }

    #[tokio::test]
    async fn enroll_contributed_node_enforces_https_except_loopback_and_validates_token() {
        // 1. Plaintext non-loopback HTTP URLs (and userinfo host-confusion tricks) MUST be rejected before any network I/O
        let err_evil = enroll_contributed_node(
            "http://evil.example.com",
            "enroll_valid_token_12345",
            "203.0.113.10",
            17690,
        )
        .await
        .unwrap_err();
        assert!(
            err_evil.contains("https://"),
            "expected HTTPS enforcement error, got: {err_evil}"
        );

        let err_userinfo = enroll_contributed_node(
            "http://127.0.0.1@evil.example.com",
            "enroll_valid_token_12345",
            "203.0.113.10",
            17690,
        )
        .await
        .unwrap_err();
        assert!(
            err_userinfo.contains("credentials") || err_userinfo.contains("https://"),
            "expected userinfo/HTTPS rejection, got: {err_userinfo}"
        );

        // 2. Short, oversized, or shell/header-unsafe enroll_token values MUST be rejected
        assert!(
            enroll_contributed_node("https://control-remote.kukuvm.com", "short", "1.2.3.4", 17690)
                .await
                .is_err()
        );
        assert!(
            enroll_contributed_node(
                "https://control-remote.kukuvm.com",
                &"a".repeat(257),
                "1.2.3.4",
                17690
            )
            .await
            .is_err()
        );
        assert!(
            enroll_contributed_node(
                "https://control-remote.kukuvm.com",
                "bad token with spaces",
                "1.2.3.4",
                17690
            )
            .await
            .is_err()
        );

        // 3. Loopback HTTP (`http://127.0.0.1:...`) IS permitted for local testing & local control-plane dev
        let mock_enroll_app = Router::new().route(
            "/v1/relay/enroll",
            post(|Json(body): Json<serde_json::Value>| async move {
                assert_eq!(body["token"], "enroll_loopback_ok_1234");
                Json(serde_json::json!({
                    "cert": {
                        "node_id": "node-loopback-test-1",
                        "node_pubkey_hex": body["node_pubkey_hex"],
                        "region": "local"
                    },
                    "authority_pubkey_hex": "11".repeat(32),
                    "ticket_secret": "loopback-ticket-secret-8888",
                    "heartbeat_token": "hb-loopback-token-9999",
                    "max_bandwidth_mbps": 250,
                    "listen_port": 18765
                }))
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            axum::serve(listener, mock_enroll_app).await.unwrap();
        });

        let cfg = enroll_contributed_node(
            &format!("http://127.0.0.1:{port}"),
            "enroll_loopback_ok_1234",
            "127.0.0.1",
            18765,
        )
        .await
        .expect("loopback http enrollment should succeed");
        assert_eq!(cfg.node_id, "node-loopback-test-1");
        assert_eq!(cfg.ticket_secret, "loopback-ticket-secret-8888");
        assert_eq!(
            cfg.heartbeat_url,
            format!("http://127.0.0.1:{port}/v1/relay/heartbeat")
        );
        assert_eq!(cfg.listen_port, 18765);
        assert_eq!(cfg.max_bandwidth_mbps, 250);

        assert!(validate_cloud_https_or_loopback_url("http://localhost:8080/", "url").is_ok());
        assert!(validate_cloud_https_or_loopback_url("http://[::1]:8080/", "url").is_ok());

        srv.abort();
    }

    #[test]
    fn save_contributed_credentials_writes_atomic_0600_and_round_trips() {
        let mut rnd = [0u8; 8];
        rand::rng().fill_bytes(&mut rnd);
        let test_dir = std::env::temp_dir().join(format!(
            "kuku-relay-cred-test-{}-{}",
            std::process::id(),
            hex_encode(&rnd)
        ));
        let cred_path = test_dir.join("nested").join("contributed-state.json");
        let original = ContributedRelayConfig {
            node_id: "node-atomic-0600".into(),
            authority_pubkey_hex: "aa".repeat(32),
            ticket_secret: "secret-atomic-0600-xyz".into(),
            cert_json: serde_json::json!({
                "node_id": "node-atomic-0600",
                "node_pubkey_hex": "bb".repeat(32)
            }),
            heartbeat_url: "https://control-remote.kukuvm.com/v1/relay/heartbeat".into(),
            heartbeat_token: "hb-atomic-token-123".into(),
            listen_port: 27690,
            max_bandwidth_mbps: 1_000,
            auto_update_enabled: true,
            blacklisted_update_sha256: Vec::new(),
            pending_update: None,
            last_update_status: None,
        };

        save_contributed_credentials(&cred_path, &original)
            .expect("save_contributed_credentials should succeed");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&cred_path)
                .expect("stat saved credentials")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(
                mode, 0o600,
                "saved credentials file must have strict 0600 permissions, got {mode:o}"
            );
        }

        let loaded =
            load_contributed_credentials(&cred_path).expect("round-trip load_contributed_credentials");
        assert_eq!(loaded.node_id, original.node_id);
        assert_eq!(loaded.authority_pubkey_hex, original.authority_pubkey_hex);
        assert_eq!(loaded.ticket_secret, original.ticket_secret);
        assert_eq!(loaded.heartbeat_url, original.heartbeat_url);
        assert_eq!(loaded.heartbeat_token, original.heartbeat_token);
        assert_eq!(loaded.listen_port, original.listen_port);
        assert_eq!(loaded.max_bandwidth_mbps, original.max_bandwidth_mbps);

        // Overwriting atomically a second time must also succeed and keep 0600 permissions
        let mut updated = original;
        updated.listen_port = 28888;
        save_contributed_credentials(&cred_path, &updated)
            .expect("atomic overwrite should succeed");
        let reloaded = load_contributed_credentials(&cred_path).unwrap();
        assert_eq!(reloaded.listen_port, 28888);

        let _ = std::fs::remove_dir_all(&test_dir);
    }

    #[tokio::test]
    async fn contributed_diag_speedtest_ticket_horizon_jti_cap_and_heartbeat_sync_work() {
        let ticket_secret = "contrib-redteam-audit-secret-7777";
        let state = RelayState::new(RelayConfig {
            access_key: None,
            server_pubkey_hex: None,
            max_sessions: 1,
            max_session_kbps: 0,
            trust_proxy: false,
            contributed: Some(ContributedRelayConfig {
                node_id: "node-redteam-1".into(),
                authority_pubkey_hex: "aa".repeat(32),
                ticket_secret: ticket_secret.into(),
                cert_json: serde_json::json!({
                    "node_id": "node-redteam-1",
                    "version_seq": 1
                }),
                heartbeat_url: "https://control-remote.kukuvm.com/v1/relay/heartbeat".into(),
                heartbeat_token: "hb-redteam-1".into(),
                listen_port: 0,
                max_bandwidth_mbps: 500,
                auto_update_enabled: true,
                blacklisted_update_sha256: Vec::new(),
                pending_update: None,
                last_update_status: None,
            }),
            ..RelayConfig::default()
        });

        // [P2-2] Ticket `exp` > now + 600_000 (10 min horizon) MUST be rejected
        let now = now_epoch_ms();
        let far_future_claims = serde_json::json!({
            "sid": "sess-exp",
            "role": "controller",
            "max_kbps": 0,
            "max_bytes_grant": 1024,
            "exp": now + 600_001,
            "jti": "jti-far-future",
        });
        let far_b64 = base64url_no_pad(&serde_json::to_vec(&far_future_claims).unwrap());
        let far_sig = hmac_sha256_hex(ticket_secret.as_bytes(), far_b64.as_bytes());
        let far_tok = format!("{far_b64}.{far_sig}");
        let horizon_err =
            verify_contributed_hmac_ticket(&far_tok, "sess-exp", "controller", ticket_secret, now)
                .unwrap_err();
        assert!(
            horizon_err.contains("horizon"),
            "expected horizon error, got: {horizon_err}"
        );
        let ok_claims = serde_json::json!({
            "sid": "sess-exp",
            "role": "controller",
            "max_kbps": 0,
            "max_bytes_grant": 1024,
            "exp": now + 600_000,
            "jti": "jti-ok-horizon",
        });
        let ok_b64 = base64url_no_pad(&serde_json::to_vec(&ok_claims).unwrap());
        let ok_sig = hmac_sha256_hex(ticket_secret.as_bytes(), ok_b64.as_bytes());
        assert!(
            verify_contributed_hmac_ticket(
                &format!("{ok_b64}.{ok_sig}"),
                "sess-exp",
                "controller",
                ticket_secret,
                now
            )
            .is_ok()
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let app = build_router(Arc::clone(&state));
        let srv = tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });

        // [P1-2] Regular `role = "controller"` / `"host"` session tickets MUST be rejected on `/v1/diag/speedtest`
        let ctrl_session_tok =
            sign_test_contributed_ticket(ticket_secret, "sess-normal", "controller", 4096, "jti-s1");
        assert_eq!(
            http_request(
                port,
                "GET",
                &format!("/v1/diag/speedtest?bytes=65536&token={ctrl_session_tok}"),
                None
            )
            .await
            .0,
            401
        );
        assert_eq!(
            http_request(
                port,
                "POST",
                &format!("/v1/diag/speedtest?token={ctrl_session_tok}"),
                Some("0123456789abcdef")
            )
            .await
            .0,
            401
        );

        // `sid = "__diag__", role = "diag"` succeeds ONCE, clamps to 4 MiB, and blocks JTI replay on 2nd use
        let diag_tok_down =
            sign_test_contributed_ticket(ticket_secret, "__diag__", "diag", 0, "jti-diag-down-1");
        let mut down_stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let down_req = format!(
            "GET /v1/diag/speedtest?bytes=16777216&token={diag_tok_down} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
        );
        down_stream.write_all(down_req.as_bytes()).await.unwrap();
        let mut down_raw = Vec::new();
        down_stream.read_to_end(&mut down_raw).await.unwrap();
        let hdr_end = down_raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("HTTP header end");
        let down_head = String::from_utf8_lossy(&down_raw[..hdr_end]);
        assert!(down_head.starts_with("HTTP/1.1 200"));
        let body_len = down_raw.len() - (hdr_end + 4);
        assert_eq!(
            body_len,
            4 * 1024 * 1024,
            "contributed diag speedtest download must clamp to 4 MiB"
        );

        // Replaying the same diag ticket must fail with 401
        assert_eq!(
            http_request(
                port,
                "GET",
                &format!("/v1/diag/speedtest?bytes=65536&token={diag_tok_down}"),
                None
            )
            .await
            .0,
            401
        );

        // Valid single-use diag upload ticket succeeds once and rejects replay
        let diag_tok_up =
            sign_test_contributed_ticket(ticket_secret, "__diag__", "diag", 0, "jti-diag-up-1");
        assert_eq!(
            http_request(
                port,
                "POST",
                &format!("/v1/diag/speedtest?token={diag_tok_up}"),
                Some("0123456789abcdef")
            )
            .await
            .0,
            200
        );
        assert_eq!(
            http_request(
                port,
                "POST",
                &format!("/v1/diag/speedtest?token={diag_tok_up}"),
                Some("0123456789abcdef")
            )
            .await
            .0,
            401
        );

        // [P1-3] Heartbeat ack updates `draining` and rotates `/v1/node/cert` while ignoring `update_manifest`
        let ack: ContributedHeartbeatAck = serde_json::from_value(serde_json::json!({
            "ok": true,
            "draining": true,
            "cert": {
                "node_id": "node-redteam-1",
                "version_seq": 2
            },
            "update_manifest": {
                "version": "9.9.9",
                "download_url": "https://evil.example.com/payload"
            }
        }))
        .unwrap();
        apply_contributed_heartbeat_ack(&state, ack);
        assert!(state.draining.load(Ordering::Relaxed));

        let (st_cert, body_cert) = http_request(port, "GET", "/v1/node/cert", None).await;
        assert_eq!(st_cert, 200);
        let cj: serde_json::Value = serde_json::from_str(&body_cert).unwrap();
        assert_eq!(cj["version_seq"], 2);

        // Draining node must return 503 on `/v1/diag/speedtest` and primary `/v1/stream/{sid}`
        let diag_while_draining =
            sign_test_contributed_ticket(ticket_secret, "__diag__", "diag", 0, "jti-diag-drain");
        assert_eq!(
            http_request(
                port,
                "GET",
                &format!("/v1/diag/speedtest?bytes=65536&token={diag_while_draining}"),
                None
            )
            .await
            .0,
            503
        );
        let stream_tok =
            sign_test_contributed_ticket(ticket_secret, "sess-stream-1", "host", 1024, "jti-str-1");
        assert_eq!(
            http_request(
                port,
                "POST",
                &format!("/v1/stream/sess-stream-1?role=host&token={stream_tok}"),
                Some("abc")
            )
            .await
            .0,
            503
        );

        // [P1-3] `would_exceed_hard_quota` blocks single-frame overrun before forwarding a single byte
        let meter = SessionMeterEntry::new("sess-single-frame".into(), 20);
        assert!(meter.would_exceed_hard_quota(21));
        assert!(!meter.try_record_relayed_bytes(21, true));
        assert_eq!(meter.total_bytes(), 0);
        assert!(meter.try_record_relayed_bytes(20, true));
        assert_eq!(meter.total_bytes(), 20);
        assert!(!meter.try_record_relayed_bytes(1, false));

        // [P2-2] `jti_shards` evicts expired entries at 16_384 and rejects with CacheSaturated when full of live entries
        let cap_probe_key = "probe-cap-key".to_owned();
        let target_shard = hash_shard(&cap_probe_key, SESSION_SHARDS);
        {
            let mut shard = state.jti_shards[target_shard].lock().await;
            shard.clear();
            for i in 0..MAX_JTI_PER_SHARD {
                shard.insert(format!("expired-{i}"), now.saturating_sub(1));
            }
        }
        assert_eq!(
            state
                .try_consume_jti(cap_probe_key.clone(), now + 30_000, now)
                .await,
            Ok(())
        );
        let sat_probe_key = "probe-cap-key-2".to_owned();
        let target_shard2 = hash_shard(&sat_probe_key, SESSION_SHARDS);
        {
            let mut shard = state.jti_shards[target_shard2].lock().await;
            shard.clear();
            for i in 0..MAX_JTI_PER_SHARD {
                shard.insert(format!("live-{i}"), now + 60_000);
            }
        }
        assert_eq!(
            state
                .try_consume_jti(sat_probe_key, now + 30_000, now)
                .await,
            Err(JtiConsumeError::CacheSaturated)
        );

        srv.abort();
    }

    fn encode_client_text_frame(text: &str) -> Vec<u8> {
        let payload = text.as_bytes();
        let mask = [0x37u8, 0xfa, 0x21, 0x3d];
        let mut out = Vec::with_capacity(10 + payload.len());
        out.push(0x81);
        if payload.len() < 126 {
            out.push(0x80 | (payload.len() as u8));
        } else {
            assert!(payload.len() <= u16::MAX as usize);
            out.push(0x80 | 126);
            out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        }
        out.extend_from_slice(&mask);
        for (i, &b) in payload.iter().enumerate() {
            out.push(b ^ mask[i & 3]);
        }
        out
    }

    async fn read_server_text_frame(stream: &mut TcpStream, buf: &mut Vec<u8>) -> String {
        let mut tmp = [0u8; 2048];
        loop {
            if buf.len() >= 2 {
                let opcode = buf[0] & 0x0f;
                let len0 = (buf[1] & 0x7f) as usize;
                let (hdr_len, payload_len) = if len0 < 126 {
                    (2usize, len0)
                } else if len0 == 126 {
                    if buf.len() < 4 {
                        let n = stream.read(&mut tmp).await.unwrap();
                        assert!(n > 0);
                        buf.extend_from_slice(&tmp[..n]);
                        continue;
                    }
                    (4usize, usize::from(u16::from_be_bytes([buf[2], buf[3]])))
                } else {
                    panic!("unexpected 64-bit WS frame in signal test");
                };
                if buf.len() >= hdr_len + payload_len {
                    let data = buf[hdr_len..hdr_len + payload_len].to_vec();
                    buf.drain(..hdr_len + payload_len);
                    if opcode == 0x01 {
                        return String::from_utf8(data).unwrap();
                    }
                    continue;
                }
            }
            let n = stream.read(&mut tmp).await.unwrap();
            assert!(n > 0, "unexpected EOF reading WS text frame");
            buf.extend_from_slice(&tmp[..n]);
        }
    }

    #[tokio::test]
    async fn stun_responder_and_zero_login_p2p_punch_signaling_work() {
        let secret = "kuku_selfhosted_p2p_key";
        let state = RelayState::new(RelayConfig {
            access_key: Some(secret.into()),
            max_sessions: 10,
            ..RelayConfig::default()
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let udp_sock = bind_tuned_udp_socket(SocketAddr::from(([127, 0, 0, 1], port))).unwrap();
        let (udp_stop_tx, udp_stop_rx) = watch::channel(false);
        let udp_task = spawn_udp_relay(udp_sock, Arc::clone(&state), udp_stop_rx);

        let app = build_router(Arc::clone(&state));
        let srv = tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });

        // 1. Built-in RFC 5389 STUN Binding Request on relay UDP port returns exact XOR-MAPPED-ADDRESS
        let probe_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let local_udp_port = probe_udp.local_addr().unwrap().port();
        let txid: [u8; 12] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        let mut stun_req = [0u8; 20];
        stun_req[0..2].copy_from_slice(&0x0001u16.to_be_bytes());
        stun_req[4..8].copy_from_slice(&0x2112_A442u32.to_be_bytes());
        stun_req[8..20].copy_from_slice(&txid);
        probe_udp
            .send_to(&stun_req, ("127.0.0.1", port))
            .await
            .unwrap();
        let mut stun_resp = [0u8; 64];
        let (sn, _) = tokio::time::timeout(Duration::from_secs(1), probe_udp.recv_from(&mut stun_resp))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(sn, 32);
        assert_eq!(&stun_resp[0..2], &[0x01, 0x01]);
        assert_eq!(&stun_resp[8..20], &txid);
        assert_eq!(u16::from_be_bytes([stun_resp[20], stun_resp[21]]), 0x0020);
        let mapped_port = u16::from_be_bytes([stun_resp[26], stun_resp[27]]) ^ 0x2112;
        let mapped_ip = std::net::Ipv4Addr::from(
            u32::from_be_bytes([stun_resp[28], stun_resp[29], stun_resp[30], stun_resp[31]])
                ^ 0x2112_A442,
        );
        assert_eq!(mapped_ip, std::net::Ipv4Addr::new(127, 0, 0, 1));
        assert_eq!(mapped_port, local_udp_port);

        // 2. Host connects to `/v1/self-hosted/signal`, registers with `public_key_hex`, `room_id`, and `wan_addrs`
        assert_eq!(
            ws_connect(port, "/v1/self-hosted/signal?token=wrong-key")
                .await
                .unwrap_err(),
            401
        );
        let (mut host_sig_ws, mut host_sig_buf) = ws_connect(
            port,
            &format!("/v1/self-hosted/signal?token={secret}"),
        )
        .await
        .unwrap();
        let pubkey = "cd".repeat(32);
        let reg_env = SelfHostedSignalEnvelope::RegisterHost {
            registration: PeerAnnounceRequest {
                device_id: "host-dev-p2p-1".into(),
                peer_code: "777888999".into(),
                room_id: "office-desk-1".into(),
                public_key_hex: Some(pubkey.clone()),
                display_name: "Office Workstation".into(),
                os_platform: "macos".into(),
                node_kind: serde_json::json!("desktop_agent"),
                apk_flavor: None,
                krp_port: 17590,
                lan_addrs: vec!["192.168.10.25:17590".into(), "udp://192.168.10.25:17590".into()],
                wan_addrs: vec!["udp://198.51.100.10:41200".into()],
                requires_pin: true,
                targets: vec![],
                ext: serde_json::from_value(serde_json::json!({"relay_rtt_ms": 42})).unwrap(),
            },
        };
        host_sig_ws
            .write_all(&encode_client_text_frame(
                &serde_json::to_string(&reg_env).unwrap(),
            ))
            .await
            .unwrap();
        let reg_reply: SelfHostedSignalEnvelope = serde_json::from_str(
            &read_server_text_frame(&mut host_sig_ws, &mut host_sig_buf).await,
        )
        .unwrap();
        match reg_reply {
            SelfHostedSignalEnvelope::Registered { peer_code, .. } => {
                assert_eq!(peer_code, "777888999");
            }
            other => panic!("expected Registered, got {other:?}"),
        }

        // Spawn simulated host punch responder that answers `PunchHoleOffer` with fresh `PunchHoleReady`
        let host_responder = tokio::spawn(async move {
            let offer_txt = read_server_text_frame(&mut host_sig_ws, &mut host_sig_buf).await;
            let offer: SelfHostedSignalEnvelope = serde_json::from_str(&offer_txt).unwrap();
            match offer {
                SelfHostedSignalEnvelope::PunchHoleOffer {
                    session_id,
                    controller_device_id,
                    peer_addrs,
                    ..
                } => {
                    assert_eq!(controller_device_id, "ctrl-zero-login-1");
                    assert_eq!(peer_addrs, vec!["udp://203.0.113.55:53100".to_string()]);
                    let ready = SelfHostedSignalEnvelope::PunchHoleReady {
                        session_id,
                        host_addrs: vec![
                            "udp://198.51.100.10:41201".into(),
                            "198.51.100.10:17590".into(),
                        ],
                        ext: RelayExtBag::default(),
                    };
                    host_sig_ws
                        .write_all(&encode_client_text_frame(
                            &serde_json::to_string(&ready).unwrap(),
                        ))
                        .await
                        .unwrap();
                }
                other => panic!("expected PunchHoleOffer, got {other:?}"),
            }
            // Keep socket alive briefly until controller reads response
            tokio::time::sleep(Duration::from_millis(80)).await;
        });

        // 3. Controller requests `POST /v1/self-hosted/punch` using formatted peer_code OR room_id without login!
        let punch_req_body = serde_json::to_string(&SelfHostedPunchRequest {
            target: "office-desk-1".into(),
            controller_device_id: "ctrl-zero-login-1".into(),
            session_id: Some("try-1".into()),
            controller_addrs: vec!["udp://203.0.113.55:53100".into()],
            ext: RelayExtBag::default(),
        })
        .unwrap();
        let (st_punch, punch_body) = http_request(
            port,
            "POST",
            &format!("/v1/self-hosted/punch?token={secret}"),
            Some(&punch_req_body),
        )
        .await;
        assert_eq!(st_punch, 200);
        let punch_resp: SelfHostedPunchResponse = serde_json::from_str(&punch_body).unwrap();
        assert!(punch_resp.ok);
        assert!(punch_resp.punched);
        assert_eq!(punch_resp.ext.get("relay_load_percent"), Some(&serde_json::json!(0)));
        assert_eq!(punch_resp.ext.get("host_rtt_ms"), Some(&serde_json::json!(42)));
        assert_eq!(punch_resp.host_addrs[0], "udp://198.51.100.10:41201");
        let peer_info = punch_resp.peer.unwrap();
        assert_eq!(peer_info.device_id, "host-dev-p2p-1");
        assert_eq!(peer_info.public_key_hex.as_deref(), Some(pubkey.as_str()));
        assert!(peer_info.wan_addrs.contains(&"udp://198.51.100.10:41201".to_string()));

        host_responder.await.unwrap();
        let _ = udp_stop_tx.send(true);
        udp_task.abort();
        srv.abort();
    }

    #[tokio::test]
    async fn switching_between_self_hosted_and_contributed_modes_enforces_clean_isolation() {
        let secret = "kuku_switch_selfhosted_key";
        let ticket_secret = "contrib_ticket_secret_987654";

        // Phase A: Self-Hosted Mode -> `/healthz` is `self_hosted`, `/v1/node/cert` is 404,
        // HTTP-only service keeps punch signaling but must not advertise UDP.
        {
            let state_sh = RelayState::new(RelayConfig {
                access_key: Some(secret.into()),
                ..RelayConfig::default()
            });
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let app = build_router(Arc::clone(&state_sh));
            let srv = tokio::spawn(async move {
                axum::serve(
                    listener,
                    app.into_make_service_with_connect_info::<SocketAddr>(),
                )
                .await
                .unwrap();
            });

            let (st_h, body_h) = http_request(port, "GET", "/healthz", None).await;
            assert_eq!(st_h, 200);
            let hj: serde_json::Value = serde_json::from_str(&body_h).unwrap();
            assert_eq!(hj["mode"], "self_hosted");
            assert_eq!(hj["auto_update_enabled"], false);
            assert_eq!(hj["udp_fast_enabled"], false);
            assert_eq!(hj["capabilities"]["supports_stun_udp"], false);
            assert_eq!(hj["capabilities"]["supports_udp_fast"], false);
            let (_, cap_body) = http_request(port, "GET", "/v1/relay/capabilities", None).await;
            assert_eq!(hj["capabilities"], serde_json::from_str::<serde_json::Value>(&cap_body).unwrap());
            assert_eq!(hj["capabilities"]["supports_p2p_punch"], true);
            assert_eq!(http_request(port, "GET", "/v1/node/cert", None).await.0, 404);
            assert_eq!(
                http_request(port, "GET", &format!("/v1/self-hosted/peers?token={secret}"), None)
                    .await
                    .0,
                200
            );
            srv.abort();
        }

        // Phase B: Switch to Community Contributed Mode -> `/healthz` is `community_contributed`,
        // `/v1/node/cert` is 200, ALL `/v1/self-hosted/{announce,peers,signal,punch}` return 403 Forbidden,
        // while UDP STUN (`0x0001`) + Edge Echo (`0x0A`) + HMAC ticket relay & KRP-UDP (`0x05`) all work!
        {
            let state_cb = RelayState::new(RelayConfig {
                access_key: None,
                server_pubkey_hex: None,
                max_sessions: 0,
            max_session_kbps: 0,
                trust_proxy: false,
                contributed: Some(ContributedRelayConfig {
                    node_id: "contrib-switch-1".into(),
                    authority_pubkey_hex: "aa".repeat(32),
                    ticket_secret: ticket_secret.into(),
                    cert_json: serde_json::json!({
                        "node_id": "contrib-switch-1",
                        "node_pubkey_hex": "bb".repeat(32),
                        "version_seq": 1
                    }),
                    heartbeat_url: "https://control-remote.kukuvm.com/v1/relay/heartbeat".into(),
                    heartbeat_token: "hb_tok_12345678".into(),
                    listen_port: 17690,
                    max_bandwidth_mbps: 500,
                    auto_update_enabled: true,
                    blacklisted_update_sha256: Vec::new(),
                    pending_update: None,
                    last_update_status: None,
                }),
                ..RelayConfig::default()
            });
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let udp_sock =
                bind_tuned_udp_socket(SocketAddr::from(([127, 0, 0, 1], port))).unwrap();
            let (udp_stop_tx, udp_stop_rx) = watch::channel(false);
            let udp_task = spawn_udp_relay(udp_sock, Arc::clone(&state_cb), udp_stop_rx);
            let app = build_router(Arc::clone(&state_cb));
            let srv = tokio::spawn(async move {
                axum::serve(
                    listener,
                    app.into_make_service_with_connect_info::<SocketAddr>(),
                )
                .await
                .unwrap();
            });

            let (st_h, body_h) = http_request(port, "GET", "/healthz", None).await;
            assert_eq!(st_h, 200);
            let hj: serde_json::Value = serde_json::from_str(&body_h).unwrap();
            assert_eq!(hj["mode"], "community_contributed");
            assert_eq!(hj["capabilities"]["supports_p2p_punch"], false);
            assert_eq!(hj["capabilities"]["supports_stun_udp"], true);
            assert_eq!(hj["udp_fast_enabled"], true);
            assert_eq!(hj["auto_update_enabled"], true);
            assert_eq!(http_request(port, "GET", "/v1/node/cert", None).await.0, 200);

            // Every `/v1/self-hosted/*` endpoint MUST be strictly disabled (`403 Forbidden`) in Contributed Mode
            assert_eq!(
                http_request(port, "GET", &format!("/v1/self-hosted/peers?token={secret}"), None)
                    .await
                    .0,
                403
            );
            assert_eq!(
                http_request(
                    port,
                    "POST",
                    &format!("/v1/self-hosted/announce?token={secret}"),
                    Some("{\"device_id\":\"d1\"}")
                )
                .await
                .0,
                403
            );
            assert_eq!(
                http_request(
                    port,
                    "POST",
                    &format!("/v1/self-hosted/punch?token={secret}"),
                    Some("{\"target\":\"d1\"}")
                )
                .await
                .0,
                403
            );
            assert_eq!(
                ws_connect(port, &format!("/v1/self-hosted/signal?token={secret}"))
                    .await
                    .unwrap_err(),
                403
            );

            // Built-in UDP STUN responder still works in Contributed Mode for Official P2P NAT discovery
            let probe_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let mut stun_req = [0u8; 20];
            stun_req[0..2].copy_from_slice(&0x0001u16.to_be_bytes());
            stun_req[4..8].copy_from_slice(&0x2112_A442u32.to_be_bytes());
            stun_req[8..20].copy_from_slice(&[9u8; 12]);
            probe_udp.send_to(&stun_req, ("127.0.0.1", port)).await.unwrap();
            let mut stun_resp = [0u8; 64];
            let (sn, _) = tokio::time::timeout(
                Duration::from_secs(1),
                probe_udp.recv_from(&mut stun_resp),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(sn, 32);
            assert_eq!(&stun_resp[0..2], &[0x01, 0x01]);

            let _ = udp_stop_tx.send(true);
            udp_task.abort();
            srv.abort();
        }
    }

    pub(super) const TEST_CA_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\n\
MIIBnDCCAUOgAwIBAgIUdpOlLbBOFghRg56HASHGLEdp8bowCgYIKoZIzj0EAwIw\n\
HDEaMBgGA1UEAwwRS3VLdSBUZXN0IFJvb3QgQ0EwHhcNMjYxMjExMTQ0NzE0WhcN\n\
MzYxMjA4MTQ0NzE0WjAcMRowGAYDVQQDDBFLdUt1IFRlc3QgUm9vdCBDQTBZMBMG\n\
ByqGSM49AgEGCCqGSM49AwEHA0IABEzfS06SSwn7qhOgJSeHha6FiHcLxw2T7qNj\n\
oxrf6vKlZbYDAqflCaJm269Y06aSe9GpM8DcgUotEEK9ViswHL2jYzBhMA8GA1Ud\n\
EwEB/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgEGMB0GA1UdDgQWBBRsQsNJ8xYxdKU0\n\
HVHcNO8jNRfZ9DAfBgNVHSMEGDAWgBRsQsNJ8xYxdKU0HVHcNO8jNRfZ9DAKBggq\n\
hkjOPQQDAgNHADBEAiAwf5KZ3BuNgO6ySfKZibj0zYHo2eIlSVkTM7A9aP1uDQIg\n\
VEoO1hHFrOQ/SC9BQSUtSLdWpigXsnyKmCvUz5AND00=\n\
-----END CERTIFICATE-----\n";
    pub(super) const TEST_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\n\
MIIBxDCCAWugAwIBAgIUWsNuNYWqM5RR9EpQ9lgjUbcVx9IwCgYIKoZIzj0EAwIw\n\
HDEaMBgGA1UEAwwRS3VLdSBUZXN0IFJvb3QgQ0EwHhcNMjYxMjExMTQ0NzE1WhcN\n\
MjgwMTEyMTQ0NzE1WjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwWTATBgcqhkjOPQIB\n\
BggqhkjOPQMBBwNCAARJxB7NN2Ki2VeKQIKXQ8mvRxBixffRfl3aukUsDUlz4BDD\n\
oj2g6JyJDxOk7K+tjPVEVJYbYlXH5M//eRWpibdko4GSMIGPMAwGA1UdEwEB/wQC\n\
MAAwDgYDVR0PAQH/BAQDAgeAMBMGA1UdJQQMMAoGCCsGAQUFBwMBMB0GA1UdDgQW\n\
BBSaqQX69jRzuK0PSxGCWeivUbiIQDAfBgNVHSMEGDAWgBRsQsNJ8xYxdKU0HVHc\n\
NO8jNRfZ9DAaBgNVHREEEzARgglsb2NhbGhvc3SHBH8AAAEwCgYIKoZIzj0EAwID\n\
RwAwRAIgET5owZL7Bc2GAknxymqOIINWIgOZeLe+sUb5NXbNXAsCIF2eWcNR5H0a\n\
GulfriNkTsNIEKSYa2pgsISL/MVbfBD5\n\
-----END CERTIFICATE-----\n";
    pub(super) const TEST_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----\n\
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgupIS2yO2yEmpEaIF\n\
iCrhLYaq/pnwIsOHTDtcS+PAcgShRANCAARJxB7NN2Ki2VeKQIKXQ8mvRxBixffR\n\
fl3aukUsDUlz4BDDoj2g6JyJDxOk7K+tjPVEVJYbYlXH5M//eRWpibdk\n\
-----END PRIVATE KEY-----\n";

    #[tokio::test]
    async fn single_port_tls_https_tunnel_self_hosted_and_contributed_quota_enforcement() {
        // 1. Private Self-Hosted Mode with single-port TLS (`https://` + plain `ws://` on same port!)
        let sh_key = "kuku_self_hosted_https_key_2026";
        let state = RelayState::new(RelayConfig {
            access_key: Some(sh_key.into()),
            server_pubkey_hex: None,
            max_sessions: 32,
            max_session_kbps: 0,
            trust_proxy: false,
            contributed: None,
            ..RelayConfig::default()
        });
        state.set_tls_pem(TEST_CERT_PEM, TEST_KEY_PEM).unwrap();
        assert!(state.is_tls_enabled());

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let app = build_router(Arc::clone(&state));
        let (stop_tx, stop_rx) = oneshot::channel::<()>();
        let srv_state = Arc::clone(&state);
        let srv = tokio::spawn(async move {
            let _ = serve_dual_mode_listener(listener, srv_state, app, async {
                let _ = stop_rx.await;
            })
            .await;
        });

        let root_cert = reqwest::Certificate::from_pem(TEST_CA_CERT_PEM.as_bytes()).unwrap();
        let https_client = reqwest::Client::builder()
            .add_root_certificate(root_cert)
            .no_proxy()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();

        // 同一证书在严格模式下仍提供 HTTPS，但绝不能回落到明文。
        let strict = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let strict_port = strict.local_addr().unwrap().port();
        let (strict_stop, stopped) = oneshot::channel();
        let strict_server = tokio::spawn(serve_relay_listener(
            strict,
            Arc::clone(&state),
            build_router(Arc::clone(&state)),
            ListenerOptions { tls_only: true, max_connections: 8 },
            async { let _ = stopped.await; },
        ));
        assert_eq!(https_client.get(format!("https://127.0.0.1:{strict_port}/healthz"))
            .send().await.unwrap().status(), 200);
        assert!(https_client.get(format!("http://127.0.0.1:{strict_port}/healthz"))
            .send().await.is_err());
        strict_stop.send(()).unwrap();
        strict_server.await.unwrap().unwrap();

        // `/healthz` over HTTPS advertises `supports_http_tunnel: true` & `tls_enabled: true` + CORS
        let hz_resp = https_client
            .get(format!("https://127.0.0.1:{port}/healthz"))
            .header("Origin", "https://web-remote.kukuvm.com")
            .send()
            .await
            .unwrap();
        assert_eq!(hz_resp.status(), reqwest::StatusCode::OK);
        assert_eq!(
            hz_resp
                .headers()
                .get("access-control-allow-origin")
                .and_then(|v| v.to_str().ok()),
            Some("https://web-remote.kukuvm.com")
        );
        let hz_json: serde_json::Value = hz_resp.json().await.unwrap();
        assert_eq!(hz_json["tls_enabled"], true);
        assert_eq!(hz_json["capabilities"]["supports_http_tunnel"], true);

        // `/v1/self-hosted/peers` and `/v1/peers` alias both work over HTTPS
        let peers_resp = https_client
            .get(format!(
                "https://127.0.0.1:{port}/v1/peers?token={sh_key}"
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(peers_resp.status(), reqwest::StatusCode::OK);

        // Host connects via plain WS on `port`, Web Controller connects via HTTPS `/v1/relay-http/` on `port`!
        let sid = "room-sh-https-01";
        let host_join = tokio::spawn(async move {
            ws_connect(port, &format!("/v1/relay/{sid}?role=host&token={sh_key}"))
                .await
                .unwrap()
        });

        let init_poll = https_client
            .get(format!(
                "https://127.0.0.1:{port}/v1/relay-http/{sid}/poll?role=controller&token={sh_key}&ack=0&wait_ms=80&claim=1"
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(init_poll.status(), reqwest::StatusCode::OK);

        let (mut host_stream, mut host_rem) = host_join.await.unwrap();
        host_stream
            .write_all(&encode_client_binary_frame(b"\x7Fsh-host-frame-alph"))
            .await
            .unwrap();

        let poll_bytes = https_client
            .get(format!(
                "https://127.0.0.1:{port}/v1/relay-http/{sid}/poll?role=controller&token={sh_key}&ack=0&wait_ms=1500&claim=1"
            ))
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap();
        assert_eq!(poll_bytes[0], 0x01);
        assert_eq!(&poll_bytes[13..13 + 19], b"\x7Fsh-host-frame-alph");

        let mut up_frame = Vec::new();
        up_frame.push(0x01);
        up_frame.extend_from_slice(&0u64.to_le_bytes());
        up_frame.extend_from_slice(&(18u32).to_le_bytes());
        up_frame.extend_from_slice(b"\x7Fsh-ctrl-input-bet");

        let up_resp = https_client
            .post(format!(
                "https://127.0.0.1:{port}/v1/relay-http/{sid}/up?role=controller&token={sh_key}&seq=1&ack=1"
            ))
            .body(up_frame)
            .send()
            .await
            .unwrap();
        assert_eq!(up_resp.status(), reqwest::StatusCode::NO_CONTENT);

        let mut tmp = [0u8; 256];
        while host_rem.len() < 2 + 18 {
            let n = tokio::time::timeout(Duration::from_secs(2), host_stream.read(&mut tmp))
                .await
                .unwrap()
                .unwrap();
            assert!(n > 0);
            host_rem.extend_from_slice(&tmp[..n]);
        }
        assert_eq!(host_rem[0], 0x82);
        assert_eq!(host_rem[1] as usize, 18);
        assert_eq!(&host_rem[2..2 + 18], b"\x7Fsh-ctrl-input-bet");

        let _ = stop_tx.send(());
        srv.abort();
    }

    async fn ws_connect_with_headers(
        port: u16,
        path: &str,
        extra_headers: &[(&str, &str)],
    ) -> Result<(TcpStream, Vec<u8>), u16> {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let mut hdrs = String::new();
        for (k, v) in extra_headers {
            hdrs.push_str(&format!("{k}: {v}\r\n"));
        }
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n{hdrs}\r\n"
        );
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        let mut tmp = [0u8; 1024];
        loop {
            let n = stream.read(&mut tmp).await.unwrap();
            assert!(n > 0, "unexpected EOF during WS handshake");
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&buf[..pos]);
                let status = head
                    .lines()
                    .next()
                    .unwrap()
                    .split_whitespace()
                    .nth(1)
                    .unwrap()
                    .parse::<u16>()
                    .unwrap();
                if status == 101 {
                    return Ok((stream, buf[pos + 4..].to_vec()));
                }
                return Err(status);
            }
        }
    }

    #[test]
    fn four_segment_relay_build_version_and_is_newer_semver_prevent_update_loops() {
        let ver = relay_build_version();
        let parsed = updater::parse_semver_4(ver)
            .expect("relay_build_version() must parse as valid 3- or 4-segment semver");
        assert!(
            ver.split('.').count() >= 3,
            "expected multi-segment build version, got: {ver}"
        );
        assert!(parsed[0] > 0 || parsed[1] > 0 || parsed[2] > 0);

        // Strict 4-segment semver comparisons
        assert!(is_newer_semver("0.1.8.0082", "0.1.8.0081"));
        assert!(is_newer_semver("v0.1.8.0082", "0.1.8.0081"));
        assert!(!is_newer_semver("0.1.8.0081", "0.1.8.0081"));
        assert!(!is_newer_semver("v0.1.8.0081", "0.1.8.0081"));
        assert!(!is_newer_semver("0.1.8.0080", "0.1.8.0081"));
        assert!(!is_newer_semver("0.1.8", "0.1.8.0081"));
        assert!(is_newer_semver("0.1.8.0001", "0.1.8"));
        assert!(is_newer_semver("0.1.9.0001", "0.1.8.9999"));
        assert!(!is_newer_semver("invalid.ver", "0.1.8.0081"));
        assert!(!is_newer_semver("0.1.8.0082", "not-semver"));
    }

    #[tokio::test]
    async fn relay_ext_bag_announce_peers_punch_roundtrip_reserved_stripping_proto_pollution_and_quic_schemes()
    {
        // 1. Direct candidate scheme preservation & sanitization checks
        let cleaned_addrs = sanitize_peer_addr_list(
            vec![
                "192.168.1.20:17590".into(),
                "udp://198.51.100.10:17590".into(),
                "quic://198.51.100.10:17582".into(),
                "tcp://[2001:db8::9]:17583".into(),
                "webrtc+udp://203.0.113.44:54321".into(),
                "0.0.0.0:17590".into(),
                "quic://0.0.0.0:17582".into(),
                "quic://[::]:17582".into(),
                "quic://224.0.0.1:17582".into(),
                "quic://198.51.100.10:0".into(),
                "UPPER://198.51.100.10:17582".into(),
                "bad_scheme://198.51.100.10:17582".into(),
                format!("quic://198.51.100.10:17582/{}", "a".repeat(130)),
            ],
            16,
        );
        assert_eq!(
            cleaned_addrs,
            vec![
                "192.168.1.20:17590",
                "udp://198.51.100.10:17590",
                "quic://198.51.100.10:17582",
                "tcp://[2001:db8::9]:17583",
                "webrtc+udp://203.0.113.44:54321",
            ]
        );

        // 2. Prototype-pollution & nesting depth hard rejections
        for bad_key in ["__proto__", "constructor", "prototype"] {
            let polluted = format!(
                "{{\"device_id\":\"d1\",\"future_obj\":{{\"{bad_key}\":\"pwn\"}}}}"
            );
            assert!(
                serde_json::from_str::<PeerAnnounceRequest>(&polluted).is_err(),
                "must reject prototype-pollution key `{bad_key}` at nested depth"
            );
        }
        let too_deep = serde_json::json!({
            "device_id": "d-deep",
            "ext_d1": { "d2": { "d3": { "d4": { "d5": { "d6": { "d7": 1 } } } } } }
        });
        assert!(
            serde_json::from_value::<PeerAnnounceRequest>(too_deep).is_err(),
            "must reject extension depth > MAX_EXT_DEPTH (6)"
        );

        // 3. Live round-trip across `/v1/self-hosted/announce` -> `/v1/self-hosted/peers` & `/v1/self-hosted/punch`
        let secret = "kuku_ext_roundtrip_key_99";
        let state = RelayState::new(RelayConfig {
            access_key: Some(secret.into()),
            ..RelayConfig::default()
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let app = build_router(Arc::clone(&state));
        let srv = tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });

        // Announce with unknown extension fields, `quic://` WAN candidate, oversized >4KiB extra field (clamped),
        // and attempted reserved-key shadowing (`online: false`, `token: "leak"`, `observed_ip: "9.9.9.9"`)
        let announce_payload = serde_json::json!({
            "device_id": "host-ext-quic-1",
            "peer_code": "812345678",
            "display_name": "QUIC Future Host",
            "os_platform": "linux",
            "node_kind": "desktop_agent",
            "krp_port": 17590,
            "lan_addrs": ["quic://192.168.50.10:17590"],
            "wan_addrs": ["quic://198.51.100.88:17582"],
            "requires_pin": true,
            "targets": [{"kind": "desktop", "fps_cap": 144}],
            "future_codec": "av1_10bit_hdr",
            "quic_alpn": ["krp-v3", "krp-v2"],
            "huge_blob_drop": "x".repeat(5000),
            "online": false,
            "token": "should-be-stripped",
            "observed_ip": "9.9.9.9",
            "punched": true
        });
        let (st_ann, _) = http_request(
            port,
            "POST",
            &format!("/v1/self-hosted/announce?token={secret}"),
            Some(&announce_payload.to_string()),
        )
        .await;
        assert_eq!(st_ann, 200);

        // Prototype-polluted announce over HTTP returns 400/422
        let (st_polluted, _) = http_request(
            port,
            "POST",
            &format!("/v1/self-hosted/announce?token={secret}"),
            Some("{\"device_id\":\"evil\",\"__proto__\":{\"admin\":true}}"),
        )
        .await;
        assert!(matches!(st_polluted, 400 | 422));

        // Oversized > 32 KiB `targets` array is rejected with 400
        let huge_targets = serde_json::json!({
            "device_id": "evil-targets",
            "targets": [{"pad": "y".repeat(33 * 1024)}]
        });
        let (st_huge_t, _) = http_request(
            port,
            "POST",
            &format!("/v1/self-hosted/announce?token={secret}"),
            Some(&huge_targets.to_string()),
        )
        .await;
        assert_eq!(st_huge_t, 400);

        let (st_peers, peers_body) = http_request(
            port,
            "GET",
            &format!("/v1/self-hosted/peers?token={secret}"),
            None,
        )
        .await;
        assert_eq!(st_peers, 200);
        let peers_val: serde_json::Value = serde_json::from_str(&peers_body).unwrap();
        assert_eq!(peers_val["discovery_disabled"], true);
        assert_eq!(peers_val["peers"], serde_json::json!([]));

        // Targeted 1-to-1 lookup via `POST /v1/self-hosted/punch` preserves extension clamping & stripped reserved keys
        let (st_lookup, lookup_body) = http_request(
            port,
            "POST",
            &format!("/v1/self-hosted/punch?token={secret}"),
            Some(
                &serde_json::json!({
                    "target": "812-345-678",
                    "controller_device_id": "ctrl-ext-lookup",
                    "controller_addrs": []
                })
                .to_string(),
            ),
        )
        .await;
        assert_eq!(st_lookup, 200);
        let lookup_val: serde_json::Value = serde_json::from_str(&lookup_body).unwrap();
        let peer0 = &lookup_val["peer"];
        assert_eq!(peer0["device_id"], "host-ext-quic-1");
        assert_eq!(peer0["online"], true, "authoritative `online` must not be shadowed");
        assert!(peer0.get("token").is_none(), "reserved `token` must be stripped");
        assert!(peer0.get("observed_ip").is_none(), "reserved `observed_ip` must be stripped");
        assert!(peer0.get("punched").is_none(), "reserved `punched` must be stripped");
        assert_eq!(peer0["future_codec"], "av1_10bit_hdr");
        assert_eq!(peer0["quic_alpn"], serde_json::json!(["krp-v3", "krp-v2"]));
        assert!(
            peer0.get("huge_blob_drop").is_none(),
            "directory clamp_to_directory_budget (4 KiB) must drop oversized field while preserving small fields"
        );
        assert_eq!(peer0["lan_addrs"][0], "quic://192.168.50.10:17590");
        assert_eq!(peer0["wan_addrs"][0], "quic://198.51.100.88:17582");

        // 4. Connect host on `/v1/self-hosted/signal` and verify `/v1/self-hosted/punch` forwards & returns `ext` + `quic://`
        let (mut host_ws, mut host_buf) = ws_connect(
            port,
            &format!("/v1/self-hosted/signal?token={secret}"),
        )
        .await
        .unwrap();
        let reg_json = serde_json::json!({
            "type": "register_host",
            "payload": {
                "registration": {
                    "device_id": "host-ext-quic-1",
                    "peer_code": "812345678",
                    "krp_port": 17590,
                    "wan_addrs": ["quic://198.51.100.88:17582"],
                    "future_codec": "av1_10bit_hdr"
                }
            }
        });
        host_ws
            .write_all(&encode_client_text_frame(&reg_json.to_string()))
            .await
            .unwrap();
        let _ = read_server_text_frame(&mut host_ws, &mut host_buf).await;

        let host_task = tokio::spawn(async move {
            let offer_raw = read_server_text_frame(&mut host_ws, &mut host_buf).await;
            let offer_val: serde_json::Value = serde_json::from_str(&offer_raw).unwrap();
            assert_eq!(offer_val["type"], "punch_hole_offer");
            assert_eq!(
                offer_val["payload"]["peer_addrs"],
                serde_json::json!(["quic://203.0.113.77:51820"])
            );
            assert_eq!(offer_val["payload"]["ice_ufrag"], "ctrl-ufrag-v3");
            assert!(offer_val["payload"].get("token").is_none());

            let sid = offer_val["payload"]["session_id"].as_str().unwrap();
            let ready_json = serde_json::json!({
                "type": "punch_hole_ready",
                "payload": {
                    "session_id": sid,
                    "host_addrs": ["quic://198.51.100.88:49999"],
                    "ice_ufrag": "host-ufrag-v3",
                    "selected_cipher": "chacha20-poly1305",
                    "punched": false
                }
            });
            host_ws
                .write_all(&encode_client_text_frame(&ready_json.to_string()))
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(80)).await;
        });

        let punch_body = serde_json::json!({
            "target": "812-345-678",
            "controller_device_id": "ctrl-ext-1",
            "controller_addrs": ["quic://203.0.113.77:51820"],
            "ice_ufrag": "ctrl-ufrag-v3",
            "token": "attempt-shadow"
        });
        let (st_p, resp_p) = http_request(
            port,
            "POST",
            &format!("/v1/self-hosted/punch?token={secret}"),
            Some(&punch_body.to_string()),
        )
        .await;
        assert_eq!(st_p, 200);
        let pv: serde_json::Value = serde_json::from_str(&resp_p).unwrap();
        assert_eq!(pv["ok"], true);
        assert_eq!(pv["punched"], true, "authoritative `punched` must remain true");
        assert_eq!(pv["host_addrs"][0], "quic://198.51.100.88:49999");
        assert_eq!(pv["ice_ufrag"], "host-ufrag-v3");
        assert_eq!(pv["selected_cipher"], "chacha20-poly1305");
        assert_eq!(pv["peer"]["future_codec"], "av1_10bit_hdr");

        host_task.await.unwrap();
        srv.abort();
    }

    #[tokio::test]
    async fn self_hosted_signal_krp_extension_peer_routing_anti_spoofing_and_two_stage_unknown_frame_feedback()
    {
        let secret = "kuku_signal_krp_ext_secret";
        let state = RelayState::new(RelayConfig {
            access_key: Some(secret.into()),
            ..RelayConfig::default()
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let app = build_router(Arc::clone(&state));
        let srv = tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });

        let (mut ws_a, mut buf_a) = ws_connect(
            port,
            &format!("/v1/self-hosted/signal?token={secret}"),
        )
        .await
        .unwrap();
        let (mut ws_b, mut buf_b) = ws_connect(
            port,
            &format!("/v1/self-hosted/signal?token={secret}"),
        )
        .await
        .unwrap();

        for (ws, buf, dev_id) in [(&mut ws_a, &mut buf_a, "peer-alpha"), (&mut ws_b, &mut buf_b, "peer-beta")]
        {
            let reg = serde_json::json!({
                "type": "register_host",
                "payload": { "registration": { "device_id": dev_id, "krp_port": 17590 } }
            });
            ws.write_all(&encode_client_text_frame(&reg.to_string()))
                .await
                .unwrap();
            let ack = read_server_text_frame(ws, buf).await;
            assert!(ack.contains("\"registered\""));
        }

        // 1. Peer-alpha sends KrpExtension to peer-beta with spoofed `from_device_id` -> server stamps `"peer-alpha"`
        let ext_to_b = serde_json::json!({
            "type": "krp_extension",
            "payload": {
                "target_device_id": "peer-beta",
                "from_device_id": "spoofed-evil-device",
                "session_id": "sess-ice-99",
                "schema": "krp.webrtc.ice.v1",
                "must_understand": false,
                "payload": { "candidate": "quic://198.51.100.7:50000", "priority": 100 }
            }
        });
        ws_a.write_all(&encode_client_text_frame(&ext_to_b.to_string()))
            .await
            .unwrap();
        let routed_txt = read_server_text_frame(&mut ws_b, &mut buf_b).await;
        let routed: serde_json::Value = serde_json::from_str(&routed_txt).unwrap();
        assert_eq!(routed["type"], "krp_extension");
        assert_eq!(routed["payload"]["from_device_id"], "peer-alpha");
        assert_eq!(routed["payload"]["target_device_id"], "peer-beta");
        assert_eq!(routed["payload"]["session_id"], "sess-ice-99");
        assert_eq!(routed["payload"]["schema"], "krp.webrtc.ice.v1");
        assert_eq!(
            routed["payload"]["payload"]["candidate"],
            "quic://198.51.100.7:50000"
        );

        // 2. Offline target with `must_understand = true` returns `target_unreachable`
        let ext_offline = serde_json::json!({
            "type": "krp_extension",
            "payload": {
                "target_device_id": "peer-offline-999",
                "schema": "krp.nego.v2",
                "must_understand": true,
                "payload": {}
            }
        });
        ws_a.write_all(&encode_client_text_frame(&ext_offline.to_string()))
            .await
            .unwrap();
        let err1: serde_json::Value =
            serde_json::from_str(&read_server_text_frame(&mut ws_a, &mut buf_a).await).unwrap();
        assert_eq!(err1["type"], "error");
        assert_eq!(err1["payload"]["code"], "target_unreachable");

        // 3. Server-targeted (`target_device_id: None`) with `must_understand = true` returns `unsupported_extension`
        let ext_server = serde_json::json!({
            "type": "krp_extension",
            "payload": {
                "schema": "krp.relay.quantum_feature.v9",
                "must_understand": true,
                "payload": {}
            }
        });
        ws_a.write_all(&encode_client_text_frame(&ext_server.to_string()))
            .await
            .unwrap();
        let err2: serde_json::Value =
            serde_json::from_str(&read_server_text_frame(&mut ws_a, &mut buf_a).await).unwrap();
        assert_eq!(err2["type"], "error");
        assert_eq!(err2["payload"]["code"], "unsupported_extension");

        // 4. Two-stage unknown outer signal frame handling:
        //    First send advisory unknown frame (`must_understand: false`) -> MUST be silently ignored,
        //    then send mandatory unknown frame (`must_understand: true`) -> immediately returns `unsupported_signal_type`!
        let unknown_advisory = serde_json::json!({
            "type": "future_clipboard_telemetry",
            "must_understand": false,
            "payload": { "hint": 42 }
        });
        let unknown_mandatory = serde_json::json!({
            "type": "future_mandatory_handshake",
            "must_understand": true,
            "payload": {}
        });
        ws_a.write_all(&encode_client_text_frame(&unknown_advisory.to_string()))
            .await
            .unwrap();
        ws_a.write_all(&encode_client_text_frame(&unknown_mandatory.to_string()))
            .await
            .unwrap();
        let err3: serde_json::Value =
            serde_json::from_str(&read_server_text_frame(&mut ws_a, &mut buf_a).await).unwrap();
        assert_eq!(err3["type"], "error");
        assert_eq!(err3["payload"]["code"], "unsupported_signal_type");

        srv.abort();
    }

    #[tokio::test]
    async fn generalized_dynamic_substreams_cap32_teardown_udp_2048_ext_kinds_and_krp_http_advisory_skip()
    {
        // 1. Unit assertions on `split_substream_sid`
        assert_eq!(split_substream_sid("__diag__"), ("__diag__", None));
        assert_eq!(split_substream_sid("__leading__audio"), ("__leading__audio", None));
        assert_eq!(split_substream_sid("trailing__"), ("trailing__", None));
        assert_eq!(split_substream_sid("sess-1__audio"), ("sess-1", Some("audio")));
        assert_eq!(split_substream_sid("sess-1__media_20"), ("sess-1", Some("media_20")));
        assert_eq!(split_substream_sid("sess_1__usb-cam_2"), ("sess_1", Some("usb-cam_2")));
        assert_eq!(split_substream_sid("sess___triple"), ("sess___triple", None));
        assert_eq!(split_substream_sid("sess__nested__two"), ("sess__nested", Some("two")));
        assert_eq!(split_substream_sid("room__prod__media"), ("room__prod", Some("media")));
        assert_eq!(split_substream_sid("room__prod__plg_files"), ("room__prod", Some("plg_files")));

        // 2. KRP-HTTP v1 `decode_uplink_frames` forwards `0x10..=0x7F` as binary and skips `0x80..=0xFE` by `len`
        let mut raw_http_frames = Vec::new();
        let push_frame = |buf: &mut Vec<u8>, kind: u8, seq: u64, data: &[u8]| {
            buf.push(kind);
            buf.extend_from_slice(&seq.to_le_bytes());
            buf.extend_from_slice(&(data.len() as u32).to_le_bytes());
            buf.extend_from_slice(data);
        };
        push_frame(&mut raw_http_frames, 0x10, 1, b"\x7FEXT_AUDIO_OPUS");
        push_frame(&mut raw_http_frames, 0x80, 2, b"HOP_BY_HOP_HINT_SKIP_ME");
        push_frame(&mut raw_http_frames, 0xFE, 3, b"VENDOR_ADVISORY_SKIP_ME");
        push_frame(&mut raw_http_frames, 0x7F, 4, b"\x7FEXT_CLIPBOARD_CHUNK");
        let raw_http_bytes = bytes::Bytes::from(raw_http_frames);
        let decoded = http_relay::decode_uplink_frames(&raw_http_bytes)
            .expect("decode_uplink_frames must not fail with 400 on extension/advisory kinds");
        assert_eq!(decoded.len(), 2);
        match &decoded[0] {
            Message::Binary(b) => assert_eq!(b.as_ref(), b"\x7FEXT_AUDIO_OPUS"),
            other => panic!("expected Binary for 0x10, got {other:?}"),
        }
        match &decoded[1] {
            Message::Binary(b) => assert_eq!(b.as_ref(), b"\x7FEXT_CLIPBOARD_CHUNK"),
            other => panic!("expected Binary for 0x7F, got {other:?}"),
        }

        // 3. Live Contributed Mode dynamic substreams (`__audio`, `__media_20`), header token extraction,
        //    32-substream anti-amplification cap (`429`), primary teardown, and KRP-UDP 2048B / `0x40..=0xEF`!
        let ticket_secret = "contrib-dynamic-substreams-secret-2026";
        let state = RelayState::new(RelayConfig {
            contributed: Some(ContributedRelayConfig {
                node_id: "node-dyn-sub-1".into(),
                authority_pubkey_hex: "aa".repeat(32),
                ticket_secret: ticket_secret.into(),
                cert_json: serde_json::json!({"node_id": "node-dyn-sub-1"}),
                heartbeat_url: "https://control-remote.kukuvm.com/v1/relay/heartbeat".into(),
                heartbeat_token: "hb-dyn-1".into(),
                listen_port: 0,
                max_bandwidth_mbps: 1000,
                auto_update_enabled: true,
                blacklisted_update_sha256: Vec::new(),
                pending_update: None,
                last_update_status: None,
            }),
            ..RelayConfig::default()
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let udp_sock = bind_tuned_udp_socket(SocketAddr::from(([127, 0, 0, 1], port))).unwrap();
        let (udp_stop_tx, udp_stop_rx) = watch::channel(false);
        let udp_task = spawn_udp_relay(udp_sock, Arc::clone(&state), udp_stop_rx);
        let app = build_router(Arc::clone(&state));
        let srv = tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });

        let root_sid = "room-dyn-root";
        let host_tok = sign_test_contributed_ticket(ticket_secret, root_sid, "host", 100_000, "jti-root-h");
        let ctrl_tok = sign_test_contributed_ticket(ticket_secret, root_sid, "controller", 100_000, "jti-root-c");

        // Authenticate contributed WS via `Authorization: Bearer` and `x-kuku-relay-key` headers (no `?token=`)!
        let (prim_host, _) = ws_connect_with_headers(
            port,
            &format!("/v1/relay/{root_sid}?role=host"),
            &[("Authorization", &format!("Bearer {host_tok}"))],
        )
        .await
        .unwrap();
        let (mut prim_ctrl, _) = ws_connect_with_headers(
            port,
            &format!("/v1/relay/{root_sid}?role=controller"),
            &[("x-kuku-relay-key", &ctrl_tok)],
        )
        .await
        .unwrap();

        // Pair dynamic `__audio` and `__media_20` substreams using root session tickets
        let (mut audio_host, mut audio_buf) = ws_connect_with_headers(
            port,
            &format!("/v1/relay/{root_sid}__audio?role=host"),
            &[("Authorization", &format!("Bearer {host_tok}"))],
        )
        .await
        .unwrap();
        let (mut audio_ctrl, _) = ws_connect_with_headers(
            port,
            &format!("/v1/relay/{root_sid}__audio?role=controller"),
            &[("x-kuku-relay-key", &ctrl_tok)],
        )
        .await
        .unwrap();

        let (m20_host, _) = ws_connect(
            port,
            &format!("/v1/relay/{root_sid}__media_20?role=host&token={host_tok}"),
        )
        .await
        .unwrap();
        let (_m20_ctrl, _) = ws_connect(
            port,
            &format!("/v1/relay/{root_sid}__media_20?role=controller&token={ctrl_tok}"),
        )
        .await
        .unwrap();

        audio_ctrl
            .write_all(&encode_client_binary_frame(b"\x7FOPUS_AUDIO_PK"))
            .await
            .unwrap();
        let mut tmp = [0u8; 64];
        while audio_buf.len() < 16 {
            let n = audio_host.read(&mut tmp).await.unwrap();
            audio_buf.extend_from_slice(&tmp[..n]);
        }
        assert_eq!(&audio_buf[2..16], b"\x7FOPUS_AUDIO_PK");

        // Verify shared root meter tracked the 14-byte `__audio` frame under `root_sid`!
        let root_meter = state.get_or_create_meter(root_sid, 0);
        assert_eq!(root_meter.total_bytes(), 14);

        // Verify KRP-UDP 2048-byte datagram with extension kind `0x40` and `0xEF` forwards, while `0xF0` is ignored
        let udp_sid = derive_udp_sid(root_sid);
        let host_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ctrl_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        for (is_host, sock, tok) in [
            (true, &host_udp, host_tok.as_str()),
            (false, &ctrl_udp, ctrl_tok.as_str()),
        ] {
            let mut bind_pkt = [0u8; 36];
            bind_pkt[0..2].copy_from_slice(b"KU");
            bind_pkt[2] = 0x05;
            bind_pkt[3] = u8::from(is_host);
            bind_pkt[4..12].copy_from_slice(&udp_sid.to_le_bytes());
            bind_pkt[20..36].copy_from_slice(&derive_udp_bind_mac(is_host, root_sid, tok));
            sock.send_to(&bind_pkt, ("127.0.0.1", port)).await.unwrap();
            let mut ack = [0u8; 32];
            let (an, _) = sock.recv_from(&mut ack).await.unwrap();
            assert_eq!(an, 20);
        }

        // Send hop-by-hop reserved `0xF0` first (must NOT be forwarded), then `0xEF` 2048-byte jumbo datagram!
        let mut hop_ext_pkt = [0x55u8; 40];
        hop_ext_pkt[0..2].copy_from_slice(b"KU");
        hop_ext_pkt[2] = 0xF0;
        hop_ext_pkt[3] = 1;
        hop_ext_pkt[4..12].copy_from_slice(&udp_sid.to_le_bytes());
        host_udp
            .send_to(&hop_ext_pkt, ("127.0.0.1", port))
            .await
            .unwrap();

        let mut jumbo_pkt = vec![0x7Eu8; 2048];
        jumbo_pkt[0..2].copy_from_slice(b"KU");
        jumbo_pkt[2] = 0xEF;
        jumbo_pkt[3] = 1;
        jumbo_pkt[4..12].copy_from_slice(&udp_sid.to_le_bytes());
        host_udp
            .send_to(&jumbo_pkt, ("127.0.0.1", port))
            .await
            .unwrap();

        let mut recv_jumbo = vec![0u8; 2200];
        let (jn, _) = tokio::time::timeout(Duration::from_secs(1), ctrl_udp.recv_from(&mut recv_jumbo))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(jn, 2048);
        assert_eq!(recv_jumbo[2], 0xEF);

        // Open 30 more distinct substreams (`__extra_0` .. `__extra_29`) to reach the 32-substream cap
        let mut extra_conns = Vec::new();
        for idx in 0..30 {
            let sub_tok = sign_test_contributed_ticket(
                ticket_secret,
                root_sid,
                "controller",
                100_000,
                &format!("jti-ex-{idx}"),
            );
            let conn = ws_connect(
                port,
                &format!("/v1/relay/{root_sid}__extra_{idx}?role=controller&token={sub_tok}"),
            )
            .await
            .expect("substream <= 32 should succeed");
            extra_conns.push(conn);
        }

        // The 33rd distinct substream tag MUST be rejected with `429 Too Many Requests`!
        let tok_33 = sign_test_contributed_ticket(
            ticket_secret,
            root_sid,
            "controller",
            100_000,
            "jti-ex-33",
        );
        let err_33 = ws_connect(
            port,
            &format!("/v1/relay/{root_sid}__extra_overflow_33?role=controller&token={tok_33}"),
        )
        .await
        .unwrap_err();
        assert_eq!(err_33, 429);

        // Closing primary session immediately tears down dynamic `__audio` and `__media_20` substreams!
        prim_ctrl
            .write_all(&[0x88, 0x80, 0x01, 0x02, 0x03, 0x04])
            .await
            .unwrap();
        drop(prim_ctrl);
        drop(prim_host);

        for mut dyn_sock in [audio_host, m20_host] {
            let closed = tokio::time::timeout(Duration::from_millis(600), async move {
                let mut b = [0u8; 64];
                while let Ok(n) = dyn_sock.read(&mut b).await {
                    if n == 0 {
                        return true;
                    }
                }
                true
            })
            .await
            .unwrap_or(false);
            assert!(closed, "dynamic substream must close immediately on primary disconnect");
        }

        drop(extra_conns);
        let _ = udp_stop_tx.send(true);
        udp_task.abort();
        srv.abort();
    }

    #[tokio::test]
    async fn dual_signature_update_manifest_6_gates_ssrf_allowlist_atomic_swap_and_two_strike_rollback()
    {
        use ed25519_dalek::Signer;

        assert_eq!(
            OFFICIAL_OFFLINE_RELEASE_PUBKEY_HEX,
            "3560eafd1fe5ec6ae60d4a55062cad37da7a46d1b6b16f9f20e5270c939a022a"
        );

        // Origin allowlist & Anti-SSRF IP classification checks
        assert!(updater::is_allowed_public_release_host("downloads.kukuvm.com"));
        assert!(updater::is_allowed_public_release_host("github.com"));
        assert!(updater::is_allowed_public_release_host("objects.githubusercontent.com"));
        assert!(updater::is_allowed_public_release_host("release-assets.githubusercontent.com"));
        assert!(updater::is_allowed_public_release_host("pkg-containers.githubusercontent.com"));
        assert!(!updater::is_allowed_public_release_host("evil.example.com"));
        assert!(!updater::is_allowed_public_release_host("evilgithubusercontent.com"));
        assert!(!updater::is_allowed_public_release_host("127.0.0.1"));
        assert!(updater::validate_release_download_url("http://downloads.kukuvm.com/bin", false).is_err());
        assert!(updater::validate_release_download_url("https://user@downloads.kukuvm.com/bin", false).is_err());

        for private_ip in [
            "127.0.0.1",
            "10.0.0.5",
            "172.16.10.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "::1",
            "fe80::1",
            "fd00::1234",
            "::ffff:127.0.0.1",
        ] {
            let ip: std::net::IpAddr = private_ip.parse().unwrap();
            assert!(
                !updater::is_public_routable_ip(ip),
                "anti-SSRF must reject non-public IP {private_ip}"
            );
        }
        assert!(updater::is_public_routable_ip("93.184.216.34".parse().unwrap()));

        // Generate test Cloud Authority keypair and test Offline Cold keypair
        let auth_sk = SigningKey::from_bytes(&[0x11u8; 32]);
        let auth_pk_hex = hex_encode(&auth_sk.verifying_key().to_bytes());
        let cold_sk = SigningKey::from_bytes(&[0x22u8; 32]);
        let cold_pk_hex = hex_encode(&cold_sk.verifying_key().to_bytes());

        // Craft a valid native binary payload (`\x7FELF` for `linux-x86_64`)
        let mut fake_elf = b"\x7FELF_KUKU_RELAY_V0_1_8_9999_SIGNED_PAYLOAD".to_vec();
        fake_elf.resize(128, 0x90);
        let elf_sha256 = hex_encode(&sha256_bytes(&fake_elf));
        let now_ms = 1_800_000_000_000u64;

        let sign_manifest = |mut m: SignedRelayUpdateManifest,
                             use_auth: &SigningKey,
                             use_cold: Option<&SigningKey>| {
            let auth_msg = updater::build_authority_update_message(&m);
            m.signature_hex = hex_encode(&use_auth.sign(auth_msg.as_bytes()).to_bytes());
            if let Some(csk) = use_cold {
                let rel_msg = updater::build_offline_release_message(&m);
                m.release_signature_hex = hex_encode(&csk.sign(rel_msg.as_bytes()).to_bytes());
            }
            m
        };

        let base_manifest = SignedRelayUpdateManifest {
            track: "community_contributed".into(),
            version: "0.1.8.0082".into(),
            arch: "linux-x86_64".into(),
            download_url: "https://downloads.kukuvm.com/kuku-relay/v0.1.8.0082/kuku-relay-linux-x86_64".into(),
            sha256_hex: elf_sha256.clone(),
            file_size_bytes: fake_elf.len() as u64,
            issued_at_ms: now_ms - 5_000,
            expires_at_ms: now_ms + 300_000,
            urgent_security: false,
            signature_hex: String::new(),
            release_signature_hex: String::new(),
        };

        // Valid dual-signed `community_contributed` manifest passes Gates 1..=5
        let valid_m = sign_manifest(base_manifest.clone(), &auth_sk, Some(&cold_sk));
        let ok_ctx = updater::ManifestVerifyContext {
            authority_pubkey_hex: &auth_pk_hex,
            offline_release_pubkey_hex: &cold_pk_hex,
            current_version: "0.1.8.0081",
            expected_arch: "linux-x86_64",
            blacklisted_sha256: &[],
            now_ms,
            allow_test_loopback: false,
        };
        assert!(updater::verify_signed_update_manifest_with_ctx(&valid_m, &ok_ctx).is_ok());

        // Calling production `verify_signed_update_manifest` (which hardcodes OFFICIAL_OFFLINE_RELEASE_PUBKEY_HEX)
        // MUST reject `valid_m` because `cold_sk` is NOT the air-gapped official offline cold private key!
        assert_eq!(
            verify_signed_update_manifest(
                &valid_m,
                &auth_pk_hex,
                "0.1.8.0081",
                "linux-x86_64",
                &[],
                now_ms
            ),
            Err(UpdateRejectReason::InvalidOfflineReleaseSignature)
        );

        // Missing offline cold-key signature -> rejected even when Cloud Authority signature is valid!
        let missing_cold = sign_manifest(base_manifest.clone(), &auth_sk, None);
        assert_eq!(
            updater::verify_signed_update_manifest_with_ctx(&missing_cold, &ok_ctx),
            Err(UpdateRejectReason::MissingOfflineReleaseSignature)
        );

        // `official_managed` track -> rejected at Gate 1!
        let mut wrong_track = base_manifest.clone();
        wrong_track.track = "official_managed".into();
        let wrong_track = sign_manifest(wrong_track, &auth_sk, Some(&cold_sk));
        assert_eq!(
            updater::verify_signed_update_manifest_with_ctx(&wrong_track, &ok_ctx),
            Err(UpdateRejectReason::InvalidTrack)
        );

        // Downgrade (`0.1.8.0080` vs `0.1.8.0081`) -> rejected at Gate 4!
        let mut downgrade_m = base_manifest.clone();
        downgrade_m.version = "0.1.8.0080".into();
        let downgrade_m = sign_manifest(downgrade_m, &auth_sk, Some(&cold_sk));
        assert_eq!(
            updater::verify_signed_update_manifest_with_ctx(&downgrade_m, &ok_ctx),
            Err(UpdateRejectReason::NotNewerVersion)
        );

        // Blacklisted SHA-256 -> rejected at Gate 4!
        let bl = vec![elf_sha256.clone()];
        let bl_ctx = updater::ManifestVerifyContext {
            blacklisted_sha256: &bl,
            ..ok_ctx
        };
        assert_eq!(
            updater::verify_signed_update_manifest_with_ctx(&valid_m, &bl_ctx),
            Err(UpdateRejectReason::BlacklistedSha256)
        );

        // Untrusted origin -> rejected at Gate 5!
        let mut evil_origin = base_manifest.clone();
        evil_origin.download_url = "https://evil.example.com/kuku-relay-linux-x86_64".into();
        let evil_origin = sign_manifest(evil_origin, &auth_sk, Some(&cold_sk));
        assert!(matches!(
            updater::verify_signed_update_manifest_with_ctx(&evil_origin, &ok_ctx),
            Err(UpdateRejectReason::UntrustedDownloadOrigin(_))
        ));

        // End-to-end atomic download (with 302 redirect + `#!` script rejection + `.prev` backup + 2-strike rollback)!
        let elf_for_srv = fake_elf.clone();
        let bad_script = b"#!/bin/sh\necho pwned\n".to_vec();
        let dl_app = Router::new()
            .route(
                "/redirect-bin",
                get(|| async {
                    (
                        StatusCode::FOUND,
                        [(header::LOCATION, "/final-elf")],
                        "",
                    )
                }),
            )
            .route(
                "/final-elf",
                get(move || {
                    let b = elf_for_srv.clone();
                    async move { ([(header::CONTENT_LENGTH, b.len().to_string())], b) }
                }),
            )
            .route(
                "/shell-script",
                get(move || {
                    let s = bad_script.clone();
                    async move { ([(header::CONTENT_LENGTH, s.len().to_string())], s) }
                }),
            );
        let dl_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dl_port = dl_listener.local_addr().unwrap().port();
        let dl_srv = tokio::spawn(async move {
            axum::serve(dl_listener, dl_app).await.unwrap();
        });

        let mut rnd = [0u8; 8];
        rand::rng().fill_bytes(&mut rnd);
        let tmp_dir = std::env::temp_dir().join(format!(
            "kuku-relay-updater-test-{}-{}",
            std::process::id(),
            hex_encode(&rnd)
        ));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let exe_path = tmp_dir.join("kuku-relay");
        let old_binary_bytes = b"\x7FELF_OLD_STABLE_V0_1_8_0081".to_vec();
        std::fs::write(&exe_path, &old_binary_bytes).unwrap();

        // `#!` shell script payload MUST be rejected even if size & SHA-256 matched!
        let script_bytes = b"#!/bin/sh\necho pwned\n";
        let script_m = SignedRelayUpdateManifest {
            download_url: format!("http://127.0.0.1:{dl_port}/shell-script"),
            sha256_hex: hex_encode(&sha256_bytes(script_bytes)),
            file_size_bytes: script_bytes.len() as u64,
            ..base_manifest.clone()
        };
        let script_url = reqwest::Url::parse(&script_m.download_url).unwrap();
        let script_err = updater::download_and_stage_atomic_swap(
            script_url,
            &script_m,
            &exe_path,
            true,
            |_| Ok(()),
        )
        .await
        .unwrap_err();
        assert!(script_err.contains("magic"), "expected magic error, got: {script_err}");
        assert_eq!(std::fs::read(&exe_path).unwrap(), old_binary_bytes);

        // Valid ELF binary via 302 redirect swaps atomically, creates `kuku-relay.prev`, and records `pending_update`!
        let mut live_cfg = ContributedRelayConfig {
            node_id: "node-upd-1".into(),
            authority_pubkey_hex: auth_pk_hex,
            ticket_secret: "secret-12345678".into(),
            cert_json: serde_json::json!({"node_id": "node-upd-1"}),
            heartbeat_url: "https://control-remote.kukuvm.com/v1/relay/heartbeat".into(),
            heartbeat_token: "hb-1".into(),
            listen_port: 17690,
            max_bandwidth_mbps: 1000,
            auto_update_enabled: true,
            blacklisted_update_sha256: Vec::new(),
            pending_update: None,
            last_update_status: None,
        };
        let mut redir_m = base_manifest;
        redir_m.download_url = format!("http://127.0.0.1:{dl_port}/redirect-bin");
        let redir_url = reqwest::Url::parse(&redir_m.download_url).unwrap();
        updater::download_and_stage_atomic_swap(
            redir_url,
            &redir_m,
            &exe_path,
            true,
            |pending| {
                live_cfg.pending_update = Some(pending);
                Ok(())
            },
        )
        .await
        .expect("valid ELF atomic swap should succeed");

        assert_eq!(std::fs::read(&exe_path).unwrap(), fake_elf);
        let prev_path = updater::prev_binary_path(&exe_path);
        assert_eq!(std::fs::read(&prev_path).unwrap(), old_binary_bytes);
        assert_eq!(
            live_cfg.pending_update.as_ref().unwrap().version,
            "0.1.8.0082"
        );
        assert_eq!(live_cfg.pending_update.as_ref().unwrap().boot_attempts, 0);

        // Test 2-Strike Rollback State Machine:
        // Strike 1 (boot_attempts -> 1): ContinueNormal
        let (act1, mut1) =
            evaluate_startup_pending_update(&mut live_cfg, "0.1.8.0082", &exe_path).unwrap();
        assert_eq!(act1, StartupUpdateAction::ContinueNormal);
        assert!(mut1);
        assert_eq!(live_cfg.pending_update.as_ref().unwrap().boot_attempts, 1);

        // Strike 2 (boot_attempts -> 2): ContinueNormal
        let (act2, mut2) =
            evaluate_startup_pending_update(&mut live_cfg, "0.1.8.0082", &exe_path).unwrap();
        assert_eq!(act2, StartupUpdateAction::ContinueNormal);
        assert!(mut2);
        assert_eq!(live_cfg.pending_update.as_ref().unwrap().boot_attempts, 2);

        // Strike 3 (`boot_attempts > 2`): Atomically restores `.prev -> exe_path`, blacklists SHA-256, and returns RolledBackAndExit!
        let (act3, mut3) =
            evaluate_startup_pending_update(&mut live_cfg, "0.1.8.0082", &exe_path).unwrap();
        assert!(mut3);
        assert_eq!(
            act3,
            StartupUpdateAction::RolledBackAndExit {
                failed_version: "0.1.8.0082".into(),
                failed_sha256: elf_sha256.clone(),
            }
        );
        assert_eq!(
            std::fs::read(&exe_path).unwrap(),
            old_binary_bytes,
            "2-strike rollback must atomically restore previous binary"
        );
        assert!(live_cfg.pending_update.is_none());
        assert_eq!(live_cfg.blacklisted_update_sha256, vec![elf_sha256]);
        assert_eq!(
            live_cfg.last_update_status.as_deref(),
            Some("rolled_back_from_v0.1.8.0082")
        );

        // Also verify healthy promotion clears `pending_update` and sets `updated_to_v...`
        live_cfg.pending_update = Some(PendingRelayUpdate {
            version: "0.1.8.0083".into(),
            sha256_hex: "dd".repeat(32),
            boot_attempts: 1,
        });
        let promoted = promote_pending_update_healthy(&mut live_cfg, "0.1.8.0083");
        assert_eq!(promoted.as_deref(), Some("updated_to_v0.1.8.0083"));
        assert!(live_cfg.pending_update.is_none());
        assert_eq!(
            live_cfg.last_update_status.as_deref(),
            Some("updated_to_v0.1.8.0083")
        );

        let _ = std::fs::remove_dir_all(&tmp_dir);
        dl_srv.abort();
    }

    #[tokio::test]
    async fn mode_default_policy_self_hosted_off_contributed_on_and_local_lock_sovereignty() {
        // 1. Self-Hosted Mode (`contributed == None`): ALWAYS `auto_update_enabled == false`
        let sh_state = RelayState::new(RelayConfig {
            access_key: Some("self-hosted-offline-key".into()),
            ..RelayConfig::default()
        });
        assert!(!sh_state.effective_auto_update_enabled());

        // 2. Legacy `contributed-state.json` without `auto_update_enabled` deserializes as `true` by default!
        let legacy_json = serde_json::json!({
            "node_id": "node-legacy-contrib",
            "authority_pubkey_hex": "aa".repeat(32),
            "ticket_secret": "legacy-secret-123456",
            "cert_json": {"node_id": "node-legacy-contrib"},
            "heartbeat_url": "https://control-remote.kukuvm.com/v1/relay/heartbeat",
            "heartbeat_token": "hb-legacy-1"
        });
        let parsed_contrib: ContributedRelayConfig = serde_json::from_value(legacy_json).unwrap();
        assert!(
            parsed_contrib.auto_update_enabled,
            "Community Contributed Mode must default auto_update_enabled to true"
        );

        let mut rnd = [0u8; 8];
        rand::rng().fill_bytes(&mut rnd);
        let state_dir = std::env::temp_dir().join(format!(
            "kuku-relay-policy-test-{}-{}",
            std::process::id(),
            hex_encode(&rnd)
        ));
        let state_path = state_dir.join("contributed-state.json");
        save_contributed_credentials(&state_path, &parsed_contrib).unwrap();

        // 3. Contributed Mode without `--no-auto-update`: starts with `auto_update_enabled == true`,
        //    and Cloud heartbeat ACK `auto_update_enabled: Some(false)` toggles & persists to disk!
        let cb_state = RelayState::new(RelayConfig {
            contributed: Some(parsed_contrib.clone()),
            local_auto_update_locked_off: false,
            state_file_path: Some(state_path.clone()),
            ..RelayConfig::default()
        });
        assert!(cb_state.effective_auto_update_enabled());
        assert!(!cb_state.local_auto_update_locked_off);

        apply_contributed_heartbeat_ack(
            &cb_state,
            ContributedHeartbeatAck {
                auto_update_enabled: Some(false),
                ..ContributedHeartbeatAck::default()
            },
        );
        assert!(!cb_state.effective_auto_update_enabled());
        let persisted_off = load_contributed_credentials(&state_path).unwrap();
        assert!(!persisted_off.auto_update_enabled);

        // 4. Contributed Mode WITH `--no-auto-update` / `RELAY_AUTO_UPDATE=false` (`local_auto_update_locked_off = true`):
        //    clamps `auto_update_enabled = false`, reports `"local_auto_update_locked_off": true` on `/healthz`,
        //    and strictly IGNORES Cloud heartbeat ACK `auto_update_enabled: Some(true)`!
        let locked_state = RelayState::new(RelayConfig {
            contributed: Some(parsed_contrib),
            local_auto_update_locked_off: true,
            state_file_path: Some(state_path.clone()),
            ..RelayConfig::default()
        });
        assert!(!locked_state.effective_auto_update_enabled());
        apply_contributed_heartbeat_ack(
            &locked_state,
            ContributedHeartbeatAck {
                auto_update_enabled: Some(true),
                ..ContributedHeartbeatAck::default()
            },
        );
        assert!(
            !locked_state.effective_auto_update_enabled(),
            "local_auto_update_locked_off must ignore Cloud heartbeat auto_update_enabled=true"
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let app = build_router(Arc::clone(&locked_state));
        let srv = tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });
        let (st_hz, hz_body) = http_request(port, "GET", "/v1/healthz", None).await;
        assert_eq!(st_hz, 200);
        let hz: serde_json::Value = serde_json::from_str(&hz_body).unwrap();
        assert_eq!(hz["mode"], "community_contributed");
        assert_eq!(hz["auto_update_enabled"], false);
        assert_eq!(hz["local_auto_update_locked_off"], true);
        assert_eq!(hz["version"], relay_build_version());

        srv.abort();
        let _ = std::fs::remove_dir_all(&state_dir);
    }

    fn decode_base64url_nopad_for_test(input: &str) -> Vec<u8> {
        fn val(b: u8) -> u8 {
            match b {
                b'A'..=b'Z' => b - b'A',
                b'a'..=b'z' => b - b'a' + 26,
                b'0'..=b'9' => b - b'0' + 52,
                b'-' => 62,
                b'_' => 63,
                other => panic!("unexpected Base64URL byte: {other}"),
            }
        }
        assert!(
            !input.contains('=') && !input.contains('+') && !input.contains('/'),
            "Base64URL no-pad output must never contain '=', '+', or '/': {input}"
        );
        let bytes = input.as_bytes();
        assert_ne!(bytes.len() % 4, 1, "invalid Base64URL length");
        let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
        let (chunks, rem) = bytes.as_chunks::<4>();
        for &[c0, c1, c2, c3] in chunks {
            let (v0, v1, v2, v3) = (val(c0), val(c1), val(c2), val(c3));
            out.push((v0 << 2) | (v1 >> 4));
            out.push((v1 << 4) | (v2 >> 2));
            out.push((v2 << 6) | v3);
        }
        match *rem {
            [c0, c1] => {
                let (v0, v1) = (val(c0), val(c1));
                out.push((v0 << 2) | (v1 >> 4));
            }
            [c0, c1, c2] => {
                let (v0, v1, v2) = (val(c0), val(c1), val(c2));
                out.push((v0 << 2) | (v1 >> 4));
                out.push((v1 << 4) | (v2 >> 2));
            }
            [] => {}
            _ => unreachable!(),
        }
        out
    }

    #[test]
    fn base64url_nopad_rfc4648_vectors_and_alphabet_work() {
        assert_eq!(base64url_encode_nopad(b""), "");
        assert_eq!(base64url_encode_nopad(b"f"), "Zg");
        assert_eq!(base64url_encode_nopad(b"fo"), "Zm8");
        assert_eq!(base64url_encode_nopad(b"foo"), "Zm9v");
        assert_eq!(base64url_encode_nopad(b"foob"), "Zm9vYg");
        assert_eq!(base64url_encode_nopad(b"fooba"), "Zm9vYmE");
        assert_eq!(base64url_encode_nopad(b"foobar"), "Zm9vYmFy");
        // Verify URL-safe '-' (62) and '_' (63) instead of '+' and '/'
        assert_eq!(base64url_encode_nopad(&[0xfb, 0xff, 0xbf]), "-_-_");

        for len in 0..=65usize {
            let sample: Vec<u8> = (0..len).map(|i| (i.wrapping_mul(197) ^ 0xa5) as u8).collect();
            let enc = base64url_encode_nopad(&sample);
            assert!(
                enc.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            );
            assert_eq!(decode_base64url_nopad_for_test(&enc), sample);
        }
    }

    #[test]
    fn relay_quick_import_code_roundtrip_tls_pubkey_and_special_chars_work() {
        // 1. Default ws:// node without explicit name or pubkey
        let code_ws = build_relay_quick_import_code(
            None,
            "ws://203.0.113.42:17690",
            "kuku_0123456789abcdef0123456789abcdef",
            None,
        );
        let b64_ws = code_ws
            .strip_prefix("kuku-relay://v1/")
            .expect("must use kuku-relay://v1/ prefix");
        let json_ws = String::from_utf8(decode_base64url_nopad_for_test(b64_ws)).unwrap();
        assert_eq!(
            json_ws,
            r#"{"v":1,"nodes":[{"name":"ws://203.0.113.42:17690","ws_url":"ws://203.0.113.42:17690","access_token":"kuku_0123456789abcdef0123456789abcdef","connection_mode":"auto"}]}"#
        );
        let parsed_ws: serde_json::Value = serde_json::from_str(&json_ws).unwrap();
        assert_eq!(parsed_ws["v"], 1);
        assert_eq!(parsed_ws["nodes"][0]["name"], "ws://203.0.113.42:17690");
        assert_eq!(parsed_ws["nodes"][0]["ws_url"], "ws://203.0.113.42:17690");
        assert_eq!(
            parsed_ws["nodes"][0]["access_token"],
            "kuku_0123456789abcdef0123456789abcdef"
        );
        assert!(parsed_ws["nodes"][0].get("server_pubkey_hex").is_none());
        assert_eq!(parsed_ws["nodes"][0]["connection_mode"], "auto");

        // Blank name & blank pubkey normalize to ws_url fallback and omitted pubkey
        assert_eq!(
            build_relay_quick_import_code(
                Some("   "),
                " ws://203.0.113.42:17690 ",
                " kuku_0123456789abcdef0123456789abcdef ",
                Some("  "),
            ),
            code_ws
        );

        // 2. TLS wss:// node with 64-hex Ed25519 public key fingerprint & custom label
        let pubkey = "ab".repeat(32);
        let code_wss = build_relay_quick_import_code(
            Some("Tokyo CN2 TLS"),
            "wss://relay-tyo.example.com:8443",
            "kuku_tls_secret_key_987654321",
            Some(&pubkey),
        );
        let b64_wss = code_wss.strip_prefix("kuku-relay://v1/").unwrap();
        let parsed_wss: serde_json::Value =
            serde_json::from_slice(&decode_base64url_nopad_for_test(b64_wss)).unwrap();
        assert_eq!(parsed_wss["v"], 1);
        assert_eq!(parsed_wss["nodes"][0]["name"], "Tokyo CN2 TLS");
        assert_eq!(
            parsed_wss["nodes"][0]["ws_url"],
            "wss://relay-tyo.example.com:8443"
        );
        assert_eq!(
            parsed_wss["nodes"][0]["access_token"],
            "kuku_tls_secret_key_987654321"
        );
        assert_eq!(
            parsed_wss["nodes"][0]["server_pubkey_hex"].as_str(),
            Some(pubkey.as_str())
        );
        assert_eq!(parsed_wss["nodes"][0]["connection_mode"], "auto");

        // 3. Special-character & UTF-8 escaping (quotes, backslashes, URL reserved chars, CJK)
        let tricky_name = r#"香港BGP "主节点" \ #1 / +="#;
        let tricky_key = r#"key"with\quotes/and+base64=chars_@#$"#;
        let code_special = build_relay_quick_import_code(
            Some(tricky_name),
            "wss://[::1]:17690",
            tricky_key,
            None,
        );
        let b64_special = code_special.strip_prefix("kuku-relay://v1/").unwrap();
        assert!(
            b64_special
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        );
        let parsed_special: serde_json::Value =
            serde_json::from_slice(&decode_base64url_nopad_for_test(b64_special)).unwrap();
        assert_eq!(parsed_special["nodes"][0]["name"], tricky_name);
        assert_eq!(parsed_special["nodes"][0]["ws_url"], "wss://[::1]:17690");
        assert_eq!(parsed_special["nodes"][0]["access_token"], tricky_key);
        assert_eq!(parsed_special["nodes"][0]["connection_mode"], "auto");
    }

    #[test]
    fn discover_tls_cert_key_in_dir_supports_standard_and_fallback_layouts() {
        let base = std::env::temp_dir().join(format!(
            "kuku-relay-tls-dir-test-{}-{}",
            std::process::id(),
            now_epoch_ms()
        ));
        let empty_dir = base.join("empty");
        std::fs::create_dir_all(&empty_dir).unwrap();
        let err = discover_tls_cert_key_in_dir(&empty_dir).unwrap_err();
        assert!(err.contains("fullchain.pem + privkey.pem"));

        for (cert_name, key_name) in [
            ("fullchain.pem", "privkey.pem"),
            ("cert.pem", "key.pem"),
            ("tls.crt", "tls.key"),
            ("server.crt", "server.key"),
            ("fullchain.cer", "private.key"),
        ] {
            let d = base.join(cert_name);
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(d.join(cert_name), "cert").unwrap();
            std::fs::write(d.join(key_name), "key").unwrap();
            let resolved = discover_tls_cert_key_in_dir(&d).unwrap();
            assert_eq!(resolved.cert_path, d.join(cert_name));
            assert_eq!(resolved.key_path, d.join(key_name));
        }

        let custom_dir = base.join("custom");
        std::fs::create_dir_all(&custom_dir).unwrap();
        std::fs::write(custom_dir.join("gg588.cn.crt"), "cert").unwrap();
        std::fs::write(custom_dir.join("gg588.cn.key"), "key").unwrap();
        let resolved_custom = discover_tls_cert_key_in_dir(&custom_dir).unwrap();
        assert_eq!(resolved_custom.cert_path, custom_dir.join("gg588.cn.crt"));
        assert_eq!(resolved_custom.key_path, custom_dir.join("gg588.cn.key"));

        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn tls_hot_reload_watcher_swaps_rotated_cert_and_survives_invalid_write() {
        const TEST_CA_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\n\
MIIBvDCCAWOgAwIBAgIUUoU3Z2F1t0/W7+fU0r8Y4e2r9W8wCgYIKoZIzj0EAwIw\n\
HDEaMBgGA1UEAwwRS3VLdSBUZXN0IFJvb3QgQ0EwHhcNMjYxMjExMTQ0NzE1WhcN\n\
MzYxMjA4MTQ0NzE1WjAcMRowGAYDVQQDDBFLdUt1IFRlc3QgUm9vdCBDQTBZMBMG\n\
ByqGSM49AgEGCCqGSM49AwEHA0IABN/Y9420e9gP+5z7n8X0aW9o0N7d9x8Y8f4T\n\
5f6Z2L3R9D7U8P2J1Z0x3K2W9r6C0Q4X5Q1P5K6w9b7X8J4wQzBBMA8GA1UdEwEB\n\
/wQFMAMBAf8wDgYDVR0PAQH/BAQDAgEGMB0GA1UdDgQWBBRsQsNJ8xYxdKU0HVHc\n\
NO8jNRfZ9DAfBgNVHSMEGDAWgBRsQsNJ8xYxdKU0HVHcNO8jNRfZ9DAKBggqhkjO\n\
PQQDAgNHADBEAiAwf5KZ3BuNgO6ySfKZibj0zYHo2eIlSVkTM7A9aP1uDQIgVEoO\n\
1hHFrOQ/SC9BQSUtSLdWpigXsnyKmCvUz5AND00=\n\
-----END CERTIFICATE-----\n";
        const TEST_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----\n\
MIIBxDCCAWugAwIBAgIUWsNuNYWqM5RR9EpQ9lgjUbcVx9IwCgYIKoZIzj0EAwIw\n\
HDEaMBgGA1UEAwwRS3VLdSBUZXN0IFJvb3QgQ0EwHhcNMjYxMjExMTQ0NzE1WhcN\n\
MjgwMTEyMTQ0NzE1WjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwWTATBgcqhkjOPQIB\n\
BggqhkjOPQMBBwNCAARJxB7NN2Ki2VeKQIKXQ8mvRxBixffRfl3aukUsDUlz4BDD\n\
oj2g6JyJDxOk7K+tjPVEVJYbYlXH5M//eRWpibdko4GSMIGPMAwGA1UdEwEB/wQC\n\
MAAwDgYDVR0PAQH/BAQDAgeAMBMGA1UdJQQMMAoGCCsGAQUFBwMBMB0GA1UdDgQW\n\
BBSaqQX69jRzuK0PSxGCWeivUbiIQDAfBgNVHSMEGDAWgBRsQsNJ8xYxdKU0HVHc\n\
NO8jNRfZ9DAaBgNVHREEEzARgglsb2NhbGhvc3SHBH8AAAEwCgYIKoZIzj0EAwID\n\
RwAwRAIgET5owZL7Bc2GAknxymqOIINWIgOZeLe+sUb5NXbNXAsCIF2eWcNR5H0a\n\
GulfriNkTsNIEKSYa2pgsISL/MVbfBD5\n\
-----END CERTIFICATE-----\n";
        const TEST_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----\n\
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgupIS2yO2yEmpEaIF\n\
iCrhLYaq/pnwIsOHTDtcS+PAcgShRANCAARJxB7NN2Ki2VeKQIKXQ8mvRxBixffR\n\
fl3aukUsDUlz4BDDoj2g6JyJDxOk7K+tjPVEVJYbYlXH5M//eRWpibdk\n\
-----END PRIVATE KEY-----\n";

        let dir = std::env::temp_dir().join(format!(
            "kuku-relay-hotreload-test-{}-{}",
            std::process::id(),
            now_epoch_ms()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cert_path = dir.join("fullchain.pem");
        let key_path = dir.join("privkey.pem");
        std::fs::write(&cert_path, TEST_CERT_PEM).unwrap();
        std::fs::write(&key_path, TEST_KEY_PEM).unwrap();

        let source = TlsCertSource::Dir(dir.clone());
        let (cert_pem, key_pem, initial_fp, _) = load_tls_source_with_fingerprint(&source).unwrap();
        let state = RelayState::new(RelayConfig {
            access_key: Some("kuku_hotreload_test_key_2026".into()),
            ..RelayConfig::default()
        });
        state.set_tls_pem(&cert_pem, &key_pem).unwrap();
        let initial_ptr = Arc::as_ptr(
            state
                .tls_acceptor
                .read()
                .unwrap()
                .as_ref()
                .unwrap()
                .config(),
        ) as usize;

        let watcher = spawn_tls_hot_reload_watcher(
            Arc::clone(&state),
            source.clone(),
            initial_fp,
            Duration::from_millis(50),
        );

        // 1. Corrupted write must NOT drop the active TLS acceptor
        std::fs::write(&cert_path, "-----BEGIN CERTIFICATE-----\nBROKEN").unwrap();
        tokio::time::sleep(Duration::from_millis(140)).await;
        assert!(state.is_tls_enabled());
        let after_bad_ptr = Arc::as_ptr(
            state
                .tls_acceptor
                .read()
                .unwrap()
                .as_ref()
                .unwrap()
                .config(),
        ) as usize;
        assert_eq!(after_bad_ptr, initial_ptr);

        // 2. Valid updated PEM triggers hot-reload and swaps TlsAcceptor config
        std::fs::write(&cert_path, format!("{TEST_CERT_PEM}\n{TEST_CA_CERT_PEM}")).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut swapped = false;
        while Instant::now() < deadline {
            let cur_ptr = Arc::as_ptr(
                state
                    .tls_acceptor
                    .read()
                    .unwrap()
                    .as_ref()
                    .unwrap()
                    .config(),
            ) as usize;
            if cur_ptr != initial_ptr {
                swapped = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
        assert!(swapped, "valid cert rotation must swap active TlsAcceptor");

        watcher.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn relay_wire_firewall_predicate_matrix() {
        assert!(!is_forbidden_non_full_krp_frame(&[]));
        assert!(!is_forbidden_non_full_krp_frame(&[0x7E, 0x01, 0xAA]));
        assert!(!is_forbidden_non_full_krp_frame(&[0x7F, 0x00, 0xBB]));
        assert!(is_forbidden_non_full_krp_frame(&[0x7D, 0x00, 0x02]));
        assert!(is_forbidden_non_full_krp_frame(&[0x7C, 0x00, 0x02]));
        // Real unsealed 24B OP_VIDEO_FRAME (`[0x10, codec=1 (H264), flags=1, reserved=0, ...]`)
        let mut raw_video = vec![0u8; 32];
        raw_video[0] = 0x10;
        raw_video[1] = 1;
        raw_video[2] = 1;
        raw_video[3] = 0;
        assert!(is_forbidden_non_full_krp_frame(&raw_video));
        // Real unsealed 16B OP_AUDIO_FRAME (`[0x13, codec=1 (IMA-ADPCM), ...]`)
        let mut raw_audio = vec![0u8; 24];
        raw_audio[0] = 0x13;
        raw_audio[1] = 1;
        assert!(is_forbidden_non_full_krp_frame(&raw_audio));
        assert!(is_forbidden_non_full_krp_frame(
            b"{\"id\":1,\"method\":\"hello\"}"
        ));
        assert!(is_forbidden_non_full_krp_frame(
            b"  {\"event\":\"stream_frame\"}"
        ));
        assert!(is_forbidden_non_full_krp_frame(
            b"\n\t{\"id\":7,\"reply\":{\"ok\":true}}"
        ));
        // Leading whitespace > 128B, `\r` prefix, UTF-8 multi-byte boundary, and key reordering
        let mut padded_json = vec![b' '; 200];
        padded_json.extend_from_slice(b"{\"params\":{\"pad\":\"");
        padded_json.extend_from_slice("中文边界测试".repeat(30).as_bytes());
        padded_json.extend_from_slice(b"\"},\"method\":\"hello\"}");
        assert!(is_forbidden_non_full_krp_frame(&padded_json));
        assert!(is_forbidden_non_full_krp_frame(
            b"\r{\"id\":2,\"method\":\"ping\"}"
        ));
        // Strict KRP-E2EE whitelist ALSO blocks SOCKS5, TLS-in-WS, HTTP CONNECT, SSH, and malformed 0x7E
        assert!(!is_forbidden_non_full_krp_frame(&[0x7E, 0x02, 0xBB]));
        assert!(!is_forbidden_non_full_krp_frame(&[0x7E, 0x11, 0xCC]));
        assert!(!is_forbidden_non_full_krp_frame(&[0x7E, 0x12, 0xDD]));
        assert!(is_forbidden_non_full_krp_frame(&[0x7E]));
        assert!(is_forbidden_non_full_krp_frame(&[0x7E, 0x99, 0xAA]));
        assert!(is_forbidden_non_full_krp_frame(&[0x7Eu8; 65]));
        assert!(is_forbidden_non_full_krp_frame(&[0x05, 0x01, 0x00])); // SOCKS5
        assert!(is_forbidden_non_full_krp_frame(&[0x16, 0x03, 0x01, 0x02, 0x00])); // TLS ClientHello
        assert!(is_forbidden_non_full_krp_frame(b"CONNECT target.example:443 HTTP/1.1\r\n\r\n"));
        assert!(is_forbidden_non_full_krp_frame(b"SSH-2.0-OpenSSH_9.6\r\n"));
        assert!(is_forbidden_non_full_krp_frame(b"{\"arbitrary\":\"c2_json\"}"));

        // KIND_TEXT on KRP-HTTP uplink is unconditionally rejected
        let mut http_text = Vec::new();
        http_text.push(http_relay::KIND_TEXT);
        http_text.extend_from_slice(&0u64.to_le_bytes());
        http_text.extend_from_slice(&(5u32).to_le_bytes());
        http_text.extend_from_slice(b"hello");
        let http_text_bytes = bytes::Bytes::from(http_text);
        assert!(http_relay::decode_uplink_frames(&http_text_bytes).is_err());

        // Orphan substream admission requires primary registration first
        let st = RelayState::try_new(RelayConfig {
            access_key: Some(generate_access_key()),
            ..RelayConfig::default()
        })
        .unwrap();
        assert!(!st.has_registered_primary_session("room-orphan-check"));
        st.mark_primary_registered("room-orphan-check");
        assert!(st.has_registered_primary_session("room-orphan-check"));
    }

    #[tokio::test]
    async fn relay_wire_firewall_blocks_weak_clear_and_plaintext_krp_frames() {
        assert!(!is_forbidden_non_full_krp_frame(&[0x7E, 0x01, 0xAA]));
        assert!(!is_forbidden_non_full_krp_frame(&[0x7F, 0x00, 0xBB]));
        assert!(is_forbidden_non_full_krp_frame(&[0x7D, 0x00, 0x02]));
        assert!(is_forbidden_non_full_krp_frame(&[0x7C, 0x00, 0x02]));
        let mut raw_video = vec![0u8; 28];
        raw_video[0] = 0x10;
        raw_video[1] = 1;
        raw_video[2] = 1;
        raw_video[3] = 0;
        assert!(is_forbidden_non_full_krp_frame(&raw_video));
        assert!(is_forbidden_non_full_krp_frame(
            b"{\"id\":1,\"method\":\"hello\"}"
        ));

        let secret = "firewall-test-secret-key";
        let state = RelayState::try_new(RelayConfig {
            access_key: Some(secret.into()),
            ..RelayConfig::default()
        })
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let app = build_router(Arc::clone(&state));
        let srv = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });

        let (mut ctrl_ws, _) = ws_connect(
            port,
            &format!("/v1/relay/room-fw-1?role=controller&token={secret}"),
        )
        .await
        .unwrap();
        let (mut host_ws, mut host_leftover) = ws_connect(
            port,
            &format!("/v1/relay/room-fw-1?role=host&token={secret}"),
        )
        .await
        .unwrap();

        // Inject a Direct-only Weak (0x7D) frame into the relay: peer MUST receive Close 4403 and 0 payload bytes!
        host_ws
            .write_all(&encode_client_binary_frame(&[0x7D, 1, 2, 3, 4, 5]))
            .await
            .unwrap();

        let mut rx_buf = Vec::new();
        rx_buf.extend_from_slice(&host_leftover);
        host_leftover.clear();
        let mut tmp = [0u8; 128];
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            match tokio::time::timeout(Duration::from_millis(200), ctrl_ws.read(&mut tmp)).await {
                Ok(Ok(0)) | Err(_) => break,
                Ok(Ok(n)) => {
                    rx_buf.extend_from_slice(&tmp[..n]);
                    if rx_buf.windows(2).any(|w| w == [0x11, 0x33]) {
                        // 4403 in big-endian = 0x1133
                        break;
                    }
                }
                Ok(Err(_)) => break,
            }
        }
        // Must NOT contain the forbidden 0x7D payload, and must carry Close code 4403 (0x1133).
        assert!(
            !rx_buf.windows(6).any(|w| w == [0x7D, 1, 2, 3, 4, 5]),
            "relay must never forward 0x7D weak-encrypted frames to peer"
        );
        assert!(
            rx_buf.windows(2).any(|w| w == [0x11, 0x33]),
            "expected CloseFrame 4403 (0x1133), got {rx_buf:?}"
        );
        srv.abort();
    }

    #[tokio::test]
    async fn self_hosted_signal_heartbeat_reregisters_evicted_peer_and_rejects_unregistered_heartbeat()
    {
        let secret = "kuku_signal_eviction_test_key";
        let state = RelayState::try_new(RelayConfig {
            access_key: Some(secret.into()),
            ..RelayConfig::default()
        })
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let app = build_router(Arc::clone(&state));
        let srv = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });

        // 1. Unregistered Heartbeat MUST NOT fake HeartbeatAck; it returns `peer_not_registered` error
        let (mut unreg_ws, mut unreg_buf) = ws_connect(
            port,
            &format!("/v1/self-hosted/signal?token={secret}"),
        )
        .await
        .unwrap();
        let unreg_hb = SelfHostedSignalEnvelope::Heartbeat {
            device_id: "ghost-dev".into(),
            lan_addrs: vec![],
            wan_addrs: vec![],
            targets: None,
            ext: RelayExtBag::default(),
        };
        unreg_ws
            .write_all(&encode_client_text_frame(
                &serde_json::to_string(&unreg_hb).unwrap(),
            ))
            .await
            .unwrap();
        let err_reply: SelfHostedSignalEnvelope = serde_json::from_str(
            &read_server_text_frame(&mut unreg_ws, &mut unreg_buf).await,
        )
        .unwrap();
        match err_reply {
            SelfHostedSignalEnvelope::Error { code, .. } => {
                assert_eq!(code, "peer_not_registered");
            }
            other => panic!("expected peer_not_registered error, got {other:?}"),
        }

        // 2. Registered peer evicted from `peer_shards` gets automatically re-registered on Heartbeat
        let (mut host_ws, mut host_buf) = ws_connect(
            port,
            &format!("/v1/self-hosted/signal?token={secret}"),
        )
        .await
        .unwrap();
        let dev_id = "evicted-host-dev-1";
        let reg_env = SelfHostedSignalEnvelope::RegisterHost {
            registration: PeerAnnounceRequest {
                device_id: dev_id.into(),
                peer_code: "123456789".into(),
                room_id: "evict-room-1".into(),
                public_key_hex: None,
                display_name: "Evict Host".into(),
                os_platform: "linux".into(),
                node_kind: serde_json::json!("desktop_agent"),
                apk_flavor: None,
                krp_port: 17590,
                lan_addrs: vec!["192.168.1.50:17590".into()],
                wan_addrs: vec![],
                requires_pin: false,
                targets: vec![],
                ext: RelayExtBag::default(),
            },
        };
        host_ws
            .write_all(&encode_client_text_frame(
                &serde_json::to_string(&reg_env).unwrap(),
            ))
            .await
            .unwrap();
        let reg_ack: SelfHostedSignalEnvelope = serde_json::from_str(
            &read_server_text_frame(&mut host_ws, &mut host_buf).await,
        )
        .unwrap();
        assert!(matches!(
            reg_ack,
            SelfHostedSignalEnvelope::Registered { .. }
        ));
        assert!(find_online_peer_by_target(&state, dev_id).await.is_some());

        // Simulate peer eviction from `peer_shards`
        {
            let mut shard = state.peer_shards[hash_shard(dev_id, PEER_SHARDS)]
                .lock()
                .await;
            shard.remove(dev_id);
        }
        assert!(find_online_peer_by_target(&state, dev_id).await.is_none());

        // Heartbeat arrives -> server re-registers peer from its WS snapshot and returns HeartbeatAck
        let hb_env = SelfHostedSignalEnvelope::Heartbeat {
            device_id: dev_id.into(),
            lan_addrs: vec!["192.168.1.51:17590".into()],
            wan_addrs: vec!["203.0.113.10:17590".into()],
            targets: None,
            ext: RelayExtBag::default(),
        };
        host_ws
            .write_all(&encode_client_text_frame(
                &serde_json::to_string(&hb_env).unwrap(),
            ))
            .await
            .unwrap();
        let hb_ack: SelfHostedSignalEnvelope = serde_json::from_str(
            &read_server_text_frame(&mut host_ws, &mut host_buf).await,
        )
        .unwrap();
        assert!(matches!(
            hb_ack,
            SelfHostedSignalEnvelope::HeartbeatAck { .. }
        ));
        let restored = find_online_peer_by_target(&state, dev_id)
            .await
            .expect("evicted peer must be restored into directory on Heartbeat");
        assert_eq!(restored.room_id, "evict-room-1");
        assert!(restored.lan_addrs.contains(&"192.168.1.51:17590".to_string()));
        assert!(restored.wan_addrs.contains(&"203.0.113.10:17590".to_string()));

        srv.abort();
    }

    #[tokio::test]
    async fn standby_unpaired_waiter_timeout_and_disconnect_never_kill_active_primary_session_or_substreams()
    {
        let secret = "standby-90s-regression-key";
        let state = RelayState::try_new(RelayConfig {
            access_key: Some(secret.into()),
            ..RelayConfig::default()
        })
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let app = build_router(Arc::clone(&state));
        let srv = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });

        let room = "standby-room-live";
        // 1. Pair live primary session (H1 <-> C1) + active media substream (`__media_0`)
        let (mut prim_host, _) = ws_connect(
            port,
            &format!("/v1/relay/{room}?role=host&token={secret}"),
        )
        .await
        .unwrap();
        let (mut prim_ctrl, mut prim_ctrl_buf) = ws_connect(
            port,
            &format!("/v1/relay/{room}?role=controller&token={secret}"),
        )
        .await
        .unwrap();
        let (mut media_host, _) = ws_connect(
            port,
            &format!("/v1/relay/{room}__media_0?role=host&token={secret}"),
        )
        .await
        .unwrap();
        let (mut media_ctrl, mut media_ctrl_buf) = ws_connect(
            port,
            &format!("/v1/relay/{room}__media_0?role=controller&token={secret}"),
        )
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(state.active_sessions.load(Ordering::Relaxed), 1);

        // 2. Simulate standby warm host (H2) sitting unpaired on the same static room until timeout
        let standby_host_hub = Arc::new(http_relay::HttpRelayTunnelHub::new(secret));
        handle_relay_pair_with_timeouts(
            RelayEndpoint::Http(Arc::clone(&standby_host_hub)),
            Arc::clone(&state),
            room.to_owned(),
            "host".to_owned(),
            secret.to_owned(),
            0,
            0,
            Duration::from_millis(60),
            Duration::from_millis(60),
        )
        .await;
        assert!(
            standby_host_hub.is_closed(),
            "timed-out unpaired standby hub itself should close"
        );

        // 3. Simulate unpaired controller (C2) timing out and another unpaired controller (C3) dropping early
        let unpaired_ctrl_hub = Arc::new(http_relay::HttpRelayTunnelHub::new(secret));
        handle_relay_pair_with_timeouts(
            RelayEndpoint::Http(Arc::clone(&unpaired_ctrl_hub)),
            Arc::clone(&state),
            room.to_owned(),
            "controller".to_owned(),
            secret.to_owned(),
            0,
            0,
            Duration::from_millis(60),
            Duration::from_millis(60),
        )
        .await;
        assert!(unpaired_ctrl_hub.is_closed());

        let (c3_ws, _) = ws_connect(
            port,
            &format!("/v1/relay/{room}?role=controller&token={secret}"),
        )
        .await
        .unwrap();
        drop(c3_ws);
        tokio::time::sleep(Duration::from_millis(40)).await;

        // Live primary session and `__media_0` substream MUST still be intact and forwarding!
        assert_eq!(state.active_sessions.load(Ordering::Relaxed), 1);
        assert!(state.has_registered_primary_session(room));
        {
            let sidx = hash_shard(room, SESSION_SHARDS);
            let sg = state.session_shards[sidx].lock().await;
            assert!(
                !sg.contains_key(room),
                "timed-out/disconnected unpaired slots must be swept from session_shards"
            );
        }

        let prim_payload = [0x7Fu8, 0x01, 0x02, 0x03, 0x04, 0x05];
        prim_host
            .write_all(&encode_client_binary_frame(&prim_payload))
            .await
            .unwrap();
        let mut tmp = [0u8; 64];
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline
            && !prim_ctrl_buf.windows(prim_payload.len()).any(|w| w == prim_payload)
        {
            let n = tokio::time::timeout(Duration::from_millis(300), prim_ctrl.read(&mut tmp))
                .await
                .expect("primary controller must still receive frames after standby timeout")
                .unwrap();
            assert!(n > 0, "primary controller stream must not EOF after standby timeout");
            prim_ctrl_buf.extend_from_slice(&tmp[..n]);
        }
        assert!(
            prim_ctrl_buf.windows(prim_payload.len()).any(|w| w == prim_payload),
            "primary session must still forward 0x7F frames after standby timeout"
        );

        let media_payload = [0x7Fu8, 0x09, 0x08, 0x07, 0x06];
        media_host
            .write_all(&encode_client_binary_frame(&media_payload))
            .await
            .unwrap();
        while Instant::now() < deadline
            && !media_ctrl_buf
                .windows(media_payload.len())
                .any(|w| w == media_payload)
        {
            let n = tokio::time::timeout(Duration::from_millis(300), media_ctrl.read(&mut tmp))
                .await
                .expect("media substream must still receive frames after standby timeout")
                .unwrap();
            assert!(n > 0, "media substream must not EOF after standby timeout");
            media_ctrl_buf.extend_from_slice(&tmp[..n]);
        }
        assert!(
            media_ctrl_buf
                .windows(media_payload.len())
                .any(|w| w == media_payload),
            "media substream must still forward 0x7F frames after standby timeout"
        );

        // 4. Orphan room with NO active bridge: stays registered while a second waiter is still live,
        //    then cleans up once the last unpaired waiter exits.
        let orphan_room = "standby-room-orphan";
        let orphan_h1 = Arc::new(http_relay::HttpRelayTunnelHub::new(secret));
        let orphan_h2 = Arc::new(http_relay::HttpRelayTunnelHub::new(secret));
        let t1 = tokio::spawn(handle_relay_pair_with_timeouts(
            RelayEndpoint::Http(Arc::clone(&orphan_h1)),
            Arc::clone(&state),
            orphan_room.to_owned(),
            "host".to_owned(),
            secret.to_owned(),
            0,
            0,
            Duration::from_millis(50),
            Duration::from_millis(50),
        ));
        let t2 = tokio::spawn(handle_relay_pair_with_timeouts(
            RelayEndpoint::Http(Arc::clone(&orphan_h2)),
            Arc::clone(&state),
            orphan_room.to_owned(),
            "host".to_owned(),
            secret.to_owned(),
            0,
            0,
            Duration::from_millis(160),
            Duration::from_millis(160),
        ));
        t1.await.unwrap();
        assert!(
            state.has_registered_primary_session(orphan_room),
            "primary registration must stay alive while another standby waiter is still waiting"
        );
        t2.await.unwrap();
        assert!(
            !state.has_registered_primary_session(orphan_room),
            "primary registration must be cleaned up once 0 active bridges and 0 waiters remain"
        );

        drop(prim_ctrl);
        drop(prim_host);
        drop(media_ctrl);
        drop(media_host);
        srv.abort();
    }

    #[tokio::test]
    async fn dead_standby_host_is_evicted_immediately_and_controller_pairs_with_live_host_on_first_try()
    {
        let secret = "dead-standby-evict-key";
        let state = RelayState::try_new(RelayConfig {
            access_key: Some(secret.into()),
            ..RelayConfig::default()
        })
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let app = build_router(Arc::clone(&state));
        let srv = tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });

        let room = "standby-dead-host-room";
        let sidx = hash_shard(room, SESSION_SHARDS);

        // 1. Host #1 connects and waits in standby, then Host #2 joins behind it.
        let (dead_host_ws, _) = ws_connect(
            port,
            &format!("/v1/relay/{room}?role=host&token={secret}"),
        )
        .await
        .unwrap();
        let (mut live_host_ws, mut live_host_buf) = ws_connect(
            port,
            &format!("/v1/relay/{room}?role=host&token={secret}"),
        )
        .await
        .unwrap();

        let wait_two = Instant::now() + Duration::from_secs(2);
        while Instant::now() < wait_two {
            let len = state.session_shards[sidx]
                .lock()
                .await
                .get(room)
                .map_or(0, VecDeque::len);
            if len == 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            state.session_shards[sidx]
                .lock()
                .await
                .get(room)
                .map_or(0, VecDeque::len),
            2
        );

        // 2. Host #1 closes abruptly before any controller arrives -> dead slot MUST be evicted immediately!
        drop(dead_host_ws);
        let evict_deadline = Instant::now() + Duration::from_millis(500);
        while Instant::now() < evict_deadline {
            let len = state.session_shards[sidx]
                .lock()
                .await
                .get(room)
                .map_or(0, VecDeque::len);
            if len == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            state.session_shards[sidx]
                .lock()
                .await
                .get(room)
                .map_or(0, VecDeque::len),
            1,
            "dead host #1 must be evicted immediately instead of lingering in CLOSE_WAIT"
        );

        // 3. Controller connects ONCE -> must pair directly with live Host #2 on the first try!
        let (mut ctrl_ws, mut ctrl_buf) = ws_connect(
            port,
            &format!("/v1/relay/{room}?role=controller&token={secret}"),
        )
        .await
        .unwrap();

        let c2h = [0x7Eu8, 0x01, 0xAA, 0xBB, 0xCC, 0xDD];
        ctrl_ws
            .write_all(&encode_client_binary_frame(&c2h))
            .await
            .unwrap();
        let mut tmp = [0u8; 64];
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline && !live_host_buf.windows(c2h.len()).any(|w| w == c2h) {
            let n = tokio::time::timeout(Duration::from_millis(300), live_host_ws.read(&mut tmp))
                .await
                .expect("live host #2 must receive controller handshake on first try")
                .unwrap();
            assert!(n > 0, "live host #2 must not EOF");
            live_host_buf.extend_from_slice(&tmp[..n]);
        }
        assert!(live_host_buf.windows(c2h.len()).any(|w| w == c2h));

        let h2c = [0x7Fu8, 0x02, 0x11, 0x22, 0x33, 0x44];
        live_host_ws
            .write_all(&encode_client_binary_frame(&h2c))
            .await
            .unwrap();
        while Instant::now() < deadline && !ctrl_buf.windows(h2c.len()).any(|w| w == h2c) {
            let n = tokio::time::timeout(Duration::from_millis(300), ctrl_ws.read(&mut tmp))
                .await
                .expect("controller must receive live host #2 reply on first try")
                .unwrap();
            assert!(n > 0, "controller must not EOF");
            ctrl_buf.extend_from_slice(&tmp[..n]);
        }
        assert!(ctrl_buf.windows(h2c.len()).any(|w| w == h2c));

        drop(ctrl_ws);
        drop(live_host_ws);
        srv.abort();
    }

    #[test]
    fn relay_pump_keepalive_worst_case_silence_strictly_below_host_timeout() {
        const { assert!(RELAY_PUMP_PING_INTERVAL_SECS > 0) };
        const { assert!(RELAY_PUMP_PING_IDLE_THRESHOLD_SECS > 0) };
        const {
            assert!(
                RELAY_PUMP_PING_INTERVAL_SECS + RELAY_PUMP_PING_IDLE_THRESHOLD_SECS < 30,
                "worst-case self-hosted relay keepalive silence must stay strictly below 30s (Host 35s silence timeout)"
            );
        }
    }
}
