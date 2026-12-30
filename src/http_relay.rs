//! Pure-HTTPS Relay Tunnel (`KRP-HTTP v1`) for Standalone Open-Source `kuku-relay`
//! (both Private Self-Hosted Access-Key Mode and Community Contributed HMAC-Ticket Mode).

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::task::Poll;
use std::time::{Duration, Instant};

use axum::body::{Body, Bytes};
use axum::extract::ws::Message;
use axum::extract::{
    ConnectInfo, DefaultBodyLimit, Extension, FromRequest, Path as AxumPath, Query, Request, State,
};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use tokio::sync::{Notify, Semaphore};

use crate::{
    JtiConsumeError, RelayEndpoint, RelayState, SESSION_SHARDS, constant_time_eq, extract_peer_ip,
    extract_request_token, handle_relay_pair, hash_shard, is_valid_session_id, now_epoch_ms,
    sha256_bytes, split_substream_sid, verify_access_key_guarded, verify_contributed_hmac_ticket,
};

pub(crate) const FRAME_HEADER_LEN: usize = 13;
pub(crate) const KIND_KEEPALIVE: u8 = 0x00;
pub(crate) const KIND_BINARY: u8 = 0x01;
pub(crate) const KIND_TEXT: u8 = 0x02;
pub(crate) const KIND_EOF: u8 = 0xFF;

const MAX_UPLINK_BATCH_BYTES: usize = 8 * 1024 * 1024;
const MAX_DOWNLINK_FRAME_BYTES: usize = 8 * 1024 * 1024;
const MAX_UPLINK_BATCH_FRAMES: usize = 4096;
// Web 客户端默认 6 路并发上传、4 路轮询；为重连留少量余量。
const MAX_ACTIVE_UPLOADS: usize = 8;
const MAX_ACTIVE_POLLS: usize = 16;
const UPLOAD_READ_TIMEOUT: Duration = Duration::from_secs(30);
const UPLINK_FRAME_LIMIT_ERROR: &str = "uplink frame count limit exceeded";
const MAX_UNACKED_DOWNLINK_BYTES: usize = 20 * 1024 * 1024;
const MAX_UNACKED_DOWNLINK_FRAMES: usize = 4096;
const MAX_STREAM_REPLAY_TAIL_BYTES: usize = 2 * 1024 * 1024;
const MAX_STREAM_REPLAY_TAIL_FRAMES: usize = 1024;
const MAX_COALESCE_CHUNK_BYTES: usize = 256 * 1024;
const MAX_POLL_RESPONSE_BYTES: usize = 1024 * 1024;
const MAX_REORDER_BATCH_WINDOW: u64 = 64;
const MAX_REORDER_PENDING_BYTES: usize = 16 * 1024 * 1024;
const MAX_REORDER_PENDING_FRAMES: usize = 8192;
// 乱序批次不能占满总预算，否则缺失的下一批即使在就绪队列排空后也无法重试。
const MAX_INBOUND_BYTES: usize = MAX_REORDER_PENDING_BYTES + MAX_UPLINK_BATCH_BYTES;
const MAX_INBOUND_FRAMES: usize = MAX_REORDER_PENDING_FRAMES + MAX_UPLINK_BATCH_FRAMES;
const STREAM_ROTATE_AFTER: Duration = Duration::from_secs(75);
const STREAM_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(12);
const IDLE_TUNNEL_TIMEOUT_MS: u64 = 40_000;
const REPLAY_WINDOW_EXPIRED: &str = "replay_window_expired";

struct DownlinkQueueState {
    next_seq: u64,
    buffered_bytes: usize,
    frames: VecDeque<(u64, u8, Bytes)>,
    peer_closed: bool,
    active_stream_epoch: u64,
    stream_cursor_seq: u64,
    acked_seq: u64,
    poll_cursor_seq: u64,
}

impl DownlinkQueueState {
    fn trim(&mut self, through: u64, keep_bytes: usize, keep_frames: usize) {
        while let Some(&(seq, _, _)) = self.frames.front() {
            if seq > through
                || (self.buffered_bytes <= keep_bytes && self.frames.len() <= keep_frames)
            {
                break;
            }
            let (_, _, payload) = self.frames.pop_front().unwrap();
            self.buffered_bytes -= payload.len();
        }
    }

    fn trim_streamed_tail(&mut self) {
        self.trim(
            self.stream_cursor_seq,
            MAX_STREAM_REPLAY_TAIL_BYTES,
            MAX_STREAM_REPLAY_TAIL_FRAMES,
        );
    }

    fn ack(&mut self, seq: u64) {
        if seq > self.acked_seq {
            self.acked_seq = seq;
            self.poll_cursor_seq = self.poll_cursor_seq.max(seq);
            self.stream_cursor_seq = self.stream_cursor_seq.max(seq);
            // ACK 只释放已确认前缀，不能顺带裁剪本次刚通过校验的重放区。
            self.trim(seq, 0, 0);
        }
    }

    fn replay_cursor(&self, requested: u64) -> Result<u64, &'static str> {
        // 只删除连续前缀，队列为空时也能还原裁剪边界；迟到的 ACK 不回退。
        let trimmed = self.next_seq - 1 - self.frames.len() as u64;
        let cursor = requested.max(self.acked_seq);
        if cursor < trimmed {
            return Err(REPLAY_WINDOW_EXPIRED);
        }
        Ok(cursor)
    }

    fn chunk(&self, cursor: &mut u64, max_bytes: usize) -> DownlinkChunk {
        // 队列只有连续前缀会出队，可直接定位游标，不必扫描整个重放尾部。
        let trimmed = self.next_seq - 1 - self.frames.len() as u64;
        let offset = cursor.saturating_sub(trimmed) as usize;
        let mut items = Vec::new();
        let mut bytes = 0;
        for (seq, kind, payload) in self.frames.iter().skip(offset) {
            let wire_len = FRAME_HEADER_LEN + payload.len();
            if !items.is_empty() && bytes + wire_len > max_bytes {
                break;
            }
            items.push((*seq, *kind, payload.clone()));
            bytes += wire_len;
            *cursor = *seq;
            if bytes >= max_bytes {
                break;
            }
        }
        // 客户端硬上限为 8 MiB + 一个帧头，最大帧与 EOF 必须分开。
        let eof =
            self.peer_closed && *cursor >= self.next_seq - 1 && bytes <= MAX_DOWNLINK_FRAME_BYTES;
        DownlinkChunk { items, bytes, eof }
    }
}

// 锁内只克隆 Bytes 引用和提交游标，分配与线格式序列化放在锁外。
struct DownlinkChunk {
    items: Vec<(u64, u8, Bytes)>,
    bytes: usize,
    eof: bool,
}

impl DownlinkChunk {
    fn encode(self) -> (Option<Bytes>, bool) {
        if self.items.is_empty() && !self.eof {
            return (None, false);
        }
        let mut buf = Vec::with_capacity(self.bytes + if self.eof { FRAME_HEADER_LEN } else { 0 });
        for (seq, kind, payload) in self.items {
            append_wire_frame(&mut buf, kind, seq, &payload);
        }
        if self.eof {
            append_wire_frame(&mut buf, KIND_EOF, 0, &[]);
        }
        (Some(Bytes::from(buf)), self.eof)
    }
}

struct UplinkReorderState {
    expected_batch_seq: u64,
    pending_batches: BTreeMap<u64, Vec<Message>>,
    ready: VecDeque<Message>,
    // 同时统计乱序和就绪消息，移动到就绪队列不重复记账。
    buffered_bytes: usize,
    buffered_frames: usize,
    eof_delivered: bool,
}

fn message_bytes(message: &Message) -> usize {
    match message {
        Message::Binary(b) | Message::Ping(b) | Message::Pong(b) => b.len(),
        Message::Text(t) => t.len(),
        Message::Close(_) => 0,
    }
}

impl UplinkReorderState {
    fn pop_ready(&mut self, closed: bool) -> Poll<Option<Message>> {
        if self.eof_delivered {
            return Poll::Ready(None);
        }
        if let Some(message) = self.ready.pop_front() {
            self.buffered_bytes -= message_bytes(&message);
            self.buffered_frames -= 1;
            self.eof_delivered = matches!(message, Message::Close(_));
            return Poll::Ready(Some(message));
        }
        if closed {
            // 关闭信号不占队列配额，满队列也能在排空后收到一次 EOF。
            self.eof_delivered = true;
            return Poll::Ready(Some(Message::Close(None)));
        }
        Poll::Pending
    }
}

pub(crate) struct HttpRelayTunnelHub {
    token_sha256: [u8; 32],
    last_client_activity_ms: AtomicU64,
    closed: AtomicBool,
    down_state: std::sync::Mutex<DownlinkQueueState>,
    down_notify: Notify,
    up_state: std::sync::Mutex<UplinkReorderState>,
    up_notify: Notify,
    uploads: Semaphore,
    polls: Semaphore,
}

impl HttpRelayTunnelHub {
    pub(crate) fn new(token: &str) -> Self {
        Self {
            token_sha256: sha256_bytes(token.trim().as_bytes()),
            last_client_activity_ms: AtomicU64::new(now_epoch_ms()),
            closed: AtomicBool::new(false),
            down_state: std::sync::Mutex::new(DownlinkQueueState {
                next_seq: 1,
                buffered_bytes: 0,
                frames: VecDeque::with_capacity(64),
                peer_closed: false,
                active_stream_epoch: 0,
                stream_cursor_seq: 0,
                acked_seq: 0,
                poll_cursor_seq: 0,
            }),
            down_notify: Notify::new(),
            up_state: std::sync::Mutex::new(UplinkReorderState {
                expected_batch_seq: 1,
                pending_batches: BTreeMap::new(),
                ready: VecDeque::new(),
                buffered_bytes: 0,
                buffered_frames: 0,
                eof_delivered: false,
            }),
            up_notify: Notify::new(),
            uploads: Semaphore::new(MAX_ACTIVE_UPLOADS),
            polls: Semaphore::new(MAX_ACTIVE_POLLS),
        }
    }

    pub(crate) fn verify_token(&self, candidate: &str) -> bool {
        let clean = candidate.trim();
        if clean.is_empty() || clean.len() > 2048 {
            return false;
        }
        let cand_sha = sha256_bytes(clean.as_bytes());
        constant_time_eq(&self.token_sha256, &cand_sha)
    }

    pub(crate) fn touch_client_activity(&self) {
        self.last_client_activity_ms
            .store(now_epoch_ms(), Ordering::Relaxed);
    }

    pub(crate) fn is_idle_expired(&self, now_ms: u64) -> bool {
        let last = self.last_client_activity_ms.load(Ordering::Relaxed);
        now_ms.saturating_sub(last) > IDLE_TUNNEL_TIMEOUT_MS
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    pub(crate) async fn recv_from_client(&self) -> Option<Message> {
        loop {
            // 先登记通知再检查状态，避免检查空队列到挂起之间漏掉入队或关闭通知。
            let notified = self.up_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut g = self.up_state.lock().ok()?;
                if let Poll::Ready(message) = g.pop_ready(self.is_closed()) {
                    return message;
                }
            }
            notified.await;
        }
    }

    pub(crate) fn try_recv_from_client(&self) -> Option<Message> {
        let mut g = self.up_state.try_lock().ok()?;
        match g.pop_ready(self.is_closed()) {
            Poll::Ready(message) => message,
            Poll::Pending => None,
        }
    }

    pub(crate) fn enqueue_downlink(&self, kind: u8, payload: Bytes) -> Result<(), ()> {
        if self.is_closed() {
            return Err(());
        }
        {
            let Ok(mut g) = self.down_state.lock() else {
                return Err(());
            };
            if g.peer_closed {
                return Err(());
            }
            g.trim_streamed_tail();
            if g.next_seq == u64::MAX
                || payload.len() > MAX_DOWNLINK_FRAME_BYTES
                || g.buffered_bytes.saturating_add(payload.len()) > MAX_UNACKED_DOWNLINK_BYTES
                || g.frames.len() >= MAX_UNACKED_DOWNLINK_FRAMES
            {
                g.peer_closed = true;
                self.closed.store(true, Ordering::Release);
                drop(g);
                self.up_notify.notify_waiters();
                self.down_notify.notify_waiters();
                return Err(());
            }
            let seq = g.next_seq;
            g.next_seq += 1;
            g.buffered_bytes = g.buffered_bytes.saturating_add(payload.len());
            g.frames.push_back((seq, kind, payload));
        }
        self.down_notify.notify_waiters();
        Ok(())
    }

    fn valid_ack(&self, seq: u64) -> bool {
        seq == 0 || self.down_state.lock().is_ok_and(|g| seq < g.next_seq)
    }

    fn ack_downlink(&self, ack_seq: u64) {
        if ack_seq != 0
            && let Ok(mut g) = self.down_state.lock()
        {
            g.ack(ack_seq);
        }
    }

    fn poll_downlink_chunk(
        &self,
        ack: u64,
        claim: bool,
        rewind: bool,
    ) -> Result<(Option<Bytes>, bool), &'static str> {
        let mut g = self.down_state.lock().map_err(|_| "relay session closed")?;
        // 等待期间其他请求可能推进 ACK、抢占或裁剪；必须与本次取帧原子检查。
        let requested = if claim && !rewind {
            ack.max(g.poll_cursor_seq)
        } else {
            ack
        };
        let mut cursor = g.replay_cursor(requested)?;
        g.ack(ack);
        if rewind {
            g.poll_cursor_seq = cursor;
            self.down_notify.notify_waiters();
        }
        let result = g.chunk(&mut cursor, MAX_POLL_RESPONSE_BYTES);
        if claim {
            g.poll_cursor_seq = cursor;
        }
        drop(g);
        Ok(result.encode())
    }

    pub(crate) fn mark_peer_closed(&self) {
        self.closed.store(true, Ordering::Release);
        if let Ok(mut g) = self.down_state.lock() {
            g.peer_closed = true;
        }
        self.up_notify.notify_waiters();
        self.down_notify.notify_waiters();
    }

    pub(crate) fn close_from_client(&self) {
        self.mark_peer_closed();
    }

    fn open_downlink(self: &Arc<Self>, ack: u64) -> Result<DownlinkStream, &'static str> {
        let mut g = self.down_state.lock().map_err(|_| "relay session closed")?;
        // 校验成功后才替换流。旧流的发送进度不能用于裁剪新流尚未重放的帧。
        let cursor = g.replay_cursor(ack)?;
        g.ack(ack);
        g.active_stream_epoch = g.active_stream_epoch.wrapping_add(1);
        g.stream_cursor_seq = cursor;
        let epoch = g.active_stream_epoch;
        drop(g);
        self.down_notify.notify_waiters();
        Ok(DownlinkStream {
            hub: self.clone(),
            epoch,
            deadline: Instant::now() + STREAM_ROTATE_AFTER,
            first: true,
            done: false,
        })
    }

    fn ingest_uplink_batch(
        &self,
        batch_seq: u64,
        messages: Vec<Message>,
    ) -> Result<(), &'static str> {
        let bytes = messages.iter().map(message_bytes).sum::<usize>();
        let mut g = self.up_state.lock().map_err(|_| "uplink lock poisoned")?;
        if self.is_closed() || g.eof_delivered {
            return Err("relay session closed");
        }
        if batch_seq != 0
            && (batch_seq < g.expected_batch_seq || g.pending_batches.contains_key(&batch_seq))
        {
            return Ok(());
        }
        let gap = batch_seq.saturating_sub(g.expected_batch_seq);
        if gap > MAX_REORDER_BATCH_WINDOW || batch_seq == u64::MAX {
            return Err("uplink sequence window exceeded");
        }
        // 在同一临界区对整批做准入、提交和重排。超限时没有部分投递，也不前移序号。
        let total_bytes = g.buffered_bytes.saturating_add(bytes);
        let total_frames = g.buffered_frames.saturating_add(messages.len());
        let pending = gap != 0;
        if pending
            && (total_bytes > MAX_REORDER_PENDING_BYTES
                || total_frames > MAX_REORDER_PENDING_FRAMES)
        {
            return Err("uplink reorder buffer limit exceeded");
        }
        // 普通上行沿用 16 MiB 背压阈值；仅补洞时允许动用额外一批的预留空间。
        let filling_gap = batch_seq != 0 && !pending && !g.pending_batches.is_empty();
        let byte_limit = if filling_gap {
            MAX_INBOUND_BYTES
        } else {
            MAX_REORDER_PENDING_BYTES
        };
        if total_bytes > byte_limit || total_frames > MAX_INBOUND_FRAMES {
            return Err("uplink inbound buffer limit exceeded");
        }
        g.buffered_bytes = total_bytes;
        g.buffered_frames = total_frames;
        if pending {
            g.pending_batches.insert(batch_seq, messages);
            return Ok(());
        }
        g.ready.extend(messages);
        if batch_seq != 0 {
            loop {
                g.expected_batch_seq += 1;
                let next = g.expected_batch_seq;
                let Some(messages) = g.pending_batches.remove(&next) else {
                    break;
                };
                g.ready.extend(messages);
            }
        }
        drop(g);
        self.up_notify.notify_waiters();
        Ok(())
    }
}

fn append_wire_frame(out: &mut Vec<u8>, kind: u8, seq: u64, payload: &[u8]) {
    out.push(kind);
    out.extend_from_slice(&seq.to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(payload);
}

fn encode_control_frame(kind: u8) -> Bytes {
    let mut v = Vec::with_capacity(FRAME_HEADER_LEN);
    append_wire_frame(&mut v, kind, 0, &[]);
    Bytes::from(v)
}

pub(crate) fn decode_uplink_frames(raw: &Bytes) -> Result<Vec<Message>, &'static str> {
    let mut pos = 0usize;
    let mut frame_count = 0;
    let mut out = Vec::new();
    while pos < raw.len() {
        // 空帧及不转发的控制帧也消耗解码资源，不能仅按载荷字节数限制。
        frame_count += 1;
        if frame_count > MAX_UPLINK_BATCH_FRAMES {
            return Err(UPLINK_FRAME_LIMIT_ERROR);
        }
        if raw.len() - pos < FRAME_HEADER_LEN {
            return Err("truncated KRP-HTTP frame header");
        }
        let kind = raw[pos];
        let len = u32::from_le_bytes([raw[pos + 9], raw[pos + 10], raw[pos + 11], raw[pos + 12]])
            as usize;
        if len > MAX_UPLINK_BATCH_BYTES {
            return Err("KRP-HTTP frame exceeds maximum allowed size");
        }
        pos += FRAME_HEADER_LEN;
        if raw.len() - pos < len {
            return Err("truncated KRP-HTTP frame payload");
        }
        let slice = &raw[pos..pos + len];
        pos += len;
        match kind {
            KIND_KEEPALIVE => {}
            KIND_BINARY | 0x10..=0x7F => {
                if crate::is_forbidden_non_full_krp_frame(slice) {
                    return Err(
                        "e2ee_full_required_on_relay: weak or unencrypted KRP frame forbidden on relay",
                    );
                }
                // 大帧共享原始请求体；小帧不能长期钉住整批（例如大保活包后跟一个字节）。
                let payload = if len >= raw.len() / 2 {
                    raw.slice(pos - len..pos)
                } else {
                    Bytes::copy_from_slice(slice)
                };
                out.push(Message::Binary(payload));
            }
            KIND_TEXT => {
                return Err("e2ee_full_required_on_relay: plaintext text frame forbidden on relay");
            }
            0x03..=0x0F | 0x80..=0xFE => {}
            KIND_EOF => out.push(Message::Close(None)),
        }
    }
    Ok(out)
}

// 仅在 HTTP 响应体被拉取时推进流游标，不为慢读连接预排整帧或留下后台发送任务。
struct DownlinkStream {
    hub: Arc<HttpRelayTunnelHub>,
    epoch: u64,
    deadline: Instant,
    first: bool,
    done: bool,
}

impl DownlinkStream {
    async fn next_chunk(&mut self) -> Option<Bytes> {
        let heartbeat = (Instant::now() + STREAM_KEEPALIVE_INTERVAL).min(self.deadline);
        while !self.done && Instant::now() < self.deadline {
            let notified = self.hub.down_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            {
                let mut g = self.hub.down_state.lock().ok()?;
                if g.active_stream_epoch != self.epoch {
                    return None;
                }
                if self.first {
                    self.first = false;
                    return Some(encode_control_frame(KIND_KEEPALIVE));
                }
                let mut cursor = g.stream_cursor_seq;
                let chunk = g.chunk(&mut cursor, MAX_COALESCE_CHUNK_BYTES);
                if !chunk.items.is_empty() || chunk.eof {
                    g.stream_cursor_seq = cursor;
                    g.trim_streamed_tail();
                    drop(g);
                    self.done = chunk.eof;
                    self.hub.touch_client_activity();
                    return chunk.encode().0;
                }
            }
            let now = Instant::now();
            if now >= self.deadline {
                return None;
            }
            if now >= heartbeat {
                self.hub.touch_client_activity();
                return Some(encode_control_frame(KIND_KEEPALIVE));
            }
            tokio::select! {
                _ = &mut notified => {}
                _ = tokio::time::sleep(heartbeat - now) => {}
            }
        }
        None
    }
}

#[derive(Deserialize)]
pub(crate) struct HttpRelayQuery {
    #[serde(default)]
    role: String,
    #[serde(default)]
    token: String,
    #[serde(default)]
    ack: u64,
    #[serde(default)]
    seq: u64,
    #[serde(default)]
    wait_ms: Option<u64>,
    #[serde(default)]
    claim: u8,
    #[serde(default)]
    rewind: u8,
}

fn tunnel_map_key(session_id: &str, role: &str) -> String {
    format!("{session_id}:{role}")
}

fn remove_http_tunnel_if_current(
    tunnels: &mut HashMap<String, Arc<HttpRelayTunnelHub>>,
    key: &str,
    hub: &Arc<HttpRelayTunnelHub>,
) {
    // 旧连接的定时任务可能晚于同名隧道重连，必须在同一把分片锁内比较并删除。
    if tunnels
        .get(key)
        .is_some_and(|active| Arc::ptr_eq(active, hub))
    {
        tunnels.remove(key);
    }
}

fn json_err(code: StatusCode, msg: &str) -> Response {
    (code, Json(serde_json::json!({ "error": msg }))).into_response()
}

fn boxed_json_err(code: StatusCode, msg: &str) -> Box<Response> {
    Box::new(json_err(code, msg))
}

async fn get_or_attach_http_tunnel(
    state: &Arc<RelayState>,
    headers: &HeaderMap,
    peer_addr: Option<SocketAddr>,
    raw_session_id: &str,
    query: &HttpRelayQuery,
) -> Result<Arc<HttpRelayTunnelHub>, Box<Response>> {
    let query_token = &query.token;
    let clean_sid = raw_session_id.trim();
    if !is_valid_session_id(clean_sid) {
        return Err(boxed_json_err(
            StatusCode::BAD_REQUEST,
            "invalid session_id",
        ));
    }
    let role = query.role.trim();
    if role != "controller" && role != "host" {
        return Err(boxed_json_err(
            StatusCode::BAD_REQUEST,
            "role must be 'host' or 'controller'",
        ));
    }
    let provided = extract_request_token(headers, query_token);
    let map_key = tunnel_map_key(clean_sid, role);
    let h_sidx = hash_shard(&map_key, SESSION_SHARDS);
    let (observed_ip, _) = extract_peer_ip(state.trust_proxy, headers, peer_addr);
    if state.is_ip_rate_limited(&observed_ip).await {
        return Err(boxed_json_err(
            StatusCode::TOO_MANY_REQUESTS,
            "too many failed key attempts; temporarily rate limited",
        ));
    }

    // Fast path: active HTTP tunnel hub already authenticated for `(clean_sid, role)`.
    {
        let existing = state.http_tunnel_shards[h_sidx]
            .read()
            .map_err(|_| boxed_json_err(StatusCode::INTERNAL_SERVER_ERROR, "tunnel lock poisoned"))?
            .get(&map_key)
            .cloned();
        if let Some(existing) = existing {
            if !existing.verify_token(provided) {
                state.record_ip_auth_failure(&observed_ip).await;
                return Err(boxed_json_err(
                    StatusCode::UNAUTHORIZED,
                    "invalid relay session or role token",
                ));
            }
            if existing.is_closed() {
                return Err(boxed_json_err(StatusCode::GONE, "relay session closed"));
            }
            if !existing.valid_ack(query.ack) {
                return Err(boxed_json_err(
                    StatusCode::BAD_REQUEST,
                    "invalid downlink ack",
                ));
            }
            existing.touch_client_activity();
            return Ok(existing);
        }
    }

    // 新隧道没有可确认的帧。不要让已失效的请求占用新主会话。
    if query.ack != 0 {
        return Err(boxed_json_err(
            StatusCode::BAD_REQUEST,
            "invalid downlink ack",
        ));
    }
    let (base_sid, substream_tag) = split_substream_sid(clean_sid);
    let is_substream = substream_tag.is_some();
    if !is_substream && state.is_draining() {
        return Err(boxed_json_err(
            StatusCode::SERVICE_UNAVAILABLE,
            "relay node is draining",
        ));
    }
    if is_substream && !state.has_registered_primary_session(base_sid) {
        return Err(boxed_json_err(
            StatusCode::FORBIDDEN,
            "primary relay session required before opening substreams",
        ));
    }

    let (verified_peer_tok, max_bytes_grant, ticket_max_kbps) = if let Some(ref contrib) =
        state.config.contributed
    {
        let now = now_epoch_ms();
        match verify_contributed_hmac_ticket(provided, base_sid, role, &contrib.ticket_secret, now)
        {
            Ok((kbps, grant_bytes, jti_opt)) => {
                let Some((jti, exp)) = jti_opt.filter(|(j, _)| !j.trim().is_empty()) else {
                    state.record_ip_auth_failure(&observed_ip).await;
                    return Err(boxed_json_err(
                        StatusCode::UNAUTHORIZED,
                        "relay ticket missing mandatory jti",
                    ));
                };
                let jti_key = format!("http:{}:{jti}", substream_tag.unwrap_or("main"));
                match state.try_consume_jti(jti_key, exp, now).await {
                    Ok(()) => {}
                    Err(JtiConsumeError::ReplayBlocked) => {
                        let existing = state.http_tunnel_shards[h_sidx]
                            .read()
                            .map_err(|_| {
                                boxed_json_err(
                                    StatusCode::INTERNAL_SERVER_ERROR,
                                    "tunnel lock poisoned",
                                )
                            })?
                            .get(&map_key)
                            .cloned();
                        if let Some(existing) = existing
                            && existing.verify_token(provided)
                            && !existing.is_closed()
                        {
                            existing.touch_client_activity();
                            return Ok(existing);
                        }
                        state.record_ip_auth_failure(&observed_ip).await;
                        return Err(boxed_json_err(
                            StatusCode::UNAUTHORIZED,
                            "relay ticket already consumed (replay blocked)",
                        ));
                    }
                    Err(JtiConsumeError::CacheSaturated) => {
                        return Err(boxed_json_err(
                            StatusCode::SERVICE_UNAVAILABLE,
                            "relay anti-replay cache saturated",
                        ));
                    }
                }
                (provided.to_owned(), grant_bytes, kbps)
            }
            Err(reason) => {
                state.record_ip_auth_failure(&observed_ip).await;
                return Err(boxed_json_err(StatusCode::UNAUTHORIZED, &reason));
            }
        }
    } else {
        if let Some(resp) =
            verify_access_key_guarded(state, headers, query_token, &observed_ip).await
        {
            return Err(Box::new(resp));
        }
        (provided.to_owned(), 0, 0)
    };

    if !is_substream
        && state.max_sessions > 0
        && state.active_sessions.load(Ordering::Relaxed) >= state.max_sessions
    {
        return Err(boxed_json_err(
            StatusCode::SERVICE_UNAVAILABLE,
            "max_sessions ceiling reached",
        ));
    }

    let (hub, verified_peer_tok) = {
        let mut tunnels = state.http_tunnel_shards[h_sidx].write().map_err(|_| {
            boxed_json_err(StatusCode::INTERNAL_SERVER_ERROR, "tunnel lock poisoned")
        })?;
        if let Some(existing) = tunnels.get(&map_key) {
            if !existing.verify_token(provided) {
                return Err(boxed_json_err(
                    StatusCode::UNAUTHORIZED,
                    "invalid relay session or role token",
                ));
            }
            if existing.is_closed() {
                return Err(boxed_json_err(StatusCode::GONE, "relay session closed"));
            }
            existing.touch_client_activity();
            return Ok(Arc::clone(existing));
        }

        let auth = crate::admin::PeerAuth::reserve(state, verified_peer_tok)
            .map_err(|status| boxed_json_err(status, "device admission refused"))?;
        if is_substream {
            if !state.try_register_substream(base_sid, clean_sid) {
                return Err(boxed_json_err(
                    StatusCode::TOO_MANY_REQUESTS,
                    "maximum substream limit (32) exceeded for primary session",
                ));
            }
        } else {
            // 验证或等待分片锁时可能刚好进入排空，提交新会话前再检查。
            if state.is_draining() {
                return Err(boxed_json_err(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "relay node is draining",
                ));
            }
            state.mark_primary_registered(base_sid);
        }

        let hub = Arc::new(HttpRelayTunnelHub::new(provided));
        tunnels.insert(map_key.clone(), Arc::clone(&hub));
        (hub, auth)
    };

    let state_pump = Arc::clone(state);
    let sid_pump = clean_sid.to_owned();
    let role_pump = role.to_owned();
    let hub_pump = Arc::clone(&hub);
    tokio::spawn(async move {
        handle_relay_pair(
            RelayEndpoint::Http(hub_pump),
            state_pump,
            sid_pump,
            role_pump,
            verified_peer_tok,
            max_bytes_grant,
            ticket_max_kbps,
        )
        .await;
    });

    let state_idle = Arc::clone(state);
    let hub_idle = Arc::clone(&hub);
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(10));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        tick.tick().await;
        loop {
            tick.tick().await;
            if !hub_idle.is_closed() && !hub_idle.is_idle_expired(now_epoch_ms()) {
                continue;
            }
            // 等锁期间活跃请求可能已刷新超时，锁内重新判断再回收。
            let Ok(mut tunnels) = state_idle.http_tunnel_shards[h_sidx].write() else {
                hub_idle.close_from_client();
                break;
            };
            if !hub_idle.is_closed() && !hub_idle.is_idle_expired(now_epoch_ms()) {
                continue;
            }
            remove_http_tunnel_if_current(&mut tunnels, &map_key, &hub_idle);
            drop(tunnels);
            hub_idle.close_from_client();
            break;
        }
    });

    Ok(hub)
}

fn apply_unbuffered_binary_headers(state: &RelayState, resp: &mut Response) {
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-cache, no-store, no-transform, must-revalidate"),
    );
    h.insert(
        header::HeaderName::from_static("x-accel-buffering"),
        HeaderValue::from_static("no"),
    );
    h.insert(
        header::HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    if let Some(hv) = state.cached_caps_header() {
        h.insert("x-kuku-relay-caps", hv);
    }
}

async fn api_http_relay_down_stream(
    State(state): State<Arc<RelayState>>,
    headers: HeaderMap,
    connect: Option<Extension<ConnectInfo<SocketAddr>>>,
    AxumPath(session_id): AxumPath<String>,
    Query(q): Query<HttpRelayQuery>,
) -> Response {
    let peer_addr = connect.map(|Extension(ConnectInfo(a))| a);
    let hub = match get_or_attach_http_tunnel(&state, &headers, peer_addr, &session_id, &q).await {
        Ok(h) => h,
        Err(resp) => return *resp,
    };
    let reader = match hub.open_downlink(q.ack) {
        Ok(reader) => reader,
        Err(reason) => return json_err(StatusCode::GONE, reason),
    };
    let stream = futures_util::stream::unfold(reader, |mut reader| async move {
        let chunk = reader.next_chunk().await?;
        Some((Ok::<_, std::convert::Infallible>(chunk), reader))
    });
    let mut resp = Response::new(Body::from_stream(stream));
    *resp.status_mut() = StatusCode::OK;
    apply_unbuffered_binary_headers(&state, &mut resp);
    resp
}

async fn api_http_relay_poll(
    State(state): State<Arc<RelayState>>,
    headers: HeaderMap,
    connect: Option<Extension<ConnectInfo<SocketAddr>>>,
    AxumPath(session_id): AxumPath<String>,
    Query(q): Query<HttpRelayQuery>,
) -> Response {
    let peer_addr = connect.map(|Extension(ConnectInfo(a))| a);
    let hub = match get_or_attach_http_tunnel(&state, &headers, peer_addr, &session_id, &q).await {
        Ok(h) => h,
        Err(resp) => return *resp,
    };
    let Ok(_permit) = hub.polls.try_acquire() else {
        return json_err(StatusCode::TOO_MANY_REQUESTS, "too many concurrent polls");
    };
    let mut rewind = q.rewind != 0;
    let max_wait = Duration::from_millis(q.wait_ms.unwrap_or(15_000).min(20_000));
    let deadline = Instant::now() + max_wait;

    let payload_bytes = loop {
        let notified = hub.down_notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();

        let chunk_opt = match hub.poll_downlink_chunk(q.ack, q.claim != 0, rewind) {
            Ok((chunk, _)) => chunk,
            Err(reason) => return json_err(StatusCode::GONE, reason),
        };
        rewind = false;
        if let Some(chunk) = chunk_opt {
            hub.touch_client_activity();
            break chunk;
        }
        let now_inst = Instant::now();
        if now_inst >= deadline {
            hub.touch_client_activity();
            break encode_control_frame(KIND_KEEPALIVE);
        }
        tokio::select! {
            _ = &mut notified => {}
            _ = tokio::time::sleep(deadline - now_inst) => {
                hub.touch_client_activity();
                break encode_control_frame(KIND_KEEPALIVE);
            }
        }
    };

    let mut resp = (StatusCode::OK, payload_bytes).into_response();
    apply_unbuffered_binary_headers(&state, &mut resp);
    resp
}

async fn api_http_relay_uplink(
    State(state): State<Arc<RelayState>>,
    connect: Option<Extension<ConnectInfo<SocketAddr>>>,
    AxumPath(session_id): AxumPath<String>,
    Query(q): Query<HttpRelayQuery>,
    request: Request,
) -> Response {
    // 先完成认证和端点绑定，再分配请求体；旧上传完成时只会触及原来的 Hub。
    let peer_addr = connect.map(|Extension(ConnectInfo(a))| a);
    let hub = match get_or_attach_http_tunnel(&state, request.headers(), peer_addr, &session_id, &q)
        .await
    {
        Ok(h) => h,
        Err(resp) => return *resp,
    };
    let Ok(_permit) = hub.uploads.try_acquire() else {
        return json_err(StatusCode::TOO_MANY_REQUESTS, "too many concurrent uploads");
    };
    let body = match tokio::time::timeout(UPLOAD_READ_TIMEOUT, Bytes::from_request(request, &state))
        .await
    {
        Ok(Ok(bytes)) => bytes,
        Ok(Err(error)) => return error.into_response(),
        Err(_) => return json_err(StatusCode::REQUEST_TIMEOUT, "upload read timeout"),
    };
    if hub.is_closed() {
        return json_err(StatusCode::GONE, "relay session closed");
    }
    hub.touch_client_activity();
    if body.is_empty() {
        hub.ack_downlink(q.ack);
        return StatusCode::NO_CONTENT.into_response();
    }
    let messages = match decode_uplink_frames(&body) {
        Ok(m) => m,
        Err(e @ UPLINK_FRAME_LIMIT_ERROR) => return json_err(StatusCode::PAYLOAD_TOO_LARGE, e),
        Err(e) if e.starts_with("e2ee_full_required_on_relay") => {
            hub.mark_peer_closed();
            return json_err(StatusCode::FORBIDDEN, e);
        }
        Err(e) => return json_err(StatusCode::BAD_REQUEST, e),
    };
    if let Err(e) = hub.ingest_uplink_batch(q.seq, messages) {
        let code = if e.contains("inbound buffer limit") {
            StatusCode::TOO_MANY_REQUESTS
        } else if e.contains("buffer limit") {
            StatusCode::PAYLOAD_TOO_LARGE
        } else {
            StatusCode::GONE
        };
        return json_err(code, e);
    }
    hub.ack_downlink(q.ack);
    StatusCode::NO_CONTENT.into_response()
}

async fn api_http_relay_close(
    State(state): State<Arc<RelayState>>,
    headers: HeaderMap,
    connect: Option<Extension<ConnectInfo<SocketAddr>>>,
    AxumPath(session_id): AxumPath<String>,
    Query(q): Query<HttpRelayQuery>,
) -> Response {
    let clean_sid = session_id.trim();
    if !is_valid_session_id(clean_sid) || !matches!(q.role.trim(), "controller" | "host") {
        return json_err(StatusCode::BAD_REQUEST, "invalid session_id or role");
    }
    let (ip, _) = extract_peer_ip(state.trust_proxy, &headers, connect.map(|c| c.0.0));
    if state.config.contributed.is_none() {
        if let Some(resp) = verify_access_key_guarded(&state, &headers, &q.token, &ip).await {
            return resp;
        }
    } else if state.is_ip_rate_limited(&ip).await {
        return json_err(
            StatusCode::TOO_MANY_REQUESTS,
            "too many failed key attempts",
        );
    }
    let provided = extract_request_token(&headers, &q.token);
    let map_key = tunnel_map_key(clean_sid, q.role.trim());
    let h_sidx = hash_shard(&map_key, SESSION_SHARDS);
    let removed = {
        let Ok(mut tunnels) = state.http_tunnel_shards[h_sidx].write() else {
            return json_err(StatusCode::INTERNAL_SERVER_ERROR, "tunnel lock poisoned");
        };
        let Some(existing) = tunnels.get(&map_key) else {
            return StatusCode::NO_CONTENT.into_response();
        };
        if existing.verify_token(provided) {
            tunnels.remove(&map_key)
        } else {
            None
        }
    };
    let Some(hub) = removed else {
        state.record_ip_auth_failure(&ip).await;
        return json_err(
            StatusCode::UNAUTHORIZED,
            "invalid relay session or role token",
        );
    };
    hub.close_from_client();
    StatusCode::NO_CONTENT.into_response()
}

pub(crate) async fn reap_http_tunnels_for_keys(state: &RelayState, keys: &[String]) {
    let mut to_close = Vec::new();
    for sid in keys {
        for role in ["controller", "host"] {
            let mk = tunnel_map_key(sid, role);
            let sidx = hash_shard(&mk, SESSION_SHARDS);
            if let Ok(mut g) = state.http_tunnel_shards[sidx].write()
                && let Some(hub) = g.remove(&mk)
            {
                to_close.push(hub);
            }
        }
    }
    for hub in to_close {
        hub.mark_peer_closed();
    }
}

pub(crate) fn http_relay_routes() -> Router<Arc<RelayState>> {
    Router::new()
        .route(
            "/v1/relay-http/{session_id}/down",
            get(api_http_relay_down_stream),
        )
        .route("/v1/relay-http/{session_id}/poll", get(api_http_relay_poll))
        .route(
            "/v1/relay-http/{session_id}/up",
            post(api_http_relay_uplink).layer(DefaultBodyLimit::max(MAX_UPLINK_BATCH_BYTES)),
        )
        .route(
            "/v1/relay-http/{session_id}/close",
            post(api_http_relay_close).layer(DefaultBodyLimit::max(16 * 1024)),
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::StreamExt;

    fn host_query(ack: u64) -> HttpRelayQuery {
        HttpRelayQuery {
            role: "host".into(),
            token: "test-session-token".into(),
            ack,
            seq: 0,
            wait_ms: Some(0),
            claim: 0,
            rewind: 0,
        }
    }

    fn install_hub(state: &RelayState) -> Arc<HttpRelayTunnelHub> {
        let hub = Arc::new(HttpRelayTunnelHub::new(&host_query(0).token));
        let key = tunnel_map_key("sample", "host");
        state.http_tunnel_shards[hash_shard(&key, SESSION_SHARDS)]
            .write()
            .unwrap()
            .insert(key, hub.clone());
        hub
    }

    #[tokio::test]
    async fn trimmed_stream_rejects_gaps_without_displacing_live_reader() {
        let state = RelayState::new(crate::RelayConfig {
            access_key: Some(host_query(0).token),
            ..Default::default()
        });
        let hub = install_hub(&state);
        let down = |ack| {
            api_http_relay_down_stream(
                State(state.clone()),
                HeaderMap::new(),
                None,
                AxumPath("sample".into()),
                Query(host_query(ack)),
            )
        };
        let poll = |ack, claim, rewind| {
            api_http_relay_poll(
                State(state.clone()),
                HeaderMap::new(),
                None,
                AxumPath("sample".into()),
                Query(HttpRelayQuery {
                    claim,
                    rewind,
                    ..host_query(ack)
                }),
            )
        };
        let up = |ack| {
            api_http_relay_uplink(
                State(state.clone()),
                None,
                AxumPath("sample".into()),
                Query(host_query(ack)),
                Request::new(Body::empty()),
            )
        };
        // 第一个帧单独超过重放窗口；尚未拉取响应体时仍可正常重放。
        hub.enqueue_downlink(
            KIND_BINARY,
            Bytes::from(vec![1; MAX_STREAM_REPLAY_TAIL_BYTES + 1]),
        )
        .unwrap();
        let mut reader = down(0).await.into_body().into_data_stream();
        assert_eq!(
            reader.next().await.unwrap().unwrap(),
            encode_control_frame(KIND_KEEPALIVE)
        );
        assert_eq!(poll(0, 1, 0).await.status(), StatusCode::OK);
        assert_eq!(
            &reader.next().await.unwrap().unwrap()[1..9],
            &1u64.to_le_bytes()
        );
        for resp in [down(0).await, poll(0, 0, 0).await, poll(0, 1, 1).await] {
            assert_eq!(resp.status(), StatusCode::GONE);
            let body = resp
                .into_body()
                .into_data_stream()
                .next()
                .await
                .unwrap()
                .unwrap();
            assert_eq!(body.as_ref(), br#"{"error":"replay_window_expired"}"#);
        }
        assert_eq!(up(0).await.status(), StatusCode::NO_CONTENT);
        hub.enqueue_downlink(KIND_BINARY, Bytes::from_static(b"second"))
            .unwrap();
        assert_eq!(
            &reader.next().await.unwrap().unwrap()[1..9],
            &2u64.to_le_bytes()
        );
        // 并发 claim 的有效游标已越过第一个帧；失败的 rewind 不应将其回退。
        assert_eq!(poll(0, 1, 0).await.status(), StatusCode::OK);
        assert_eq!(up(1).await.status(), StatusCode::NO_CONTENT);
        assert_eq!(up(0).await.status(), StatusCode::NO_CONTENT);
        let replay = poll(0, 1, 1)
            .await
            .into_body()
            .into_data_stream()
            .next()
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&replay[1..9], &2u64.to_le_bytes());
        let mut replacement = down(1).await.into_body().into_data_stream();
        assert!(reader.next().await.is_none());
        assert_eq!(
            replacement.next().await.unwrap().unwrap(),
            encode_control_frame(KIND_KEEPALIVE)
        );
        assert_eq!(
            &replacement.next().await.unwrap().unwrap()[1..9],
            &2u64.to_le_bytes()
        );
    }

    #[test]
    fn http_downlink_respects_native_wire_limit_and_never_truncates() {
        let hub = HttpRelayTunnelHub::new("test-session-token");
        let frame = Bytes::from(vec![0x7f; MAX_DOWNLINK_FRAME_BYTES]);
        hub.enqueue_downlink(KIND_BINARY, frame).unwrap();
        assert!(!hub.valid_ack(2));
        assert!(hub.valid_ack(1));
        hub.mark_peer_closed();
        let (chunk, done) = hub.poll_downlink_chunk(0, true, false).unwrap();
        assert!(!done);
        assert_eq!(
            chunk.unwrap().len(),
            MAX_DOWNLINK_FRAME_BYTES + FRAME_HEADER_LEN
        );
        let (chunk, done) = hub.poll_downlink_chunk(1, true, false).unwrap();
        assert!(done);
        assert_eq!(chunk.unwrap(), encode_control_frame(KIND_EOF));

        let other = HttpRelayTunnelHub::new("test-session-token");
        let oversized = Bytes::from(vec![0x7f; MAX_DOWNLINK_FRAME_BYTES + 1]);
        assert!(other.enqueue_downlink(KIND_BINARY, oversized).is_err());
        assert!(other.is_closed());
        assert!(other.down_state.lock().unwrap().frames.is_empty());
    }

    #[tokio::test]
    async fn invalid_ack_never_attaches_and_close_requires_authentication() {
        let key = "temporary-test-key";
        let state = RelayState::new(crate::RelayConfig {
            access_key: Some(key.into()),
            ..Default::default()
        });
        let mut q: HttpRelayQuery = serde_json::from_str(r#"{"role":"host","ack":1}"#).unwrap();
        q.token = key.to_owned();
        let headers = HeaderMap::new();
        let error = get_or_attach_http_tunnel(&state, &headers, None, "sample", &q)
            .await
            .err()
            .unwrap();
        assert_eq!(error.status(), StatusCode::BAD_REQUEST);
        assert!(!state.has_registered_primary_session("sample"));
        q.token.clear();
        let resp = api_http_relay_close(
            State(state),
            headers,
            None,
            AxumPath("sample".into()),
            Query(q),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    fn binary(payload: &'static [u8]) -> Message {
        Message::Binary(Bytes::from_static(payload))
    }

    #[tokio::test]
    async fn uplink_auth_and_admission_happen_before_reading_the_body() {
        let key = "only-a-test-secret";
        let state = RelayState::new(crate::RelayConfig {
            access_key: Some(key.into()),
            ..Default::default()
        });
        let hub = Arc::new(HttpRelayTunnelHub::new(key));
        let map_key = tunnel_map_key("upload", "host");
        state.http_tunnel_shards[hash_shard(&map_key, SESSION_SHARDS)]
            .write()
            .unwrap()
            .insert(map_key, hub.clone());
        let permits = hub
            .uploads
            .try_acquire_many(MAX_ACTIVE_UPLOADS as u32)
            .unwrap();
        for (token, expected) in [
            ("wrong", StatusCode::UNAUTHORIZED),
            (key, StatusCode::TOO_MANY_REQUESTS),
        ] {
            let mut q: HttpRelayQuery = serde_json::from_str(r#"{"role":"host"}"#).unwrap();
            q.token = token.to_owned();
            let body =
                Body::from_stream(futures_util::stream::pending::<Result<Bytes, std::io::Error>>());
            let response = tokio::time::timeout(
                Duration::from_secs(1),
                api_http_relay_uplink(
                    State(state.clone()),
                    None,
                    AxumPath("upload".into()),
                    Query(q),
                    Request::new(body),
                ),
            )
            .await
            .unwrap();
            assert_eq!(response.status(), expected);
        }
        drop(permits);
        assert_eq!(hub.uploads.available_permits(), MAX_ACTIVE_UPLOADS);
    }

    #[test]
    fn uplink_shares_large_payload_without_pinning_sparse_batches() {
        let mut wire = Vec::new();
        append_wire_frame(&mut wire, KIND_BINARY, 0, &[0x7f; 1024]);
        append_wire_frame(&mut wire, KIND_BINARY, 0, &[0x7f]);
        let body = Bytes::from(wire);
        let frames = decode_uplink_frames(&body).unwrap();
        let [Message::Binary(large), Message::Binary(small)] = frames.as_slice() else {
            panic!("expected two binary frames");
        };
        assert_eq!(large.as_ptr(), body[FRAME_HEADER_LEN..].as_ptr());
        assert_eq!(small.as_ref(), &[0x7f]);
        assert_ne!(small.as_ptr(), body[body.len() - 1..].as_ptr());
    }

    #[tokio::test]
    async fn uplink_backpressure_returns_429_and_allows_retry() {
        let state = RelayState::new(crate::RelayConfig {
            access_key: Some(host_query(0).token),
            ..Default::default()
        });
        let hub = install_hub(&state);
        let frame = Message::Binary(Bytes::from(vec![0x7f; MAX_UPLINK_BATCH_BYTES]));
        hub.ingest_uplink_batch(1, vec![frame.clone()]).unwrap();
        hub.ingest_uplink_batch(2, vec![frame.clone()]).unwrap();
        let mut wire = Vec::new();
        append_wire_frame(&mut wire, KIND_BINARY, 0, &[0x7f]);
        let upload = || {
            api_http_relay_uplink(
                State(state.clone()),
                None,
                AxumPath("sample".into()),
                Query(HttpRelayQuery {
                    seq: 3,
                    ..host_query(0)
                }),
                Request::new(Body::from(wire.clone())),
            )
        };
        assert_eq!(upload().await.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(hub.try_recv_from_client(), Some(frame.clone()));
        assert_eq!(upload().await.status(), StatusCode::NO_CONTENT);
        assert_eq!(hub.try_recv_from_client(), Some(frame));
        assert_eq!(hub.try_recv_from_client(), Some(binary(&[0x7f])));
        assert_eq!(hub.try_recv_from_client(), None);
    }

    #[test]
    fn decode_counts_control_and_empty_frames_before_allocating_more() {
        for kind in [KIND_KEEPALIVE, KIND_BINARY, KIND_EOF, 0x80] {
            let mut wire = encode_control_frame(kind).repeat(MAX_UPLINK_BATCH_FRAMES);
            assert!(decode_uplink_frames(&Bytes::copy_from_slice(&wire)).is_ok());
            append_wire_frame(&mut wire, kind, 0, &[]);
            assert_eq!(
                decode_uplink_frames(&Bytes::from(wire)),
                Err(UPLINK_FRAME_LIMIT_ERROR)
            );
        }
    }

    #[tokio::test]
    async fn empty_downlink_overflow_wakes_uplink_and_preserves_eof() {
        let hub = HttpRelayTunnelHub::new("token");
        let recv = hub.recv_from_client();
        tokio::pin!(recv);
        assert!(futures_util::poll!(&mut recv).is_pending());
        for _ in 0..MAX_UNACKED_DOWNLINK_FRAMES {
            hub.enqueue_downlink(KIND_BINARY, Bytes::new()).unwrap();
        }
        assert!(hub.enqueue_downlink(KIND_BINARY, Bytes::new()).is_err());
        assert_eq!(
            futures_util::poll!(&mut recv),
            Poll::Ready(Some(Message::Close(None)))
        );
        let (chunk, finished) = hub.poll_downlink_chunk(0, true, false).unwrap();
        assert!(finished);
        let chunk = chunk.unwrap();
        assert_eq!(
            chunk.len(),
            FRAME_HEADER_LEN * (MAX_UNACKED_DOWNLINK_FRAMES + 1)
        );
        assert!(chunk.ends_with(&encode_control_frame(KIND_EOF)));
    }

    #[tokio::test]
    async fn streamed_empty_frames_trim_only_flushed_replay_tail() {
        let hub = Arc::new(HttpRelayTunnelHub::new("token"));
        let mut stream = hub.open_downlink(0).unwrap();
        for _ in 0..=MAX_STREAM_REPLAY_TAIL_FRAMES {
            hub.enqueue_downlink(KIND_BINARY, Bytes::new()).unwrap();
        }
        assert_eq!(
            stream.next_chunk().await.unwrap(),
            encode_control_frame(KIND_KEEPALIVE)
        );
        assert_eq!(
            stream.next_chunk().await.unwrap().len(),
            (MAX_STREAM_REPLAY_TAIL_FRAMES + 1) * FRAME_HEADER_LEN
        );
        assert_eq!(
            hub.poll_downlink_chunk(0, true, false),
            Err(REPLAY_WINDOW_EXPIRED)
        );
        let (chunk, done) = hub.poll_downlink_chunk(1, true, false).unwrap();
        assert!(!done);
        let chunk = chunk.unwrap();
        assert_eq!(
            chunk.len(),
            FRAME_HEADER_LEN * MAX_STREAM_REPLAY_TAIL_FRAMES
        );
        assert_eq!(&chunk[1..9], &2u64.to_le_bytes());
    }

    #[tokio::test]
    async fn reconnect_pins_unread_tail_against_previous_stream_progress() {
        let hub = Arc::new(HttpRelayTunnelHub::new("token"));
        let mut first = hub.open_downlink(0).unwrap();
        first.next_chunk().await.unwrap();
        let frame = Bytes::from(vec![1; MAX_STREAM_REPLAY_TAIL_BYTES / 2]);
        for _ in 0..2 {
            hub.enqueue_downlink(KIND_BINARY, frame.clone()).unwrap();
            first.next_chunk().await.unwrap();
        }
        hub.enqueue_downlink(
            KIND_BINARY,
            Bytes::from(vec![2; MAX_STREAM_REPLAY_TAIL_BYTES]),
        )
        .unwrap();
        // 旧流已发送到 2，新流只确认到 1。新入队的帧不能挤掉尚未重放的 2。
        let mut resumed = hub.open_downlink(1).unwrap();
        hub.enqueue_downlink(KIND_BINARY, frame).unwrap();
        assert!(first.next_chunk().await.is_none());
        resumed.next_chunk().await.unwrap();
        assert_eq!(
            &resumed.next_chunk().await.unwrap()[1..9],
            &2u64.to_le_bytes()
        );
        assert_eq!(
            hub.poll_downlink_chunk(1, false, false),
            Err(REPLAY_WINDOW_EXPIRED)
        );
        let (replay, _) = hub.poll_downlink_chunk(2, false, false).unwrap();
        assert_eq!(&replay.unwrap()[1..9], &3u64.to_le_bytes());
    }

    #[tokio::test]
    async fn draining_rejects_new_primary_but_keeps_existing_http_tunnels() {
        let contributed = serde_json::from_value(serde_json::json!({
            "node_id": "test-node", "ticket_secret": "test-secret",
            "authority_pubkey_hex": "", "cert_json": null,
            "heartbeat_url": "", "heartbeat_token": ""
        }))
        .unwrap();
        for contributed in [None, Some(contributed)] {
            let q = host_query(0);
            let state = RelayState::new(crate::RelayConfig {
                access_key: Some(q.token.clone()),
                contributed,
                ..Default::default()
            });
            let original = install_hub(&state);
            if state.config.contributed.is_some() {
                state.draining.store(true, Ordering::Release);
            } else {
                assert!(state.drain_sessions(Duration::from_secs(1)).await);
            }
            let headers = HeaderMap::new();
            let current = get_or_attach_http_tunnel(&state, &headers, None, "sample", &q)
                .await
                .unwrap();
            assert!(Arc::ptr_eq(&original, &current));
            let err = get_or_attach_http_tunnel(&state, &headers, None, "new-session", &q)
                .await
                .err()
                .unwrap();
            assert_eq!(err.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert!(!state.has_registered_primary_session("new-session"));
        }
    }

    #[test]
    fn uplink_full_retries_atomically_without_reordering() {
        let hub = HttpRelayTunnelHub::new("token");
        hub.ingest_uplink_batch(2, vec![binary(b"two")]).unwrap();
        for _ in 0..MAX_INBOUND_FRAMES - 2 {
            hub.ingest_uplink_batch(0, vec![binary(b"")]).unwrap();
        }
        assert!(
            hub.ingest_uplink_batch(1, vec![binary(b"a"), binary(b"b")])
                .is_err()
        );
        hub.ingest_uplink_batch(2, vec![binary(b"duplicate")])
            .unwrap();
        assert_eq!(hub.try_recv_from_client(), Some(binary(b"")));
        hub.ingest_uplink_batch(1, vec![binary(b"a"), binary(b"b")])
            .unwrap();
        hub.ingest_uplink_batch(1, vec![binary(b"duplicate")])
            .unwrap();
        assert!(hub.ingest_uplink_batch(0, vec![binary(b"")]).is_err());
        for _ in 0..MAX_INBOUND_FRAMES - 3 {
            assert_eq!(hub.try_recv_from_client(), Some(binary(b"")));
        }
        for data in [b"a".as_slice(), b"b", b"two"] {
            assert_eq!(hub.try_recv_from_client(), Some(binary(data)));
        }
        assert_eq!(hub.try_recv_from_client(), None);
    }

    #[test]
    fn full_reorder_budget_preserves_room_for_missing_batch() {
        let hub = HttpRelayTunnelHub::new("token");
        let frame = Message::Binary(Bytes::from(vec![7; MAX_UPLINK_BATCH_BYTES]));
        hub.ingest_uplink_batch(3, vec![frame.clone()]).unwrap();
        hub.ingest_uplink_batch(2, vec![frame.clone()]).unwrap();
        assert!(hub.ingest_uplink_batch(4, vec![binary(b"x")]).is_err());
        hub.ingest_uplink_batch(1, vec![frame.clone()]).unwrap();
        assert!(hub.ingest_uplink_batch(4, vec![binary(b"x")]).is_err());
        assert!(hub.ingest_uplink_batch(0, vec![binary(b"x")]).is_err());
        assert_eq!(hub.try_recv_from_client(), Some(frame.clone()));
        // 补洞后仍有 16 MiB 就绪数据；正常序号须等到队列进一步排空才准入。
        assert!(hub.ingest_uplink_batch(4, vec![binary(b"x")]).is_err());
        assert_eq!(hub.try_recv_from_client(), Some(frame.clone()));
        hub.ingest_uplink_batch(4, vec![binary(b"x")]).unwrap();
        assert_eq!(hub.try_recv_from_client(), Some(frame));
        assert_eq!(hub.try_recv_from_client(), Some(binary(b"x")));
        assert_eq!(hub.try_recv_from_client(), None);
    }

    #[test]
    fn empty_reordered_frames_and_eof_respect_frame_budget() {
        let hub = HttpRelayTunnelHub::new("token");
        for seq in [3, 2] {
            hub.ingest_uplink_batch(seq, vec![binary(b""); MAX_UPLINK_BATCH_FRAMES])
                .unwrap();
        }
        assert!(
            hub.ingest_uplink_batch(4, vec![Message::Close(None)])
                .is_err()
        );
        hub.ingest_uplink_batch(1, vec![]).unwrap();
        hub.ingest_uplink_batch(4, vec![Message::Close(None)])
            .unwrap();
        for _ in 0..MAX_REORDER_PENDING_FRAMES {
            assert_eq!(hub.try_recv_from_client(), Some(binary(b"")));
        }
        assert_eq!(hub.try_recv_from_client(), Some(Message::Close(None)));
    }

    #[tokio::test]
    async fn uplink_close_wakes_receiver_once_and_drains_ready_messages() {
        let hub = HttpRelayTunnelHub::new("token");
        let recv = hub.recv_from_client();
        tokio::pin!(recv);
        assert!(futures_util::poll!(&mut recv).is_pending());
        hub.close_from_client();
        hub.mark_peer_closed();
        assert_eq!(
            futures_util::poll!(&mut recv),
            Poll::Ready(Some(Message::Close(None)))
        );
        assert_eq!(hub.try_recv_from_client(), None);

        let hub = HttpRelayTunnelHub::new("token");
        hub.ingest_uplink_batch(1, vec![binary(b"x")]).unwrap();
        hub.mark_peer_closed();
        assert_eq!(hub.try_recv_from_client(), Some(binary(b"x")));
        assert_eq!(hub.try_recv_from_client(), Some(Message::Close(None)));
        assert!(hub.ingest_uplink_batch(0, vec![binary(b"y")]).is_err());
    }

    #[test]
    fn stale_idle_cleanup_keeps_reconnected_tunnel() {
        let key = tunnel_map_key("session", "host");
        let old = Arc::new(HttpRelayTunnelHub::new("token"));
        let new = Arc::new(HttpRelayTunnelHub::new("token"));
        let mut tunnels = HashMap::from([(key.clone(), Arc::clone(&new))]);
        old.close_from_client();
        remove_http_tunnel_if_current(&mut tunnels, &key, &old);
        assert!(Arc::ptr_eq(&tunnels[&key], &new));
        assert!(!new.is_closed());
        new.close_from_client();
        remove_http_tunnel_if_current(&mut tunnels, &key, &new);
        assert!(tunnels.is_empty());
    }

    fn valid_e2ee_payload(tag: &[u8]) -> Vec<u8> {
        // 0x7F = KRP E2EE sealed binary frame magic allowed by relay firewall
        let mut out = vec![0x7Fu8];
        out.extend_from_slice(tag);
        out
    }

    #[test]
    fn http_relay_token_verify_and_idle_expiry_guards() {
        let hub = HttpRelayTunnelHub::new("secret-tunnel-token-99");
        assert!(hub.verify_token("secret-tunnel-token-99"));
        assert!(hub.verify_token("  secret-tunnel-token-99  "));
        assert!(!hub.verify_token(""));
        assert!(!hub.verify_token("wrong-token"));
        assert!(!hub.verify_token(&"x".repeat(2049)));

        let now = now_epoch_ms();
        assert!(!hub.is_idle_expired(now));
        assert!(hub.is_idle_expired(now + IDLE_TUNNEL_TIMEOUT_MS + 1));
    }

    #[test]
    fn http_relay_decode_uplink_rejects_truncated_oversized_text_and_plaintext_frames() {
        // Truncated header (< 13 bytes)
        assert!(decode_uplink_frames(&Bytes::from_static(&[0x01, 0x00, 0x00])).is_err());

        // Frame length > MAX_UPLINK_BATCH_BYTES (8 MiB)
        let mut huge_hdr = Vec::with_capacity(FRAME_HEADER_LEN);
        huge_hdr.push(KIND_BINARY);
        huge_hdr.extend_from_slice(&1u64.to_le_bytes());
        huge_hdr.extend_from_slice(&((MAX_UPLINK_BATCH_BYTES as u32) + 1).to_le_bytes());
        assert!(decode_uplink_frames(&Bytes::from(huge_hdr)).is_err());

        // Truncated payload
        let mut trunc = Vec::new();
        trunc.push(KIND_BINARY);
        trunc.extend_from_slice(&1u64.to_le_bytes());
        trunc.extend_from_slice(&10u32.to_le_bytes());
        trunc.extend_from_slice(&[0xE2, 1, 2]);
        assert!(decode_uplink_frames(&Bytes::from(trunc)).is_err());

        // Plaintext KIND_TEXT MUST be hard-rejected on relay
        let mut text_frame = Vec::new();
        append_wire_frame(&mut text_frame, KIND_TEXT, 1, b"plaintext");
        assert!(decode_uplink_frames(&Bytes::from(text_frame)).is_err());

        // Non-E2EE binary frame (e.g. 0x01 cleartext magic) MUST be hard-rejected on relay
        let mut clear_bin = Vec::new();
        append_wire_frame(&mut clear_bin, KIND_BINARY, 1, b"\x01cleartext");
        assert!(decode_uplink_frames(&Bytes::from(clear_bin)).is_err());

        // Valid E2EE binary frame (0x7F) + keepalive + EOF decode cleanly
        let mut wire = Vec::new();
        append_wire_frame(&mut wire, KIND_KEEPALIVE, 0, &[]);
        append_wire_frame(&mut wire, KIND_BINARY, 1, &valid_e2ee_payload(b"frame-1"));
        append_wire_frame(&mut wire, KIND_EOF, 0, &[]);
        let msgs = decode_uplink_frames(&Bytes::from(wire)).expect("decode valid wire");
        assert_eq!(msgs.len(), 2);
        assert!(matches!(&msgs[0], Message::Binary(b) if b.as_ref() == valid_e2ee_payload(b"frame-1").as_slice()));
        assert!(matches!(&msgs[1], Message::Close(_)));
    }

    #[test]
    fn http_relay_downlink_ack_rewind_and_20mib_backpressure_close() {
        let hub = HttpRelayTunnelHub::new("tok-down");
        hub.enqueue_downlink(KIND_BINARY, Bytes::from_static(b"f1")).unwrap();
        hub.enqueue_downlink(KIND_BINARY, Bytes::from_static(b"f2")).unwrap();
        hub.enqueue_downlink(KIND_BINARY, Bytes::from_static(b"f3")).unwrap();

        // Poll delivers f1..f3 and advances poll_cursor_seq to 3, WITHOUT discarding unacked frames!
        let (chunk1, eof1) = hub.poll_downlink_chunk(0, true, false).unwrap();
        assert!(!eof1);
        assert!(chunk1.is_some());

        // Stream rotation / lost HTTP response: atomic ACK plus rewind replays ONLY frames seq 2..3 (zero loss, zero duplicate of seq 1)!
        let (chunk2, _) = hub.poll_downlink_chunk(1, true, true).unwrap();
        let bytes2 = chunk2.expect("replayed frames 2..3");
        // Parse sequence numbers from replayed wire buffer: must be exactly [2, 3].
        let mut pos = 0usize;
        let mut seqs = Vec::new();
        while pos + FRAME_HEADER_LEN <= bytes2.len() {
            let seq = u64::from_le_bytes(bytes2[pos + 1..pos + 9].try_into().unwrap());
            let len = u32::from_le_bytes(bytes2[pos + 9..pos + 13].try_into().unwrap()) as usize;
            seqs.push(seq);
            pos += FRAME_HEADER_LEN + len;
        }
        assert_eq!(seqs, vec![2, 3]);

        // Ack remaining f2..f3 so buffer is empty, then verify exact 20 MiB backpressure cap.
        hub.ack_downlink(3);
        let five_mib = Bytes::from(vec![0x7Fu8; 5 * 1024 * 1024]);
        for _ in 0..4 {
            assert!(hub.enqueue_downlink(KIND_BINARY, five_mib.clone()).is_ok());
        }
        assert!(
            hub.enqueue_downlink(KIND_BINARY, Bytes::from_static(b"overflow")).is_err(),
            "exceeding 20 MiB unacked downlink cap must close tunnel"
        );
        assert!(hub.is_closed());
    }

    #[test]
    fn http_relay_uplink_reorder_in_order_delivery_and_window_oom_caps() {
        let hub = HttpRelayTunnelHub::new("tok-up");

        // Reject sequence jump beyond MAX_REORDER_BATCH_WINDOW (64).
        assert!(
            hub.ingest_uplink_batch(
                1 + MAX_REORDER_BATCH_WINDOW + 1,
                vec![Message::Binary(Bytes::from_static(b"too-far"))],
            )
            .is_err()
        );

        // Out-of-order arrival: batch 3, then batch 2, then batch 1 -> delivered strictly as 1, 2, 3!
        hub.ingest_uplink_batch(3, vec![Message::Binary(Bytes::from_static(b"b3"))])
            .unwrap();
        assert!(hub.try_recv_from_client().is_none(), "batch 3 must wait for 1 and 2");

        hub.ingest_uplink_batch(2, vec![Message::Binary(Bytes::from_static(b"b2"))])
            .unwrap();
        assert!(hub.try_recv_from_client().is_none(), "batch 2 must wait for 1");

        // Duplicate out-of-order batch 2 is ignored idempotently.
        hub.ingest_uplink_batch(2, vec![Message::Binary(Bytes::from_static(b"b2-dup"))])
            .unwrap();

        hub.ingest_uplink_batch(1, vec![Message::Binary(Bytes::from_static(b"b1"))])
            .unwrap();

        let delivered: Vec<Vec<u8>> = (0..3)
            .map(|_| match hub.try_recv_from_client().unwrap() {
                Message::Binary(b) => b.to_vec(),
                other => panic!("unexpected msg: {other:?}"),
            })
            .collect();
        assert_eq!(delivered, vec![b"b1".to_vec(), b"b2".to_vec(), b"b3".to_vec()]);
        assert!(hub.try_recv_from_client().is_none());

        // Old duplicate batch_seq < expected_batch_seq is safely dropped.
        hub.ingest_uplink_batch(1, vec![Message::Binary(Bytes::from_static(b"stale"))])
            .unwrap();
        assert!(hub.try_recv_from_client().is_none());

        // Reorder pending buffer > 16 MiB is rejected instead of OOMing.
        let five_mib = Bytes::from(vec![0xE2u8; 5 * 1024 * 1024]);
        for seq in 5..=7u64 {
            hub.ingest_uplink_batch(seq, vec![Message::Binary(five_mib.clone())])
                .unwrap();
        }
        assert!(
            hub.ingest_uplink_batch(8, vec![Message::Binary(five_mib)])
                .is_err(),
            "exceeding 16 MiB uplink reorder buffer must be rejected"
        );
    }
}
