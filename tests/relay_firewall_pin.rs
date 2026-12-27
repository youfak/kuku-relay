//! Zero-upgrade compatibility, E2EE wire firewall (`Close 4403` & UDP `b"KU"`),
//! address sanitization, substream routing, and hardware-locked `auto_update_enabled = false`
//! pinning tests for standalone open-source `kuku-relay` (Plan §4.1 & §4.2).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use kuku_relay::{
    DEFAULT_PORT, PROTOCOL_VERSION, RelayConfig, RelayState, build_router, derive_udp_bind_mac,
    derive_udp_sid, is_substream_session_id, primary_base_session_id, sanitize_peer_addr_list,
    spawn_udp_relay, split_substream_sid,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::watch;

fn encode_masked_client_binary_frame(payload: &[u8]) -> Vec<u8> {
    let mask = [0x37u8, 0xFA, 0x21, 0x3D];
    let mut out = Vec::with_capacity(6 + payload.len());
    out.push(0x82); // FIN + Binary opcode
    assert!(payload.len() < 126);
    out.push(0x80 | (payload.len() as u8));
    out.extend_from_slice(&mask);
    for (i, &b) in payload.iter().enumerate() {
        out.push(b ^ mask[i & 3]);
    }
    out
}

async fn ws_connect_raw(port: u16, path: &str) -> (TcpStream, Vec<u8>) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let req = format!(
        "GET {path} HTTP/1.1\r\n\
         Host: 127.0.0.1:{port}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Sec-WebSocket-Version: 13\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    let mut tmp = [0u8; 512];
    loop {
        let n = stream.read(&mut tmp).await.unwrap();
        assert!(n > 0, "unexpected EOF during WS handshake");
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let hdr = String::from_utf8_lossy(&buf[..pos]);
            assert!(
                hdr.starts_with("HTTP/1.1 101"),
                "expected 101 Switching Protocols, got: {hdr}"
            );
            let leftover = buf[pos + 4..].to_vec();
            return (stream, leftover);
        }
    }
}

#[test]
fn pin_relay_constants_substream_routing_sanitize_and_no_auto_update() {
    assert_eq!(DEFAULT_PORT, 17690);
    assert_eq!(PROTOCOL_VERSION, 2);

    // Hardware-locked `auto_update_enabled = false` for standalone open-source kuku-relay
    let state = RelayState::try_new(RelayConfig {
        access_key: Some("pin-secret-access-key".into()),
        ..RelayConfig::default()
    })
    .unwrap();
    assert!(
        !state.effective_auto_update_enabled(),
        "open-source kuku-relay must keep auto_update_enabled hardware-locked to false"
    );

    // Substream session ID routing (`__media`, `__media_1`, primary)
    assert_eq!(split_substream_sid("sid123"), ("sid123", None));
    assert_eq!(split_substream_sid("sid123__media"), ("sid123", Some("media")));
    assert_eq!(primary_base_session_id("sid123__media"), Some("sid123"));
    assert!(is_substream_session_id("sid123__media"));
    assert!(!is_substream_session_id("sid123"));

    // sanitize_peer_addr_list preserves valid bare & `udp://` candidates up to `max_items`,
    // stripping invalid schemes, port 0, multicast, unspecified, control chars, and duplicates.
    let raw = vec![
        "udp://203.0.113.5:41000".into(),
        "udp://203.0.113.5:41000".into(), // duplicate
        "192.168.1.10:17582".into(),
        "0.0.0.0:17582".into(),
        "224.0.0.1:17582".into(),
        "192.168.1.10:0".into(),
        "BADSCHEME://192.168.1.10:17582".into(),
        "192.168.1.11:17582\n".into(), // trimmed cleanly
        "10.0.0.1:17582".into(),
    ];
    let sanitized = sanitize_peer_addr_list(raw, 3);
    assert_eq!(
        sanitized,
        vec![
            "udp://203.0.113.5:41000",
            "192.168.1.10:17582",
            "192.168.1.11:17582",
        ]
    );
}

#[tokio::test]
async fn pin_relay_ws_firewall_allows_0x7e_0x7f_and_blocks_clear_0x7c_with_4403() {
    let secret = "pin-relay-fw-secret-42";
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

    // 1. Valid 0x7E X25519 handshake (34B) + 0x7F Full AEAD pass through untouched
    let (mut ctrl_ws, _) = ws_connect_raw(
        port,
        &format!("/v1/relay/pin-room-ok?role=controller&token={secret}"),
    )
    .await;
    let (mut host_ws, _) = ws_connect_raw(
        port,
        &format!("/v1/relay/pin-room-ok?role=host&token={secret}"),
    )
    .await;

    let mut hs_frame = vec![0x7E, 0x01];
    hs_frame.extend_from_slice(&[0xAB; 32]);
    ctrl_ws
        .write_all(&encode_masked_client_binary_frame(&hs_frame))
        .await
        .unwrap();
    let full_aead_frame = vec![0x7F, 0, 0, 0, 0, 0, 0, 0, 0, 0x02, 0xDE, 0xAD, 0xBE, 0xEF];
    ctrl_ws
        .write_all(&encode_masked_client_binary_frame(&full_aead_frame))
        .await
        .unwrap();

    let mut rx_ok = Vec::new();
    let mut tmp = [0u8; 256];
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline && !rx_ok.windows(4).any(|w| w == [0xDE, 0xAD, 0xBE, 0xEF]) {
        if let Ok(Ok(n)) = tokio::time::timeout(Duration::from_millis(200), host_ws.read(&mut tmp)).await {
            if n == 0 {
                break;
            }
            rx_ok.extend_from_slice(&tmp[..n]);
        }
    }
    assert!(
        rx_ok.windows(34).any(|w| w == hs_frame.as_slice()),
        "relay must forward valid 0x7E handshake frame"
    );
    assert!(
        rx_ok.windows(full_aead_frame.len()).any(|w| w == full_aead_frame.as_slice()),
        "relay must forward valid 0x7F full AEAD frame"
    );

    // 2. Direct-only Clear (0x7C) frame MUST be rejected with Close 4403 (0x1133) and 0 forwarded bytes
    let (mut ctrl2, _) = ws_connect_raw(
        port,
        &format!("/v1/relay/pin-room-clear?role=controller&token={secret}"),
    )
    .await;
    let (mut host2, _) = ws_connect_raw(
        port,
        &format!("/v1/relay/pin-room-clear?role=host&token={secret}"),
    )
    .await;
    let forbidden_clear = [0x7Cu8, 0, 0, 0, 0, 0, 0, 0, 0, 0x02, 0xCA, 0xFE];
    host2
        .write_all(&encode_masked_client_binary_frame(&forbidden_clear))
        .await
        .unwrap();

    let mut rx_err = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_millis(200), ctrl2.read(&mut tmp)).await {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Ok(n)) => {
                rx_err.extend_from_slice(&tmp[..n]);
                if rx_err.windows(2).any(|w| w == [0x11, 0x33]) {
                    break;
                }
            }
            Ok(Err(_)) => break,
        }
    }
    assert!(
        !rx_err.windows(forbidden_clear.len()).any(|w| w == forbidden_clear),
        "relay must NEVER forward 0x7C clear frames"
    );
    assert!(
        rx_err.windows(2).any(|w| w == [0x11, 0x33]),
        "expected Close 4403 (0x1133) on 0x7C clear frame, got {rx_err:?}"
    );

    srv.abort();
}

#[tokio::test]
async fn pin_udp_relay_forwards_ku_full_aead_and_drops_kw_kc_datagrams() {
    let secret = "udp-fw-secret-key-99";
    let state = RelayState::try_new(RelayConfig {
        access_key: Some(secret.into()),
        ..RelayConfig::default()
    })
    .unwrap();

    // Start both WS control relay (which registers authorized UDP sessions) and UDP relay worker
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_port = listener.local_addr().unwrap().port();
    let app = build_router(Arc::clone(&state));
    let ws_srv = tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });

    let relay_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = relay_udp.local_addr().unwrap();
    let (stop_tx, stop_rx) = watch::channel(false);
    let _relay_task = spawn_udp_relay(relay_udp, Arc::clone(&state), stop_rx);

    let session_id = "udp-pin-sess-1";
    // Pair host + controller over WS first so the relay authorizes the UDP session slot
    let (_ctrl_ws, _) = ws_connect_raw(
        ws_port,
        &format!("/v1/relay/{session_id}?role=controller&token={secret}"),
    )
    .await;
    let (_host_ws, _) = ws_connect_raw(
        ws_port,
        &format!("/v1/relay/{session_id}?role=host&token={secret}"),
    )
    .await;

    // Give WS pairing a moment to register the UDP shard entry
    tokio::time::sleep(Duration::from_millis(30)).await;

    let sid = derive_udp_sid(session_id);
    // Exact 36-byte PKT_RELAY_BIND wire layout: [b'K', b'U', 0x05, dir, sid(8B), seq(8B), mac(16B)]
    let build_bind = |is_host: bool| -> [u8; 36] {
        let mut pkt = [0u8; 36];
        pkt[0..2].copy_from_slice(b"KU");
        pkt[2] = 0x05; // UDP_PKT_RELAY_BIND
        pkt[3] = if is_host { 1 } else { 0 };
        pkt[4..12].copy_from_slice(&sid.to_le_bytes());
        pkt[12..20].copy_from_slice(&1u64.to_le_bytes());
        pkt[20..36].copy_from_slice(&derive_udp_bind_mac(is_host, session_id, secret));
        pkt
    };

    let host_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let ctrl_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();

    // RFC 5389 STUN Binding request on the same relay UDP port MUST return XOR-MAPPED-ADDRESS (0x0101)
    let mut stun_req = [0u8; 20];
    stun_req[0..2].copy_from_slice(&[0x00, 0x01]);
    stun_req[4..8].copy_from_slice(&[0x21, 0x12, 0xA4, 0x42]);
    stun_req[8..20].copy_from_slice(&[0x11; 12]);
    ctrl_sock.send_to(&stun_req, relay_addr).await.unwrap();
    let mut stun_resp = [0u8; 64];
    let (sn, _) = tokio::time::timeout(Duration::from_secs(2), ctrl_sock.recv_from(&mut stun_resp))
        .await
        .expect("STUN response timeout")
        .unwrap();
    assert_eq!(sn, 32);
    assert_eq!(&stun_resp[0..2], &[0x01, 0x01]);
    assert_eq!(&stun_resp[8..20], &[0x11; 12]);

    // Bind both ends and await 20-byte bind ACKs (`KU`, kind=0x06)
    host_sock.send_to(&build_bind(true), relay_addr).await.unwrap();
    ctrl_sock.send_to(&build_bind(false), relay_addr).await.unwrap();
    let mut ack = [0u8; 64];
    let (n_h, _) = tokio::time::timeout(Duration::from_secs(2), host_sock.recv_from(&mut ack))
        .await
        .expect("host bind ack timeout")
        .unwrap();
    assert_eq!(&ack[..3], &[b'K', b'U', 0x06]);
    assert_eq!(n_h, 20);
    let (n_c, _) = tokio::time::timeout(Duration::from_secs(2), ctrl_sock.recv_from(&mut ack))
        .await
        .expect("ctrl bind ack timeout")
        .unwrap();
    assert_eq!(&ack[..3], &[b'K', b'U', 0x06]);
    assert_eq!(n_c, 20);

    // Send forbidden Weak (`KW`) and Clear (`KC`) datagrams from host -> MUST be dropped at relay!
    let mut kw_pkt = vec![b'K', b'W', 0x04, 1];
    kw_pkt.extend_from_slice(&sid.to_le_bytes());
    kw_pkt.extend_from_slice(&[0x11; 32]);
    let mut kc_pkt = vec![b'K', b'C', 0x04, 1];
    kc_pkt.extend_from_slice(&sid.to_le_bytes());
    kc_pkt.extend_from_slice(&[0x22; 32]);
    host_sock.send_to(&kw_pkt, relay_addr).await.unwrap();
    host_sock.send_to(&kc_pkt, relay_addr).await.unwrap();

    // Send valid Full AEAD (`KU`, >= 36B) datagram -> MUST be forwarded to controller!
    let mut ku_pkt = vec![b'K', b'U', 0x04, 1];
    ku_pkt.extend_from_slice(&sid.to_le_bytes());
    ku_pkt.extend_from_slice(&[0x99; 32]);
    host_sock.send_to(&ku_pkt, relay_addr).await.unwrap();

    let mut rx = [0u8; 128];
    let (n, _) = tokio::time::timeout(Duration::from_secs(2), ctrl_sock.recv_from(&mut rx))
        .await
        .expect("controller should receive KU full datagram")
        .unwrap();
    assert_eq!(
        &rx[..n],
        ku_pkt.as_slice(),
        "relay must drop KW/KC and forward only KU full AEAD datagrams"
    );

    let _ = stop_tx.send(true);
    ws_srv.abort();
}
