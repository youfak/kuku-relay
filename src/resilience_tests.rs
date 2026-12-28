use super::*;
use tokio::net::TcpListener;
use tokio::time::timeout;

const KEY: &str = "test-only-temporary-key";

#[test]
fn pool_rtt_hints_clamp_slow_samples_without_treating_them_as_missing() {
    let mut hints = RelayExtBag::default();
    for rtt in [30_000, 45_000, 90_000] {
        hints.set_pool_hints(None, Some(rtt));
        assert_eq!(hints.get("host_rtt_ms"), Some(&serde_json::json!(30_000)));
    }
    hints.set_pool_hints(Some(25), None);
    assert_eq!(hints.get("relay_load_kind"), Some(&serde_json::json!("session_slots")));
    assert_eq!(hints.get("relay_load_percent"), Some(&serde_json::json!(25)));
    hints.set_pool_hints(None, Some(0));
    assert!(hints.get("relay_load_percent").is_none());
    assert!(hints.get("host_rtt_ms").is_none());
}

fn private_node(limit: usize) -> Arc<RelayState> {
    RelayState::new(RelayConfig {
        access_key: Some(KEY.into()),
        max_sessions: limit,
        ..Default::default()
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_reservations_do_not_exceed_max_sessions() {
    let state = private_node(3);
    let sync = Arc::new(tokio::sync::Barrier::new(32));
    let mut tasks = tokio::task::JoinSet::new();
    for id in 0..32 {
        let state = Arc::clone(&state);
        let sync = Arc::clone(&sync);
        tasks.spawn(async move {
            sync.wait().await;
            state.begin_primary_bridge(&format!("session-{id}"))
        });
    }
    let mut leases = Vec::new();
    while let Some(result) = tasks.join_next().await {
        if let Some((_, lease)) = result.unwrap() {
            leases.push(lease);
        }
    }
    assert_eq!(leases.len(), 3);
    assert_eq!(state.active_sessions.load(Ordering::SeqCst), 3);
    leases.pop().unwrap().disarm();
    assert_eq!(state.active_sessions.load(Ordering::SeqCst), 2);
    let replacement = state.begin_primary_bridge("new").unwrap();
    drop(replacement);
    for lease in leases {
        lease.finish(false).await;
    }
    assert_eq!(state.active_sessions.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn udp_header_stays_active_until_the_last_worker_stops() {
    let state = private_node(0);
    let caps = || {
        let header = state.cached_caps_header().unwrap();
        let value: serde_json::Value = serde_json::from_slice(header.as_bytes()).unwrap();
        assert_eq!(value, state.capabilities());
        value
    };
    assert_eq!(caps()["supports_udp_fast"], false);
    let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    udp.set_nonblocking(true).unwrap();
    let port = udp.local_addr().unwrap().port();
    let (stop, rx) = tokio::sync::watch::channel(false);
    let worker = || {
        spawn_udp_relay(
            tokio::net::UdpSocket::from_std(udp.try_clone().unwrap()).unwrap(),
            state.clone(),
            rx.clone(),
        )
    };
    let first = worker();
    let second = worker();
    assert_eq!(caps()["udp_port"], port);
    first.abort();
    let _ = first.await;
    assert_eq!(caps()["udp_port"], port);
    stop.send(true).unwrap();
    second.await.unwrap();
    assert_eq!(caps()["supports_stun_udp"], false);
    assert!(caps().get("udp_port").is_none());
}

#[tokio::test]
async fn drain_wakes_on_last_release_and_cannot_be_cleared_by_heartbeat() {
    let state = private_node(0);
    let slot = state.try_acquire_session().unwrap();
    let draining = state.drain_sessions(Duration::from_secs(5));
    tokio::pin!(draining);
    assert!(futures_util::poll!(draining.as_mut()).is_pending());
    state.draining.store(false, Ordering::Release);
    assert!(state.is_draining());
    assert!(state.try_acquire_session().is_none());
    drop(slot);
    assert!(timeout(Duration::from_secs(1), draining).await.unwrap());

    let state = private_node(1);
    let _busy = state.try_acquire_session().unwrap();
    assert!(!state.drain_sessions(Duration::from_millis(10)).await);
}

async fn raw(state: &Arc<RelayState>, id: &str, role: &str) -> Response {
    http_stream_tunnel(
        State(state.clone()),
        HeaderMap::new(),
        None,
        AxumPath(id.to_owned()),
        Query(RelayUpgradeQuery {
            role: role.into(),
            token: KEY.into(),
        }),
        Request::new(Body::empty()),
    )
    .await
}

#[tokio::test]
async fn raw_stream_needs_opposite_roles_and_shares_session_limit() {
    let state = private_node(1);
    let a = raw(&state, "a", "host").await;
    let standby = raw(&state, "a", "host").await;
    assert_eq!(state.active_sessions.load(Ordering::SeqCst), 0);
    let b = raw(&state, "a", "controller").await;
    assert_eq!(b.status(), StatusCode::OK);
    assert_eq!(state.active_sessions.load(Ordering::SeqCst), 1);
    assert!(state.begin_primary_bridge("b").is_none());
    assert_eq!(
        raw(&state, "b", "host").await.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert!(!state.has_registered_primary_session("b"));
    drop(standby);
    drop((a, b));
    timeout(Duration::from_secs(1), async {
        while state.active_sessions.load(Ordering::SeqCst) != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn draining_keeps_live_websocket_but_rejects_new_sessions() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let state = private_node(0);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (stop, stopped) = oneshot::channel();
    let exit = state.clone();
    let task = tokio::spawn(serve_relay_listener(
        listener,
        state.clone(),
        build_router(state.clone()),
        ListenerOptions::default(),
        async move {
            stopped.await.unwrap();
            assert!(exit.drain_sessions(Duration::from_secs(3)).await);
        },
    ));
    timeout(Duration::from_secs(5), async {
        let (mut host, mut received) =
            tests::ws_connect(port, &format!("/v1/relay/live?role=host&token={KEY}"))
                .await
                .unwrap();
        let (mut controller, _) =
            tests::ws_connect(port, &format!("/v1/relay/live?role=controller&token={KEY}"))
                .await
                .unwrap();
        while state.active_sessions.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
        stop.send(()).unwrap();
        while !state.is_draining() {
            tokio::task::yield_now().await;
        }
        assert_eq!(
            tests::ws_connect(port, &format!("/v1/relay/new?role=host&token={KEY}"))
                .await
                .unwrap_err(),
            503
        );
        controller
            .write_all(&tests::encode_client_binary_frame(b"\x7fA"))
            .await
            .unwrap();
        while received.len() < 4 {
            assert_ne!(host.read_buf(&mut received).await.unwrap(), 0);
        }
        assert_eq!(&received[..4], b"\x82\x02\x7fA");
        drop((host, controller));
        task.await.unwrap().unwrap();
        assert_eq!(state.active_sessions.load(Ordering::SeqCst), 0);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn strict_listener_requires_cert_and_tcp_limit_includes_websockets() {
    let state = private_node(1);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let result = serve_relay_listener(
        listener,
        state.clone(),
        build_router(state.clone()),
        ListenerOptions {
            tls_only: true,
            max_connections: 2,
        },
        async {},
    )
    .await;
    assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::InvalidInput);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (stop, stopped) = oneshot::channel();
    let task = tokio::spawn(serve_relay_listener(
        listener,
        state.clone(),
        build_router(state),
        ListenerOptions {
            tls_only: false,
            max_connections: 1,
        },
        async {
            let _ = stopped.await;
        },
    ));
    let (signal, _) = tests::ws_connect(port, &format!("/v1/self-hosted/signal?token={KEY}"))
        .await
        .unwrap();
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(1))
        .build()
        .unwrap();
    let url = format!("http://127.0.0.1:{port}/healthz");
    assert!(client.get(&url).send().await.is_err());
    drop(signal);
    timeout(Duration::from_secs(3), async {
        loop {
            if client
                .get(&url)
                .send()
                .await
                .is_ok_and(|r| r.status() == 200)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    stop.send(()).unwrap();
    task.await.unwrap().unwrap();
}
