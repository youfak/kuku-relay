use super::*;
use crate::tests::{encode_client_binary_frame, ws_connect};
use ed25519_dalek::Signer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

const PASSWORD: &str = "admin-fixture-only-not-a-real-secret";
const SHARED: &str = "shared-fixture";
fn state(otp: &str) -> Arc<RelayState> {
    let state = RelayState::new(RelayConfig {
        access_key: Some(SHARED.into()),
        ..Default::default()
    });
    let path = PathBuf::from("target/admin-tests")
        .join(random_hex::<12>())
        .join("admin.json");
    state.enable_admin(PASSWORD, otp, 60, path).unwrap();
    state
}

#[tokio::test]
async fn totp_vector_replay_and_session_timeout() {
    let state = state("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
    let manager = state.admin.get().unwrap();
    assert_eq!(totp(manager.otp.as_ref().unwrap(), 1), "287082");
    assert!(manager.login(PASSWORD, "", 59000).is_none());
    let (session, expiry) = manager.login(PASSWORD, "287082", 59000).unwrap();
    assert!(manager.login(PASSWORD, "287082", 59001).is_none());
    let auth = format!("Session {session}");
    assert!(manager.authorized(&auth, false, expiry - 1));
    assert!(!manager.authorized(&auth, false, expiry));
}

async fn serve(state: Arc<RelayState>) -> (u16, reqwest::Client) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let app = build_router(state.clone());
    tokio::spawn(serve_dual_mode_listener(
        listener,
        state,
        app,
        std::future::pending(),
    ));
    (
        port,
        reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(3))
            .build()
            .unwrap(),
    )
}

#[tokio::test]
async fn login_issue_limit_and_revoke_live_bridge() {
    let state = state("");
    let (port, client) = serve(state.clone()).await;
    let addr = format!("http://127.0.0.1:{port}/admin");
    let page = client.get(&addr).send().await.unwrap();
    assert_eq!(page.status(), 200);
    assert_eq!(page.headers()["cache-control"], "no-store");
    assert!(!page.headers().contains_key("access-control-allow-origin"));
    assert!(!page.text().await.unwrap().contains("__NONCE__"));
    let post = |action: &str, auth: &str, body: Value| {
        client
            .post(format!("{addr}/api/{action}"))
            .header("authorization", auth)
            .json(&body)
            .send()
    };
    let status = |auth: &str| {
        client
            .get(format!("{addr}/api/status"))
            .header("authorization", auth)
            .send()
    };
    let login = format!("Bearer {PASSWORD}");
    assert_eq!(
        post("login", "Bearer invalid", json!({}))
            .await
            .unwrap()
            .status(),
        401
    );
    assert_eq!(status(&login).await.unwrap().status(), 401);
    let session: Value = post("login", &login, json!({}))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let auth = format!("Session {}", session["session"].as_str().unwrap());
    let device: Value = post("issue", &auth, json!({"label":"host","maxConnections":1}))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let key = device["token"].as_str().unwrap();
    let report: Value = status(&auth).await.unwrap().json().await.unwrap();
    assert_eq!(report["devices"][0]["label"], "host");
    assert!(report["metrics"]["connections"].as_u64().unwrap() > 0);
    assert!(!report.to_string().contains(key));
    let host_path = format!("/v1/relay/demo-room?role=host&token={key}");
    let (mut host, _) = ws_connect(port, &host_path).await.unwrap();
    assert_eq!(ws_connect(port, &host_path).await.unwrap_err(), 429);
    let (mut ctrl, _) = ws_connect(
        port,
        &format!("/v1/relay/demo-room?role=controller&token={SHARED}"),
    )
    .await
    .unwrap();
    ctrl.write_all(&encode_client_binary_frame(b"\x7ftest"))
        .await
        .unwrap();
    let mut frame = [0; 7];
    timeout(Duration::from_secs(2), host.read_exact(&mut frame))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&frame[2..], b"\x7ftest");
    assert_eq!(
        post("revoke", &auth, json!({"id":device["id"]}))
            .await
            .unwrap()
            .status(),
        200
    );
    let eof = timeout(Duration::from_secs(2), host.read(&mut frame))
        .await
        .unwrap();
    assert!(matches!(eof, Ok(0) | Err(_)));
    assert_eq!(ws_connect(port, &host_path).await.unwrap_err(), 401);
    assert_eq!(
        post("logout", &auth, json!({})).await.unwrap().status(),
        200
    );
    assert_eq!(status(&auth).await.unwrap().status(), 401);
}

#[tokio::test]
async fn bound_device_checks_path_and_replay_before_admission() {
    let state = state("");
    let manager = state.admin.get().unwrap();
    let signing = SigningKey::from_bytes(&[7; 32]);
    let grant = manager
        .apply(
            "issue".into(),
            json!({"label":"bound","publicKeyHex":hex_encode(&signing.verifying_key().to_bytes())}),
        )
        .await
        .unwrap();
    let token = grant["token"].as_str().unwrap();
    let (port, client) = serve(state).await;
    let host = format!("127.0.0.1:{port}");
    let stamp = now_epoch_ms() / 1000;
    let nonce = random_hex::<16>();
    let path = "/v1/rendezvous/whoami";
    let input = format!(
        "kuku-device-v1\nGET\n{host}\n{path}\n\n{stamp}\n{nonce}\n{}",
        hex_encode(&sha256_bytes(token.as_bytes()))
    );
    let proof = format!(
        "{stamp}.{nonce}.{}",
        hex_encode(&signing.sign(input.as_bytes()).to_bytes())
    );
    let request = |url: &str| {
        client
            .get(format!("http://{host}{url}"))
            .header("x-kuku-relay-key", token)
            .header("x-kuku-device-proof", &proof)
            .send()
    };
    assert_eq!(request("/v1/peers").await.unwrap().status(), 401);
    assert_eq!(request(path).await.unwrap().status(), 200);
    assert_eq!(request(path).await.unwrap().status(), 401);
}

#[tokio::test]
async fn mode_and_rotation_wake_waiters_and_limit_both_lanes() {
    let state = state("");
    let manager = state.admin.get().unwrap();
    let shared = PeerAuth::reserve(&state, SHARED.into()).unwrap();
    let device = manager
        .apply("issue".into(), json!({"label":"test","rateKbps":8}))
        .await
        .unwrap();
    let token = device["token"].as_str().unwrap();
    let auth = PeerAuth::reserve(&state, token.into()).unwrap();
    let limits = Limits::new(&auth, &auth);
    assert!(limits.udp(1500));
    assert!(!limits.udp(1500));
    assert!(
        timeout(Duration::from_millis(20), limits.pace(10))
            .await
            .is_err()
    );
    let _ = manager
        .apply("mode".into(), json!({"deviceOnly":true}))
        .await
        .unwrap();
    timeout(Duration::from_secs(1), shared.cancelled())
        .await
        .unwrap();
    assert!(PeerAuth::reserve(&state, SHARED.into()).is_err());
    let _ = manager
        .apply("rotate".into(), json!({"id":device["id"],"graceSeconds":0}))
        .await
        .unwrap();
    timeout(Duration::from_secs(1), auth.cancelled())
        .await
        .unwrap();
}

#[tokio::test]
async fn forged_proxy_header_never_grants_external_plaintext_access() {
    let state = state("");
    let mut req = Request::builder()
        .header("x-forwarded-proto", "https")
        .body(Body::empty())
        .unwrap();
    req.extensions_mut()
        .insert(ConnectInfo("192.0.2.1:443".parse::<SocketAddr>().unwrap()));
    assert!(!secure(&state, &req));
    req.extensions_mut().insert(NativeTls);
    assert!(secure(&state, &req));
}
