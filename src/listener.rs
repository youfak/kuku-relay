//! Native listener: limit the complete TCP lifetime, including upgraded WebSockets.
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::{Router, body::Body, extract::ConnectInfo};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;
use tokio::time::timeout;
use tower_service::Service;

use crate::{RelayState, tune_accepted_tcp_stream};

#[derive(Clone, Copy, Debug, Default)]
pub struct ListenerOptions {
    /// Refuse plaintext, including HTTP probes. Requires a configured TLS acceptor.
    pub tls_only: bool,
    /// Maximum live TCP sockets. Zero leaves admission unrestricted.
    pub max_connections: usize,
}

// 不能把许可仅放在 Hyper 的连接任务上：升级后 IO 所有权会移交给 WebSocket。
struct TrackedTcp {
    tcp: TcpStream,
    _permit: Option<OwnedSemaphorePermit>,
    count: Arc<std::sync::atomic::AtomicUsize>,
}

impl Drop for TrackedTcp {
    fn drop(&mut self) {
        self.count
            .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
    }
}

impl AsyncRead for TrackedTcp {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tcp).poll_read(cx, buf)
    }
}

impl AsyncWrite for TrackedTcp {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.tcp).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.tcp).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.tcp.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tcp).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tcp).poll_shutdown(cx)
    }
}

/// Backwards-compatible listener accepting both TLS and plaintext clients.
pub async fn serve_dual_mode_listener<F>(
    listener: TcpListener,
    state: Arc<RelayState>,
    app: Router,
    shutdown: F,
) -> io::Result<()>
where
    F: Future<Output = ()> + Send,
{
    serve_relay_listener(listener, state, app, ListenerOptions::default(), shutdown).await
}

/// The shutdown future may drain sessions before completing, so existing HTTP peers
/// can still issue new poll and upload requests while the relay is draining.
pub async fn serve_relay_listener<F>(
    listener: TcpListener,
    state: Arc<RelayState>,
    app: Router,
    options: ListenerOptions,
    shutdown: F,
) -> io::Result<()>
where
    F: Future<Output = ()> + Send,
{
    if options.tls_only && !state.is_tls_enabled() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "TLS-only mode requires a certificate and key",
        ));
    }
    if options.max_connections > Semaphore::MAX_PERMITS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "max-connections is too large",
        ));
    }
    let public = serve_bound(listener, &state, app, options, None, shutdown);
    let Some((manager, addr)) = state
        .admin
        .get()
        .and_then(|m| m.ingress.address().map(|a| (m, a)))
    else {
        return public.await;
    };

    let dedicated = TcpListener::bind(addr).await.map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("could not bind admin listener at {addr}: {e}"),
        )
    })?;
    let source = manager
        .ingress
        .cert_dir()
        .map(|dir| crate::TlsCertSource::Dir(dir.to_owned()));
    let install = |cert: &str, key: &str| -> Result<(), String> {
        let acceptor = crate::build_tls_acceptor_from_pem(cert, key)?;
        *manager.tls.write().map_err(|_| "admin TLS lock poisoned")? = Some(acceptor);
        Ok(())
    };
    let fingerprint = if let Some(source) = &source {
        let (cert, key, fp, _) =
            crate::load_tls_source_with_fingerprint(source).map_err(io::Error::other)?;
        install(&cert, &key).map_err(io::Error::other)?;
        Some(fp)
    } else {
        None
    };
    // 管理端口独立设置连接上限、证书和路由，避免挤占中继会话或改变 WS 协议。
    let admin_app = crate::admin::router(state.clone()).with_state(state.clone());
    let admin_options = ListenerOptions {
        tls_only: source.is_some(),
        max_connections: 64,
    };
    let private = serve_bound(
        dedicated,
        &state,
        admin_app,
        admin_options,
        Some(manager),
        std::future::pending(),
    );
    eprintln!(
        "INFO: separate admin listener at {addr}, TLS: {}",
        source.is_some()
    );
    // 任一监听结束，另一端和证书轮询随之释放；不留下孤立的管理服务。
    tokio::select! {
        result = public => result,
        result = private => result,
        _ = async {
            if let Some((source, fp)) = source.zip(fingerprint) {
                crate::watch_tls_source(source, fp, Duration::from_secs(30), install).await;
            }
            std::future::pending::<()>().await
        } => unreachable!(),
    }
}

async fn serve_bound(
    listener: TcpListener,
    state: &RelayState,
    app: Router,
    options: ListenerOptions,
    admin: Option<&crate::admin::Manager>,
    shutdown: impl Future<Output = ()> + Send,
) -> io::Result<()> {
    let capacity =
        (options.max_connections != 0).then(|| Arc::new(Semaphore::new(options.max_connections)));
    let mut tasks = JoinSet::new();
    tokio::pin!(shutdown);
    loop {
        let accepted = tokio::select! {
            biased;
            _ = &mut shutdown => break,
            _ = tasks.join_next(), if !tasks.is_empty() => continue,
            res = listener.accept() => res,
        };
        let Ok((mut tcp, addr)) = accepted else {
            tokio::time::sleep(Duration::from_millis(10)).await;
            continue;
        };
        if admin.is_some_and(|m| !m.ingress.allows_peer(addr.ip())) {
            continue;
        }
        let permit = if let Some(limit) = &capacity {
            let Ok(permit) = Arc::clone(limit).try_acquire_owned() else {
                continue;
            };
            Some(permit)
        } else {
            None
        };
        tune_accepted_tcp_stream(&mut tcp);
        state
            .tcp_connections
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let stream = TrackedTcp {
            count: Arc::clone(&state.tcp_connections),
            tcp,
            _permit: permit,
        };
        let tls = admin
            .map_or(&state.tls_acceptor, |m| &m.tls)
            .read()
            .ok()
            .and_then(|g| g.clone());
        tasks.spawn(serve_connection(
            stream,
            addr,
            tls,
            options.tls_only,
            app.clone(),
        ));
    }
    drop(listener);
    tasks.shutdown().await;
    Ok(())
}

async fn serve_connection(
    stream: TrackedTcp,
    addr: SocketAddr,
    tls: Option<tokio_rustls::TlsAcceptor>,
    tls_only: bool,
    app: Router,
) {
    let mut first = [0u8; 1];
    if !matches!(
        timeout(Duration::from_secs(5), stream.tcp.peek(&mut first)).await,
        Ok(Ok(1))
    ) {
        return;
    }
    let secure = first[0] == 0x16;
    let svc =
        hyper::service::service_fn(move |mut req: axum::http::Request<hyper::body::Incoming>| {
            req.extensions_mut().insert(ConnectInfo(addr));
            if secure {
                req.extensions_mut().insert(crate::admin::NativeTls);
            }
            let mut router = app.clone();
            async move { router.call(req.map(Body::new)).await }
        });

    let mut builder = Builder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(10));
    builder
        .http2()
        .max_concurrent_streams(128u32)
        .timer(TokioTimer::new())
        .keep_alive_interval(Duration::from_secs(20))
        .keep_alive_timeout(Duration::from_secs(10));
    if secure {
        let Some(acceptor) = tls else { return };
        if let Ok(Ok(secure)) = timeout(Duration::from_secs(10), acceptor.accept(stream)).await {
            let _ = builder
                .serve_connection_with_upgrades(TokioIo::new(secure), svc)
                .await;
        }
    } else if !tls_only {
        let _ = builder
            .serve_connection_with_upgrades(TokioIo::new(stream), svc)
            .await;
    }
}
