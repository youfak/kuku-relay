#![forbid(unsafe_code)]

use std::io::IsTerminal;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use kuku_relay::{
    ContributedRelayConfig, PROTOCOL_VERSION, RelayConfig, RelayState, StartupUpdateAction,
    bind_random_high_port_sync, bind_tuned_addr_str_sync,
    build_relay_quick_import_code, build_router, detect_primary_local_ip, enroll_contributed_node,
    evaluate_startup_pending_update, generate_access_key, generate_ed25519_keypair,
    load_contributed_credentials, relay_build_version, save_contributed_credentials,
    ListenerOptions, serve_relay_listener, spawn_contributed_cloud_workers, spawn_udp_relay_workers,
    validate_access_key,
};

fn cli_flag<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].trim())
        .filter(|s| !s.is_empty())
}

fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

fn non_empty_env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

fn parse_bool_token(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

fn listener_settings(
    args: &[String],
    env: impl Fn(&str) -> Option<String>,
) -> Result<(ListenerOptions, std::time::Duration, usize), String> {
    let number = |flag: &str, variable: &str, default: usize, max: usize| {
        let raw = if has_flag(args, flag) {
            Some(cli_flag(args, flag).ok_or_else(|| format!("missing {flag} value"))?.to_owned())
        } else {
            env(variable)
        };
        match raw {
            Some(s) => s.parse::<usize>().ok().filter(|n| *n <= max)
                .ok_or_else(|| format!("{flag} or {variable} must be in 0..={max}")),
            None => Ok(default),
        }
    };
    let tls_only = has_flag(args, "--tls-only") || match env("RELAY_TLS_ONLY") {
        Some(value) => parse_bool_token(&value).ok_or("invalid RELAY_TLS_ONLY boolean")?,
        None => false,
    };
    let max_connections = number(
        "--max-connections", "RELAY_MAX_CONNECTIONS", 0, tokio::sync::Semaphore::MAX_PERMITS,
    )?;
    let max_sessions = number("--max-sessions", "RELAY_MAX_SESSIONS", 0, usize::MAX)?;
    let seconds = number("--shutdown-grace", "RELAY_SHUTDOWN_GRACE", 8, 600)?;
    Ok((
        ListenerOptions { tls_only, max_connections },
        std::time::Duration::from_secs(seconds as u64),
        max_sessions,
    ))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AutoUpdateCliPolicy {
    local_locked_off: bool,
    explicit_enable: bool,
}

fn resolve_auto_update_policy<F>(
    args: &[String],
    get_env: F,
) -> Result<AutoUpdateCliPolicy, String>
where
    F: Fn(&str) -> Option<String>,
{
    let mut cli_no = false;
    let mut cli_auto: Option<bool> = None;
    let mut idx = 1usize;
    while idx < args.len() {
        let arg = args[idx].as_str();
        if arg == "--no-auto-update" {
            cli_no = true;
            idx += 1;
            continue;
        }
        if let Some(val_str) = arg.strip_prefix("--auto-update=") {
            let parsed = parse_bool_token(val_str).ok_or_else(|| {
                format!("invalid --auto-update value '{val_str}' (expected true|false|1|0)")
            })?;
            cli_auto = Some(parsed);
            idx += 1;
            continue;
        }
        if arg == "--auto-update" {
            if let Some(next) = args.get(idx + 1).map(String::as_str)
                && !next.starts_with('-')
            {
                let parsed = parse_bool_token(next).ok_or_else(|| {
                    format!("invalid --auto-update value '{next}' (expected true|false|1|0)")
                })?;
                cli_auto = Some(parsed);
                idx += 2;
                continue;
            }
            cli_auto = Some(true);
            idx += 1;
            continue;
        }
        idx += 1;
    }

    if cli_no && cli_auto == Some(true) {
        return Err("--no-auto-update and --auto-update=true cannot be used together".into());
    }

    let resolved = if cli_no || cli_auto == Some(false) {
        Some(false)
    } else if cli_auto == Some(true) {
        Some(true)
    } else if let Some(env_raw) = get_env("RELAY_AUTO_UPDATE") {
        let parsed = parse_bool_token(&env_raw).ok_or_else(|| {
            format!("invalid RELAY_AUTO_UPDATE='{env_raw}' (expected true|false|1|0)")
        })?;
        Some(parsed)
    } else {
        None
    };

    Ok(match resolved {
        Some(false) => AutoUpdateCliPolicy {
            local_locked_off: true,
            explicit_enable: false,
        },
        Some(true) => AutoUpdateCliPolicy {
            local_locked_off: false,
            explicit_enable: true,
        },
        None => AutoUpdateCliPolicy {
            local_locked_off: false,
            explicit_enable: false,
        },
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct StartupModePlan {
    force_self_hosted: bool,
    force_fresh_enroll: bool,
    allow_env_contributed: bool,
    enroll_token_opt: Option<String>,
    cloud_url: String,
    state_file_opt: Option<PathBuf>,
}

fn resolve_startup_mode<F>(
    args: &[String],
    get_env: F,
    default_state_path: &Path,
) -> Result<StartupModePlan, String>
where
    F: Fn(&str) -> Option<String>,
{
    let cli_self_hosted = has_flag(args, "--self-hosted");
    let cli_enroll_token = cli_flag(args, "--enroll-token").map(str::to_owned);
    if cli_self_hosted && cli_enroll_token.is_some() {
        return Err("--self-hosted and --enroll-token cannot be used together".into());
    }

    let cli_has_key = cli_flag(args, "--key")
        .or_else(|| cli_flag(args, "--access-key"))
        .or_else(|| cli_flag(args, "-k"))
        .is_some();
    if cli_has_key && cli_enroll_token.is_some() {
        return Err("--key and --enroll-token cannot be used together".into());
    }

    let env_mode = get_env("RELAY_MODE")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let force_self_hosted = cli_self_hosted
        || cli_has_key
        || (cli_enroll_token.is_none()
            && matches!(env_mode.as_str(), "self-hosted" | "self_hosted"));

    if force_self_hosted {
        return Ok(StartupModePlan {
            force_self_hosted: true,
            force_fresh_enroll: false,
            allow_env_contributed: false,
            enroll_token_opt: None,
            cloud_url: "https://control-remote.kukuvm.com".to_owned(),
            state_file_opt: None,
        });
    }

    let force_fresh_enroll = cli_enroll_token.is_some();
    let enroll_token_opt = cli_enroll_token
        .or_else(|| get_env("KUKU_ENROLL_TOKEN"))
        .or_else(|| get_env("KUKU_ENROLLMENT_TOKEN"));

    let cloud_url = cli_flag(args, "--cloud-url")
        .map(str::to_owned)
        .or_else(|| get_env("KUKU_CLOUD_URL"))
        .or_else(|| get_env("KUKU_CLOUD_BASE_URL"))
        .unwrap_or_else(|| "https://control-remote.kukuvm.com".to_owned());

    let state_file_opt = cli_flag(args, "--state-file")
        .map(PathBuf::from)
        .or_else(|| get_env("RELAY_STATE_FILE").map(PathBuf::from))
        .or_else(|| {
            if enroll_token_opt.is_some() || default_state_path.is_file() {
                Some(default_state_path.to_path_buf())
            } else {
                None
            }
        });

    Ok(StartupModePlan {
        force_self_hosted: false,
        force_fresh_enroll,
        allow_env_contributed: true,
        enroll_token_opt,
        cloud_url,
        state_file_opt,
    })
}

#[cfg(target_os = "linux")]
fn tune_linux_kernel_net() {
    let ensure_min_u64 = |path: &str, floor: u64| {
        let cur = std::fs::read_to_string(path)
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0);
        if cur < floor {
            let _ = std::fs::write(path, format!("{floor}\n"));
        }
    };
    ensure_min_u64("/proc/sys/net/core/rmem_max", 16 * 1024 * 1024);
    ensure_min_u64("/proc/sys/net/core/wmem_max", 16 * 1024 * 1024);
    ensure_min_u64("/proc/sys/net/core/netdev_max_backlog", 16_384);
    let _ = std::fs::write("/proc/sys/net/ipv4/tcp_slow_start_after_idle", "0\n");
    let _ = std::fs::write("/proc/sys/net/ipv4/tcp_mtu_probing", "1\n");
    let _ = std::fs::write("/proc/sys/net/core/default_qdisc", "fq\n");
    if std::fs::read_to_string("/proc/sys/net/ipv4/tcp_available_congestion_control")
        .map(|s| s.split_whitespace().any(|c| c == "bbr"))
        .unwrap_or(true)
    {
        let _ = std::fs::write("/proc/sys/net/ipv4/tcp_congestion_control", "bbr\n");
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
    eprintln!("kuku-relay shutting down gracefully...");
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PublicEndpoints {
    ws_scheme: &'static str,
    http_scheme: &'static str,
    ws_url: String,
    health_url: String,
    http_url: String,
    host_port: String,
    external_port: u16,
    using_public_url: bool,
    proxy_tls: bool,
    used_local_ip_fallback: bool,
}

fn resolve_public_endpoints(
    listen_port: u16,
    public_host: &str,
    public_port_override: Option<u16>,
    public_url_override: Option<&str>,
    tls_enabled: bool,
    proxy_tls: bool,
) -> Result<PublicEndpoints, String> {
    if let Some(raw_url) = public_url_override.map(str::trim).filter(|s| !s.is_empty()) {
        let trimmed = raw_url.trim_end_matches('/');
        // 公网地址会写入日志；拒绝凭据和查询串，错误不回显输入。
        let (scheme, rest) = trimmed.split_once("://")
            .ok_or("invalid RELAY_PUBLIC_URL: expected public URL")?;
        let is_tls = match scheme.to_ascii_lowercase().as_str() {
            "wss" | "https" => true,
            "ws" | "http" => false,
            _ => return Err("invalid RELAY_PUBLIC_URL: expected wss://, https://, ws:// or http://".into()),
        };
        let (authority, suffix) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
        if authority.is_empty()
            || authority.contains('@')
            || authority.ends_with(':')
            || rest.contains(['?', '#', '\\'])
            || rest.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(
                "invalid RELAY_PUBLIC_URL: expected public host, optional port and path only".into(),
            );
        }
        let parsed = reqwest::Url::parse(trimmed)
            .map_err(|_| "invalid RELAY_PUBLIC_URL: malformed host or port")?;
        let parsed_port = parsed.port_or_known_default()
            .filter(|&p| p > 0)
            .ok_or("invalid RELAY_PUBLIC_URL: malformed host or port")?;
        let host = parsed.host_str().ok_or("invalid RELAY_PUBLIC_URL: missing host")?;
        let normalized_authority = match parsed.port() {
            Some(port) => format!("{host}:{port}"),
            None => host.to_owned(),
        };
        let ws_scheme = if is_tls { "wss" } else { "ws" };
        let http_scheme = if is_tls { "https" } else { "http" };
        return Ok(PublicEndpoints {
            ws_scheme,
            http_scheme,
            ws_url: format!("{ws_scheme}://{normalized_authority}{suffix}"),
            http_url: format!("{http_scheme}://{normalized_authority}{suffix}"),
            health_url: format!("{http_scheme}://{normalized_authority}/healthz"),
            host_port: normalized_authority,
            external_port: parsed_port,
            using_public_url: true,
            proxy_tls: is_tls && !tls_enabled,
            used_local_ip_fallback: false,
        });
    }

    let effective_tls = tls_enabled || proxy_tls;
    let ws_scheme = if effective_tls { "wss" } else { "ws" };
    let http_scheme = if effective_tls { "https" } else { "http" };
    let default_external_port = if proxy_tls { 443 } else { listen_port };
    let external_port = public_port_override
        .filter(|&p| p > 0)
        .unwrap_or(default_external_port);
    let (display_ip, used_local_ip_fallback) = match public_host.trim() {
        "" | "0.0.0.0" | "::" => (detect_primary_local_ip(), true),
        other => (other.to_owned(), false),
    };
    let display_ip = if display_ip.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{display_ip}]")
    } else {
        display_ip
    };
    let host_port = format!("{display_ip}:{external_port}");
    let default_port = if effective_tls { 443 } else { 80 };
    let url_authority = if external_port == default_port {
        display_ip
    } else {
        host_port.clone()
    };
    Ok(PublicEndpoints {
        ws_scheme,
        http_scheme,
        ws_url: format!("{ws_scheme}://{url_authority}"),
        http_url: format!("{http_scheme}://{url_authority}"),
        health_url: format!("{http_scheme}://{url_authority}/healthz"),
        host_port,
        external_port,
        using_public_url: false,
        proxy_tls: proxy_tls && !tls_enabled,
        used_local_ip_fallback,
    })
}

fn format_startup_banner(
    bind_addr: SocketAddr,
    endpoints: &PublicEndpoints,
    visible_key: Option<&str>,
    state: &RelayState,
) -> String {
    use std::fmt::Write as _;

    let listen_port = bind_addr.port();
    let tls_enabled = state.is_tls_enabled();
    let trust_proxy = state.config.trust_proxy;
    let max_sessions = state.config.max_sessions;
    let pubkey_hex = state.config.server_pubkey_hex.as_deref();
    let udp_status = if state.udp_enabled() { " + KRP-UDP" } else { "" };
    let sessions_label = if max_sessions == 0 {
        "Unlimited".to_owned()
    } else {
        max_sessions.to_string()
    };
    let reverse_proxy_mode =
        endpoints.proxy_tls || (endpoints.using_public_url && endpoints.external_port != listen_port);

    let mut out = String::new();
    let _ = writeln!(out);
    let _ = writeln!(out, "========================================================================");
    let _ = writeln!(out, "  KuKu Relay v{} - Ready", relay_build_version());
    let _ = writeln!(out, "========================================================================");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "  Status          : Running (Dual-Channel {}/{} + KRP-HTTP v1{udp_status})",
        endpoints.ws_scheme.to_ascii_uppercase(),
        endpoints.http_scheme.to_ascii_uppercase()
    );
    let _ = writeln!(
        out,
        "  Protocol        : v{PROTOCOL_VERSION} (End-to-End Encrypted X25519 + ChaCha20-Poly1305)"
    );
    if reverse_proxy_mode {
        let _ = writeln!(
            out,
            "  Internal Listen / UDP STUN: {bind_addr}  (Backend HTTP/WS + UDP STUN only)"
        );
    } else {
        let _ = writeln!(out, "  Listen Address  : {bind_addr}");
    }
    let _ = writeln!(out, "  Session Limit   : {sessions_label}");
    if endpoints.proxy_tls {
        let _ = writeln!(
            out,
            "  TLS Mode        : Terminated by reverse proxy (forward HTTPS/WSS -> backend :{listen_port})"
        );
    }
    if !reverse_proxy_mode && !endpoints.using_public_url && endpoints.external_port != listen_port {
        let _ = writeln!(out, "  NAT Port Map    : {} -> {bind_addr}", endpoints.host_port);
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "------------------------------------------------------------------------");
    if reverse_proxy_mode {
        let _ = writeln!(out, "  Client Configuration (Public Reverse Proxy Entry)");
    } else {
        let _ = writeln!(out, "  Client Configuration");
    }
    let _ = writeln!(out, "------------------------------------------------------------------------");
    let _ = writeln!(out);
    if reverse_proxy_mode {
        let ws_label = format!("Public {} URL", endpoints.ws_scheme.to_ascii_uppercase());
        let http_label = format!("Public {} URL", endpoints.http_scheme.to_ascii_uppercase());
        let _ = writeln!(out, "  {ws_label:<16}: {}", endpoints.ws_url);
        let _ = writeln!(
            out,
            "  {http_label:<16}: {}  (Web Remote HTTPS Tunnel Mode)",
            endpoints.http_url
        );
    } else {
        let _ = writeln!(out, "  WS/WSS URL      : {}", endpoints.ws_url);
        let _ = writeln!(
            out,
            "  HTTP/HTTPS URL  : {}  (Web Remote HTTPS Tunnel Mode)",
            endpoints.http_url
        );
        let _ = writeln!(out, "  Host:Port       : {}", endpoints.host_port);
    }
    if let Some(pk) = pubkey_hex {
        let _ = writeln!(out, "  Public Key      : {pk}");
    }
    let _ = writeln!(out);
    if let Some(key) = visible_key {
        let code = build_relay_quick_import_code(None, &endpoints.ws_url, key, pubkey_hex);
        let _ = writeln!(out, "  Access Key      : {key}");
        let _ = writeln!(out, "  Import Code     : {code}");
        let _ = writeln!(out, "                    (Copy & paste directly into KuKu Remote -> Import Relay Code)");
    } else {
        let _ = writeln!(out, "  Credentials     : hidden (non-interactive output)");
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "  Health Check    : {}", endpoints.health_url);
    if reverse_proxy_mode && endpoints.used_local_ip_fallback {
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "  TIP             : Set RELAY_PUBLIC_IP=<domain> or RELAY_PUBLIC_URL=wss://<domain> so logs & Import Code use your public domain"
        );
    } else if trust_proxy && !tls_enabled && !endpoints.proxy_tls && !endpoints.using_public_url {
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "  Reverse Proxy   : Behind Traefik/Caddy/Nginx TLS? Set RELAY_PROXY_TLS=true (with RELAY_PUBLIC_IP=<domain>) or RELAY_PUBLIC_URL=wss://<domain>"
        );
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "========================================================================");
    let _ = writeln!(out);
    out
}

fn print_startup_banner(
    bind_addr: SocketAddr,
    endpoints: &PublicEndpoints,
    visible_key: Option<&str>,
    state: &RelayState,
) {
    print!("{}", format_startup_banner(bind_addr, endpoints, visible_key, state));
}

fn print_contributed_startup_banner(
    bind_addr: SocketAddr,
    endpoints: &PublicEndpoints,
    contrib: &ContributedRelayConfig,
    max_sessions: usize,
    state: &RelayState,
) {
    let tls_enabled = state.is_tls_enabled();
    let auto_update_enabled = state.effective_auto_update_enabled();
    let local_locked_off = state.local_auto_update_locked_off;
    let sessions_label = if max_sessions == 0 {
        "Unlimited".to_owned()
    } else {
        max_sessions.to_string()
    };
    let auto_update_label = if local_locked_off {
        "Disabled (Locked OFF locally via --no-auto-update / RELAY_AUTO_UPDATE=false)"
    } else if auto_update_enabled {
        "Enabled (Dual-Ed25519 Signed + Session-Aware Drain)"
    } else {
        "Disabled (Toggled OFF by Node Owner)"
    };

    println!();
    println!("========================================================================");
    println!(
        "  KuKu Relay v{} - Community Contributed Pool Ready",
        relay_build_version()
    );
    println!("========================================================================");
    println!();
    println!("  Mode            : Open-Source Community Contributed Node");
    println!("  Auto-Update     : {auto_update_label}");
    println!("  Node ID         : {}", contrib.node_id);
    let reverse_proxy_mode =
        endpoints.proxy_tls || (endpoints.using_public_url && endpoints.external_port != bind_addr.port());
    if reverse_proxy_mode {
        println!("  Internal Listen / UDP STUN: {bind_addr}  (Backend HTTP/WS + UDP STUN only)");
        println!("  Public Entry    : {}", endpoints.ws_url);
    } else {
        println!(
            "  Listen Address  : {bind_addr} (Public: {})",
            endpoints.host_port
        );
    }
    println!(
        "  HTTPS / Web     : {}",
        if tls_enabled {
            format!("Enabled ({} & {})", endpoints.ws_url, endpoints.http_url)
        } else if endpoints.proxy_tls {
            format!(
                "Reverse Proxy TLS ({} & {})",
                endpoints.ws_url, endpoints.http_url
            )
        } else {
            "Plain WS/HTTP (set --tls-cert/--tls-key, RELAY_PUBLIC_URL=wss://<domain>, or reverse proxy for Web Remote HTTPS)".to_owned()
        }
    );
    println!("  Max Bandwidth   : {} Mbps", contrib.max_bandwidth_mbps);
    println!("  Session Limit   : {sessions_label}");
    println!("  Heartbeat       : configured");
    println!("  Health Check    : {}", endpoints.health_url);
    println!();
    println!("========================================================================");
    println!();
}

fn load_env_contributed_config_from<F>(default_port: u16, get_env: F) -> Option<ContributedRelayConfig>
where
    F: Fn(&str) -> Option<String>,
{
    let ticket_secret = get_env("OFFICIAL_NODE_SECRET").filter(|s| s.len() >= 8)?;
    let cert_raw = get_env("OFFICIAL_NODE_CERT_JSON")?;
    let cert_trimmed = cert_raw.trim().trim_matches('\'');
    let cert_json: serde_json::Value = serde_json::from_str(cert_trimmed).ok()?;
    let node_id = cert_json
        .get("node_id")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())?
        .to_owned();
    let authority_pubkey_hex = get_env("OFFICIAL_AUTHORITY_PUBKEY_HEX").unwrap_or_default();
    let heartbeat_url = get_env("CLOUD_HEARTBEAT_URL")?;
    let heartbeat_token = get_env("CLOUD_HEARTBEAT_TOKEN")?;
    let max_bandwidth_mbps = get_env("RELAY_MAX_BANDWIDTH_MBPS")
        .and_then(|s| s.parse::<u32>().ok())
        .filter(|&b| b > 0)
        .unwrap_or(1_000);
    Some(ContributedRelayConfig {
        node_id,
        authority_pubkey_hex,
        ticket_secret,
        cert_json,
        heartbeat_url,
        heartbeat_token,
        listen_port: default_port,
        max_bandwidth_mbps,
        auto_update_enabled: true,
        blacklisted_update_sha256: Vec::new(),
        pending_update: None,
        last_update_status: None,
    })
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    if has_flag(&args, "--help") || has_flag(&args, "-h") {
        println!(
            "Usage: kuku-relay [OPTIONS]\n\n\
             Options:\n  \
               --port, -p <PORT>        TCP/UDP listen port (or RELAY_PORT; default: random 10000-50000)\n  \
               --public-port <PORT>     External NAT/proxy port shown in Server URL (or RELAY_PUBLIC_PORT; defaults to 443 when --proxy-tls is set, else listen port)\n  \
               --bind <HOST:PORT>       Explicit bind address (overrides --port)\n  \
               --key, --access-key, -k  Shared Access Key >= 8 chars (Private Self-Hosted Mode)\n  \
               --self-hosted            Force Private Self-Hosted Mode (or RELAY_MODE=self-hosted; ignores contributed state)\n  \
               --enroll-token <TOKEN>   Single-use KuKu Cloud enrollment token (or KUKU_ENROLL_TOKEN / KUKU_ENROLLMENT_TOKEN)\n  \
               --cloud-url <URL>        Control plane URL for --enroll-token (or KUKU_CLOUD_URL / KUKU_CLOUD_BASE_URL)\n  \
               --state-file <PATH>      Credentials persistence path for Contributed Mode (or RELAY_STATE_FILE)\n  \
               --auto-update[=BOOL]     Enable/disable Contributed Mode dual-signed auto-update (or RELAY_AUTO_UPDATE=true|false)\n  \
               --no-auto-update         Lock auto-update OFF locally (ignores Cloud heartbeat auto-update toggle)\n  \
               --public-ip <HOST>       Public IP or domain displayed in connection summary (or RELAY_PUBLIC_IP)\n  \
               --public-url <URL>       Public ws:// or wss:// URL shown in banner & Import Code behind TLS proxies (or RELAY_PUBLIC_URL)\n  \
               --proxy-tls              Indicate TLS is terminated by a reverse proxy like Traefik/Caddy/Nginx (or RELAY_PROXY_TLS=true; defaults external port to 443)\n  \
               --pubkey <HEX>           Optional 64-hex Ed25519 public key fingerprint (or KUKU_RELAY_PUBKEY)\n  \
               --max-sessions <N>       Optional concurrent session ceiling (0 = unlimited, default: 0)\n  \
               --max-connections <N>    Maximum live TCP sockets including upgraded WS (default: 0 = unlimited)\n  \
               --shutdown-grace <SECS>  Wait for active sessions on shutdown (0..600, default: 8)\n  \
               --tls-only               Require TLS on relay TCP connections, including probes\n  \
               KUKU_ADMIN_MODE           shared (default), domain, ip, or ssh; dedicated port defaults to 17691\n  \
               KUKU_ADMIN_BIND / KUKU_ADMIN_PORT  Dedicated admin address and port\n  \
               KUKU_ADMIN_IP_ALLOWLIST   Comma-separated IP/CIDR list (required in ip mode)\n  \
               KUKU_ADMIN_TLS_CERT_DIR   Separate PEM certificate directory for ip mode\n  \
               --max-session-kbps <K>   Optional per-session bandwidth cap in kbps (0 = unlimited; or RELAY_MAX_SESSION_KBPS)\n  \
               --max-bandwidth-mbps <M> Optional bandwidth hint in Mbps (derives session cap if --max-session-kbps unset; or RELAY_MAX_BANDWIDTH_MBPS)\n  \
               --tls-cert-dir <DIR>     Optional TLS certificate directory for single-port WSS + HTTPS mode with 30s auto hot-reload (or RELAY_TLS_CERT_DIR)\n  \
               --tls-cert <PATH>        Optional TLS fullchain PEM for single-port WSS + HTTPS mode (or RELAY_TLS_CERT)\n  \
               --tls-key <PATH>         Optional TLS private key PEM for single-port WSS + HTTPS mode (or RELAY_TLS_KEY)\n  \
               --trust-proxy            Honor X-Forwarded-For / X-Real-IP from local reverse proxies\n  \
               --show-secrets           Include credentials in non-interactive startup output (sensitive)\n  \
               --tune-system            Linux only: opt in to system-wide network tuning\n  \
               --keygen                 Generate an Ed25519 keypair JSON and exit\n  \
               --version, -V            Print version and exit\n  \
               --help, -h               Show this help message"
        );
        return;
    }
    if has_flag(&args, "--version") || has_flag(&args, "-V") {
        println!("kuku-relay {}", relay_build_version());
        return;
    }
    if has_flag(&args, "--keygen") {
        let kp = generate_ed25519_keypair();
        println!(
            "{}",
            serde_json::to_string_pretty(&kp).expect("serialize keypair")
        );
        return;
    }
    if has_flag(&args, "--no-auth") {
        eprintln!("FATAL: unauthenticated mode is disabled. Please configure an Access Key (>= 8 chars).");
        std::process::exit(1);
    }

    let (options, grace, max_sessions) = listener_settings(&args, non_empty_env).unwrap_or_else(|e| {
        eprintln!("FATAL: {e}");
        std::process::exit(1);
    });

    #[cfg(target_os = "linux")]
    if has_flag(&args, "--tune-system") {
        tune_linux_kernel_net();
    }

    let host = non_empty_env("RELAY_HOST").unwrap_or_else(|| "0.0.0.0".to_owned());
    let explicit_port = cli_flag(&args, "--port")
        .or_else(|| cli_flag(&args, "-p"))
        .map(str::to_owned)
        .or_else(|| non_empty_env("RELAY_PORT"))
        .or_else(|| non_empty_env("PORT"));

    let public_port_override = cli_flag(&args, "--public-port")
        .map(str::to_owned)
        .or_else(|| non_empty_env("RELAY_PUBLIC_PORT"))
        .and_then(|s| s.parse::<u16>().ok())
        .filter(|&p| p > 0);

    let auto_update_policy = resolve_auto_update_policy(&args, non_empty_env).unwrap_or_else(|e| {
        eprintln!("FATAL: {e}");
        std::process::exit(1);
    });

    let mode_plan =
        resolve_startup_mode(&args, non_empty_env, Path::new("./kuku-relay-contributed.json"))
            .unwrap_or_else(|e| {
                eprintln!("FATAL: {e}");
                std::process::exit(1);
            });

    let mut saved_contrib = if mode_plan.force_self_hosted || mode_plan.force_fresh_enroll {
        None
    } else {
        mode_plan
            .state_file_opt
            .as_deref()
            .and_then(load_contributed_credentials)
    };

    // 2-Strike Startup Self-Heal for Community Contributed Mode updates before binding listeners.
    if let Some(ref mut contrib) = saved_contrib
        && let Ok(raw_exe) = std::env::current_exe()
    {
        let target_exe = std::fs::canonicalize(&raw_exe).unwrap_or(raw_exe);
        match evaluate_startup_pending_update(contrib, relay_build_version(), &target_exe) {
            Ok((action, mutated)) => {
                if mutated
                    && let Some(ref sf) = mode_plan.state_file_opt
                    && let Err(e) = save_contributed_credentials(sf, contrib)
                {
                    eprintln!(
                        "WARN: failed to persist update-guard state to {}: {e}",
                        sf.display()
                    );
                }
                if let StartupUpdateAction::RolledBackAndExit {
                    failed_version,
                    failed_sha256,
                } = action
                {
                    eprintln!(
                        "WARN: kuku-relay v{failed_version} (sha256={failed_sha256}) failed 2 startup attempts; rolled back to .prev binary and exiting 0 for supervisor respawn."
                    );
                    std::process::exit(0);
                }
            }
            Err(e) => {
                eprintln!("WARN: startup pending-update check warning: {e}");
                if let Some(ref sf) = mode_plan.state_file_opt {
                    let _ = save_contributed_credentials(sf, contrib);
                }
            }
        }
    }

    let effective_port = explicit_port.or_else(|| {
        saved_contrib
            .as_ref()
            .filter(|c| c.listen_port > 0)
            .map(|c| c.listen_port.to_string())
    });

    let std_listener = if let Some(bind_arg) = cli_flag(&args, "--bind") {
        bind_tuned_addr_str_sync(bind_arg).unwrap_or_else(|e| {
            eprintln!("FATAL: failed to bind {bind_arg}: {e}");
            std::process::exit(1);
        })
    } else if let Some(port_str) = effective_port {
        let bind_addr = format!("{host}:{port_str}");
        bind_tuned_addr_str_sync(&bind_addr).unwrap_or_else(|e| {
            eprintln!("FATAL: failed to bind {bind_addr}: {e}");
            std::process::exit(1);
        })
    } else {
        bind_random_high_port_sync(&host).unwrap_or_else(|e| {
            eprintln!("FATAL: failed to bind random port on {host}: {e}");
            std::process::exit(1);
        })
    };
    let local_addr = std_listener
        .local_addr()
        .expect("failed to query bound address");

    let server_pubkey_hex = cli_flag(&args, "--pubkey")
        .map(str::to_owned)
        .or_else(|| non_empty_env("KUKU_RELAY_PUBKEY"))
        .or_else(|| non_empty_env("SELF_HOSTED_PUBKEY_HEX"));

    let max_bandwidth_mbps_cli = cli_flag(&args, "--max-bandwidth-mbps")
        .map(str::to_owned)
        .or_else(|| non_empty_env("RELAY_MAX_BANDWIDTH_MBPS"))
        .and_then(|s| s.parse::<u32>().ok())
        .filter(|&m| m > 0)
        .unwrap_or(0);

    let max_session_kbps = cli_flag(&args, "--max-session-kbps")
        .map(str::to_owned)
        .or_else(|| non_empty_env("RELAY_MAX_SESSION_KBPS"))
        .and_then(|s| s.parse::<u32>().ok())
        .filter(|&k| k > 0)
        .unwrap_or_else(|| max_bandwidth_mbps_cli.saturating_mul(1_000));

    let trust_proxy = has_flag(&args, "--trust-proxy")
        || non_empty_env("RELAY_TRUST_PROXY")
            .and_then(|v| parse_bool_token(&v))
            .unwrap_or(false);

    let proxy_tls = has_flag(&args, "--proxy-tls")
        || non_empty_env("RELAY_PROXY_TLS")
            .and_then(|v| parse_bool_token(&v))
            .unwrap_or(false);

    let public_url_override = cli_flag(&args, "--public-url")
        .map(str::to_owned)
        .or_else(|| non_empty_env("RELAY_PUBLIC_URL"))
        // 内置 Caddy 的 WSS 域名由独立管理入口校验，不改变后端 TCP/UDP 监听端口。
        .or_else(|| non_empty_env("KUKU_RELAY_DOMAIN").map(|domain| format!("wss://{domain}")));

    let public_ip = cli_flag(&args, "--public-ip")
        .map(str::to_owned)
        .or_else(|| non_empty_env("RELAY_PUBLIC_IP"))
        .unwrap_or_default();

    let mut contributed_cfg_opt = if mode_plan.force_self_hosted {
        None
    } else if let Some(saved) = saved_contrib {
        Some(saved)
    } else if mode_plan.allow_env_contributed
        && let Some(env_cfg) = load_env_contributed_config_from(local_addr.port(), non_empty_env)
    {
        Some(env_cfg)
    } else if let Some(ref enroll_token) = mode_plan.enroll_token_opt {
        let advertise_port = public_port_override.unwrap_or_else(|| local_addr.port());
        let detected_ip = if public_ip.trim().is_empty() {
            detect_primary_local_ip()
        } else {
            public_ip.trim().to_owned()
        };
        let mut enrolled = enroll_contributed_node(
            &mode_plan.cloud_url,
            enroll_token,
            &detected_ip,
            advertise_port,
        )
        .await
        .unwrap_or_else(|e| {
            eprintln!("FATAL: community relay enrollment failed: {e}");
            std::process::exit(1);
        });
        if auto_update_policy.local_locked_off {
            enrolled.auto_update_enabled = false;
        }
        if let Some(ref sf) = mode_plan.state_file_opt
            && let Err(e) = save_contributed_credentials(sf, &enrolled)
        {
            eprintln!(
                "WARN: failed to persist enrolled credentials to {}: {e}",
                sf.display()
            );
        }
        Some(enrolled)
    } else {
        None
    };

    if let Some(ref mut contrib) = contributed_cfg_opt
        && auto_update_policy.explicit_enable
        && !auto_update_policy.local_locked_off
        && !contrib.auto_update_enabled
    {
        contrib.auto_update_enabled = true;
        if let Some(ref sf) = mode_plan.state_file_opt {
            let _ = save_contributed_credentials(sf, contrib);
        }
    }

    let show_secrets = std::io::stdout().is_terminal() || has_flag(&args, "--show-secrets");
    let access_key_opt = if contributed_cfg_opt.is_some() {
        None
    } else {
        let raw_key = cli_flag(&args, "--key")
            .or_else(|| cli_flag(&args, "--access-key"))
            .or_else(|| cli_flag(&args, "-k"))
            .map(str::to_owned)
            .or_else(|| non_empty_env("KUKU_RELAY_KEY"))
            .or_else(|| non_empty_env("SELF_HOSTED_ACCESS_KEY"))
            .unwrap_or_else(|| {
                if !show_secrets {
                    eprintln!("FATAL: set KUKU_RELAY_KEY for non-interactive startup, or explicitly use --show-secrets to print a generated key.");
                    std::process::exit(1);
                }
                generate_access_key()
            });

        Some(validate_access_key(Some(&raw_key)).unwrap_or_else(|e| {
            eprintln!("FATAL: {e}");
            std::process::exit(1);
        }))
    };

    let state = RelayState::try_new(RelayConfig {
        access_key: access_key_opt.clone(),
        server_pubkey_hex: server_pubkey_hex.clone(),
        max_sessions,
        max_session_kbps,
        trust_proxy,
        contributed: contributed_cfg_opt.clone(),
        local_auto_update_locked_off: auto_update_policy.local_locked_off,
        state_file_path: if contributed_cfg_opt.is_some() {
            mode_plan.state_file_opt.clone()
        } else {
            None
        },
    })
    .unwrap_or_else(|e| {
        eprintln!("FATAL: {e}");
        std::process::exit(1);
    });

    let tls_cert_file = cli_flag(&args, "--tls-cert")
        .map(str::to_owned)
        .or_else(|| non_empty_env("RELAY_TLS_CERT"));
    let tls_key_file = cli_flag(&args, "--tls-key")
        .map(str::to_owned)
        .or_else(|| non_empty_env("RELAY_TLS_KEY"));
    let tls_cert_dir = cli_flag(&args, "--tls-cert-dir")
        .map(str::to_owned)
        .or_else(|| non_empty_env("RELAY_TLS_CERT_DIR"));

    if tls_cert_file.is_some() != tls_key_file.is_some() {
        eprintln!("FATAL: --tls-cert and --tls-key must be provided together");
        std::process::exit(1);
    }

    let mut tls_watcher_handle: Option<tokio::task::JoinHandle<()>> = None;
    let file_or_dir_tls_source = match (tls_cert_file, tls_key_file, tls_cert_dir) {
        (Some(cert_p), Some(key_p), _) => Some(kuku_relay::TlsCertSource::Files {
            cert_path: std::path::PathBuf::from(cert_p),
            key_path: std::path::PathBuf::from(key_p),
        }),
        (None, None, Some(dir_p)) => Some(kuku_relay::TlsCertSource::Dir(std::path::PathBuf::from(
            dir_p,
        ))),
        _ => None,
    };

    if let Some(source) = file_or_dir_tls_source {
        let (cert_pem, key_pem, initial_fp, resolved) =
            kuku_relay::load_tls_source_with_fingerprint(&source).unwrap_or_else(|e| {
                eprintln!("FATAL: {e}");
                std::process::exit(1);
            });
        state.set_tls_pem(&cert_pem, &key_pem).unwrap_or_else(|e| {
            eprintln!("FATAL: {e}");
            std::process::exit(1);
        });
        eprintln!(
            "INFO: TLS enabled from {} + {} (30s auto hot-reload active)",
            resolved.cert_path.display(),
            resolved.key_path.display()
        );
        tls_watcher_handle = Some(kuku_relay::spawn_tls_hot_reload_watcher(
            std::sync::Arc::clone(&state),
            source,
            initial_fp,
            std::time::Duration::from_secs(30),
        ));
    } else {
        let tls_cert_pem = non_empty_env("RELAY_TLS_CERT_PEM");
        let tls_key_pem = non_empty_env("RELAY_TLS_KEY_PEM");
        if tls_cert_pem.is_some() != tls_key_pem.is_some() {
            eprintln!("FATAL: RELAY_TLS_CERT_PEM and RELAY_TLS_KEY_PEM must be provided together");
            std::process::exit(1);
        }
        if let (Some(cert_pem), Some(key_pem)) = (tls_cert_pem.as_deref(), tls_key_pem.as_deref())
        {
            state.set_tls_pem(cert_pem, key_pem).unwrap_or_else(|e| {
                eprintln!("FATAL: {e}");
                std::process::exit(1);
            });
        }
    }
    if let Err(reason) = state.configure_admin_from_env() {
        eprintln!("FATAL: {reason}");
        std::process::exit(1);
    }
    if options.tls_only && !state.is_tls_enabled() {
        eprintln!("FATAL: --tls-only requires a TLS certificate and private key");
        std::process::exit(1);
    }
    let endpoints = resolve_public_endpoints(
        local_addr.port(),
        &public_ip,
        public_port_override,
        public_url_override.as_deref(),
        state.is_tls_enabled(),
        proxy_tls,
    )
    .unwrap_or_else(|e| {
        eprintln!("FATAL: {e}");
        std::process::exit(1);
    });

    // 先启动 UDP 再上报，避免第一次心跳宣告错误能力。
    let (udp_stop_tx, udp_stop_rx) = tokio::sync::watch::channel(false);
    let udp_handles = spawn_udp_relay_workers(local_addr, std::sync::Arc::clone(&state), udp_stop_rx);
    if udp_handles.is_empty() {
        eprintln!("WARN: UDP bind failed on {local_addr}; UDP relay and STUN disabled, TCP relay remains available.");
    }

    if contributed_cfg_opt.is_some() {
        spawn_contributed_cloud_workers(std::sync::Arc::clone(&state), local_addr.port());
        let heal_state = std::sync::Arc::clone(&state);
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_secs(30)).await;
            heal_state.mark_pending_update_healthy();
        });
    }

    let app = build_router(std::sync::Arc::clone(&state));
    let listener = tokio::net::TcpListener::from_std(std_listener)
        .expect("failed to convert std listener to tokio listener");

    if let Some(ref contrib) = contributed_cfg_opt {
        print_contributed_startup_banner(
            local_addr,
            &endpoints,
            contrib,
            max_sessions,
            &state,
        );
    } else if let Some(ref access_key) = access_key_opt {
        print_startup_banner(
            local_addr,
            &endpoints,
            show_secrets.then_some(access_key),
            &state,
        );
    }

    let exit_state = std::sync::Arc::clone(&state);
    serve_relay_listener(listener, state, app, options, async move {
        tokio::select! {
            _ = shutdown_signal() => {
                if !exit_state.drain_sessions(grace).await {
                    eprintln!("WARN: shutdown grace period elapsed; closing remaining sessions");
                }
            }
            _ = exit_state.wait_for_update_exit() => {
                eprintln!("kuku-relay exiting cleanly (code 0) to activate staged update...");
            }
        }
        let _ = udp_stop_tx.send(true);
    })
    .await
    .expect("kuku-relay server error");
    for uh in udp_handles {
        let _ = uh.await;
    }
    if let Some(th) = tls_watcher_handle {
        th.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn vec_args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn listener_settings_reject_invalid_limits_and_preserve_legacy_defaults() {
        let (opts, grace, sessions) = listener_settings(&[], |_| None).unwrap();
        assert!(!opts.tls_only);
        assert_eq!((opts.max_connections, grace.as_secs(), sessions), (0, 8, 0));
        for args in [&["--max-sessions", "-1"], &["--shutdown-grace", "601"], &["--max-connections", "a"]] {
            assert!(listener_settings(&vec_args(args), |_| None).is_err());
        }
        assert!(listener_settings(&[], |k| (k == "RELAY_TLS_ONLY").then(|| "typo".to_owned())).is_err());
        let args = vec_args(&["--tls-only", "--max-connections", "8", "--shutdown-grace", "0"]);
        let (opts, grace, _) = listener_settings(&args, |_| None).unwrap();
        assert!(opts.tls_only && grace.is_zero());
        assert_eq!(opts.max_connections, 8);
    }

    #[test]
    fn self_hosted_flag_and_relay_mode_ignore_contributed_state_and_env() {
        let mut env_map = HashMap::new();
        env_map.insert(
            "RELAY_STATE_FILE".to_owned(),
            "/var/lib/kuku-relay/contributed-state.json".to_owned(),
        );
        env_map.insert("KUKU_ENROLL_TOKEN".to_owned(), "enroll_tok_123456".to_owned());
        env_map.insert(
            "OFFICIAL_NODE_SECRET".to_owned(),
            "secret-from-env-12345".to_owned(),
        );

        let plan_cli = resolve_startup_mode(
            &vec_args(&["kuku-relay", "--self-hosted", "--key", "my-private-key-123"]),
            |k| env_map.get(k).cloned(),
            Path::new("/nonexistent/contributed.json"),
        )
        .unwrap();
        assert!(plan_cli.force_self_hosted);
        assert!(!plan_cli.allow_env_contributed);
        assert!(plan_cli.state_file_opt.is_none());
        assert!(plan_cli.enroll_token_opt.is_none());

        env_map.insert("RELAY_MODE".to_owned(), "self-hosted".to_owned());
        let plan_env = resolve_startup_mode(
            &vec_args(&["kuku-relay"]),
            |k| env_map.get(k).cloned(),
            Path::new("/nonexistent/contributed.json"),
        )
        .unwrap();
        assert!(plan_env.force_self_hosted);
        assert!(!plan_env.allow_env_contributed);
        assert!(plan_env.state_file_opt.is_none());
        assert!(plan_env.enroll_token_opt.is_none());

        // Passing both --self-hosted and --enroll-token (or --key and --enroll-token) on CLI must fail fast
        assert!(
            resolve_startup_mode(
                &vec_args(&["kuku-relay", "--self-hosted", "--enroll-token", "tok_12345678"]),
                |_| None,
                Path::new("/nonexistent/contributed.json"),
            )
            .is_err()
        );
        assert!(
            resolve_startup_mode(
                &vec_args(&["kuku-relay", "--key", "kuku_secret_1234", "--enroll-token", "tok_12345678"]),
                |_| None,
                Path::new("/nonexistent/contributed.json"),
            )
            .is_err()
        );

        // Passing --key alone forces Self-Hosted Mode even if RELAY_STATE_FILE / KUKU_ENROLL_TOKEN exist in env
        let mut stale_contrib_env = HashMap::new();
        stale_contrib_env.insert(
            "RELAY_STATE_FILE".to_owned(),
            "/var/lib/kuku-relay/contributed-state.json".to_owned(),
        );
        stale_contrib_env.insert("KUKU_ENROLL_TOKEN".to_owned(), "old_tok_123456".to_owned());
        let plan_key_only = resolve_startup_mode(
            &vec_args(&["kuku-relay", "--key", "my-private-key-123"]),
            |k| stale_contrib_env.get(k).cloned(),
            Path::new("/var/lib/kuku-relay/contributed-state.json"),
        )
        .unwrap();
        assert!(plan_key_only.force_self_hosted);
        assert!(plan_key_only.state_file_opt.is_none());

        // Passing --enroll-token explicitly on CLI sets `force_fresh_enroll = true` so re-enrolling overwrites stale state
        let plan_fresh_enroll = resolve_startup_mode(
            &vec_args(&["kuku-relay", "--enroll-token", "new_tok_987654"]),
            |_| None,
            Path::new("./kuku-relay-contributed.json"),
        )
        .unwrap();
        assert!(!plan_fresh_enroll.force_self_hosted);
        assert!(plan_fresh_enroll.force_fresh_enroll);
        assert_eq!(
            plan_fresh_enroll.enroll_token_opt.as_deref(),
            Some("new_tok_987654")
        );
    }

    #[test]
    fn legacy_env_aliases_kuku_enrollment_token_and_cloud_base_url_work() {
        let mut env_map = HashMap::new();
        env_map.insert(
            "KUKU_ENROLLMENT_TOKEN".to_owned(),
            "legacy_enroll_token_9999".to_owned(),
        );
        env_map.insert(
            "KUKU_CLOUD_BASE_URL".to_owned(),
            "https://staging-control.kukuvm.com".to_owned(),
        );

        let plan = resolve_startup_mode(
            &vec_args(&["kuku-relay"]),
            |k| env_map.get(k).cloned(),
            Path::new("./kuku-relay-contributed.json"),
        )
        .unwrap();
        assert!(!plan.force_self_hosted);
        assert_eq!(
            plan.enroll_token_opt.as_deref(),
            Some("legacy_enroll_token_9999")
        );
        assert_eq!(plan.cloud_url, "https://staging-control.kukuvm.com");
        assert_eq!(
            plan.state_file_opt.as_deref(),
            Some(Path::new("./kuku-relay-contributed.json"))
        );
    }

    #[test]
    fn auto_update_cli_and_env_sovereignty_flags_parse_cleanly() {
        // Default: neither locked off nor forced on (defers to mode default: false in self-hosted, true in contributed)
        let def_pol = resolve_auto_update_policy(&vec_args(&["kuku-relay"]), |_| None).unwrap();
        assert!(!def_pol.local_locked_off);
        assert!(!def_pol.explicit_enable);

        // --no-auto-update locks off even if RELAY_AUTO_UPDATE=true is in env
        let mut env_true = HashMap::new();
        env_true.insert("RELAY_AUTO_UPDATE".to_owned(), "true".to_owned());
        let cli_no = resolve_auto_update_policy(
            &vec_args(&["kuku-relay", "--no-auto-update"]),
            |k| env_true.get(k).cloned(),
        )
        .unwrap();
        assert!(cli_no.local_locked_off);
        assert!(!cli_no.explicit_enable);

        // --auto-update=false and --auto-update false also lock off
        let cli_eq_false = resolve_auto_update_policy(
            &vec_args(&["kuku-relay", "--auto-update=false"]),
            |_| None,
        )
        .unwrap();
        assert!(cli_eq_false.local_locked_off);
        let cli_sp_zero = resolve_auto_update_policy(
            &vec_args(&["kuku-relay", "--auto-update", "0"]),
            |_| None,
        )
        .unwrap();
        assert!(cli_sp_zero.local_locked_off);

        // RELAY_AUTO_UPDATE=false / 0 locks off when no CLI flag overrides it
        let mut env_false = HashMap::new();
        env_false.insert("RELAY_AUTO_UPDATE".to_owned(), "false".to_owned());
        let env_pol =
            resolve_auto_update_policy(&vec_args(&["kuku-relay"]), |k| env_false.get(k).cloned())
                .unwrap();
        assert!(env_pol.local_locked_off);

        // --auto-update / --auto-update=true explicitly enables
        let cli_on =
            resolve_auto_update_policy(&vec_args(&["kuku-relay", "--auto-update"]), |_| None)
                .unwrap();
        assert!(!cli_on.local_locked_off);
        assert!(cli_on.explicit_enable);

        // Conflicting --no-auto-update and --auto-update=true fails fast
        assert!(
            resolve_auto_update_policy(
                &vec_args(&["kuku-relay", "--no-auto-update", "--auto-update=true"]),
                |_| None,
            )
            .is_err()
        );
    }

    #[test]
    fn public_endpoints_support_reverse_proxy_tls_and_public_url() {
        // Traefik / Caddy / Nginx TLS termination with RELAY_PUBLIC_URL (no explicit port)
        let ep = resolve_public_endpoints(
            17690,
            "",
            None,
            Some("wss://relay.example.com/"),
            false,
            false,
        )
        .unwrap();
        assert_eq!(ep.ws_scheme, "wss");
        assert_eq!(ep.http_scheme, "https");
        assert_eq!(ep.ws_url, "wss://relay.example.com");
        assert_eq!(ep.http_url, "https://relay.example.com");
        assert_eq!(ep.health_url, "https://relay.example.com/healthz");
        assert_eq!(ep.host_port, "relay.example.com");
        assert_eq!(ep.external_port, 443);
        assert!(ep.using_public_url);
        assert!(ep.proxy_tls);

        // RELAY_PUBLIC_URL=https://relay.example.com takes highest priority even when public_port=17690
        let ep_https = resolve_public_endpoints(
            17690,
            "172.18.0.2",
            Some(17690),
            Some("https://relay.example.com"),
            false,
            false,
        )
        .unwrap();
        assert_eq!(ep_https.ws_url, "wss://relay.example.com");
        assert_eq!(ep_https.http_url, "https://relay.example.com");
        assert_eq!(ep_https.health_url, "https://relay.example.com/healthz");
        assert_eq!(ep_https.external_port, 443);
        assert!(ep_https.using_public_url);
        assert!(ep_https.proxy_tls);

        // Explicit default :443 in RELAY_PUBLIC_URL is normalized away
        let ep_443 = resolve_public_endpoints(
            17690,
            "",
            None,
            Some("HTTPS://relay.example.com:443/"),
            false,
            false,
        )
        .unwrap();
        assert_eq!(ep_443.ws_url, "wss://relay.example.com");
        assert_eq!(ep_443.http_url, "https://relay.example.com");
        assert_eq!(ep_443.health_url, "https://relay.example.com/healthz");
        assert_eq!(ep_443.external_port, 443);

        // https:// alias normalizes WS URL to wss:// and keeps custom port
        let ep_custom = resolve_public_endpoints(
            17690,
            "",
            None,
            Some("https://relay.example.com:8443/sub"),
            false,
            false,
        )
        .unwrap();
        assert_eq!(ep_custom.ws_url, "wss://relay.example.com:8443/sub");
        assert_eq!(ep_custom.http_url, "https://relay.example.com:8443/sub");
        assert_eq!(ep_custom.health_url, "https://relay.example.com:8443/healthz");
        assert_eq!(ep_custom.external_port, 8443);

        // RELAY_PROXY_TLS=true + domain + unset/0 RELAY_PUBLIC_PORT defaults to 443 (never :17690)
        for port_opt in [None, Some(0)] {
            let ep_proxy_default = resolve_public_endpoints(
                17690,
                "relay.example.com",
                port_opt,
                None,
                false,
                true,
            )
            .unwrap();
            assert_eq!(ep_proxy_default.ws_url, "wss://relay.example.com");
            assert_eq!(ep_proxy_default.http_url, "https://relay.example.com");
            assert_eq!(ep_proxy_default.health_url, "https://relay.example.com/healthz");
            assert_eq!(ep_proxy_default.external_port, 443);
            assert!(ep_proxy_default.proxy_tls);
            assert!(!ep_proxy_default.using_public_url);
            assert!(!ep_proxy_default.used_local_ip_fallback);
            let import_code = build_relay_quick_import_code(
                None,
                &ep_proxy_default.ws_url,
                "kuku_test_key_1234",
                None,
            );
            assert!(import_code.starts_with("kuku-relay://v1/"));
        }

        // RELAY_PROXY_TLS=true with explicit custom port keeps that port
        let ep_proxy_custom = resolve_public_endpoints(
            17690,
            "relay.example.com",
            Some(8443),
            None,
            false,
            true,
        )
        .unwrap();
        assert_eq!(ep_proxy_custom.ws_url, "wss://relay.example.com:8443");
        assert_eq!(ep_proxy_custom.http_url, "https://relay.example.com:8443");
        assert_eq!(ep_proxy_custom.health_url, "https://relay.example.com:8443/healthz");
        assert_eq!(ep_proxy_custom.external_port, 8443);

        // Direct mode (no reverse proxy, no TLS) stays 100% backward compatible with :17690
        let ep_direct = resolve_public_endpoints(
            17690,
            "203.0.113.10",
            None,
            None,
            false,
            false,
        )
        .unwrap();
        assert_eq!(ep_direct.ws_scheme, "ws");
        assert_eq!(ep_direct.http_scheme, "http");
        assert_eq!(ep_direct.ws_url, "ws://203.0.113.10:17690");
        assert_eq!(ep_direct.http_url, "http://203.0.113.10:17690");
        assert_eq!(ep_direct.health_url, "http://203.0.113.10:17690/healthz");
        assert_eq!(ep_direct.host_port, "203.0.113.10:17690");
        assert_eq!(ep_direct.external_port, 17690);
        assert!(!ep_direct.proxy_tls);
        assert!(!ep_direct.using_public_url);

        // Invalid IPv6 / missing scheme are rejected loudly
        assert!(
            resolve_public_endpoints(17690, "", None, Some("relay.example.com"), false, false)
                .is_err()
        );
        assert!(
            resolve_public_endpoints(17690, "", None, Some("wss://[::1:8443"), false, false)
                .is_err()
        );

        // IPv6 URL with custom port works cleanly
        let ep_v6 =
            resolve_public_endpoints(17690, "", None, Some("wss://[2001:db8::1]:9443"), false, false)
                .unwrap();
        assert_eq!(ep_v6.ws_url, "wss://[2001:db8::1]:9443");
        assert_eq!(ep_v6.external_port, 9443);
        assert_eq!(ep_v6.health_url, "https://[2001:db8::1]:9443/healthz");
    }

    #[test]
    fn public_endpoints_never_echo_credentials_in_startup_errors() {
        for url in [
            "wss://user:private-value@relay.example.com/",
            "wss://relay.example.com?token=private-value",
            "https://relay.example.com/#private-value",
            "wss://relay.example.com:private-value",
            "ftp://private-value",
        ] {
            let error = resolve_public_endpoints(17690, "", None, Some(url), false, false)
                .unwrap_err();
            assert!(!error.contains("private-value"));
        }
    }

    #[test]
    fn public_host_formats_ipv6_and_omits_standard_ports() {
        for host in ["2001:db8::1", "[2001:db8::1]"] {
            let ep = resolve_public_endpoints(17690, host, None, None, false, true).unwrap();
            assert_eq!(ep.ws_url, "wss://[2001:db8::1]");
            assert_eq!(ep.health_url, "https://[2001:db8::1]/healthz");
        }
    }

    #[test]
    fn startup_banner_distinguishes_reverse_proxy_entry_from_internal_listen() {
        let bind_addr: SocketAddr = "0.0.0.0:17690".parse().unwrap();
        let ep_proxy = resolve_public_endpoints(
            17690,
            "relay.example.com",
            None,
            None,
            false,
            true,
        )
        .unwrap();
        let state = RelayState::new(RelayConfig {
            access_key: Some("kuku_test_key_1234".into()),
            trust_proxy: true,
            ..Default::default()
        });
        let proxy_banner = format_startup_banner(
            bind_addr,
            &ep_proxy,
            None,
            &state,
        );
        assert!(proxy_banner.contains("Internal Listen / UDP STUN: 0.0.0.0:17690"));
        assert!(proxy_banner.contains("Public WSS URL  : wss://relay.example.com"));
        assert!(proxy_banner.contains("Public HTTPS URL: https://relay.example.com"));
        assert!(proxy_banner.contains("Health Check    : https://relay.example.com/healthz"));
        assert!(!proxy_banner.contains("wss://relay.example.com:17690"));
        assert!(!proxy_banner.contains("https://relay.example.com:17690"));
        assert!(!proxy_banner.contains("NAT Port Map"));
        assert!(!proxy_banner.contains("kuku_test_key_1234"));
        assert!(!proxy_banner.contains("kuku-relay://"));
        assert!(!proxy_banner.contains("KRP-UDP"));

        let ep_direct = resolve_public_endpoints(
            17690,
            "203.0.113.10",
            None,
            None,
            false,
            false,
        )
        .unwrap();
        let direct_banner = format_startup_banner(
            bind_addr,
            &ep_direct,
            Some("kuku_test_key_1234"),
            &state,
        );
        assert!(direct_banner.contains("Import Code     : kuku-relay://"));
        assert!(direct_banner.contains("Listen Address  : 0.0.0.0:17690"));
        assert!(direct_banner.contains("WS/WSS URL      : ws://203.0.113.10:17690"));
        assert!(direct_banner.contains("Health Check    : http://203.0.113.10:17690/healthz"));
    }
}
