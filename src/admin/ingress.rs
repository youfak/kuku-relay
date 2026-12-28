//! 独立管理监听的信任边界，不继承中继的 trust_proxy 设置。
use super::NativeTls;
use axum::{
    extract::{ConnectInfo, Request},
    http::HeaderMap,
};
use ipnet::IpNet;
use std::{
    ffi::OsString,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
};

#[derive(Default)]
enum Mode {
    #[default]
    Shared,
    Domain {
        admin: String,
        relay: Option<String>,
    },
    Ip(PathBuf),
    Ssh,
}

#[derive(Default)]
pub(crate) struct Ingress {
    mode: Mode,
    address: Option<SocketAddr>,
    allowlist: Vec<IpNet>,
}

impl Ingress {
    pub(crate) fn from_env() -> Result<Self, String> {
        Self::parse(|key| std::env::var_os(key))
    }

    pub(crate) fn parse<V: Into<OsString>>(
        get: impl Fn(&str) -> Option<V>,
    ) -> Result<Self, String> {
        let setting = |name: &str| {
            get(name)
                .map(|v| {
                    v.into()
                        .into_string()
                        .map_err(|_| format!("invalid {name}"))
                })
                .transpose()
                .map(|v| v.filter(|s| !s.is_empty()))
        };
        let mode = setting("KUKU_ADMIN_MODE")?;
        let bind = setting("KUKU_ADMIN_BIND")?;
        let port = setting("KUKU_ADMIN_PORT")?;
        let domain = setting("KUKU_ADMIN_DOMAIN")?;
        let relay = setting("KUKU_RELAY_DOMAIN")?;
        let cert_dir = setting("KUKU_ADMIN_TLS_CERT_DIR")?;
        let allowlist = setting("KUKU_ADMIN_IP_ALLOWLIST")?;
        let mode = mode.as_deref().unwrap_or("shared");
        if mode != "domain" && domain.is_some() {
            return Err("KUKU_ADMIN_DOMAIN requires domain mode".into());
        }
        if mode != "domain" && relay.is_some() {
            return Err("KUKU_RELAY_DOMAIN requires domain mode".into());
        }
        if mode != "ip" && cert_dir.is_some() {
            return Err("KUKU_ADMIN_TLS_CERT_DIR requires ip mode".into());
        }
        if !matches!(mode, "domain" | "ip") && allowlist.is_some() {
            return Err("KUKU_ADMIN_IP_ALLOWLIST requires domain or ip mode".into());
        }
        let mode = match mode {
            "shared" => {
                if bind.is_some() || port.is_some() {
                    return Err(
                        "KUKU_ADMIN_BIND and KUKU_ADMIN_PORT require a dedicated KUKU_ADMIN_MODE"
                            .into(),
                    );
                }
                return Ok(Self::default());
            }
            "domain" => {
                let admin = domain
                    .filter(|s| valid_domain(s))
                    .ok_or("domain mode requires a valid KUKU_ADMIN_DOMAIN")?;
                if relay
                    .as_deref()
                    .is_some_and(|s| !valid_domain(s) || s.eq_ignore_ascii_case(&admin))
                {
                    return Err(
                        "KUKU_RELAY_DOMAIN must be valid and different from KUKU_ADMIN_DOMAIN"
                            .into(),
                    );
                }
                Mode::Domain { admin, relay }
            }
            "ip" => {
                if allowlist.is_none() {
                    return Err("ip mode requires KUKU_ADMIN_IP_ALLOWLIST".into());
                }
                Mode::Ip(
                    cert_dir
                        .filter(|s| !s.trim().is_empty())
                        .ok_or("ip mode requires KUKU_ADMIN_TLS_CERT_DIR")?
                        .into(),
                )
            }
            "ssh" => Mode::Ssh,
            _ => return Err("KUKU_ADMIN_MODE must be shared, domain, ip or ssh".into()),
        };
        let direct = matches!(mode, Mode::Ip(_));
        let ip = bind
            .as_deref()
            .unwrap_or(if direct { "0.0.0.0" } else { "127.0.0.1" })
            .parse::<IpAddr>()
            .map_err(|_| "invalid KUKU_ADMIN_BIND")?;
        if !direct && !localhost(ip) {
            return Err("KUKU_ADMIN_BIND must be 127.0.0.1 or ::1 for domain or ssh".into());
        }
        let port = port
            .as_deref()
            .unwrap_or("17691")
            .parse::<std::num::NonZeroU16>()
            .map_err(|_| "KUKU_ADMIN_PORT must be 1..65535")?;
        let allowlist = allowlist
            .iter()
            .flat_map(|s| s.split(','))
            .map(|entry| network(entry.trim()).ok_or("invalid KUKU_ADMIN_IP_ALLOWLIST entry"))
            .collect::<Result<_, _>>()?;
        Ok(Self {
            mode,
            address: Some(SocketAddr::new(ip, port.get())),
            allowlist,
        })
    }

    pub(crate) fn address(&self) -> Option<SocketAddr> {
        self.address
    }

    pub(crate) fn cert_dir(&self) -> Option<&Path> {
        match &self.mode {
            Mode::Ip(path) => Some(path),
            _ => None,
        }
    }

    fn allowlisted(&self, ip: IpAddr) -> bool {
        self.allowlist.iter().any(|net| net.contains(&ip))
    }

    pub(crate) fn allows_peer(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        match self.mode {
            Mode::Shared => true,
            Mode::Domain { .. } | Mode::Ssh => localhost(ip),
            Mode::Ip(_) => self.allowlisted(ip),
        }
    }

    pub(crate) fn relay_proxy_ip(&self, req: &Request) -> Option<IpAddr> {
        match &self.mode {
            Mode::Domain {
                relay: Some(host), ..
            } => proxy_ip(req, host),
            _ => None,
        }
    }

    pub(crate) fn authorize(&self, req: &mut Request) -> bool {
        let Some(&ConnectInfo(peer)) = req.extensions().get::<ConnectInfo<SocketAddr>>() else {
            return false;
        };
        if !self.allows_peer(peer.ip()) {
            return false;
        }
        let headers = req.headers();
        let forwarded: Vec<_> = headers
            .keys()
            .filter(|h| proxy_header(h.as_str()))
            .cloned()
            .collect();
        let client = match &self.mode {
            Mode::Shared => return false, // 共享监听由原有 secure() 处理。
            Mode::Ssh if !forwarded.is_empty() => return false,
            Mode::Ip(_) if req.extensions().get::<NativeTls>().is_none() => return false,
            Mode::Domain { admin, .. } => {
                let Some(ip) = proxy_ip(req, admin) else {
                    return false;
                };
                if !self.allowlist.is_empty() && !self.allowlisted(ip) {
                    return false;
                }
                ip
            }
            Mode::Ssh | Mode::Ip(_) => peer.ip().to_canonical(),
        };
        // 防止后续登录限流在 trust_proxy 开启时再次解释客户端提交的头。
        for name in forwarded {
            req.headers_mut().remove(name);
        }
        req.extensions_mut()
            .insert(ConnectInfo(SocketAddr::new(client, peer.port())));
        true
    }
}

fn localhost(ip: IpAddr) -> bool {
    ip == Ipv4Addr::LOCALHOST || ip == Ipv6Addr::LOCALHOST
}

fn valid_domain(name: &str) -> bool {
    name.len() <= 253
        && name
            .rsplit_once('.')
            .is_some_and(|(_, tld)| tld.starts_with(|c: char| c.is_ascii_alphabetic()))
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn network(entry: &str) -> Option<IpNet> {
    let net = entry
        .parse::<IpAddr>()
        .map(IpNet::from)
        .or_else(|_| entry.parse::<IpNet>())
        .ok()?;
    // 与 TCP 地址、XFF 同步规范化 IPv4 映射地址，拒绝等价于 IPv4 /0 的 ::ffff:0:0/96。
    let ip = net.addr().to_canonical();
    let prefix = if ip != net.addr() {
        net.prefix_len().checked_sub(96)?
    } else {
        net.prefix_len()
    };
    if prefix == 0 {
        return None;
    }
    IpNet::new(ip, prefix).ok()
}

fn single<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = headers.get_all(name).into_iter();
    let value = values.next()?.to_str().ok()?;
    values.next().is_none().then_some(value)
}

// 本机 Caddy 必须覆盖 XFF；只接受一个 IP，不推断代理链。
fn proxy_ip(req: &Request, domain: &str) -> Option<IpAddr> {
    let ConnectInfo(peer) = req.extensions().get::<ConnectInfo<SocketAddr>>()?;
    let matches_domain = |host: &str| host.eq_ignore_ascii_case(domain);
    if !localhost(peer.ip().to_canonical())
        || !matches_domain(single(req.headers(), "host")?)
        || req
            .uri()
            .authority()
            .is_some_and(|a| !matches_domain(a.as_str()))
        || single(req.headers(), "x-forwarded-proto")? != "https"
    {
        return None;
    }
    Some(
        single(req.headers(), "x-forwarded-for")?
            .parse::<IpAddr>()
            .ok()?
            .to_canonical(),
    )
}

fn proxy_header(name: &str) -> bool {
    name.starts_with("x-forwarded-")
        || matches!(
            name,
            "forwarded"
                | "x-real-ip"
                | "via"
                | "cf-connecting-ip"
                | "true-client-ip"
                | "x-client-ip"
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;

    fn config(vars: &[(&str, &str)]) -> Result<Ingress, String> {
        Ingress::parse(|name| vars.iter().find(|(key, _)| *key == name).map(|(_, v)| *v))
    }

    fn request(peer: &str) -> Request {
        let mut req = Request::new(Body::empty());
        req.extensions_mut()
            .insert(ConnectInfo(peer.parse::<SocketAddr>().unwrap()));
        req
    }

    fn proxied(host: &str, ip: &str) -> Request {
        let mut req = request("127.0.0.1:50123");
        req.headers_mut().insert("host", host.parse().unwrap());
        req.headers_mut()
            .insert("x-forwarded-for", ip.parse().unwrap());
        req.headers_mut()
            .insert("x-forwarded-proto", "https".parse().unwrap());
        req
    }

    fn assert_client(req: &Request, ip: &str) {
        let ConnectInfo(peer) = req.extensions().get::<ConnectInfo<SocketAddr>>().unwrap();
        assert_eq!(peer.ip(), ip.parse::<IpAddr>().unwrap());
        assert!(!req.headers().keys().any(|name| proxy_header(name.as_str())));
    }

    #[test]
    fn shared_requires_no_dedicated_settings() {
        assert_eq!(config(&[]).unwrap().address(), None);
        for key in [
            "KUKU_ADMIN_MODE",
            "KUKU_ADMIN_BIND",
            "KUKU_ADMIN_PORT",
            "KUKU_ADMIN_DOMAIN",
            "KUKU_RELAY_DOMAIN",
            "KUKU_ADMIN_TLS_CERT_DIR",
            "KUKU_ADMIN_IP_ALLOWLIST",
        ] {
            assert!(config(&[(key, "unexpected")]).is_err(), "{key}");
            assert_eq!(config(&[(key, "")]).unwrap().address(), None);
        }
    }

    #[test]
    fn dedicated_settings_fail_closed() {
        let ssh = ("KUKU_ADMIN_MODE", "ssh");
        let domain = ("KUKU_ADMIN_MODE", "domain");
        let host = ("KUKU_ADMIN_DOMAIN", "admin.example");
        for bind in ["0.0.0.0", "::", "127.0.0.2", "localhost"] {
            assert!(config(&[ssh, ("KUKU_ADMIN_BIND", bind)]).is_err());
            assert!(config(&[domain, host, ("KUKU_ADMIN_BIND", bind)]).is_err());
        }
        for port in ["0", "65536", "invalid"] {
            assert!(config(&[ssh, ("KUKU_ADMIN_PORT", port)]).is_err());
        }
        for value in [
            "",
            "127.0.0.1",
            "::1",
            "https://admin.example",
            "a.b:443",
            "*.example",
            "a..b",
            "a-.b",
            "bad_name.example",
        ] {
            assert!(
                config(&[domain, ("KUKU_ADMIN_DOMAIN", value)]).is_err(),
                "{value}"
            );
        }
        assert!(config(&[domain, host, ("KUKU_RELAY_DOMAIN", "Admin.Example")]).is_err());
        assert!(config(&[ssh, ("KUKU_ADMIN_IP_ALLOWLIST", "192.0.2.1")]).is_err());
        let ip = ("KUKU_ADMIN_MODE", "ip");
        let cert = ("KUKU_ADMIN_TLS_CERT_DIR", "/cert");
        assert!(config(&[ip, ("KUKU_ADMIN_IP_ALLOWLIST", "192.0.2.1")]).is_err());
        assert!(config(&[ip, cert]).is_err());
        for entry in [
            "",
            " ",
            "192.0.2.1,",
            "::1,,::2",
            "0.0.0.0/0",
            "::/0",
            "::ffff:0:0/96",
            "192.0.2.3/33",
            "::/129",
            "invalid",
        ] {
            assert!(
                config(&[ip, cert, ("KUKU_ADMIN_IP_ALLOWLIST", entry)]).is_err(),
                "{entry}"
            );
        }
    }

    #[test]
    fn ssh_accepts_only_local_direct_requests() {
        let ssh = config(&[
            ("KUKU_ADMIN_MODE", "ssh"),
            ("KUKU_ADMIN_BIND", "::1"),
            ("KUKU_ADMIN_PORT", "9000"),
        ])
        .unwrap();
        assert_eq!(ssh.address(), Some("[::1]:9000".parse().unwrap()));
        assert_eq!(ssh.cert_dir(), None);
        assert!(!ssh.authorize(&mut Request::new(Body::empty())));
        assert!(!ssh.authorize(&mut request("192.0.2.1:8000")));
        assert!(ssh.authorize(&mut request("[::1]:8000")));
        for key in [
            "forwarded",
            "x-real-ip",
            "x-forwarded-for",
            "x-forwarded-host",
            "x-forwarded-proto",
        ] {
            let mut req = request("127.0.0.1:8000");
            req.headers_mut().insert(key, "value".parse().unwrap());
            assert!(!ssh.authorize(&mut req), "{key}");
        }
    }

    #[test]
    fn ip_requires_native_tls_and_direct_allowlisted_peer() {
        let gate = config(&[
            ("KUKU_ADMIN_MODE", "ip"),
            ("KUKU_ADMIN_TLS_CERT_DIR", "/cert"),
            (
                "KUKU_ADMIN_IP_ALLOWLIST",
                "192.0.2.0/24, 2001:db8::/64, ::ffff:10.0.0.1",
            ),
        ])
        .unwrap();
        assert_eq!(gate.address(), Some("0.0.0.0:17691".parse().unwrap()));
        assert_eq!(gate.cert_dir(), Some(Path::new("/cert")));
        assert!(gate.allows_peer("2001:db8::42".parse().unwrap()));
        assert!(gate.allows_peer("10.0.0.1".parse().unwrap()));
        assert!(!gate.allows_peer("10.0.0.2".parse().unwrap()));
        let mut denied = proxied("admin.example", "192.0.2.1");
        denied.extensions_mut().insert(NativeTls);
        assert!(!gate.authorize(&mut denied));
        let mut req = request("[::ffff:192.0.2.4]:1234");
        req.headers_mut()
            .insert("x-forwarded-for", "203.0.113.1".parse().unwrap());
        assert!(!gate.authorize(&mut req));
        req.extensions_mut().insert(NativeTls);
        assert!(gate.authorize(&mut req));
        assert_client(&req, "192.0.2.4");
    }

    #[test]
    fn domain_verifies_proxy_and_separates_relay_from_admin() {
        let gate = config(&[
            ("KUKU_ADMIN_MODE", "domain"),
            ("KUKU_ADMIN_DOMAIN", "admin.example"),
            ("KUKU_RELAY_DOMAIN", "relay.example"),
            ("KUKU_ADMIN_IP_ALLOWLIST", "192.0.2.1"),
        ])
        .unwrap();
        assert_eq!(gate.address(), Some("127.0.0.1:17691".parse().unwrap()));
        let mut relay = proxied("relay.example", "2001:db8::1");
        assert_eq!(
            gate.relay_proxy_ip(&relay),
            Some("2001:db8::1".parse().unwrap())
        );
        assert!(!gate.authorize(&mut relay));
        let mut admin = proxied("ADMIN.example", "::ffff:192.0.2.1");
        admin
            .headers_mut()
            .insert("x-real-ip", "203.0.113.1".parse().unwrap());
        assert_eq!(gate.relay_proxy_ip(&admin), None);
        assert!(gate.authorize(&mut admin));
        assert_client(&admin, "192.0.2.1");
        assert!(!gate.authorize(&mut proxied("admin.example", "192.0.2.2")));
        assert!(!gate.authorize(&mut proxied("relay.example", "192.0.2.1")));
    }

    #[test]
    fn domain_rejects_ambiguous_or_untrusted_headers() {
        let gate = config(&[
            ("KUKU_ADMIN_MODE", "domain"),
            ("KUKU_ADMIN_DOMAIN", "admin.example"),
        ])
        .unwrap();
        let valid = || proxied("admin.example", "192.0.2.1");
        assert!(gate.authorize(&mut valid()));
        assert_eq!(gate.relay_proxy_ip(&valid()), None);
        for key in ["host", "x-forwarded-for", "x-forwarded-proto"] {
            let mut req = valid();
            let value = req.headers_mut().remove(key).unwrap();
            assert!(!gate.authorize(&mut req));
            req.headers_mut().append(key, value.clone());
            req.headers_mut().append(key, value);
            assert!(!gate.authorize(&mut req));
        }
        let mut remote = valid();
        remote
            .extensions_mut()
            .insert(ConnectInfo("10.0.0.2:1234".parse::<SocketAddr>().unwrap()));
        assert!(!gate.authorize(&mut remote));
        let mut plain = valid();
        plain
            .headers_mut()
            .insert("x-forwarded-proto", "http".parse().unwrap());
        assert!(!gate.authorize(&mut plain));
        assert!(!gate.authorize(&mut proxied("admin.example", "192.0.2.1, 10.0.0.2")));
    }
}
