//! 自建中继的设备授权。调用方串行提交变更；运行时和磁盘均不缓存明文设备密钥。
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::random_hex;
use crate::{constant_time_eq, hex_encode, now_epoch_ms, updater::hex_decode_exact};

const MAX_DEVICES: usize = 128;
const MAX_AUDIT: usize = 100;
const MAX_STATE_BYTES: u64 = 512 * 1024;
const BAD_REQUEST: &str = "invalid device policy request";
const BAD_STATE: &str = "invalid admin state; refusing to reset existing policy";
const BAD_WRITE: &str = "could not save admin state";

#[derive(Clone)]
pub(super) struct Grant {
    pub id: String,
    pub rev: u64,
    pub expires_at: u64,
    pub max_connections: usize,
    pub rate_kbps: u64,
    pub public_key_hex: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Device {
    id: String,
    label: String,
    created_at: u64,
    blocked: bool,
    hash: String,
    rev: u64,
    expires_at: u64,
    previous: String,
    grace_until: u64,
    max_connections: usize,
    rate_kbps: u64,
    public_key_hex: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Audit {
    at: u64,
    action: String,
    id: String,
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct State {
    device_only: bool,
    devices: Vec<Device>,
    audit: Vec<Audit>,
}

pub(super) struct Policy {
    path: PathBuf,
    state: State,
}

fn valid_hex(input: &str, len: usize) -> bool {
    input.len() == len
        && input
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

// 在签发及启动时验证公钥，避免不可用的密钥被视作可切换至白名单的有效设备。
fn valid_binding(pk: &str) -> bool {
    pk.is_empty()
        || (valid_hex(pk, 64)
            && hex_decode_exact::<32>(pk)
                .and_then(|raw| VerifyingKey::from_bytes(&raw).ok())
                .is_some_and(|key| !key.is_weak()))
}

fn valid_label(input: &str) -> bool {
    !input.trim().is_empty()
        && input.trim().chars().count() <= 32
        && !input.chars().any(|c| {
            c.is_control()
                || matches!(c, '\u{ad}' | '\u{61c}' | '\u{200b}'..='\u{200f}' |
                    '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}')
        })
}

fn number(data: &Value, key: &str, max: u64, optional: bool) -> Result<u64, String> {
    if optional && data.get(key).is_none() {
        return Ok(0);
    }
    data[key]
        .as_u64()
        .filter(|v| *v <= max)
        .ok_or_else(|| BAD_REQUEST.to_owned())
}

fn issue_token(bound: bool) -> (String, String) {
    let token = format!(
        "{}{}",
        if bound { "krb_" } else { "krd_" },
        random_hex::<32>()
    );
    let hash = hex_encode(&Sha256::digest(token.as_bytes()));
    (token, hash)
}

impl Device {
    fn expired(&self, now: u64) -> bool {
        self.expires_at != 0 && self.expires_at <= now
    }

    fn grant(&self, rev: u64, now: u64) -> Option<Grant> {
        if self.blocked || self.expired(now) {
            return None;
        }
        let expires_at = if rev == self.rev {
            self.expires_at
        } else if self.rev.checked_sub(1) == Some(rev)
            && !self.previous.is_empty()
            && now < self.grace_until
        {
            self.grace_until
        } else {
            return None;
        };
        Some(Grant {
            id: self.id.clone(),
            rev,
            expires_at,
            max_connections: self.max_connections,
            rate_kbps: self.rate_kbps,
            public_key_hex: self.public_key_hex.clone(),
        })
    }

    fn status(&self, now: u64) -> Value {
        // 只允许列出的字段进入管理响应，不能直接序列化 Device。
        json!({
            "id": self.id, "label": self.label, "createdAt": self.created_at,
            "blocked": self.blocked, "expiresAt": self.expires_at,
            "graceUntil": if now < self.grace_until { self.grace_until } else { 0 },
            "maxConnections": self.max_connections, "rateKbps": self.rate_kbps,
            "publicKeyHex": self.public_key_hex,
        })
    }
}

impl State {
    fn valid(&self) -> bool {
        let mut ids = HashSet::new();
        let mut hashes = HashSet::new();
        self.devices.len() <= MAX_DEVICES
            && self.audit.len() <= MAX_AUDIT
            && self.devices.iter().all(|d| {
                valid_hex(&d.id, 16)
                    && ids.insert(&d.id)
                    && valid_label(&d.label)
                    && (d.public_key_hex.is_empty() || valid_hex(&d.public_key_hex, 64))
                    && d.max_connections <= MAX_DEVICES
                    && d.rate_kbps <= 1_000_000
                    && valid_hex(&d.hash, 64)
                    && hashes.insert(&d.hash)
                    && (d.expires_at == 0 || d.expires_at > d.created_at)
                    && if d.previous.is_empty() {
                        d.grace_until == 0
                    } else {
                        d.rev > 0
                            && valid_hex(&d.previous, 64)
                            && hashes.insert(&d.previous)
                            && d.grace_until > 0
                            && (d.expires_at == 0 || d.grace_until <= d.expires_at)
                    }
            })
            && self.audit.iter().all(|entry| match entry.action.as_str() {
                "issue" | "rotate" | "limits" | "block" | "unblock" | "revoke" => {
                    valid_hex(&entry.id, 16)
                }
                "login" | "login_failed" | "logout" | "probe" | "ready" | "device_only"
                | "shared_enabled" => entry.id.is_empty(),
                _ => false,
            })
    }

    fn log(&mut self, action: &str, id: &str, at: u64) {
        self.audit.insert(
            0,
            Audit {
                at,
                action: action.to_owned(),
                id: id.to_owned(),
            },
        );
        self.audit.truncate(MAX_AUDIT);
    }

    // 不直接覆盖原文件：先在相同目录完整写入、同步，再原子替换。
    fn persist(&self, path: &Path) -> Result<(), String> {
        if !self.valid() {
            return Err(BAD_STATE.into());
        }
        let bytes = serde_json::to_vec(self).map_err(|_| BAD_WRITE)?;
        let tmp = path.with_file_name(format!(".admin-{}.tmp", random_hex::<16>()));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp).map_err(|_| BAD_WRITE)?;
        let saved = f.write_all(&bytes).and_then(|_| f.sync_all());
        drop(f);
        if saved.and_then(|_| fs::rename(&tmp, path)).is_err() {
            let _ = fs::remove_file(tmp);
            return Err(BAD_WRITE.into());
        }
        #[cfg(unix)]
        if let Some(parent) = path.parent()
            && let Ok(dir) = File::open(parent)
        {
            // rename 已完成，不能再回退到旧内存快照。
            let _ = dir.sync_all();
        }
        Ok(())
    }
}

impl Policy {
    pub(super) fn open(path: PathBuf) -> Result<Self, String> {
        if path.file_name().is_none() {
            return Err(BAD_STATE.into());
        }
        let state = match fs::symlink_metadata(&path) {
            Ok(meta) if meta.is_file() && meta.len() <= MAX_STATE_BYTES => {
                let mut buf = Vec::new();
                File::open(&path)
                    .and_then(|f| f.take(MAX_STATE_BYTES + 1).read_to_end(&mut buf))
                    .map_err(|_| BAD_STATE)?;
                let parsed: State = serde_json::from_slice(&buf).map_err(|_| BAD_STATE)?;
                if buf.len() as u64 > MAX_STATE_BYTES
                    || !parsed.valid()
                    || !parsed
                        .devices
                        .iter()
                        .all(|d| valid_binding(&d.public_key_hex))
                {
                    return Err(BAD_STATE.into());
                }
                parsed
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if let Some(parent) = path.parent() {
                    fs::create_dir_all(parent).map_err(|_| BAD_WRITE)?;
                }
                let empty = State::default();
                empty.persist(&path)?;
                empty
            }
            _ => return Err(BAD_STATE.into()),
        };
        Ok(Self { path, state })
    }

    pub(super) fn status(&self) -> Value {
        let now = now_epoch_ms();
        let devices: Vec<_> = self.state.devices.iter().map(|d| d.status(now)).collect();
        json!({"devices": devices, "audit": self.state.audit, "deviceOnly": self.state.device_only})
    }

    pub(super) fn allows_shared(&self) -> bool {
        !self.state.device_only
    }

    pub(super) fn verify(&self, token: &str) -> Option<Grant> {
        let bound = token.starts_with("krb_");
        if !(bound || token.starts_with("krd_")) || !valid_hex(&token[4..], 64) {
            return None;
        }
        let digest = hex_encode(&Sha256::digest(token.as_bytes()));
        let now = now_epoch_ms();
        self.state.devices.iter().find_map(|d| {
            if bound == d.public_key_hex.is_empty() {
                return None;
            }
            let rev = if constant_time_eq(digest.as_bytes(), d.hash.as_bytes()) {
                d.rev
            } else if constant_time_eq(digest.as_bytes(), d.previous.as_bytes()) {
                d.rev.checked_sub(1)?
            } else {
                return None;
            };
            d.grant(rev, now)
        })
    }

    pub(super) fn current(&self, id: &str, rev: u64) -> Option<Grant> {
        self.state
            .devices
            .iter()
            .find(|d| d.id == id)?
            .grant(rev, now_epoch_ms())
    }

    pub(super) fn apply(&mut self, action: &str, data: &Value) -> Result<Value, String> {
        self.apply_at(action, data, now_epoch_ms())
    }

    fn apply_at(&mut self, action: &str, data: &Value, now: u64) -> Result<Value, String> {
        // 先修改候选快照。写盘失败时不交付新密钥，也不更改现行授权或审计。
        let mut next = self.state.clone();
        let mut reply = json!({"ok":true});
        match action {
            "issue" => {
                let label = data["label"]
                    .as_str()
                    .filter(|s| valid_label(s))
                    .ok_or(BAD_REQUEST)?;
                let pk = match data.get("publicKeyHex") {
                    Some(v) => v.as_str().ok_or(BAD_REQUEST)?,
                    None => "",
                };
                if next.devices.len() >= MAX_DEVICES || !valid_binding(pk) {
                    return Err(BAD_REQUEST.into());
                }
                let ttl = number(data, "ttlSeconds", 31_536_000, true)?;
                let id = random_hex::<8>();
                let (token, hash) = issue_token(!pk.is_empty());
                let device = Device {
                    id: id.clone(),
                    label: label.trim().into(),
                    created_at: now,
                    blocked: false,
                    hash,
                    rev: 0,
                    expires_at: if ttl > 0 {
                        now.saturating_add(ttl * 1000)
                    } else {
                        0
                    },
                    previous: String::new(),
                    grace_until: 0,
                    max_connections: number(data, "maxConnections", 128, true)? as usize,
                    rate_kbps: number(data, "rateKbps", 1_000_000, true)?,
                    public_key_hex: pk.to_owned(),
                };
                next.devices.insert(0, device);
                next.log(action, &id, now);
                reply = json!({"id":id,"token":token});
            }
            "mode" => {
                let only = data["deviceOnly"].as_bool().ok_or(BAD_REQUEST)?;
                if only && !next.devices.iter().any(|d| !d.blocked && !d.expired(now)) {
                    return Err(BAD_REQUEST.into());
                }
                next.device_only = only;
                next.log(
                    if only {
                        "device_only"
                    } else {
                        "shared_enabled"
                    },
                    "",
                    now,
                );
            }
            "rotate" | "limits" | "block" | "unblock" | "revoke" => {
                let id = data["id"].as_str().ok_or(BAD_REQUEST)?;
                let i = next
                    .devices
                    .iter()
                    .position(|d| d.id == id)
                    .ok_or(BAD_REQUEST)?;
                let d = &mut next.devices[i];
                match action {
                    "rotate" => {
                        if d.blocked || d.expired(now) {
                            return Err(BAD_REQUEST.into());
                        }
                        let grace = number(data, "graceSeconds", 86_400, true)?;
                        let (token, hash) = issue_token(!d.public_key_hex.is_empty());
                        d.rev = d.rev.checked_add(1).ok_or(BAD_REQUEST)?;
                        d.previous = if grace > 0 {
                            d.hash.clone()
                        } else {
                            String::new()
                        };
                        d.hash = hash;
                        let until = now.saturating_add(grace * 1000);
                        d.grace_until = if grace == 0 {
                            0
                        } else if d.expires_at == 0 {
                            until
                        } else {
                            until.min(d.expires_at)
                        };
                        reply = json!({"id":id,"token":token});
                    }
                    "limits" => {
                        if d.expired(now) {
                            return Err(BAD_REQUEST.into());
                        }
                        d.max_connections = number(data, "maxConnections", 128, false)? as usize;
                        d.rate_kbps = number(data, "rateKbps", 1_000_000, false)?;
                    }
                    "revoke" => {
                        next.devices.remove(i);
                    }
                    _ => {
                        if d.blocked == (action == "block") {
                            return Ok(reply);
                        }
                        d.blocked = !d.blocked;
                    }
                }
                next.log(action, id, now);
            }
            "login" | "logout" | "login_failed" | "ready" | "probe" => {
                if action == "login_failed"
                    && next.audit.iter().any(|entry| {
                        entry.action == action && now.saturating_sub(entry.at) < 60_000
                    })
                {
                    return Ok(reply);
                }
                next.log(action, "", now);
            }
            _ => return Err(BAD_REQUEST.into()),
        }
        next.persist(&self.path)?;
        self.state = next;
        Ok(reply)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            Self(std::env::temp_dir().join(format!("kuku-vps-{}", random_hex::<12>())))
        }
        fn path(&self) -> PathBuf {
            self.0.join("admin.json")
        }
        fn open(&self) -> Policy {
            Policy::open(self.path()).unwrap()
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_file(self.path());
            let _ = fs::remove_dir(&self.0);
        }
    }

    #[test]
    fn native_policy_keeps_digests_private_and_persists_two_generations() {
        let fixture = Fixture::new();
        let mut p = fixture.open();
        let pk = crate::generate_ed25519_keypair().public_key_hex;
        assert!(p.apply("mode", &json!({"deviceOnly":true})).is_err());
        let first = p
            .apply(
                "issue",
                &json!({"label":"甲","ttlSeconds":120,"publicKeyHex":pk}),
            )
            .unwrap();
        let token = first["token"].as_str().unwrap();
        let id = first["id"].as_str().unwrap();
        assert!(token.starts_with("krb_"));
        p.apply("mode", &json!({"deviceOnly":true})).unwrap();
        let new = p
            .apply("rotate", &json!({"id":id,"graceSeconds":86400}))
            .unwrap();
        let newer = new["token"].as_str().unwrap();
        p.apply(
            "limits",
            &json!({"id":id,"rateKbps":128,"maxConnections":4}),
        )
        .unwrap();
        let mut p = fixture.open();
        assert!(!p.allows_shared());
        let status = p.status().to_string();
        let stored = fs::read_to_string(fixture.path()).unwrap();
        for (rev, value) in [token, newer].into_iter().enumerate() {
            let grant = p.verify(value).unwrap();
            assert_eq!(grant.id, id);
            assert_eq!(grant.rev, rev as u64);
            assert_eq!(grant.public_key_hex, pk);
            assert_eq!(grant.expires_at, p.current(id, 1).unwrap().expires_at);
            assert_eq!((grant.rate_kbps, grant.max_connections), (128, 4));
            assert!(!stored.contains(value));
            assert!(!status.contains(value));
            assert!(!status.contains(&hex_encode(&Sha256::digest(value.as_bytes()))));
        }
        p.apply("block", &json!({"id":id})).unwrap();
        assert!(p.verify(token).is_none() && p.verify(newer).is_none());
        p.apply("unblock", &json!({"id":id})).unwrap();
        assert!(p.verify(token).is_some());
        p.apply("rotate", &json!({"id":id,"graceSeconds":20}))
            .unwrap();
        assert!(p.verify(token).is_none() && p.verify(newer).is_some());
        p.apply("revoke", &json!({"id":id})).unwrap();
        assert!(fixture.open().current(id, 2).is_none());
        assert!(!fixture.open().allows_shared());
    }

    #[test]
    fn native_policy_expiry_grace_and_rejected_mutations_are_atomic() {
        let fixture = Fixture::new();
        let mut p = fixture.open();
        let issue = p
            .apply_at("issue", &json!({"label":"x","ttlSeconds":60}), 1000)
            .unwrap();
        let id = issue["id"].as_str().unwrap();
        assert!(issue["token"].as_str().unwrap().starts_with("krd_"));
        p.apply_at("rotate", &json!({"id":id,"graceSeconds":2}), 2000)
            .unwrap();
        let device = &p.state.devices[0];
        assert!(device.grant(0, 3999).is_some() && device.grant(0, 4000).is_none());
        assert!(device.grant(1, 60999).is_some() && device.grant(1, 61000).is_none());
        let before = fs::read(fixture.path()).unwrap();
        assert!(p.apply_at("rotate", &json!({"id":id}), 61000).is_err());
        for invalid in [
            json!({"label":"bad\n"}),
            json!({"label":"x","publicKeyHex":"bad"}),
            json!({"label":"x","publicKeyHex":"00".repeat(32)}),
            json!({"label":"x","maxConnections":129}),
            json!({"label":"x","ttlSeconds":-1}),
            json!({"label":"x","rateKbps":"1"}),
        ] {
            assert!(p.apply("issue", &invalid).is_err());
        }
        assert_eq!(fs::read(fixture.path()).unwrap(), before);
        p.path = fixture.0.join("missing").join("admin.json");
        assert!(p.apply("revoke", &json!({"id":id})).is_err());
        assert_eq!(p.state.devices.len(), 1);
    }

    #[test]
    fn native_policy_rejects_bad_state_and_bounds_private_audit() {
        let fixture = Fixture::new();
        let mut p = fixture.open();
        p.apply_at("login_failed", &json!({}), 1000).unwrap();
        p.apply_at("login_failed", &json!({}), 1001).unwrap();
        assert_eq!(p.state.audit.len(), 1);
        for i in 0..120 {
            p.state.log("login", "", i);
        }
        p.apply("logout", &json!({"id":"must-not-appear"})).unwrap();
        assert_eq!(fixture.open().state.audit.len(), MAX_AUDIT);
        assert!(!p.status().to_string().contains("must-not-appear"));
        for broken in [
            "{",
            "{}",
            r#"{"deviceOnly":false,"devices":[{}],"audit":[]}"#,
        ] {
            fs::write(fixture.path(), broken).unwrap();
            assert!(Policy::open(fixture.path()).is_err());
            assert_eq!(fs::read_to_string(fixture.path()).unwrap(), broken);
        }
    }
}
