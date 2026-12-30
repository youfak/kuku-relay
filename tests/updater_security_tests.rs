//! Tier-2 Security Tests (Gap #9): Standalone open-source `kuku-relay` public
//! auto-updater (`updater.rs`) API gates:
//! - Gates 1–3 on `verify_signed_update_manifest` with the pinned production air-gapped cold key:
//!   track (`community_contributed`), file size, SHA-256 format, TTL bounds, cloud authority
//!   Ed25519 signature, and missing/forged offline cold-key signature rejection
//!   (Gates 4–5 and 2-strike crash rollback are covered in `kuku_relay::updater::tests`).
//! - Semver 3/4-segment monotonicity (`parse_semver_4`, `is_newer_semver`).
//! - SSRF protection: HTTPS-only, origin allowlist, userinfo/fragment rejection, and
//!   `is_public_routable_ip` blocking loopback, RFC1918, link-local/IMDS, CGNAT, ULA, and IPv4-mapped IPv6.

use std::net::IpAddr;

use ed25519_dalek::{Signer, SigningKey};
use kuku_relay::updater::{
    EXPECTED_UPDATE_TRACK, MAX_UPDATE_BINARY_BYTES, SignedRelayUpdateManifest, UpdateRejectReason,
    build_authority_update_message, is_allowed_public_release_host, is_newer_semver,
    is_public_routable_ip, parse_semver_4, validate_release_download_url,
    verify_signed_update_manifest,
};

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn make_authority_signed_manifest(
    auth_sk: &SigningKey,
    now_ms: u64,
) -> SignedRelayUpdateManifest {
    let mut m = SignedRelayUpdateManifest {
        track: EXPECTED_UPDATE_TRACK.into(),
        version: "0.2.0.001".into(),
        arch: "linux-x86_64".into(),
        download_url: "https://downloads.kukuvm.com/relay/kuku-relay-linux-x86_64".into(),
        sha256_hex: "ab".repeat(32),
        file_size_bytes: 1_024_000,
        issued_at_ms: now_ms - 60_000,
        expires_at_ms: now_ms + 3_600_000,
        urgent_security: false,
        signature_hex: String::new(),
        release_signature_hex: String::new(),
    };
    let msg = build_authority_update_message(&m);
    m.signature_hex = hex_encode(&auth_sk.sign(msg.as_bytes()).to_bytes());
    m
}

#[test]
fn updater_ssrf_ip_classifier_blocks_private_loopback_cgnat_imds_and_ipv4_mapped_v6() {
    let blocked = [
        "127.0.0.1",
        "10.0.0.1",
        "172.16.5.10",
        "192.168.1.1",
        "169.254.169.254", // AWS/GCP IMDS link-local
        "100.64.0.1",      // CGNAT 100.64.0.0/10
        "100.127.255.254", // CGNAT upper bound
        "0.0.0.0",
        "224.0.0.1",
        "240.0.0.1",
        "255.255.255.255",
        "::1",
        "::",
        "fc00::1",
        "fd12:3456::1",
        "fe80::1",
        "ff02::1",
        "::ffff:127.0.0.1",
        "::ffff:10.0.0.5",
        "::ffff:169.254.169.254",
        "::ffff:100.64.1.2",
    ];
    for ip_str in blocked {
        let ip: IpAddr = ip_str.parse().unwrap();
        assert!(
            !is_public_routable_ip(ip),
            "SSRF guard must block non-public IP {ip_str}"
        );
    }

    let allowed = [
        "1.1.1.1",
        "8.8.8.8",
        "100.63.255.254",
        "100.128.0.1",
        "2606:4700:4700::1111",
        "::ffff:8.8.8.8",
    ];
    for ip_str in allowed {
        let ip: IpAddr = ip_str.parse().unwrap();
        assert!(
            is_public_routable_ip(ip),
            "public routable IP {ip_str} must be allowed"
        );
    }
}

#[test]
fn updater_release_origin_allowlist_and_url_hardening() {
    for good in [
        "https://downloads.kukuvm.com/relay/kuku-relay",
        "https://github.com/kukuvm/kuku-relay/releases/download/v0.2.0/kuku-relay",
        "https://objects.githubusercontent.com/github-production-release-asset/foo",
        "https://release-assets.githubusercontent.com/asset/bar",
        "https://cdn.githubusercontent.com/a/b",
    ] {
        assert!(
            validate_release_download_url(good, false).is_ok(),
            "allowed origin URL {good} should pass"
        );
    }

    for bad in [
        "",
        "http://downloads.kukuvm.com/relay/kuku-relay",            // plain HTTP
        "https://user:pass@downloads.kukuvm.com/relay/kuku-relay", // userinfo
        "https://downloads.kukuvm.com/relay/kuku-relay#frag",      // fragment
        "https://127.0.0.1/relay",                                 // raw IP
        "https://evil-kukuvm.com/relay",                           // suffix spoof
        "https://github.com.evil.com/relay",                       // subdomain spoof
        "https://.githubusercontent.com/relay",                    // leading dot
        "file:///etc/passwd",                                      // non-HTTPS scheme
    ] {
        assert!(
            validate_release_download_url(bad, false).is_err(),
            "untrusted/malformed URL {bad} must be rejected"
        );
    }

    assert!(!is_allowed_public_release_host("1.1.1.1"));
    assert!(!is_allowed_public_release_host("[::1]"));
}

#[test]
fn updater_semver_comparison_handles_3seg_and_4seg_and_rejects_downgrades() {
    assert_eq!(parse_semver_4("v0.1.9.052"), Some([0, 1, 9, 52]));
    assert_eq!(parse_semver_4("0.1.9"), Some([0, 1, 9, 0]));
    assert_eq!(parse_semver_4("0.1"), None);
    assert_eq!(parse_semver_4("0.1.9.052.1"), None);
    assert_eq!(parse_semver_4("0.1.9-alpha"), None);

    assert!(is_newer_semver("0.1.9.053", "0.1.9.052"));
    assert!(is_newer_semver("0.1.10.001", "0.1.9.999"));
    assert!(is_newer_semver("0.2.0", "0.1.9.999"));
    assert!(!is_newer_semver("0.1.9.052", "0.1.9.052"));
    assert!(!is_newer_semver("0.1.9.051", "0.1.9.052"));
}

#[test]
fn updater_public_manifest_verification_enforces_gates_1_to_3_and_pinned_cold_key() {
    let auth_sk = SigningKey::from_bytes(&[0x11u8; 32]);
    let auth_pk_hex = hex_encode(auth_sk.verifying_key().as_bytes());
    let now_ms = 1_750_000_000_000u64;

    // Gate 1: Invalid track rejected.
    let mut m = make_authority_signed_manifest(&auth_sk, now_ms);
    m.track = "official_managed".into();
    assert_eq!(
        verify_signed_update_manifest(&m, &auth_pk_hex, "0.1.9.052", "linux-x86_64", &[], now_ms),
        Err(UpdateRejectReason::InvalidTrack)
    );

    // Gate 1: Zero or oversized binary rejected.
    let mut m = make_authority_signed_manifest(&auth_sk, now_ms);
    m.file_size_bytes = 0;
    assert_eq!(
        verify_signed_update_manifest(&m, &auth_pk_hex, "0.1.9.052", "linux-x86_64", &[], now_ms),
        Err(UpdateRejectReason::InvalidFileSize)
    );
    m.file_size_bytes = MAX_UPDATE_BINARY_BYTES + 1;
    assert_eq!(
        verify_signed_update_manifest(&m, &auth_pk_hex, "0.1.9.052", "linux-x86_64", &[], now_ms),
        Err(UpdateRejectReason::InvalidFileSize)
    );

    // Gate 1: Malformed SHA-256 rejected.
    let mut m = make_authority_signed_manifest(&auth_sk, now_ms);
    m.sha256_hex = "not-hex".into();
    assert_eq!(
        verify_signed_update_manifest(&m, &auth_pk_hex, "0.1.9.052", "linux-x86_64", &[], now_ms),
        Err(UpdateRejectReason::InvalidSha256Format)
    );

    // Gate 2: Time window boundaries (`now < issued_at_ms` and `now >= expires_at_ms`).
    let m = make_authority_signed_manifest(&auth_sk, now_ms);
    assert_eq!(
        verify_signed_update_manifest(
            &m,
            &auth_pk_hex,
            "0.1.9.052",
            "linux-x86_64",
            &[],
            m.issued_at_ms - 1,
        ),
        Err(UpdateRejectReason::ExpiredOrNotYetValid)
    );
    assert_eq!(
        verify_signed_update_manifest(
            &m,
            &auth_pk_hex,
            "0.1.9.052",
            "linux-x86_64",
            &[],
            m.expires_at_ms,
        ),
        Err(UpdateRejectReason::ExpiredOrNotYetValid)
    );

    // Gate 2: Tampered authority signature or tampered download_url rejected.
    let mut tampered_url = make_authority_signed_manifest(&auth_sk, now_ms);
    tampered_url.download_url = "https://github.com/evil/repo/releases/download/v1/bin".into();
    assert_eq!(
        verify_signed_update_manifest(
            &tampered_url,
            &auth_pk_hex,
            "0.1.9.052",
            "linux-x86_64",
            &[],
            now_ms,
        ),
        Err(UpdateRejectReason::InvalidAuthoritySignature)
    );

    // Gate 3: Valid authority signature WITHOUT air-gapped offline cold-key signature MUST be rejected!
    let missing_cold = make_authority_signed_manifest(&auth_sk, now_ms);
    assert_eq!(
        verify_signed_update_manifest(
            &missing_cold,
            &auth_pk_hex,
            "0.1.9.052",
            "linux-x86_64",
            &[],
            now_ms,
        ),
        Err(UpdateRejectReason::MissingOfflineReleaseSignature)
    );

    // Gate 3: Forged offline cold-key signature (signed with wrong key) MUST be rejected!
    let mut forged_cold = make_authority_signed_manifest(&auth_sk, now_ms);
    forged_cold.release_signature_hex = hex_encode(&auth_sk.sign(b"forged").to_bytes());
    assert_eq!(
        verify_signed_update_manifest(
            &forged_cold,
            &auth_pk_hex,
            "0.1.9.052",
            "linux-x86_64",
            &[],
            now_ms,
        ),
        Err(UpdateRejectReason::InvalidOfflineReleaseSignature)
    );
}
