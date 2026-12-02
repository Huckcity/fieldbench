//! Security primitives, password stretching, constant-time comparisons, HTML escaping,
//! RFC 4648 base64 codec, per-client token-bucket rate limiting, and security headers middleware.

use axum::Json;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{HeaderName, HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use hmac::{Hmac, Mac};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

type HmacSha256 = Hmac<Sha256>;

/// Number of iterated SHA-256 stretching rounds used for password hashing.
pub const PASSWORD_HASH_ROUNDS: u32 = 10_000;

/// Maximum tracked rate-limit client buckets before stale entries are pruned.
const MAX_RATE_BUCKETS: usize = 10_000;

/// Current Unix timestamp in whole seconds.
pub fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Generate 32 cryptographically secure random bytes from the OS CSPRNG.
pub fn random_bytes_32() -> [u8; 32] {
    fb_license::KeyPair::generate().signing_seed_bytes()
}

/// Generate `num_bytes` cryptographically secure random bytes as lowercase hex.
pub fn random_hex(num_bytes: usize) -> String {
    let mut out = Vec::with_capacity(num_bytes);
    while out.len() < num_bytes {
        let chunk = random_bytes_32();
        let take = (num_bytes - out.len()).min(chunk.len());
        out.extend_from_slice(&chunk[..take]);
    }
    hex::encode(out)
}

/// Generate an unguessable prefixed identifier (e.g. `prj_<24 hex chars>`).
pub fn new_id(prefix: &str) -> String {
    format!("{prefix}_{}", random_hex(12))
}

/// Compute lowercase hex SHA-256 digest of `input`.
pub fn sha256_hex(input: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input);
    hex::encode(hasher.finalize())
}

/// Compute raw 32-byte HMAC-SHA256 digest.
pub fn hmac_sha256(secret: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac =
        HmacSha256::new_from_slice(secret).expect("HMAC-SHA256 accepts keys of arbitrary length");
    mac.update(data);
    let result = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&result);
    out
}

/// Constant-time byte-slice equality comparison.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

/// Generate a fresh 16-byte random password salt (32 hex chars).
pub fn generate_password_salt() -> String {
    random_hex(16)
}

/// Derive a stretched password digest using `PASSWORD_HASH_ROUNDS` rounds of salted SHA-256.
pub fn hash_password(password: &str, salt_hex: &str) -> String {
    let mut state = {
        let mut h = Sha256::new();
        h.update(b"fieldbench-hub-pbkdf-v1:");
        h.update(salt_hex.as_bytes());
        h.update(b":");
        h.update(password.as_bytes());
        h.finalize()
    };

    for round in 0..PASSWORD_HASH_ROUNDS {
        let mut h = Sha256::new();
        h.update(state);
        h.update(salt_hex.as_bytes());
        h.update(password.as_bytes());
        h.update(round.to_le_bytes());
        state = h.finalize();
    }

    hex::encode(state)
}

/// Verify a candidate password against a stored salt and hex digest in constant time.
pub fn verify_password(password: &str, salt_hex: &str, expected_hash_hex: &str) -> bool {
    let computed = hash_password(password, salt_hex);
    constant_time_eq(computed.as_bytes(), expected_hash_hex.as_bytes())
}

/// Strictly escape all HTML special characters (`&`, `<`, `>`, `"`, `'`) to prevent XSS.
pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 16);
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            '\0' => {}
            c => out.push(c),
        }
    }
    out
}

/// Pure-Rust RFC 4648 base64 encoder (standard alphabet with `=` padding).
pub fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut i = 0;
    while i < input.len() {
        let b0 = input[i];
        let b1 = if i + 1 < input.len() { input[i + 1] } else { 0 };
        let b2 = if i + 2 < input.len() { input[i + 2] } else { 0 };

        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if i + 1 < input.len() {
            out.push(TABLE[(((b1 & 0x0F) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if i + 2 < input.len() {
            out.push(TABLE[(b2 & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        i += 3;
    }
    out
}

/// Pure-Rust RFC 4648 base64 decoder accepting standard and URL-safe alphabets,
/// optional `=` padding, and ignoring ASCII whitespace.
pub fn decode_base64(input: &str) -> Result<Vec<u8>, String> {
    let mut vals: Vec<u8> = Vec::with_capacity(input.len());
    let mut seen_pad = false;
    let mut pad_count = 0usize;

    for &b in input.as_bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        if b == b'=' {
            seen_pad = true;
            pad_count += 1;
            if pad_count > 2 {
                return Err("invalid base64 padding".to_string());
            }
            continue;
        }
        if seen_pad {
            return Err("unexpected data after base64 padding".to_string());
        }
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return Err(format!("invalid base64 byte 0x{b:02X}")),
        };
        vals.push(v);
    }

    if vals.len() % 4 == 1 {
        return Err("invalid base64 length".to_string());
    }

    let mut out = Vec::with_capacity((vals.len() * 3) / 4);
    let mut i = 0;
    while i + 4 <= vals.len() {
        let n = ((vals[i] as u32) << 18)
            | ((vals[i + 1] as u32) << 12)
            | ((vals[i + 2] as u32) << 6)
            | (vals[i + 3] as u32);
        out.push(((n >> 16) & 0xFF) as u8);
        out.push(((n >> 8) & 0xFF) as u8);
        out.push((n & 0xFF) as u8);
        i += 4;
    }

    let rem = vals.len() - i;
    if rem == 2 {
        let n = ((vals[i] as u32) << 18) | ((vals[i + 1] as u32) << 12);
        out.push(((n >> 16) & 0xFF) as u8);
    } else if rem == 3 {
        let n =
            ((vals[i] as u32) << 18) | ((vals[i + 1] as u32) << 12) | ((vals[i + 2] as u32) << 6);
        out.push(((n >> 16) & 0xFF) as u8);
        out.push(((n >> 8) & 0xFF) as u8);
    }

    Ok(out)
}

#[derive(Debug, Clone)]
struct Bucket {
    tokens: f64,
    last_refill: Instant,
}

/// Thread-safe per-client token-bucket rate limiter.
///
/// Setting `limit_per_min = 0` disables rate limiting (for stress tests and unit suites).
#[derive(Debug, Clone)]
pub struct RateLimiter {
    limit_per_min: u32,
    buckets: Arc<Mutex<HashMap<String, Bucket>>>,
}

impl RateLimiter {
    pub fn new(limit_per_min: u32) -> Self {
        Self {
            limit_per_min,
            buckets: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn limit_per_min(&self) -> u32 {
        self.limit_per_min
    }

    /// Consume 1 token for `client_key`. Returns `true` if allowed, `false` if rate limited.
    pub fn check(&self, client_key: &str) -> bool {
        if self.limit_per_min == 0 {
            return true;
        }
        let capacity = f64::from(self.limit_per_min);
        let refill_per_sec = capacity / 60.0;
        let now = Instant::now();

        let mut map = self
            .buckets
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        if map.len() > MAX_RATE_BUCKETS {
            map.retain(|_, b| now.duration_since(b.last_refill).as_secs() < 120);
        }

        let bucket = map.entry(client_key.to_string()).or_insert(Bucket {
            tokens: capacity,
            last_refill: now,
        });

        let elapsed = now.duration_since(bucket.last_refill).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * refill_per_sec).min(capacity);
        bucket.last_refill = now;

        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

fn extract_client_key(req: &Request) -> String {
    if let Some(fly_ip) = req
        .headers()
        .get("fly-client-ip")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return fly_ip.to_string();
    }
    if let Some(ConnectInfo(addr)) = req.extensions().get::<ConnectInfo<SocketAddr>>() {
        return addr.ip().to_string();
    }
    if let Some(xff) = req
        .headers()
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        && let Some(first) = xff
            .split(',')
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
    {
        return first.to_string();
    }
    if let Some(real_ip) = req
        .headers()
        .get("x-real-ip")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return real_ip.to_string();
    }
    "local".to_string()
}

/// Axum middleware enforcing the per-client token-bucket rate limiter.
///
/// Responds with HTTP `429 Too Many Requests` and `Retry-After: 60` when exhausted.
pub async fn rate_limit_middleware(
    State(limiter): State<RateLimiter>,
    req: Request,
    next: Next,
) -> Response {
    if limiter.limit_per_min() == 0 {
        return next.run(req).await;
    }

    let key = extract_client_key(&req);
    if !limiter.check(&key) {
        let mut resp = (
            StatusCode::TOO_MANY_REQUESTS,
            Json(json!({
                "error": "rate_limit_exceeded",
                "message": "Rate limit exceeded; retry after 60 seconds."
            })),
        )
            .into_response();
        resp.headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
        return resp;
    }

    next.run(req).await
}

/// Axum middleware applying mandatory Fieldbench hardening headers to ALL HTTP responses.
pub async fn security_headers_middleware(req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::STRICT_TRANSPORT_SECURITY,
        HeaderValue::from_static("max-age=31536000"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("strict-origin-when-cross-origin"),
    );
    headers.insert(
        HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static("camera=(), microphone=(), geolocation=()"),
    );
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_stretch_roundtrip_and_constant_time() {
        let salt = generate_password_salt();
        assert_eq!(salt.len(), 32);
        let h1 = hash_password("bench-pass-42!", &salt);
        assert_eq!(h1.len(), 64);
        assert!(verify_password("bench-pass-42!", &salt, &h1));
        assert!(!verify_password("bench-pass-43!", &salt, &h1));
        let salt2 = generate_password_salt();
        assert_ne!(salt, salt2);
        assert_ne!(h1, hash_password("bench-pass-42!", &salt2));
    }

    #[test]
    fn escape_html_blocks_script_and_attributes() {
        let payload = "<script>alert(\"xss\" & '1')</script>";
        let escaped = escape_html(payload);
        assert!(!escaped.contains('<'));
        assert!(!escaped.contains('>'));
        assert!(!escaped.contains('"'));
        assert!(!escaped.contains('\''));
        assert_eq!(
            escaped,
            "&lt;script&gt;alert(&quot;xss&quot; &amp; &#x27;1&#x27;)&lt;/script&gt;"
        );
    }

    #[test]
    fn base64_encode_decode_roundtrip() {
        for sample in [
            b"".as_slice(),
            b"f",
            b"fo",
            b"foo",
            b"foob",
            b"fooba",
            b"foobar",
            &[0u8, 1, 2, 253, 254, 255, 0xAB, 0xCD, 0xEF],
        ] {
            let enc = encode_base64(sample);
            let dec = decode_base64(&enc).expect("decode");
            assert_eq!(dec, sample);
        }
        assert!(decode_base64("!!!invalid!!!").is_err());
    }

    #[test]
    fn token_bucket_enforces_limit() {
        let rl = RateLimiter::new(3);
        assert!(rl.check("10.0.0.1"));
        assert!(rl.check("10.0.0.1"));
        assert!(rl.check("10.0.0.1"));
        assert!(!rl.check("10.0.0.1"));
        assert!(rl.check("10.0.0.2"));
    }
}
