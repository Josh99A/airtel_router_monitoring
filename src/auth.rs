use axum::{
    extract::{Request, State},
    http::{header, HeaderMap, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    Json,
};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, RwLock};
use uuid::Uuid;

pub const SESSION_COOKIE: &str = "wf_session";
const MAX_FAILED_ATTEMPTS: u32 = 5;
const LOCKOUT_DURATION: Duration = Duration::from_secs(30);

#[derive(Clone)]
pub struct AuthManager {
    password: Option<String>,
    pub lan_exposed: bool,
    sessions: Arc<RwLock<HashSet<String>>>,
    attempts: Arc<Mutex<(u32, Option<Instant>)>>,
}

impl AuthManager {
    pub fn new(password: String, lan_exposed: bool) -> Self {
        let trimmed = password.trim().to_string();
        Self {
            password: if trimmed.is_empty() {
                None
            } else {
                Some(trimmed)
            },
            lan_exposed,
            sessions: Arc::new(RwLock::new(HashSet::new())),
            attempts: Arc::new(Mutex::new((0, None))),
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.password.is_some()
    }

    pub async fn is_request_authenticated(&self, headers: &HeaderMap) -> bool {
        if !self.is_enabled() {
            return true;
        }
        let Some(token) = extract_cookie(headers, SESSION_COOKIE) else {
            return false;
        };
        self.sessions.read().await.contains(token)
    }

    pub async fn verify_and_create_session(&self, candidate: &str) -> Result<String, (StatusCode, String)> {
        let Some(expected) = &self.password else {
            return Ok(String::new());
        };

        // Check brute-force cooldown
        {
            let mut guard = self.attempts.lock().await;
            if let Some(until) = guard.1 {
                if Instant::now() < until {
                    let secs = until.saturating_duration_since(Instant::now()).as_secs().max(1);
                    return Err((
                        StatusCode::TOO_MANY_REQUESTS,
                        format!("Too many attempts. Try again in {secs}s."),
                    ));
                }
                guard.0 = 0;
                guard.1 = None;
            }
        }

        if constant_time_eq(expected.as_bytes(), candidate.trim().as_bytes()) {
            {
                let mut guard = self.attempts.lock().await;
                guard.0 = 0;
                guard.1 = None;
            }
            let token = generate_session_token();
            self.sessions.write().await.insert(token.clone());
            Ok(token)
        } else {
            let mut guard = self.attempts.lock().await;
            guard.0 += 1;
            if guard.0 >= MAX_FAILED_ATTEMPTS {
                guard.1 = Some(Instant::now() + LOCKOUT_DURATION);
                Err((
                    StatusCode::TOO_MANY_REQUESTS,
                    "Too many wrong attempts. Locked for 30s.".to_string(),
                ))
            } else {
                Err((StatusCode::UNAUTHORIZED, "Incorrect password or PIN.".to_string()))
            }
        }
    }

    pub async fn revoke_from_headers(&self, headers: &HeaderMap) {
        if let Some(token) = extract_cookie(headers, SESSION_COOKIE) {
            self.sessions.write().await.remove(token);
        }
    }
}

pub async fn require_auth_middleware(
    State(auth): State<AuthManager>,
    req: Request,
    next: Next,
) -> Response {
    let path = req.uri().path();
    // Public routes: root HTML shell and /api/auth/*
    if path == "/" || path.starts_with("/api/auth/") {
        return next.run(req).await;
    }

    if auth.is_request_authenticated(req.headers()).await {
        next.run(req).await
    } else {
        (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "Authentication required" })),
        )
            .into_response()
    }
}

pub fn extract_cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    for pair in raw.split(';') {
        let mut parts = pair.trim().splitn(2, '=');
        let k = parts.next()?.trim();
        let v = parts.next()?.trim();
        if k == name && !v.is_empty() {
            return Some(v);
        }
    }
    None
}

pub fn session_set_cookie_header(token: &str) -> String {
    format!("{SESSION_COOKIE}={token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=2592000")
}

pub fn session_clear_cookie_header() -> String {
    format!("{SESSION_COOKIE}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0")
}

fn generate_session_token() -> String {
    let mut h = Sha256::new();
    h.update(Uuid::new_v4().as_bytes());
    h.update(Uuid::new_v4().as_bytes());
    hex::encode(h.finalize())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_session_cookie() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            "foo=bar; wf_session=abc123token; other=1".parse().unwrap(),
        );
        assert_eq!(extract_cookie(&headers, SESSION_COOKIE), Some("abc123token"));
        assert_eq!(extract_cookie(&headers, "missing"), None);
    }

    #[test]
    fn constant_time_equality_works() {
        assert!(constant_time_eq(b"secret123", b"secret123"));
        assert!(!constant_time_eq(b"secret123", b"secret124"));
        assert!(!constant_time_eq(b"secret", b"secret123"));
    }
}
