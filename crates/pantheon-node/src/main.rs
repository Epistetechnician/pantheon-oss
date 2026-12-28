#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::env;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path as FsPath, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::{ConnectInfo, Path, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use pantheon_crypto::assumption_ladder::{AssumptionFloor, AssumptionTier};
use pantheon_crypto::eprocess::evaluate_candidate;
use pantheon_crypto::firewall::{FirewallMode, TrustLabel, inspect_egress};
use pantheon_crypto::receipts::{CapabilityGrant, CustodyLedger};
use pantheon_crypto::signing::{HybridKeypair, HybridSignature, verify_hybrid_signature_from};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::RwLock;
use tower_http::cors::{Any, CorsLayer};
use tracing::{error, info};

const RATE_LIMIT_POST_PER_MIN: usize = 60;
const VERSION: &str = env!("CARGO_PKG_VERSION");
const CLIENT_HEADER: &str = "x-pantheon-client";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct VerificationReceipt {
    label: String,
    issued_epoch_s: u64,
    admitted: bool,
    status_badge: String,
    redactions: usize,
    injection_signals: usize,
    eprocess_admitted: Option<bool>,
    eprocess_certified_lcb: Option<f64>,
    ledger_seq: u64,
    ledger_head_hex: String,
    canonical_payload: String,
    badge_markdown: String,
    hybrid_signature: HybridSignature,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Variation {
    slug: String,
    name: String,
    owner_label: String,
    profile: String,
    subdomain: String,
    tier: AssumptionTier,
    status: String,
    brand_color: String,
    notes: String,
    created_epoch_s: u64,
    updated_epoch_s: u64,
    receipt_digest_hex: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    hybrid_signature: Option<HybridSignature>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AccessPrincipal {
    id: String,
    label: String,
    subject: String,
    role: String,
    scopes: Vec<String>,
    variation_slug: Option<String>,
    key_prefix: String,
    key_sha256_hex: String,
    created_epoch_s: u64,
    expires_epoch_s: Option<u64>,
    revoked: bool,
    last_used_epoch_s: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
struct PublicAccessPrincipal {
    id: String,
    label: String,
    subject: String,
    role: String,
    scopes: Vec<String>,
    variation_slug: Option<String>,
    key_prefix: String,
    created_epoch_s: u64,
    expires_epoch_s: Option<u64>,
    revoked: bool,
    last_used_epoch_s: Option<u64>,
}

impl From<&AccessPrincipal> for PublicAccessPrincipal {
    fn from(p: &AccessPrincipal) -> Self {
        Self {
            id: p.id.clone(),
            label: p.label.clone(),
            subject: p.subject.clone(),
            role: p.role.clone(),
            scopes: p.scopes.clone(),
            variation_slug: p.variation_slug.clone(),
            key_prefix: p.key_prefix.clone(),
            created_epoch_s: p.created_epoch_s,
            expires_epoch_s: p.expires_epoch_s,
            revoked: p.revoked,
            last_used_epoch_s: p.last_used_epoch_s,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
struct AuthContext {
    authenticated: bool,
    is_master: bool,
    principal_id: String,
    label: String,
    role: String,
    scopes: Vec<String>,
    variation_slug: Option<String>,
    key_prefix: String,
    expires_epoch_s: Option<u64>,
}

impl AuthContext {
    fn may_manage(&self, key: &AccessPrincipal) -> bool {
        key.variation_slug
            .as_deref()
            .map_or(VariationAccess::NodeWide, VariationAccess::Only)
            .permits(self.variation_slug.as_deref())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedState {
    floor: AssumptionFloor,
    ledger: CustodyLedger,
    verifications_issued: u64,
    #[serde(default)]
    variations: Vec<Variation>,
    #[serde(default)]
    principals: Vec<AccessPrincipal>,
    #[serde(default)]
    public_calls: BTreeMap<String, u64>,
}

impl PersistedState {
    fn count_public_call(&mut self, outcome: &'static str) {
        let count = self.public_calls.entry(outcome.to_string()).or_default();
        *count = count.saturating_add(1);
    }
}

struct NodeMetrics {
    requests_total: AtomicU64,
    rate_limited_total: AtomicU64,
    firewall_checks_total: AtomicU64,
    verifications_total: AtomicU64,
}

struct NodeState {
    started_epoch_s: u64,
    state_path: PathBuf,
    auth_token_sha256: [u8; 32],
    hybrid_keys: HybridKeypair,
    persisted: RwLock<PersistedState>,
    rate_buckets: RwLock<HashMap<String, VecDeque<u64>>>,
    metrics: NodeMetrics,
    public_url: String,
    trust_proxy: bool,
}

fn now_epoch_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn constant_time_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

fn sha256_bytes(input: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(input);
    h.finalize().into()
}

fn client_address(headers: &HeaderMap, peer: Option<SocketAddr>, trust_proxy: bool) -> String {
    if trust_proxy
        && let Some(last) = headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.rsplit(',').next())
    {
        return last.trim().to_string();
    }
    peer.map_or_else(|| "unknown".to_string(), |addr| addr.ip().to_string())
}

fn public_host(url: &str) -> &str {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    rest.split(['/', ':']).next().unwrap_or("localhost")
}

fn canonical_field(raw: &str, max_chars: usize) -> String {
    raw.trim()
        .chars()
        .map(|c| if c == '|' || c.is_control() { ' ' } else { c })
        .take(max_chars)
        .collect()
}

async fn check_post_rate_limit(
    state: &NodeState,
    headers: &HeaderMap,
) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    let ip = headers
        .get(CLIENT_HEADER)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("unknown")
        .to_string();
    let now = now_epoch_s();
    let window_start = now.saturating_sub(60);

    let mut buckets = state.rate_buckets.write().await;
    if buckets.len() > 4_096 {
        buckets.retain(|_, q| q.back().is_some_and(|&ts| ts >= window_start));
    }
    let queue = buckets.entry(ip).or_default();
    while queue.front().is_some_and(|&ts| ts < window_start) {
        queue.pop_front();
    }
    if queue.len() >= RATE_LIMIT_POST_PER_MIN {
        state
            .metrics
            .rate_limited_total
            .fetch_add(1, Ordering::Relaxed);
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            Json(serde_json::json!({
                "error": "rate_limit_exceeded",
                "limit_per_minute": RATE_LIMIT_POST_PER_MIN
            })),
        ));
    }
    queue.push_back(now);
    Ok(())
}

fn default_all_scopes() -> Vec<String> {
    vec![
        "*".to_string(),
        "variations:read".to_string(),
        "variations:write".to_string(),
        "access:manage".to_string(),
        "verify:write".to_string(),
        "firewall:write".to_string(),
        "ladder:step_up".to_string(),
    ]
}

fn sanitize_slug(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.trim().to_ascii_lowercase().chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' {
            out.push(ch);
        } else if (ch == '_' || ch == ' ') && !out.ends_with('-') && !out.is_empty() {
            out.push('-');
        }
    }
    out.trim_matches('-').chars().take(40).collect()
}

fn default_core_variation(now: u64, tier: AssumptionTier) -> Variation {
    let digest = blake3::hash(format!("core|Core|{now}|{tier:?}").as_bytes())
        .to_hex()
        .to_string();
    Variation {
        slug: "core".to_string(),
        name: "Core".to_string(),
        owner_label: "Operator".to_string(),
        profile: "personal".to_string(),
        subdomain: "localhost".to_string(),
        tier,
        status: "active".to_string(),
        brand_color: "#a97bf0".to_string(),
        notes: "Default variation.".to_string(),
        created_epoch_s: now,
        updated_epoch_s: now,
        receipt_digest_hex: digest,
        hybrid_signature: None,
    }
}

#[derive(Debug, Clone, Copy)]
enum VariationAccess<'a> {
    NodeWide,
    Only(&'a str),
    HandlerFilters,
}

impl VariationAccess<'_> {
    fn permits(self, key_variation: Option<&str>) -> bool {
        match (key_variation, self) {
            (None, _) | (Some(_), Self::HandlerFilters) => true,
            (Some(own), Self::Only(target)) => own == target,
            (Some(_), Self::NodeWide) => false,
        }
    }
}

fn has_scope(ctx: &AuthContext, required: &str) -> bool {
    ctx.role == "admin" || ctx.scopes.iter().any(|s| s == "*" || s == required)
}

async fn resolve_auth(
    headers: &HeaderMap,
    state: &NodeState,
    required_scope: Option<&str>,
    require_admin: bool,
    access: VariationAccess<'_>,
) -> Result<AuthContext, (StatusCode, Json<serde_json::Value>)> {
    let Some(raw) = headers.get(axum::http::header::AUTHORIZATION) else {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({
                "error": "missing_authorization",
                "message": "Provide Authorization: Bearer <PANTHEON_API_TOKEN>."
            })),
        ));
    };
    let Ok(val) = raw.to_str() else {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"error": "invalid_authorization_header"})),
        ));
    };
    let Some(token) = val.strip_prefix("Bearer ").map(str::trim) else {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({"error": "expected_bearer_scheme"})),
        ));
    };
    let presented_hash = sha256_bytes(token.as_bytes());

    if constant_time_eq(&presented_hash, &state.auth_token_sha256) {
        return Ok(AuthContext {
            authenticated: true,
            is_master: true,
            principal_id: "master-operator".to_string(),
            label: "Master Admin".to_string(),
            role: "admin".to_string(),
            scopes: default_all_scopes(),
            variation_slug: None,
            key_prefix: "master".to_string(),
            expires_epoch_s: None,
        });
    }

    let now = now_epoch_s();
    let matched = {
        let mut p = state.persisted.write().await;
        let mut found: Option<AuthContext> = None;
        for principal in &mut p.principals {
            if principal.revoked {
                continue;
            }
            if let Some(exp) = principal.expires_epoch_s
                && now > exp
            {
                continue;
            }
            if let Ok(decoded) = hex::decode(&principal.key_sha256_hex)
                && decoded.len() == 32
            {
                let mut stored = [0u8; 32];
                stored.copy_from_slice(&decoded);
                if constant_time_eq(&presented_hash, &stored) {
                    principal.last_used_epoch_s = Some(now);
                    found = Some(AuthContext {
                        authenticated: true,
                        is_master: false,
                        principal_id: principal.id.clone(),
                        label: principal.label.clone(),
                        role: principal.role.clone(),
                        scopes: principal.scopes.clone(),
                        variation_slug: principal.variation_slug.clone(),
                        key_prefix: principal.key_prefix.clone(),
                        expires_epoch_s: principal.expires_epoch_s,
                    });
                    break;
                }
            }
        }
        found
    };

    let Some(ctx) = matched else {
        return Err((
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({"error": "invalid_or_revoked_bearer_token"})),
        ));
    };

    if require_admin && ctx.role != "admin" {
        return Err((
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({"error": "admin_role_required", "role": ctx.role})),
        ));
    }
    if let Some(scope) = required_scope
        && !has_scope(&ctx, scope)
    {
        return Err((
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "insufficient_scope",
                "required_scope": scope,
                "role": ctx.role
            })),
        ));
    }
    if !access.permits(ctx.variation_slug.as_deref()) {
        return Err((
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "variation_scope_denied",
                "variation_slug": ctx.variation_slug
            })),
        ));
    }
    Ok(ctx)
}

async fn get_auth_me(headers: HeaderMap, State(state): State<Arc<NodeState>>) -> impl IntoResponse {
    match resolve_auth(
        &headers,
        &state,
        None,
        false,
        VariationAccess::HandlerFilters,
    )
    .await
    {
        Ok(ctx) => (StatusCode::OK, Json(serde_json::json!(ctx))),
        Err(err) => err,
    }
}

async fn get_variation_manifest(
    Path(slug): Path<String>,
    State(state): State<Arc<NodeState>>,
) -> impl IntoResponse {
    let clean = sanitize_slug(&slug);
    let p = state.persisted.read().await;
    let Some(v) = p.variations.iter().find(|x| x.slug == clean) else {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "variation_not_found", "slug": clean})),
        );
    };
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "slug": v.slug,
            "name": v.name,
            "profile": v.profile,
            "subdomain": v.subdomain,
            "status": v.status,
            "tier": v.tier,
            "brand_color": v.brand_color,
            "receipt_digest_hex": v.receipt_digest_hex,
            "hybrid_signature": v.hybrid_signature,
            "node_pubkey": state.hybrid_keys.public_key(),
        })),
    )
}

async fn get_admin_variations(
    headers: HeaderMap,
    State(state): State<Arc<NodeState>>,
) -> impl IntoResponse {
    let ctx = match resolve_auth(
        &headers,
        &state,
        Some("variations:read"),
        false,
        VariationAccess::HandlerFilters,
    )
    .await
    {
        Ok(c) => c,
        Err(err) => return err,
    };
    let p = state.persisted.read().await;
    let list: Vec<serde_json::Value> = p
        .variations
        .iter()
        .filter(|v| VariationAccess::Only(&v.slug).permits(ctx.variation_slug.as_deref()))
        .map(|v| {
            let key_count = p
                .principals
                .iter()
                .filter(|k| !k.revoked && k.variation_slug.as_deref() == Some(v.slug.as_str()))
                .count();
            serde_json::json!({
                "slug": v.slug,
                "name": v.name,
                "owner_label": v.owner_label,
                "profile": v.profile,
                "subdomain": v.subdomain,
                "tier": v.tier,
                "status": v.status,
                "brand_color": v.brand_color,
                "notes": v.notes,
                "created_epoch_s": v.created_epoch_s,
                "updated_epoch_s": v.updated_epoch_s,
                "receipt_digest_hex": v.receipt_digest_hex,
                "hybrid_signature": v.hybrid_signature,
                "scoped_key_count": key_count,
            })
        })
        .collect();
    (
        StatusCode::OK,
        Json(serde_json::json!({"count": list.len(), "variations": list})),
    )
}

#[derive(Debug, Deserialize)]
struct UpsertVariationRequest {
    slug: String,
    name: String,
    #[serde(default = "default_owner")]
    owner_label: String,
    #[serde(default = "default_profile")]
    profile: String,
    #[serde(default)]
    subdomain: Option<String>,
    #[serde(default)]
    tier: Option<AssumptionTier>,
    #[serde(default = "default_brand_color")]
    brand_color: String,
    #[serde(default)]
    notes: String,
}

fn default_owner() -> String {
    "Customer".to_string()
}

fn default_profile() -> String {
    "customer".to_string()
}

fn default_brand_color() -> String {
    "#4c74ff".to_string()
}

async fn post_admin_variation(
    headers: HeaderMap,
    State(state): State<Arc<NodeState>>,
    Json(req): Json<UpsertVariationRequest>,
) -> impl IntoResponse {
    let slug = sanitize_slug(&req.slug);
    let access = VariationAccess::Only(&slug);
    if let Err(err) = resolve_auth(&headers, &state, Some("variations:write"), true, access).await {
        return err;
    }
    if slug.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "invalid_slug"})),
        );
    }
    let name = canonical_field(&req.name, 120);
    if name.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "name_required"})),
        );
    }
    let now = now_epoch_s();
    let brand_color = req.brand_color.trim().to_string();
    let valid_hex_color = brand_color.len() == 7
        && brand_color.starts_with('#')
        && brand_color[1..].bytes().all(|b| b.is_ascii_hexdigit());
    if !valid_hex_color {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "invalid_brand_color", "expected": "#RRGGBB"})),
        );
    }
    let subdomain = req
        .subdomain
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("{slug}.{}", public_host(&state.public_url)));
    if subdomain.contains('/')
        || subdomain.contains('|')
        || subdomain.contains(':')
        || subdomain.contains('@')
        || subdomain.chars().any(char::is_whitespace)
        || subdomain.len() > 120
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "invalid_subdomain"})),
        );
    }
    let allowed_profiles = [
        "personal",
        "customer",
        "enterprise",
        "research",
        "sandbox",
        "agent-mesh",
    ];
    let profile = if allowed_profiles.contains(&req.profile.as_str()) {
        req.profile
    } else {
        "customer".to_string()
    };

    let (variation, is_new) = {
        let mut p = state.persisted.write().await;
        let tier = req.tier.unwrap_or_else(|| p.floor.active());
        let existing_created = p
            .variations
            .iter()
            .find(|v| v.slug == slug)
            .map(|v| (v.created_epoch_s, v.status.clone()));
        let created = existing_created.as_ref().map(|x| x.0).unwrap_or(now);
        let status = existing_created
            .as_ref()
            .map(|x| x.1.clone())
            .unwrap_or_else(|| "active".to_string());
        let canonical = format!(
            "pantheon.variation.v1|slug={slug}|name={name}|sub={subdomain}|profile={profile}|tier={tier:?}|updated={now}"
        );
        let receipt_digest_hex = blake3::hash(canonical.as_bytes()).to_hex().to_string();
        let hybrid_signature = state.hybrid_keys.sign(canonical.as_bytes(), true).ok();
        let v = Variation {
            slug: slug.clone(),
            name,
            owner_label: req.owner_label.trim().to_string(),
            profile,
            subdomain,
            tier,
            status,
            brand_color,
            notes: req.notes.trim().chars().take(400).collect(),
            created_epoch_s: created,
            updated_epoch_s: now,
            receipt_digest_hex: receipt_digest_hex.clone(),
            hybrid_signature,
        };
        let is_new = existing_created.is_none();
        if let Some(slot) = p.variations.iter_mut().find(|x| x.slug == slug) {
            *slot = v.clone();
        } else {
            p.variations.push(v.clone());
        }
        p.ledger.append(
            "pantheon-variations",
            if is_new {
                "create_variation"
            } else {
                "update_variation"
            },
            tier,
            receipt_digest_hex.as_bytes(),
        );
        (v, is_new)
    };
    save_state(&state).await;
    (
        if is_new {
            StatusCode::CREATED
        } else {
            StatusCode::OK
        },
        Json(serde_json::json!({"variation": variation})),
    )
}

async fn post_admin_variation_toggle(
    Path(slug): Path<String>,
    headers: HeaderMap,
    State(state): State<Arc<NodeState>>,
) -> impl IntoResponse {
    let clean = sanitize_slug(&slug);
    let access = VariationAccess::Only(&clean);
    if let Err(err) = resolve_auth(&headers, &state, Some("variations:write"), true, access).await {
        return err;
    }
    let updated = {
        let mut p = state.persisted.write().await;
        let tier = p.floor.active();
        let Some(v) = p.variations.iter_mut().find(|x| x.slug == clean) else {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({"error": "variation_not_found"})),
            );
        };
        v.status = if v.status == "active" {
            "paused".to_string()
        } else {
            "active".to_string()
        };
        v.updated_epoch_s = now_epoch_s();
        let out = v.clone();
        p.ledger.append(
            "pantheon-variations",
            if out.status == "active" {
                "resume_variation"
            } else {
                "pause_variation"
            },
            tier,
            format!("{}:{}", out.slug, out.status).as_bytes(),
        );
        out
    };
    save_state(&state).await;
    (
        StatusCode::OK,
        Json(serde_json::json!({"variation": updated})),
    )
}

async fn delete_admin_variation(
    Path(slug): Path<String>,
    headers: HeaderMap,
    State(state): State<Arc<NodeState>>,
) -> impl IntoResponse {
    let clean = sanitize_slug(&slug);
    let access = VariationAccess::Only(&clean);
    if let Err(err) = resolve_auth(&headers, &state, Some("variations:write"), true, access).await {
        return err;
    }
    if clean == "core" {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "cannot_delete_core_variation"})),
        );
    }
    let removed = {
        let mut p = state.persisted.write().await;
        let before = p.variations.len();
        p.variations.retain(|v| v.slug != clean);
        let did = p.variations.len() < before;
        if did {
            let tier = p.floor.active();
            p.ledger.append(
                "pantheon-variations",
                "delete_variation",
                tier,
                clean.as_bytes(),
            );
        }
        did
    };
    if !removed {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "variation_not_found"})),
        );
    }
    save_state(&state).await;
    (
        StatusCode::OK,
        Json(serde_json::json!({"deleted": true, "slug": clean})),
    )
}

async fn get_admin_access(
    headers: HeaderMap,
    State(state): State<Arc<NodeState>>,
) -> impl IntoResponse {
    let access = VariationAccess::HandlerFilters;
    let ctx = match resolve_auth(&headers, &state, Some("access:manage"), true, access).await {
        Ok(c) => c,
        Err(err) => return err,
    };
    let p = state.persisted.read().await;
    let list: Vec<PublicAccessPrincipal> = p
        .principals
        .iter()
        .filter(|k| ctx.may_manage(k))
        .map(PublicAccessPrincipal::from)
        .collect();
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "count": list.len(),
            "principals": list,
            "available_scopes": default_all_scopes(),
        })),
    )
}

#[derive(Debug, Deserialize)]
struct GrantAccessRequest {
    label: String,
    subject: String,
    #[serde(default = "default_role")]
    role: String,
    #[serde(default)]
    scopes: Vec<String>,
    #[serde(default)]
    variation_slug: Option<String>,
    #[serde(default)]
    ttl_days: Option<u64>,
}

fn default_role() -> String {
    "viewer".to_string()
}

fn default_scopes_for_role(role: &str) -> Vec<String> {
    match role {
        "admin" => default_all_scopes(),
        "operator" => vec![
            "variations:read".to_string(),
            "verify:write".to_string(),
            "firewall:write".to_string(),
        ],
        "agent" => vec![
            "variations:read".to_string(),
            "verify:write".to_string(),
            "firewall:write".to_string(),
        ],
        _ => vec!["variations:read".to_string()],
    }
}

async fn post_admin_grant_access(
    headers: HeaderMap,
    State(state): State<Arc<NodeState>>,
    Json(req): Json<GrantAccessRequest>,
) -> impl IntoResponse {
    let requested_variation = req.variation_slug.as_deref().map(str::trim);
    let variation_slug = requested_variation
        .map(sanitize_slug)
        .filter(|s| !s.is_empty());
    let access = variation_slug
        .as_deref()
        .map_or(VariationAccess::NodeWide, VariationAccess::Only);
    if let Err(err) = resolve_auth(&headers, &state, Some("access:manage"), true, access).await {
        return err;
    }
    if variation_slug.is_none() && requested_variation.is_some_and(|s| !s.is_empty()) {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "invalid_variation_slug"})),
        );
    }
    let label = req.label.trim().to_string();
    let subject = req.subject.trim().to_string();
    if label.is_empty() || subject.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": "label_and_subject_required"})),
        );
    }
    let allowed_roles = ["admin", "operator", "agent", "viewer"];
    let role = if allowed_roles.contains(&req.role.as_str()) {
        req.role
    } else {
        "viewer".to_string()
    };
    let allowed_scopes = default_all_scopes();
    let scopes = if req.scopes.is_empty() {
        default_scopes_for_role(&role)
    } else {
        for s in &req.scopes {
            if !allowed_scopes.iter().any(|ok| ok == s) {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({"error": "invalid_scope", "scope": s})),
                );
            }
        }
        req.scopes
    };
    let now = now_epoch_s();
    let mut key_entropy = [0u8; 24];
    if let Err(e) = getrandom::getrandom(&mut key_entropy) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"error": format!("csprng_failed: {e}")})),
        );
    }
    let api_key = format!("pn_live_{}", hex::encode(key_entropy));
    let key_prefix = api_key[..16].to_string();
    let key_sha256_hex = hex::encode(sha256_bytes(api_key.as_bytes()));
    let id = format!(
        "prn-{}",
        &blake3::hash(format!("{key_prefix}|{now}|{subject}").as_bytes()).to_hex()[..12]
    );
    let expires_epoch_s = req.ttl_days.filter(|&d| d > 0).map(|d| now + d * 86_400);

    let principal = AccessPrincipal {
        id: id.clone(),
        label,
        subject,
        role: role.clone(),
        scopes,
        variation_slug,
        key_prefix,
        key_sha256_hex,
        created_epoch_s: now,
        expires_epoch_s,
        revoked: false,
        last_used_epoch_s: None,
    };
    let public = PublicAccessPrincipal::from(&principal);
    {
        let mut p = state.persisted.write().await;
        let tier = p.floor.active();
        p.principals.push(principal);
        p.ledger.append(
            "pantheon-access",
            "grant_scoped_key",
            tier,
            format!("{id}|{role}").as_bytes(),
        );
    }
    save_state(&state).await;
    (
        StatusCode::CREATED,
        Json(serde_json::json!({
            "principal": public,
            "api_key_once": api_key,
            "env_snippet": format!("export PANTHEON_API_TOKEN=\"{api_key}\""),
            "warning": "Store this key now. Only its SHA-256 digest is persisted on the node."
        })),
    )
}

async fn post_admin_revoke_access(
    Path(id): Path<String>,
    headers: HeaderMap,
    State(state): State<Arc<NodeState>>,
) -> impl IntoResponse {
    let access = VariationAccess::HandlerFilters;
    let ctx = match resolve_auth(&headers, &state, Some("access:manage"), true, access).await {
        Ok(c) => c,
        Err(err) => return err,
    };
    let updated = {
        let mut p = state.persisted.write().await;
        let tier = p.floor.active();
        let Some(pr) = p
            .principals
            .iter_mut()
            .find(|x| x.id == id && ctx.may_manage(x))
        else {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({"error": "principal_not_found"})),
            );
        };
        pr.revoked = true;
        let pub_out = PublicAccessPrincipal::from(&*pr);
        p.ledger
            .append("pantheon-access", "revoke_scoped_key", tier, id.as_bytes());
        pub_out
    };
    save_state(&state).await;
    (
        StatusCode::OK,
        Json(serde_json::json!({"revoked": true, "principal": updated})),
    )
}

async fn get_admin_audit(
    headers: HeaderMap,
    State(state): State<Arc<NodeState>>,
) -> impl IntoResponse {
    if let Err(err) = resolve_auth(&headers, &state, None, true, VariationAccess::NodeWide).await {
        return err;
    }
    let p = state.persisted.read().await;
    let verified_count = p.ledger.verify_chain().ok();
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "chain_verified_entries": verified_count,
            "head_hash_hex": p.ledger.head_hash_hex(),
            "active_variations": p.variations.iter().filter(|v| v.status == "active").count(),
            "active_principals": p.principals.iter().filter(|x| !x.revoked).count(),
            "verifications_issued": p.verifications_issued,
            "entries": p.ledger.entries(),
        })),
    )
}

async fn save_state(state: &NodeState) {
    let snapshot = state.persisted.read().await.clone();
    if let Err(e) = write_state(&state.state_path, &snapshot) {
        error!(path = %state.state_path.display(), error = %e, "state was not saved");
    }
}

fn write_state(path: &FsPath, snapshot: &PersistedState) -> std::io::Result<()> {
    use std::io::Write as _;

    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("json.tmp");
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options.open(&tmp)?;
    file.write_all(&serde_json::to_vec_pretty(snapshot)?)?;
    file.sync_all()?;
    fs::rename(&tmp, path)
}

async fn security_headers(
    State(state): State<Arc<NodeState>>,
    mut req: Request,
    next: Next,
) -> Response {
    state.metrics.requests_total.fetch_add(1, Ordering::Relaxed);
    let peer = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|info| info.0);
    let client = client_address(req.headers(), peer, state.trust_proxy);
    let value = HeaderValue::from_str(&client).unwrap_or(HeaderValue::from_static("unknown"));
    req.headers_mut().insert(CLIENT_HEADER, value);
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    h.insert(
        axum::http::header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        axum::http::header::X_FRAME_OPTIONS,
        HeaderValue::from_static("DENY"),
    );
    h.insert(
        axum::http::header::HeaderName::from_static("referrer-policy"),
        HeaderValue::from_static("no-referrer"),
    );
    resp
}

async fn healthz() -> impl IntoResponse {
    Json(serde_json::json!({
        "ok": true,
        "service": "pantheon-node",
        "version": VERSION,
        "timestamp_epoch_s": now_epoch_s()
    }))
}

async fn get_metrics(State(state): State<Arc<NodeState>>) -> impl IntoResponse {
    let p = state.persisted.read().await;
    let body = format!(
        "# HELP pantheon_requests_total Total HTTP requests served.\n\
         # TYPE pantheon_requests_total counter\n\
         pantheon_requests_total {}\n\
         # HELP pantheon_rate_limited_total Total requests rejected by rate limiter.\n\
         # TYPE pantheon_rate_limited_total counter\n\
         pantheon_rate_limited_total {}\n\
         # HELP pantheon_firewall_checks_total Firewall inspections.\n\
         # TYPE pantheon_firewall_checks_total counter\n\
         pantheon_firewall_checks_total {}\n\
         # HELP pantheon_verifications_total Signed verification receipts issued.\n\
         # TYPE pantheon_verifications_total counter\n\
         pantheon_verifications_total {}\n\
         # HELP pantheon_ledger_entries Total custody ledger entries.\n\
         # TYPE pantheon_ledger_entries gauge\n\
         pantheon_ledger_entries {}\n",
        state.metrics.requests_total.load(Ordering::Relaxed),
        state.metrics.rate_limited_total.load(Ordering::Relaxed),
        state.metrics.firewall_checks_total.load(Ordering::Relaxed),
        state.metrics.verifications_total.load(Ordering::Relaxed),
        p.ledger.entries().len(),
    );
    (
        StatusCode::OK,
        [(
            axum::http::header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        body,
    )
}

async fn get_pubkey(State(state): State<Arc<NodeState>>) -> impl IntoResponse {
    Json(state.hybrid_keys.public_key())
}

async fn get_status(State(state): State<Arc<NodeState>>) -> impl IntoResponse {
    let p = state.persisted.read().await;
    let chain_ok = p.ledger.verify_chain().is_ok();
    Json(serde_json::json!({
        "service": "pantheon-node",
        "version": VERSION,
        "uptime_s": now_epoch_s().saturating_sub(state.started_epoch_s),
        "active_assumption_floor": p.floor.active(),
        "shock_count": p.floor.shocks().len(),
        "hybrid_identity": state.hybrid_keys.public_key(),
        "custody_ledger": {
            "entries": p.ledger.entries().len(),
            "head_hash_hex": p.ledger.head_hash_hex(),
            "chain_verified": chain_ok,
        },
        "verifications_issued": p.verifications_issued,
        "public_calls": p.public_calls,
    }))
}

async fn get_ledger(State(state): State<Arc<NodeState>>) -> impl IntoResponse {
    let p = state.persisted.read().await;
    let verified = p.ledger.verify_chain();
    Json(serde_json::json!({
        "verified": verified.is_ok(),
        "count": p.ledger.entries().len(),
        "head_hash_hex": p.ledger.head_hash_hex(),
        "entries": p.ledger.entries().iter().rev().take(50).cloned().collect::<Vec<_>>(),
    }))
}

#[derive(Debug, Deserialize)]
struct FirewallRequest {
    payload: String,
    #[serde(default)]
    paranoid: bool,
    #[serde(default)]
    untrusted_peer: bool,
}

async fn post_firewall_inspect(
    headers: HeaderMap,
    State(state): State<Arc<NodeState>>,
    Json(req): Json<FirewallRequest>,
) -> impl IntoResponse {
    if let Err(err) = check_post_rate_limit(&state, &headers).await {
        return err;
    }
    if req.payload.len() > 16_384 {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(serde_json::json!({"error": "payload_exceeds_16kib"})),
        );
    }
    state
        .metrics
        .firewall_checks_total
        .fetch_add(1, Ordering::Relaxed);
    let mode = if req.paranoid {
        FirewallMode::ParanoidLocalOnly
    } else {
        FirewallMode::StandardMask
    };
    let taint = if req.untrusted_peer {
        TrustLabel::UntrustedPeer
    } else {
        TrustLabel::OwnerVerified
    };
    let verdict = inspect_egress(&req.payload, taint, mode);
    state
        .persisted
        .write()
        .await
        .count_public_call(if verdict.egress_allowed {
            "firewall_admit"
        } else {
            "firewall_block"
        });
    (StatusCode::OK, Json(serde_json::json!(verdict)))
}

#[derive(Debug, Deserialize)]
struct VerifySubmissionRequest {
    label: String,
    payload: String,
    #[serde(default)]
    patch_bytes: Option<usize>,
    #[serde(default)]
    paired_gains: Option<Vec<f64>>,
    #[serde(default)]
    untrusted_peer: bool,
    #[serde(default)]
    include_full_slh_sig: bool,
}

async fn post_verify_submission(
    headers: HeaderMap,
    State(state): State<Arc<NodeState>>,
    Json(req): Json<VerifySubmissionRequest>,
) -> impl IntoResponse {
    let access = VariationAccess::HandlerFilters;
    if let Err(err) = resolve_auth(&headers, &state, Some("verify:write"), false, access).await {
        return err;
    }
    if let Err(err) = check_post_rate_limit(&state, &headers).await {
        return err;
    }
    if req.payload.len() > 32_768 {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(serde_json::json!({"error": "payload_exceeds_32kib"})),
        );
    }
    let label = canonical_field(&req.label, 80);
    let taint = if req.untrusted_peer {
        TrustLabel::UntrustedPeer
    } else {
        TrustLabel::OwnerVerified
    };
    let fw = inspect_egress(&req.payload, taint, FirewallMode::StandardMask);
    let eproc = req.paired_gains.as_ref().and_then(|gains| {
        if gains.is_empty() || gains.len() > 5_000 {
            None
        } else {
            Some(evaluate_candidate(
                req.patch_bytes.unwrap_or(req.payload.len().max(64)),
                gains,
                0.05,
                0.05,
            ))
        }
    });

    let admitted =
        fw.egress_allowed && fw.redactions.is_empty() && eproc.as_ref().is_none_or(|c| c.admitted);

    let issued_epoch_s = now_epoch_s();
    let status_badge = if admitted { "verified" } else { "rejected" }.to_string();

    let (ledger_seq, ledger_head_hex) = {
        let mut p = state.persisted.write().await;
        p.count_public_call(if admitted {
            "verify_admit"
        } else {
            "verify_reject"
        });
        p.verifications_issued += 1;
        let anchor_seq = p.ledger.entries().last().map_or(0, |e| e.seq);
        (anchor_seq, p.ledger.head_hash_hex())
    };
    state
        .metrics
        .verifications_total
        .fetch_add(1, Ordering::Relaxed);

    let canonical_payload = format!(
        "pantheon.verify.v1|label={label}|epoch={issued_epoch_s}|admitted={admitted}|redactions={}|injections={}|lcb={}|seq={ledger_seq}|head={ledger_head_hex}",
        fw.redactions.len(),
        fw.prompt_injection_signals.len(),
        eproc
            .as_ref()
            .map(|c| format!("{:.4}", c.certified_lcb))
            .unwrap_or_else(|| "none".into()),
    );

    let sig = match state
        .hybrid_keys
        .sign(canonical_payload.as_bytes(), req.include_full_slh_sig)
    {
        Ok(s) => s,
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": e.to_string()})),
            );
        }
    };

    let badge_markdown = format!(
        "[![Verified by Pantheon]({url}/api/v1/badge/{status_badge})]({url}/api/v1/pubkey)",
        url = state.public_url
    );

    (
        StatusCode::OK,
        Json(serde_json::json!(VerificationReceipt {
            label,
            issued_epoch_s,
            admitted,
            status_badge,
            redactions: fw.redactions.len(),
            injection_signals: fw.prompt_injection_signals.len(),
            eprocess_admitted: eproc.as_ref().map(|c| c.admitted),
            eprocess_certified_lcb: eproc.as_ref().map(|c| c.certified_lcb),
            ledger_seq,
            ledger_head_hex,
            canonical_payload,
            badge_markdown,
            hybrid_signature: sig,
        })),
    )
}

#[derive(Debug, Deserialize)]
struct VerifyReceiptRequest {
    canonical_payload: String,
    hybrid_signature: HybridSignature,
    #[serde(default)]
    require_full_slh_dsa: bool,
}

async fn post_verify_receipt(
    headers: HeaderMap,
    State(state): State<Arc<NodeState>>,
    Json(req): Json<VerifyReceiptRequest>,
) -> impl IntoResponse {
    if let Err(err) = check_post_rate_limit(&state, &headers).await {
        return err;
    }
    let has_full_slh = req.hybrid_signature.slh_dsa_sig_b64.is_some();
    match verify_hybrid_signature_from(
        req.canonical_payload.as_bytes(),
        &req.hybrid_signature,
        &state.hybrid_keys.public_key(),
        req.require_full_slh_dsa,
    ) {
        Ok(()) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "valid": true,
                "ed25519_verified": true,
                "fips205_slh_dsa_verified": has_full_slh,
                "algorithm": req.hybrid_signature.algorithm,
                "key_id": req.hybrid_signature.key_id,
            })),
        ),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "valid": false,
                "error": e.to_string(),
            })),
        ),
    }
}

async fn get_badge_svg(Path(status): Path<String>) -> impl IntoResponse {
    let (label, color) = if status == "verified" {
        ("Verified", "#2fa866")
    } else {
        ("Rejected", "#d94a4a")
    };
    let svg = format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"210\" height=\"22\" role=\"img\" aria-label=\"Pantheon: {label}\">\
         <rect width=\"90\" height=\"22\" rx=\"4\" fill=\"#15161a\"/>\
         <rect x=\"86\" width=\"124\" height=\"22\" rx=\"4\" fill=\"{color}\"/>\
         <text x=\"45\" y=\"15\" fill=\"#f2f0e6\" font-family=\"ui-monospace,monospace\" font-size=\"11\" text-anchor=\"middle\">Pantheon</text>\
         <text x=\"148\" y=\"15\" fill=\"#ffffff\" font-family=\"ui-monospace,monospace\" font-size=\"11\" text-anchor=\"middle\">{label}</text>\
         </svg>"
    );
    (
        StatusCode::OK,
        [
            (axum::http::header::CONTENT_TYPE, "image/svg+xml"),
            (axum::http::header::CACHE_CONTROL, "public, max-age=60"),
        ],
        svg,
    )
}

#[derive(Debug, Deserialize)]
struct EProcessRequest {
    patch_bytes: usize,
    paired_gains: Vec<f64>,
    #[serde(default = "default_alpha")]
    alpha: f64,
    #[serde(default = "default_min_gain")]
    min_gain_threshold: f64,
}

fn default_alpha() -> f64 {
    0.05
}

fn default_min_gain() -> f64 {
    0.05
}

async fn post_eprocess_evaluate(
    headers: HeaderMap,
    State(state): State<Arc<NodeState>>,
    Json(req): Json<EProcessRequest>,
) -> impl IntoResponse {
    if let Err(err) = check_post_rate_limit(&state, &headers).await {
        return err;
    }
    if req.paired_gains.len() > 10_000 {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(serde_json::json!({"error": "sample_count_exceeds_10000"})),
        );
    }
    let cert = evaluate_candidate(
        req.patch_bytes,
        &req.paired_gains,
        req.alpha,
        req.min_gain_threshold,
    );
    state
        .persisted
        .write()
        .await
        .count_public_call(if cert.admitted {
            "eprocess_admit"
        } else {
            "eprocess_reject"
        });
    (StatusCode::OK, Json(serde_json::json!(cert)))
}

#[derive(Debug, Deserialize)]
struct AttenuateRequest {
    parent: CapabilityGrant,
    child: CapabilityGrant,
}

async fn post_grants_attenuate(
    headers: HeaderMap,
    State(state): State<Arc<NodeState>>,
    Json(req): Json<AttenuateRequest>,
) -> impl IntoResponse {
    if let Err(err) = check_post_rate_limit(&state, &headers).await {
        return err;
    }
    match req.parent.attenuate(&req.child) {
        Ok(attenuated) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "admitted": true,
                "attenuated_grant": attenuated,
            })),
        ),
        Err(e) => (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "admitted": false,
                "error": e.to_string(),
            })),
        ),
    }
}

#[derive(Debug, Deserialize)]
struct StepUpRequest {
    target: AssumptionTier,
    shock_id: String,
    rationale: String,
}

async fn post_ladder_step_up(
    headers: HeaderMap,
    State(state): State<Arc<NodeState>>,
    Json(req): Json<StepUpRequest>,
) -> impl IntoResponse {
    let access = VariationAccess::NodeWide;
    if let Err(err) = resolve_auth(&headers, &state, Some("ladder:step_up"), true, access).await {
        return err;
    }
    let res = {
        let mut p = state.persisted.write().await;
        let r = p
            .floor
            .step_up(req.target, req.shock_id.clone(), req.rationale.clone());
        if r.is_ok() {
            p.ledger.append(
                "ladder",
                "monotonic_step_up",
                req.target,
                req.shock_id.as_bytes(),
            );
        }
        r
    };
    match res {
        Ok(()) => {
            save_state(&state).await;
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "stepped_up": true,
                    "active_floor": req.target,
                })),
            )
        }
        Err(e) => (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "stepped_up": false,
                "error": e.to_string(),
            })),
        ),
    }
}

fn load_or_init_state(path: &PathBuf) -> PersistedState {
    let existing = match fs::read(path) {
        Ok(bytes) => Some(bytes),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => panic!("read {}: {e}", path.display()),
    };
    if let Some(bytes) = existing {
        let mut parsed: PersistedState = serde_json::from_slice(&bytes)
            .unwrap_or_else(|e| panic!("corrupt state file {}: {e}", path.display()));
        if parsed.variations.is_empty() {
            parsed
                .variations
                .push(default_core_variation(now_epoch_s(), parsed.floor.active()));
        }
        return parsed;
    }
    let mut ledger = CustodyLedger::new();
    let floor = AssumptionFloor::default();
    let now = now_epoch_s();
    ledger.append(
        "pantheon-node",
        "bootstrap",
        floor.active(),
        b"pantheon.node.v1",
    );
    PersistedState {
        floor: floor.clone(),
        ledger,
        verifications_issued: 0,
        variations: vec![default_core_variation(now, floor.active())],
        principals: Vec::new(),
        public_calls: BTreeMap::new(),
    }
}

fn build_router(state: Arc<NodeState>) -> Router {
    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PATCH,
            Method::DELETE,
            Method::OPTIONS,
        ])
        .allow_headers(Any);

    Router::new()
        .route("/healthz", get(healthz))
        .route("/metrics", get(get_metrics))
        .route("/api/v1/pubkey", get(get_pubkey))
        .route("/api/v1/status", get(get_status))
        .route("/api/v1/auth/me", get(get_auth_me))
        .route(
            "/api/v1/variations/{slug}/manifest",
            get(get_variation_manifest),
        )
        .route(
            "/api/v1/admin/variations",
            get(get_admin_variations).post(post_admin_variation),
        )
        .route(
            "/api/v1/admin/variations/{slug}/toggle",
            post(post_admin_variation_toggle),
        )
        .route(
            "/api/v1/admin/variations/{slug}",
            delete(delete_admin_variation),
        )
        .route("/api/v1/admin/access", get(get_admin_access))
        .route("/api/v1/admin/access/grant", post(post_admin_grant_access))
        .route(
            "/api/v1/admin/access/{id}/revoke",
            post(post_admin_revoke_access),
        )
        .route("/api/v1/admin/audit", get(get_admin_audit))
        .route("/api/v1/ledger", get(get_ledger))
        .route("/api/v1/firewall/inspect", post(post_firewall_inspect))
        .route("/api/v1/verify", post(post_verify_submission))
        .route("/api/v1/verify/receipt", post(post_verify_receipt))
        .route("/api/v1/badge/{status}", get(get_badge_svg))
        .route("/api/v1/eprocess/evaluate", post(post_eprocess_evaluate))
        .route("/api/v1/grants/attenuate", post(post_grants_attenuate))
        .route("/api/v1/ladder/step-up", post(post_ladder_step_up))
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            security_headers,
        ))
        .layer(cors)
        .with_state(state)
}

struct Config {
    bind: SocketAddr,
    state_path: PathBuf,
    api_token: String,
    seed: String,
    public_url: String,
    trust_proxy: bool,
}

impl Config {
    fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Result<Self, String> {
        let secret = |name: &str| {
            get(name)
                .map(|v| v.trim().to_string())
                .filter(|v| v.len() >= 32)
                .ok_or_else(|| format!("{name} must be set to at least 32 characters"))
        };
        let api_token = secret("PANTHEON_API_TOKEN")?;
        let seed = secret("PANTHEON_SEED")?;
        if api_token == seed {
            return Err("PANTHEON_API_TOKEN and PANTHEON_SEED must differ".to_string());
        }
        let bind: SocketAddr = get("PANTHEON_BIND")
            .unwrap_or_else(|| "127.0.0.1:8080".to_string())
            .parse()
            .map_err(|_| "PANTHEON_BIND must look like 127.0.0.1:8080".to_string())?;
        let public_url = get("PANTHEON_PUBLIC_URL").unwrap_or_else(|| format!("http://{bind}"));
        Ok(Self {
            bind,
            state_path: get("PANTHEON_STATE_PATH")
                .unwrap_or_else(|| "pantheon-state.json".to_string())
                .into(),
            api_token,
            seed,
            public_url: public_url.trim_end_matches('/').to_string(),
            trust_proxy: get("PANTHEON_TRUST_PROXY").is_some_and(|v| v == "1"),
        })
    }
}

impl NodeState {
    fn new(config: &Config) -> Self {
        Self {
            started_epoch_s: now_epoch_s(),
            state_path: config.state_path.clone(),
            auth_token_sha256: sha256_bytes(config.api_token.as_bytes()),
            hybrid_keys: HybridKeypair::from_master_seed(config.seed.as_bytes()),
            persisted: RwLock::new(load_or_init_state(&config.state_path)),
            rate_buckets: RwLock::new(HashMap::new()),
            metrics: NodeMetrics {
                requests_total: AtomicU64::new(0),
                rate_limited_total: AtomicU64::new(0),
                firewall_checks_total: AtomicU64::new(0),
                verifications_total: AtomicU64::new(0),
            },
            public_url: config.public_url.clone(),
            trust_proxy: config.trust_proxy,
        }
    }
}

async fn shutdown_signal() {
    let ctrl_c = tokio::signal::ctrl_c();
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut terminate = signal(SignalKind::terminate()).expect("install SIGTERM handler");
        tokio::select! {
            _ = ctrl_c => {}
            _ = terminate.recv() => {}
        }
    }
    #[cfg(not(unix))]
    let _ = ctrl_c.await;
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "pantheon_node=info".into()),
        )
        .init();

    let config = match Config::from_lookup(|name| env::var(name).ok()) {
        Ok(config) => config,
        Err(message) => {
            eprintln!("pantheon-node: {message}");
            return std::process::ExitCode::FAILURE;
        }
    };
    let state = Arc::new(NodeState::new(&config));
    save_state(&state).await;
    let listener = match tokio::net::TcpListener::bind(config.bind).await {
        Ok(listener) => listener,
        Err(e) => {
            eprintln!("pantheon-node: cannot listen on {}: {e}", config.bind);
            return std::process::ExitCode::FAILURE;
        }
    };
    info!(bind = %config.bind, key_id = %state.hybrid_keys.key_id(), version = VERSION, "listening");
    let app = build_router(Arc::clone(&state)).into_make_service_with_connect_info::<SocketAddr>();
    let served = axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await;
    save_state(&state).await;
    match served {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("pantheon-node: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests;
