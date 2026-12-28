use super::*;
use axum::body::Body;
use http_body_util::BodyExt as _;
use tower::ServiceExt as _;

fn test_config(token: &str, name: &str) -> Config {
    let file = format!("pantheon-{name}-{}.json", std::process::id());
    let state_path = env::temp_dir().join(file);
    let _ = fs::remove_file(&state_path);
    Config {
        bind: "127.0.0.1:0".parse().unwrap(),
        state_path,
        api_token: token.to_string(),
        seed: "pantheon-node-test-seed".to_string(),
        public_url: "https://node.example".to_string(),
        trust_proxy: false,
    }
}

async fn send(
    app: &Router,
    method: &str,
    uri: &str,
    bearer: Option<&str>,
    json_body: Option<serde_json::Value>,
) -> (StatusCode, serde_json::Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(tok) = bearer {
        builder = builder.header("authorization", format!("Bearer {tok}"));
    }
    let body = if let Some(val) = json_body {
        builder = builder.header("content-type", "application/json");
        Body::from(val.to_string())
    } else {
        Body::empty()
    };
    let resp = app
        .clone()
        .oneshot(builder.body(body).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let parsed = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, parsed)
}

#[tokio::test]
async fn roles_and_variations_end_to_end() {
    let master = "master-token-for-testing-0123456789abcdef";
    let state = Arc::new(NodeState::new(&test_config(master, "rbac")));
    let state_path = state.state_path.clone();
    let app = build_router(state);

    let (code, _) = send(&app, "GET", "/api/v1/auth/me", None, None).await;
    assert_eq!(code, StatusCode::UNAUTHORIZED);

    let (code, me) = send(&app, "GET", "/api/v1/auth/me", Some(master), None).await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(me["role"], "admin");
    assert_eq!(me["is_master"], true);

    let (code, _) = send(
        &app,
        "POST",
        "/api/v1/admin/variations",
        Some(master),
        Some(serde_json::json!({"slug": "bad", "name": "Bad", "brand_color": "javascript:1"})),
    )
    .await;
    assert_eq!(code, StatusCode::BAD_REQUEST);

    let (code, _) = send(
        &app,
        "POST",
        "/api/v1/admin/variations",
        Some(master),
        Some(serde_json::json!({"slug": "bad", "name": "Bad", "subdomain": "https://evil/x"})),
    )
    .await;
    assert_eq!(code, StatusCode::BAD_REQUEST);

    let (code, _) = send(
        &app,
        "DELETE",
        "/api/v1/admin/variations/core",
        Some(master),
        None,
    )
    .await;
    assert_eq!(code, StatusCode::BAD_REQUEST);

    let (code, created) = send(
        &app,
        "POST",
        "/api/v1/admin/variations",
        Some(master),
        Some(serde_json::json!({
            "slug": "acme-lab",
            "name": "Acme Lab",
            "profile": "customer",
            "brand_color": "#c99a3b"
        })),
    )
    .await;
    assert_eq!(code, StatusCode::CREATED);
    assert_eq!(
        created["variation"]["hybrid_signature"]["algorithm"],
        "Ed25519+SLH-DSA-SHA2-128f"
    );

    let (code, toggled) = send(
        &app,
        "POST",
        "/api/v1/admin/variations/acme-lab/toggle",
        Some(master),
        None,
    )
    .await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(toggled["variation"]["status"], "paused");

    let (code, _) = send(
        &app,
        "POST",
        "/api/v1/admin/access/grant",
        Some(master),
        Some(serde_json::json!({
            "label": "Bad",
            "subject": "x@y",
            "role": "operator",
            "scopes": ["bogus:root"]
        })),
    )
    .await;
    assert_eq!(code, StatusCode::BAD_REQUEST);

    let (code, g1) = send(
        &app,
        "POST",
        "/api/v1/admin/access/grant",
        Some(master),
        Some(serde_json::json!({
            "label": "Acme Op",
            "subject": "op@acme.ai",
            "role": "operator",
            "variation_slug": "acme-lab",
            "ttl_days": 7
        })),
    )
    .await;
    assert_eq!(code, StatusCode::CREATED);
    let op_key = g1["api_key_once"].as_str().unwrap().to_string();
    let op_id = g1["principal"]["id"].as_str().unwrap().to_string();
    assert_eq!(op_key.len(), 56);

    let (code, g2) = send(
        &app,
        "POST",
        "/api/v1/admin/access/grant",
        Some(master),
        Some(serde_json::json!({"label": "Acme Op 2", "subject": "op2@acme.ai", "role": "viewer"})),
    )
    .await;
    assert_eq!(code, StatusCode::CREATED);
    assert_ne!(op_key, g2["api_key_once"].as_str().unwrap());

    let (code, scoped_vars) =
        send(&app, "GET", "/api/v1/admin/variations", Some(&op_key), None).await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(scoped_vars["count"], 1);
    assert_eq!(scoped_vars["variations"][0]["slug"], "acme-lab");

    let (code, _) = send(&app, "GET", "/api/v1/admin/access", Some(&op_key), None).await;
    assert_eq!(code, StatusCode::FORBIDDEN);

    let (code, _) = send(
        &app,
        "POST",
        &format!("/api/v1/admin/access/{op_id}/revoke"),
        Some(master),
        None,
    )
    .await;
    assert_eq!(code, StatusCode::OK);
    let (code, _) = send(&app, "GET", "/api/v1/auth/me", Some(&op_key), None).await;
    assert_eq!(code, StatusCode::FORBIDDEN);

    let (code, _) = send(
        &app,
        "DELETE",
        "/api/v1/admin/variations/acme-lab",
        Some(master),
        None,
    )
    .await;
    assert_eq!(code, StatusCode::OK);
    let _ = fs::remove_file(state_path);
}

#[tokio::test]
async fn receipts_signed_by_other_keys_are_rejected() {
    let state = isolated_state("receipts");
    let payload = "pantheon.verify.v1|label=forged|admitted=true";
    let receipt = |keys: &HybridKeypair| {
        serde_json::json!({
            "canonical_payload": payload,
            "hybrid_signature": keys.sign(payload.as_bytes(), true).unwrap(),
            "require_full_slh_dsa": true,
        })
    };
    let genuine = receipt(&state.hybrid_keys);
    let forged = receipt(&HybridKeypair::from_master_seed(b"attacker"));
    let app = build_router(state);

    let (code, body) = send(&app, "POST", "/api/v1/verify/receipt", None, Some(genuine)).await;
    assert_eq!(
        (code, &body["valid"]),
        (StatusCode::OK, &serde_json::json!(true))
    );
    let (code, body) = send(&app, "POST", "/api/v1/verify/receipt", None, Some(forged)).await;
    assert_eq!(
        (code, &body["valid"]),
        (StatusCode::BAD_REQUEST, &serde_json::json!(false))
    );
}

#[test]
#[should_panic(expected = "corrupt state file")]
fn corrupt_state_file_stops_startup() {
    let path = env::temp_dir().join(format!("pantheon-corrupt-{}.json", std::process::id()));
    fs::write(&path, b"{truncated").unwrap();
    load_or_init_state(&path);
}

const MASTER: &str = "scope-test-master-token-0123456789abcdef";

fn isolated_state(name: &str) -> Arc<NodeState> {
    Arc::new(NodeState::new(&test_config(MASTER, name)))
}

async fn grant(app: &Router, role: &str, slug: Option<&str>) -> (String, String) {
    let body = serde_json::json!({
        "label": role, "subject": "s@example.test", "role": role, "variation_slug": slug
    });
    let uri = "/api/v1/admin/access/grant";
    let (code, out) = send(app, "POST", uri, Some(MASTER), Some(body)).await;
    assert_eq!(code, StatusCode::CREATED);
    (
        out["api_key_once"].as_str().unwrap().to_string(),
        out["principal"]["id"].as_str().unwrap().to_string(),
    )
}

#[tokio::test]
async fn scoped_keys_cannot_cross_variations() {
    let state = isolated_state("scoped");
    let app = build_router(Arc::clone(&state));
    for slug in ["alpha", "beta"] {
        let body = serde_json::json!({"slug": slug, "name": slug});
        let uri = "/api/v1/admin/variations";
        let (code, _) = send(&app, "POST", uri, Some(MASTER), Some(body)).await;
        assert_eq!(code, StatusCode::CREATED);
    }
    let (alpha, alpha_id) = grant(&app, "admin", Some("alpha")).await;
    let (_, beta_id) = grant(&app, "viewer", Some("beta")).await;
    let (_, node_id) = grant(&app, "viewer", None).await;
    let before = serde_json::to_value(&*state.persisted.read().await).unwrap();

    let key_for = |slug: Option<&str>| {
        serde_json::json!({
            "label": "k", "subject": "s", "role": "viewer", "variation_slug": slug
        })
    };
    let step = serde_json::json!({
        "target": AssumptionTier::InfoTheoreticOtp, "shock_id": "s", "rationale": "r"
    });
    let denied = [
        (
            "POST",
            "/api/v1/admin/variations",
            Some(serde_json::json!({"slug": "beta", "name": "x"})),
        ),
        (
            "POST",
            "/api/v1/admin/variations",
            Some(serde_json::json!({"slug": "BETA ", "name": "x"})),
        ),
        ("POST", "/api/v1/admin/variations/beta/toggle", None),
        ("DELETE", "/api/v1/admin/variations/beta", None),
        (
            "POST",
            "/api/v1/admin/access/grant",
            Some(key_for(Some("beta"))),
        ),
        ("POST", "/api/v1/admin/access/grant", Some(key_for(None))),
        ("GET", "/api/v1/admin/audit", None),
        ("POST", "/api/v1/ladder/step-up", Some(step)),
    ];
    for (method, uri, body) in denied {
        let (code, out) = send(&app, method, uri, Some(&alpha), body).await;
        assert_eq!(code, StatusCode::FORBIDDEN, "{method} {uri}");
        assert_eq!(out["error"], "variation_scope_denied", "{method} {uri}");
    }
    for id in [&beta_id, &node_id] {
        let uri = format!("/api/v1/admin/access/{id}/revoke");
        let (code, _) = send(&app, "POST", &uri, Some(&alpha), None).await;
        assert_eq!(code, StatusCode::NOT_FOUND);
    }
    let after = serde_json::to_value(&*state.persisted.read().await).unwrap();
    assert_eq!(before["ledger"], after["ledger"]);
    assert_eq!(before["variations"], after["variations"]);

    let (_, vars) = send(&app, "GET", "/api/v1/admin/variations", Some(&alpha), None).await;
    assert_eq!(
        (&vars["count"], &vars["variations"][0]["slug"]),
        (&1.into(), &"alpha".into())
    );
    let (_, keys) = send(&app, "GET", "/api/v1/admin/access", Some(&alpha), None).await;
    assert_eq!(
        (&keys["count"], &keys["principals"][0]["id"]),
        (&1.into(), &alpha_id.into())
    );

    let uri = "/api/v1/admin/variations/alpha/toggle";
    let (code, _) = send(&app, "POST", uri, Some(&alpha), None).await;
    assert_eq!(code, StatusCode::OK);
    let uri = "/api/v1/admin/access/grant";
    let (code, _) = send(
        &app,
        "POST",
        uri,
        Some(&alpha),
        Some(key_for(Some("alpha"))),
    )
    .await;
    assert_eq!(code, StatusCode::CREATED);
    let (code, _) = send(&app, "POST", uri, Some(MASTER), Some(key_for(Some("!!")))).await;
    assert_eq!(code, StatusCode::BAD_REQUEST);
    let uri = "/api/v1/admin/variations/beta/toggle";
    let (code, _) = send(&app, "POST", uri, Some(MASTER), None).await;
    assert_eq!(code, StatusCode::OK);
    let (code, _) = send(&app, "GET", "/api/v1/admin/audit", Some(MASTER), None).await;
    assert_eq!(code, StatusCode::OK);
    let _ = fs::remove_file(&state.state_path);
}

#[tokio::test]
async fn issuing_receipts_needs_a_key_and_checking_them_does_not() {
    let state = isolated_state("verify");
    let app = build_router(Arc::clone(&state));
    let uri = "/api/v1/verify";
    let body = serde_json::json!({
        "label": "x|admitted=true", "payload": "hello", "include_full_slh_sig": true
    });
    let (code, _) = send(&app, "POST", uri, None, Some(body.clone())).await;
    assert_eq!(code, StatusCode::UNAUTHORIZED);
    let (viewer, _) = grant(&app, "viewer", None).await;
    let (code, _) = send(&app, "POST", uri, Some(&viewer), Some(body.clone())).await;
    assert_eq!(code, StatusCode::FORBIDDEN);
    let (agent, _) = grant(&app, "agent", None).await;
    let (code, receipt) = send(&app, "POST", uri, Some(&agent), Some(body)).await;
    assert_eq!(code, StatusCode::OK);
    let payload = receipt["canonical_payload"].as_str().unwrap();
    assert_eq!(payload.matches("|admitted=").count(), 1, "{payload}");
    let check = serde_json::json!({
        "canonical_payload": payload,
        "hybrid_signature": receipt["hybrid_signature"],
        "require_full_slh_dsa": true,
    });
    let (code, _) = send(&app, "POST", "/api/v1/verify/receipt", None, Some(check)).await;
    assert_eq!(code, StatusCode::OK);
    let _ = fs::remove_file(&state.state_path);
}

#[tokio::test]
async fn anonymous_calls_do_not_grow_state_and_are_rate_limited() {
    let state = isolated_state("anonymous");
    let app = build_router(Arc::clone(&state));
    let body = serde_json::json!({"payload": "hello"});
    let uri = "/api/v1/firewall/inspect";
    for call in 0..RATE_LIMIT_POST_PER_MIN {
        let (code, _) = send(&app, "POST", uri, None, Some(body.clone())).await;
        assert_eq!(code, StatusCode::OK, "call {call}");
    }
    let (code, _) = send(&app, "POST", uri, None, Some(body)).await;
    assert_eq!(code, StatusCode::TOO_MANY_REQUESTS);
    assert!(!state.state_path.exists());
    assert_eq!(state.persisted.read().await.ledger.entries().len(), 1);
}

#[test]
fn forwarded_addresses_count_only_behind_a_trusted_proxy() {
    let mut headers = HeaderMap::new();
    let hops = HeaderValue::from_static("192.0.2.1, 203.0.113.9");
    headers.insert("x-forwarded-for", hops);
    let peer = Some("198.51.100.7:443".parse().unwrap());
    assert_eq!(client_address(&headers, peer, true), "203.0.113.9");
    assert_eq!(client_address(&headers, peer, false), "198.51.100.7");
}

#[tokio::test]
async fn saved_state_reloads_and_keeps_secrets_private() {
    let state = isolated_state("reload");
    let app = build_router(Arc::clone(&state));
    let (key, id) = grant(&app, "viewer", None).await;
    let text = fs::read_to_string(&state.state_path).unwrap();
    assert!(!text.contains(&key) && !text.contains(MASTER));
    let reloaded = load_or_init_state(&state.state_path);
    assert_eq!(reloaded.principals[0].id, id);
    assert!(reloaded.ledger.verify_chain().is_ok());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = fs::metadata(&state.state_path)
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    let _ = fs::remove_file(&state.state_path);
}

#[test]
fn config_needs_two_different_long_secrets() {
    let config = |token: &str, seed: &str| {
        Config::from_lookup(|name| match name {
            "PANTHEON_API_TOKEN" => Some(token.to_string()),
            "PANTHEON_SEED" => Some(seed.to_string()),
            _ => None,
        })
    };
    let (a, b) = ("a".repeat(32), "b".repeat(32));
    assert!(config(&a, "short").is_err());
    assert!(config("", &b).is_err());
    assert!(config(&a, &a).is_err());
    assert!(config(&a, &b).unwrap().bind.ip().is_loopback());
}
