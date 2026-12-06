use laravel::config::Env;
use laravel::http::client;
use laravel::testing::prelude::*;
use laravel::time::Timestamp;
use laravel_rust_scanner_guard::{DenylistEntry, ScannerGuard, ScannerGuardServiceProvider};
use laravel_rust_scanner_guard_cloudflare::{ScannerGuardCloudflareServiceProvider, accepts};
use laravel_rust_visitor_fingerprint::VisitorFingerprintServiceProvider;
use serde_json::{Value, json};

fn entry(ip: &str, expires: Option<&str>) -> DenylistEntry {
    DenylistEntry {
        ip: ip.into(),
        reason: if expires.is_some() {
            "scanner_path"
        } else {
            "static"
        }
        .into(),
        expires_at: expires.map(|at| at.parse::<Timestamp>().unwrap()),
    }
}

#[test]
fn prefixes_cloudflare_accepts() {
    assert!(accepts("203.0.113.7"));
    assert!(accepts("10.0.0.0/8"));
    assert!(!accepts("0.0.0.0/0"));
    assert!(accepts("2001:db8::/32"));
    assert!(!accepts("2001:db8::/11"));
}

fn app(env: &[(&str, &str)]) -> Application {
    let mut vars = vec![
        ("APP_ENV", "testing"),
        (
            "APP_KEY",
            "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        ),
    ];
    vars.extend_from_slice(env);
    Application::configure()
        .replace_env(Env::from_iter(vars))
        .with_providers(|providers| {
            providers.add(VisitorFingerprintServiceProvider);
            providers.add(ScannerGuardServiceProvider);
            providers.add(ScannerGuardCloudflareServiceProvider);
        })
        .create()
}

#[tokio::test]
async fn replaces_the_list_once_per_change() {
    let app = app(&[
        ("SCANNER_GUARD_CLOUDFLARE_API_TOKEN", "cf-token"),
        ("SCANNER_GUARD_CLOUDFLARE_ACCOUNT_ID", "acc"),
        ("SCANNER_GUARD_CLOUDFLARE_LIST_ID", "list"),
    ]);
    app.scope(async || {
        let http = client::fake()
            .with(
                "*/rules/lists/list/items",
                json!({"success": true, "result": {"operation_id": "op1"}}),
            )
            .with(
                "*/bulk_operations/op1",
                json!({"success": true, "result": {"status": "completed"}}),
            );
        let guard = app.resolve::<ScannerGuard>().await;
        let sink = &guard.sinks()[0];
        assert_eq!(sink.name(), "cloudflare");

        let entries = [
            entry("185.177.72.0/24", None),
            entry("0.0.0.0/0", None),
            entry("203.0.113.7", Some("2026-11-20T10:00:00Z")),
        ];
        sink.sync(&entries).await.unwrap();
        let sent = http.sent();
        assert_eq!(sent.len(), 2);
        assert_eq!(sent[0].method(), "PUT");
        assert_eq!(sent[0].header("authorization"), Some("Bearer cf-token"));
        assert_eq!(
            sent[0].json::<Value>().unwrap(),
            json!([
                {"ip": "185.177.72.0/24", "comment": "static"},
                {"ip": "203.0.113.7", "comment": "scanner_path, expires 2026-11-20T10:00:00Z"}
            ])
        );

        sink.sync(&entries).await.unwrap();
        assert_eq!(http.sent().len(), 2, "unchanged list: no API call");
    })
    .await;
}

#[tokio::test]
async fn errors_are_returned_and_retried() {
    let app = app(&[
        ("SCANNER_GUARD_CLOUDFLARE_API_TOKEN", "cf-token"),
        ("SCANNER_GUARD_CLOUDFLARE_ACCOUNT_ID", "acc"),
        ("SCANNER_GUARD_CLOUDFLARE_LIST_ID", "list"),
    ]);
    app.scope(async || {
        let http = client::fake().with(
            "*",
            client::response()
                .status(403)
                .json(json!({"success": false, "errors": [{"message": "Authentication error"}]})),
        );
        let guard = app.resolve::<ScannerGuard>().await;
        let sink = &guard.sinks()[0];
        let error = sink.sync(&[entry("203.0.113.7", None)]).await.unwrap_err();
        assert!(
            error.to_string().contains("Authentication error"),
            "{error}"
        );
        assert!(sink.sync(&[entry("203.0.113.7", None)]).await.is_err());
        assert_eq!(http.sent().len(), 2, "nothing cached after a failure");
    })
    .await;
}

#[tokio::test]
async fn missing_credentials_fail_without_calling() {
    let app = app(&[]);
    app.scope(async || {
        let http = client::fake();
        let guard = app.resolve::<ScannerGuard>().await;
        assert!(guard.sinks()[0].sync(&[]).await.is_err());
        assert!(http.sent().is_empty());
    })
    .await;
}
