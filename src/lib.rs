//! Cloudflare denylist sink for `laravel-rust-scanner-guard`: keeps a Cloudflare Custom IP List
//! in sync with the bans and `ip_blocklist`, so a WAF custom rule (`ip.src in $list`) blocks them
//! at the edge, for every zone in the account.

use std::time::Duration;

use laravel::config::{Config, Env};
use laravel::container::Container;
use laravel::foundation::ServiceProvider;
use laravel::http::client::PendingRequest;
use laravel_rust_scanner_guard::{DenylistEntry, DenylistSink, ScannerGuard, SinkFuture};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// Cache key of the SHA-256 of the last list Cloudflare completed.
pub const HASH_KEY: &str = "scanner-guard-cloudflare:synced-hash";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloudflareConfig {
    /// `SCANNER_GUARD_CLOUDFLARE_API_TOKEN`: "Account Filter Lists: Edit".
    pub api_token: String,
    /// `SCANNER_GUARD_CLOUDFLARE_ACCOUNT_ID`.
    pub account_id: String,
    /// `SCANNER_GUARD_CLOUDFLARE_LIST_ID`: a list the sink owns (it replaces the whole list).
    pub list_id: String,
    /// `SCANNER_GUARD_CLOUDFLARE_TIMEOUT`, seconds per call, default 10.
    pub timeout: u64,
    /// `SCANNER_GUARD_CLOUDFLARE_POLL_ATTEMPTS`, default 10.
    pub poll_attempts: u32,
    /// `SCANNER_GUARD_CLOUDFLARE_POLL_INTERVAL`, seconds, default 1.
    pub poll_interval: u64,
    /// Cloudflare API, `https://api.cloudflare.com/client/v4`.
    pub base_url: String,
}

impl Default for CloudflareConfig {
    fn default() -> Self {
        Self {
            api_token: String::new(),
            account_id: String::new(),
            list_id: String::new(),
            timeout: 10,
            poll_attempts: 10,
            poll_interval: 1,
            base_url: "https://api.cloudflare.com/client/v4".into(),
        }
    }
}

/// Cloudflare lists take IPv4 /8–/32 and IPv6 /12–/128 (a bare address is the longest prefix).
#[must_use]
pub fn accepts(ip: &str) -> bool {
    match ip.split_once('/') {
        None => true,
        Some((address, prefix)) => {
            let min = if address.contains(':') { 12 } else { 8 };
            prefix.parse::<u8>().is_ok_and(|p| p >= min)
        }
    }
}

/// The list items: `{ip, comment}` per accepted entry (the others are logged and skipped).
#[must_use]
pub fn items(entries: &[DenylistEntry]) -> Vec<Value> {
    entries
        .iter()
        .filter(|entry| {
            let ok = accepts(&entry.ip);
            if !ok {
                tracing::warn!(ip = %entry.ip, "scanner-guard-cloudflare: skipped an entry Cloudflare lists reject");
            }
            ok
        })
        .map(|entry| {
            let comment = match entry.expires_at {
                Some(at) => format!("{}, expires {at}", entry.reason),
                None => entry.reason.clone(),
            };
            json!({ "ip": entry.ip, "comment": comment })
        })
        .collect()
}

fn api_error(response: &laravel::http::client::Response) -> laravel::Error {
    let body: Value = response.json().unwrap_or(Value::Null);
    let message = body["errors"][0]["message"]
        .as_str()
        .map_or_else(|| response.text().into_owned(), str::to_owned);
    laravel::Error::msg(format!(
        "Cloudflare API {}: {message}",
        response.status().as_u16()
    ))
}

pub struct CloudflareSink {
    config: CloudflareConfig,
    guard: ScannerGuard,
}

impl CloudflareSink {
    #[must_use]
    pub fn new(config: CloudflareConfig, guard: ScannerGuard) -> Self {
        Self { config, guard }
    }

    fn client(&self) -> PendingRequest {
        PendingRequest::new()
            .base_url(self.config.base_url.trim_end_matches('/'))
            .token(&self.config.api_token)
            .accept_json()
            .timeout(Duration::from_secs(self.config.timeout))
    }

    /// Replace the list with `entries` unless it already holds them.
    ///
    /// # Errors
    ///
    /// Missing credentials, an API error or a failed bulk operation. Nothing is cached then, so
    /// the next sync retries.
    pub async fn replace(&self, entries: &[DenylistEntry]) -> laravel::Result<()> {
        let config = &self.config;
        if config.api_token.is_empty() || config.account_id.is_empty() || config.list_id.is_empty()
        {
            return Err(laravel::Error::msg(
                "Set SCANNER_GUARD_CLOUDFLARE_API_TOKEN, _ACCOUNT_ID and _LIST_ID.",
            ));
        }
        let items = items(entries);
        let hash = hex::encode(Sha256::digest(serde_json::to_vec(&items)?));
        let cache = self.guard.cache()?;
        if cache.get::<String>(HASH_KEY).await?.as_deref() == Some(hash.as_str()) {
            return Ok(());
        }

        let account = &config.account_id;
        // One PUT replaces the whole list; an empty list is sent as `[]` too.
        let response = self
            .client()
            .put(format!(
                "/accounts/{account}/rules/lists/{}/items",
                config.list_id
            ))
            .json(&items)
            .send()
            .await?;
        if response.failed() {
            return Err(api_error(&response));
        }
        let body: Value = response.json()?;
        let operation = body["result"]["operation_id"]
            .as_str()
            .unwrap_or_default()
            .to_owned();

        let attempts = config.poll_attempts.max(1);
        for attempt in 1..=attempts {
            let response = self
                .client()
                .get(format!(
                    "/accounts/{account}/rules/lists/bulk_operations/{operation}"
                ))
                .send()
                .await?;
            if response.failed() {
                return Err(api_error(&response));
            }
            let result: Value = response.json()?;
            match result["result"]["status"].as_str() {
                Some("completed") => {
                    // ponytail: a year stands in for forever (no forever() on Repository).
                    cache
                        .put(HASH_KEY, &hash, Duration::from_secs(365 * 86_400))
                        .await?;
                    return Ok(());
                }
                Some("failed") => {
                    let error = result["result"]["error"]
                        .as_str()
                        .unwrap_or("unknown error");
                    return Err(laravel::Error::msg(format!(
                        "Cloudflare list replace failed: {error}"
                    )));
                }
                _ if attempt < attempts => {
                    tokio::time::sleep(Duration::from_secs(config.poll_interval)).await;
                }
                _ => {}
            }
        }
        tracing::warn!(operation_id = %operation, "scanner-guard-cloudflare: list replace still pending, retrying on the next sync");
        Ok(())
    }
}

impl DenylistSink for CloudflareSink {
    fn name(&self) -> &str {
        "cloudflare"
    }

    fn sync<'a>(&'a self, entries: &'a [DenylistEntry]) -> SinkFuture<'a> {
        Box::pin(self.replace(entries))
    }
}

/// Reads `SCANNER_GUARD_CLOUDFLARE_*` and adds [`CloudflareSink`] to the registered `ScannerGuard`.
pub struct ScannerGuardCloudflareServiceProvider;

impl ServiceProvider for ScannerGuardCloudflareServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        let d = CloudflareConfig::default();
        let text = |name: &str| {
            env.get::<String>(name)
                .unwrap_or_default()
                .trim()
                .to_owned()
        };
        config.set(CloudflareConfig {
            api_token: text("SCANNER_GUARD_CLOUDFLARE_API_TOKEN"),
            account_id: text("SCANNER_GUARD_CLOUDFLARE_ACCOUNT_ID"),
            list_id: text("SCANNER_GUARD_CLOUDFLARE_LIST_ID"),
            timeout: env
                .get("SCANNER_GUARD_CLOUDFLARE_TIMEOUT")
                .unwrap_or(d.timeout),
            poll_attempts: env
                .get("SCANNER_GUARD_CLOUDFLARE_POLL_ATTEMPTS")
                .unwrap_or(d.poll_attempts),
            poll_interval: env
                .get("SCANNER_GUARD_CLOUDFLARE_POLL_INTERVAL")
                .unwrap_or(d.poll_interval),
            ..d
        });
    }

    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        let config = app.config().section::<CloudflareConfig>().clone();
        let guard = app.resolve::<ScannerGuard>().await?;
        guard.add_sink(CloudflareSink::new(config, (*guard).clone()));
        Ok(())
    }
}
