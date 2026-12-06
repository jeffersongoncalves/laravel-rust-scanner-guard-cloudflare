![Laravel Rust Scanner Guard Cloudflare](banners/laravel-rust-scanner-guard-cloudflare.png)

# Laravel Rust Scanner Guard Cloudflare

[![Release](https://img.shields.io/github/v/release/jeffersongoncalves/laravel-rust-scanner-guard-cloudflare?style=flat-square)](https://github.com/jeffersongoncalves/laravel-rust-scanner-guard-cloudflare/releases)
[![Tests](https://img.shields.io/github/actions/workflow/status/jeffersongoncalves/laravel-rust-scanner-guard-cloudflare/tests.yml?branch=main&label=tests&style=flat-square)](https://github.com/jeffersongoncalves/laravel-rust-scanner-guard-cloudflare/actions/workflows/tests.yml)
[![License](https://img.shields.io/github/license/jeffersongoncalves/laravel-rust-scanner-guard-cloudflare?style=flat-square)](LICENSE.md)

Cloudflare denylist sink for [laravel-rust-scanner-guard](https://github.com/jeffersongoncalves/laravel-rust-scanner-guard). Keeps a Cloudflare **Custom IP List** in sync with your bans and `ip_blocklist`, so a WAF custom rule blocks them at the edge: banned scanners never reach your server, and one list covers every zone in the account.

Built on the framework's HTTP client: `laravel::http::client::fake()` works in your tests.

Rust port of [jeffersongoncalves/laravel-scanner-guard-cloudflare](https://github.com/jeffersongoncalves/laravel-scanner-guard-cloudflare). Same env vars.

> Laravel for Rust is in beta (0.x). This crate follows it and may break with it until 1.0.

## Installation

```toml
[dependencies]
laravel-rust-scanner-guard = { git = "https://github.com/jeffersongoncalves/laravel-rust-scanner-guard" }
laravel-rust-scanner-guard-cloudflare = { git = "https://github.com/jeffersongoncalves/laravel-rust-scanner-guard-cloudflare" }
```

```rust
Application::configure()
    .with_providers(|providers| {
        providers.add(laravel_rust_visitor_fingerprint::VisitorFingerprintServiceProvider);
        providers.add(laravel_rust_scanner_guard::ScannerGuardServiceProvider);
        providers.add(laravel_rust_scanner_guard_cloudflare::ScannerGuardCloudflareServiceProvider);
    })
```

## Cloudflare setup

1. **Create the list.** Dashboard → *Manage Account* → *Configurations* → *Lists* → *Create new list*, type **IP**, e.g. `scanner_guard`. The sink **replaces the whole list** on every change, so give it a list of its own.
2. **Create an API token.** *My Profile* → *API Tokens* → *Create Token* → custom token with **Account → Account Filter Lists → Edit** for your account.
3. **Find the ids.** The account id is in the dashboard URL. The list id is in the list's URL, or:

   ```bash
   curl -s https://api.cloudflare.com/client/v4/accounts/$ACCOUNT_ID/rules/lists \
     -H "Authorization: Bearer $TOKEN"
   ```

4. **Block the list.** In each zone: *Security* → *WAF* → *Custom rules* → *Create rule*, expression `(ip.src in $scanner_guard)`, action **Block**.
5. **Configure the app:**

   ```dotenv
   SCANNER_GUARD_CLOUDFLARE_API_TOKEN=...
   SCANNER_GUARD_CLOUDFLARE_ACCOUNT_ID=...
   SCANNER_GUARD_CLOUDFLARE_LIST_ID=...
   ```

Run `cargo run -- scanner-guard:sync-denylist` once to check: it exits with an error and logs the Cloudflare message if something is wrong.

## How it syncs

`scanner-guard:sync-denylist` runs every minute and right after every ban, unban and blocklist change. The sink sends one `PUT …/rules/lists/{list_id}/items` with the full list (each item commented with its reason and expiry), then polls the asynchronous bulk operation until it completes. A SHA-256 of the last completed list is kept in the scanner-guard cache store, so an unchanged list costs no API call: in practice the API is only called when a ban starts or ends.

- A replace still pending after `poll_attempts` is retried on the next sync.
- A failed operation or API error is returned: `sync-denylist` logs it, exits with an error and keeps running your other sinks. Nothing is cached, so the next sync retries.
- Cloudflare lists accept IPv4 `/8`–`/32` and IPv6 `/12`–`/128`. Wider ranges in your `ip_blocklist` are skipped here (logged as a warning) but still blocked by the app.

## Configuration

| Env | Default |
|---|---|
| `SCANNER_GUARD_CLOUDFLARE_API_TOKEN` | — |
| `SCANNER_GUARD_CLOUDFLARE_ACCOUNT_ID` | — |
| `SCANNER_GUARD_CLOUDFLARE_LIST_ID` | — |
| `SCANNER_GUARD_CLOUDFLARE_TIMEOUT` | `10` (seconds per call) |
| `SCANNER_GUARD_CLOUDFLARE_POLL_ATTEMPTS` | `10` |
| `SCANNER_GUARD_CLOUDFLARE_POLL_INTERVAL` | `1` (seconds) |

## Behind Cloudflare: the app needs the visitor's IP

scanner-guard bans whatever `request.ip()` returns. Behind Cloudflare that is an edge IP unless the app trusts the proxy (`trust_proxies` limited to Cloudflare's ranges). Otherwise the app bans edge IPs, rejecting real visitors itself, and this list fills with addresses `ip.src` never matches.

## Testing

```bash
cargo test
```

## License

The MIT License (MIT). See [LICENSE](LICENSE.md).
