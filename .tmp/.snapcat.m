```
.  # .
├── Cargo.lock
├── Cargo.toml
├── LICENSE
├── README.md
├── librjss-ffi
│   ├── Cargo.toml
│   ├── Makefile
│   ├── build.rs
│   ├── cbindgen.toml
│   ├── examples
│   │   ├── hello.c
│   ├── hello
│   ├── include
│   │   ├── librjss.h
│   ├── src
│   │   ├── lib.rs
├── pdf_som
├── somasi.csv
├── somasi_created.tsv
├── somasi_input.csv
├── somasi_ksp_report.csv
├── somasi_out.csv
├── src
│   ├── api
│   │   ├── auth
│   │   │   ├── endpoints.rs
│   │   │   ├── mod.rs
│   │   ├── mod.rs
│   ├── bin
│   │   ├── cek_angsuran.rs
│   │   ├── download_somasi_pdf.rs
│   │   ├── somasi_ksp.rs
│   │   ├── verify_readonly.rs
│   ├── client
│   │   ├── auth
│   │   │   ├── app_parser.rs
│   │   │   ├── http_helpers.rs
│   │   │   ├── login.rs
│   │   │   ├── logout.rs
│   │   │   ├── mod.rs
│   │   │   ├── session.rs
│   │   │   ├── token.rs
│   │   ├── file.rs
│   │   ├── guard.rs
│   │   ├── methods
│   │   │   ├── delete.rs
│   │   │   ├── get.rs
│   │   │   ├── mod.rs
│   │   │   ├── post.rs
│   │   │   ├── post_form.rs
│   │   │   ├── put.rs
│   │   │   ├── workflow.rs
│   │   ├── mod.rs
│   │   ├── report.rs
│   │   ├── resource.rs
│   ├── handler
│   │   ├── config
│   │   │   ├── auth_mode.rs
│   │   │   ├── client_config.rs
│   │   │   ├── env.rs
│   │   │   ├── mod.rs
│   │   │   ├── validation.rs
│   │   ├── env.rs
│   │   ├── error.rs
│   │   ├── mod.rs
│   │   ├── types
│   │   │   ├── boot.rs
│   │   │   ├── login.rs
│   │   │   ├── mod.rs
│   │   │   ├── session.rs
│   │   │   ├── user_info.rs
│   ├── lib.rs
├── tests
│   ├── api_auth_tests.rs
│   ├── client_tests.rs
│   ├── env_tests.rs
│   ├── error_tests.rs
│   ├── file_tests.rs
│   ├── fixtures
│   │   ├── real_app_page.html
│   ├── report_tests.rs
│   ├── resource_tests.rs
│   ├── types_tests.rs
```
## ./src/api/auth/mod.rs

```rust
pub mod endpoints;
pub use endpoints::AuthEndpoints;
```
## ./src/api/auth/endpoints.rs

```rust
use crate::handler::error::JssError;
use reqwest::Url;

pub trait AuthEndpoints {
    fn login_url(base: &Url) -> Result<Url, JssError> {
        base.join("/api/method/login")
            .map_err(|e| JssError::Parse(format!("Invalid login URL: {e}")))
    }
    fn logout_url(base: &Url) -> Result<Url, JssError> {
        base.join("/api/method/logout")
            .map_err(|e| JssError::Parse(format!("Invalid logout URL: {e}")))
    }
    fn csrf_token_url(base: &Url) -> Result<Url, JssError> {
        base.join("/api/method/frappe.auth.get_csrf_token")
            .map_err(|e| JssError::Parse(format!("Invalid CSRF URL: {e}")))
    }
    fn get_logged_user_url(base: &Url) -> Result<Url, JssError> {
        base.join("/api/method/frappe.auth.get_logged_user")
            .map_err(|e| JssError::Parse(format!("Invalid get_logged_user URL: {e}")))
    }
    fn app_page_url(base: &Url) -> Result<Url, JssError> {
        base.join("/app")
            .map_err(|e| JssError::Parse(format!("Invalid /app URL: {e}")))
    }
}
```
## ./src/api/mod.rs

```rust
pub mod auth;
```
## ./src/client/auth/mod.rs

```rust
pub mod app_parser;
pub mod http_helpers;
pub mod login;
pub mod logout;
pub mod session;
pub mod token;
```
## ./src/client/auth/login.rs

```rust
use crate::api::auth::AuthEndpoints;
use crate::client::RjssClient;
use crate::handler::error::JssError;
use crate::handler::types::login::{LoginApiMessage, LoginApiResponse};
use crate::handler::types::session::SessionInfo;
use secrecy::{ExposeSecret, SecretString};
use sha2::{Digest, Sha256};
use tracing::{debug, info, instrument, trace, warn};

use super::app_parser::{extract_app_data, fetch_app_page};

#[instrument(skip(client, email, password), fields(trace_id = client.trace_id))]
pub(crate) async fn login_with_credentials(
    client: &mut RjssClient,
    email: SecretString,
    password: SecretString,
) -> Result<(), JssError> {
    let login_url = RjssClient::login_url(&client.config.base_url)?;

    let email_hash = format!("{:x}", Sha256::digest(email.expose_secret().as_bytes()));
    info!(trace_id = client.trace_id, email_hash = %email_hash, "Login attempt");

    let params = [
        ("usr", email.expose_secret()),
        ("pwd", password.expose_secret()),
    ];

    let resp = client.http.post(login_url).form(&params).send().await?;

    let status = resp.status();
    if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
        let retry_after = resp
            .headers()
            .get("Retry-After")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok());
        warn!(trace_id = client.trace_id, "Rate limited");
        return Err(JssError::RateLimited { retry_after });
    }

    if status != reqwest::StatusCode::OK {
        let _body = resp.text().await.unwrap_or_default();
        warn!(trace_id = client.trace_id, %status, "Login failed");
        return Err(JssError::Auth(format!("Login failed: HTTP {status}")));
    }

    let body_text = resp.text().await?;
    trace!(trace_id = client.trace_id, %body_text, "Raw login response body");
    debug!(
        trace_id = client.trace_id,
        body_hash = format!("{:x}", Sha256::digest(body_text.as_bytes())),
        "Login response received"
    );

    let v: serde_json::Value = serde_json::from_str(&body_text)
        .map_err(|e| JssError::Parse(format!("Login response not valid JSON: {e}")))?;

    let login_resp = if v["message"].as_str() == Some("Logged In") {
        debug!(
            trace_id = client.trace_id,
            "Login response has string message 'Logged In'"
        );
        LoginApiResponse {
            message: LoginApiMessage {
                sid: String::new(),
                full_name: v["full_name"].as_str().map(|s| s.to_string()),
            },
        }
    } else {
        serde_json::from_value::<LoginApiResponse>(v)
            .map_err(|e| JssError::Parse(format!("Failed to parse login response: {e}")))?
    };

    let app_html = fetch_app_page(client).await?;
    let (csrf_token, boot_data) = extract_app_data(&app_html)?;

    client.boot = Some(boot_data.clone());

    let user = &boot_data.user;
    let roles = user.roles.clone();
    let full_name = if user.full_name.is_empty() {
        login_resp.message.full_name
    } else {
        Some(user.full_name.clone())
    };
    let sitename = boot_data.sitename.clone();

    if let Some(expected) = &client.config.expected_sitename {
        if expected != &sitename {
            warn!(trace_id = client.trace_id, expected = %expected, actual = %sitename, "Sitename mismatch");
            return Err(JssError::SitenameMismatch {
                expected: expected.clone(),
                actual: sitename,
            });
        }
        debug!(trace_id = client.trace_id, sitename = %sitename, "Sitename verified");
    }

    if !client.config.required_roles.is_empty() {
        let has_role = client
            .config
            .required_roles
            .iter()
            .any(|r| roles.contains(r));
        if !has_role {
            warn!(trace_id = client.trace_id, ?roles, required = ?client.config.required_roles, "Missing required roles");
            return Err(JssError::Permission(format!(
                "Missing one of required roles: {:?}",
                client.config.required_roles
            )));
        }
    }

    client.session = Some(SessionInfo {
        sid: SecretString::new(Box::from(login_resp.message.sid)),
        csrf_token,
        full_name,
        sitename,
        roles,
    });

    info!(trace_id = client.trace_id, email_hash = %email_hash, "Login successful");
    Ok(())
}
```
## ./src/client/auth/http_helpers.rs

```rust
use crate::client::RjssClient;
use crate::handler::config::AuthMode;
use crate::handler::error::JssError;
use backoff::ExponentialBackoff;
use reqwest::RequestBuilder;
use reqwest::Response;
use reqwest::StatusCode;
use secrecy::ExposeSecret;
use std::time::Duration;

pub(crate) fn apply_auth_to_builder(
    auth_mode: &AuthMode,
    mut req: RequestBuilder,
) -> RequestBuilder {
    if let AuthMode::Token {
        api_key,
        api_secret,
    } = auth_mode
    {
        req = req.header(
            "Authorization",
            format!("token {}:{}", api_key, api_secret.expose_secret()),
        );
    }
    req
}

pub(crate) fn build_join_url(client: &RjssClient, path: &str) -> Result<reqwest::Url, JssError> {
    let decoded = urlencoding::decode(path)
        .map_err(|_| JssError::Validation("Invalid URL path encoding".into()))?;

    if decoded.contains("://") {
        return Err(JssError::Validation("Absolute URL not allowed".into()));
    }

    if decoded.contains("..") {
        return Err(JssError::Validation("Path traversal not allowed".into()));
    }

    let joined = client
        .config
        .base_url
        .join(&decoded)
        .map_err(|e| JssError::Parse(format!("URL join error: {e}")))?;

    client.config.validate_joined_url(&joined)?;

    Ok(joined)
}

pub(crate) fn backoff_config(client: &RjssClient) -> ExponentialBackoff {
    ExponentialBackoff {
        max_elapsed_time: Some(Duration::from_secs(
            client.config.timeout_secs * (client.config.max_retries as u64 + 1),
        )),
        ..Default::default()
    }
}

#[allow(dead_code)]
pub(crate) fn extract_retry_after(response: &Response) -> Option<u64> {
    response
        .headers()
        .get("Retry-After")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok())
}

pub(crate) fn classify_response(status: StatusCode, body: &str) -> backoff::Error<JssError> {
    if status.is_server_error() || status == StatusCode::TOO_MANY_REQUESTS {
        let error = JssError::from_api_response(status, body);
        backoff::Error::transient(error)
    } else if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
        let error = JssError::from_api_response(status, body);
        backoff::Error::permanent(error)
    } else if matches!(
        status,
        StatusCode::BAD_REQUEST
            | StatusCode::NOT_FOUND
            | StatusCode::METHOD_NOT_ALLOWED
            | StatusCode::CONFLICT
            | StatusCode::GONE
    ) {
        backoff::Error::permanent(JssError::Http {
            status,
            body: body.to_string(),
        })
    } else {
        backoff::Error::transient(JssError::Http {
            status,
            body: body.to_string(),
        })
    }
}
```
## ./src/client/auth/session.rs

```rust
use crate::api::auth::AuthEndpoints;
use crate::client::RjssClient;
use crate::handler::error::JssError;
use tracing::warn;

const MAX_REAUTH_ATTEMPTS: u8 = 3;

pub(crate) async fn ensure_session(client: &mut RjssClient) -> Result<(), JssError> {
    let mut attempts = 0;
    loop {
        if client.session.is_none() {
            if let Some((email, password)) = client.credentials.clone() {
                if attempts >= MAX_REAUTH_ATTEMPTS {
                    return Err(JssError::Auth(
                        "Re-authentication failed after maximum attempts".into(),
                    ));
                }
                super::login::login_with_credentials(client, email, password).await?;
                return Ok(());
            } else {
                return Err(JssError::NotAuthenticated);
            }
        } else {
            let url = RjssClient::get_logged_user_url(&client.config.base_url)?;
            let resp = client.http.get(url).send().await?;
            if resp.status() == reqwest::StatusCode::UNAUTHORIZED {
                warn!(
                    trace_id = client.trace_id,
                    "Session expired, will re-login (attempt {})",
                    attempts + 1
                );
                client.session = None;
                attempts += 1;
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            } else {
                return Ok(());
            }
        }
    }
}
```
## ./src/client/auth/token.rs

```rust
use crate::handler::types::session::SessionInfo;
use secrecy::SecretString;
use tracing::info;

pub(crate) fn setup_token_session(expected_sitename: Option<String>) -> SessionInfo {
    info!("Using token API key");
    SessionInfo {
        sid: SecretString::new(Box::from("token-mode")),
        csrf_token: SecretString::new(Box::from("")),
        full_name: None,
        sitename: expected_sitename.unwrap_or_default(),
        roles: vec![],
    }
}
```
## ./src/client/auth/logout.rs

```rust
use crate::api::auth::AuthEndpoints;
use crate::client::RjssClient;
use crate::handler::error::JssError;
use secrecy::ExposeSecret;
use tracing::{info, instrument, warn};

#[instrument(skip(client), fields(trace_id = client.trace_id))]
pub(crate) async fn logout(client: &mut RjssClient) -> Result<(), JssError> {
    let session = client.session.as_ref().ok_or(JssError::NotAuthenticated)?;
    let csrf = session.csrf_token.expose_secret();
    let logout_url = RjssClient::logout_url(&client.config.base_url)?;
    let mut req = client.http.post(logout_url);
    if !csrf.is_empty() {
        req = req.header("X-Frappe-CSRF-Token", csrf);
    }
    let resp = req.send().await?;
    let status = resp.status();
    if status.is_success() {
        info!(trace_id = client.trace_id, "Logout successful");
        client.session = None;
        client.credentials = None;
        Ok(())
    } else {
        let body = resp.text().await.unwrap_or_default();
        warn!(trace_id = client.trace_id, %status, "Logout failed");
        Err(JssError::Http { status, body })
    }
}
```
## ./src/client/auth/app_parser.rs

```rust
use crate::api::auth::AuthEndpoints;
use crate::client::RjssClient;
use crate::handler::error::JssError;
use crate::handler::types::boot::FrappeBoot;
use scraper::{Html, Selector};
use secrecy::SecretString;
use tracing::trace;

pub(crate) async fn fetch_app_page(client: &RjssClient) -> Result<String, JssError> {
    let app_url = RjssClient::app_page_url(&client.config.base_url)?;
    let resp = client.http.get(app_url).send().await?;
    let status = resp.status();
    let body = resp.text().await?;
    trace!(trace_id = client.trace_id, %status, "Fetched /app page ({} bytes)", body.len());
    if !status.is_success() {
        return Err(JssError::Auth("Failed to load /app".into()));
    }
    Ok(body)
}

pub(crate) fn extract_app_data(html: &str) -> Result<(SecretString, FrappeBoot), JssError> {
    let document = Html::parse_document(html);
    let selector = Selector::parse("script")
        .map_err(|_| JssError::Parse("Failed to parse CSS selector".into()))?;

    let mut csrf_token = String::new();
    for script in document.select(&selector) {
        let text = script.inner_html();
        if let Some(pos) = text.find("frappe.csrf_token")
            && let Some(start) = text[pos..].find('"')
        {
            let start = pos + start + 1;
            if let Some(end) = text[start..].find('"') {
                csrf_token = text[start..start + end].to_string();
                break;
            }
        }
    }

    let boot_obj = extract_json_object(html, "frappe.boot").ok_or(JssError::Parse(
        "Could not find frappe.boot object in /app".into(),
    ))?;

    let boot: FrappeBoot = json5::from_str(&boot_obj)
        .map_err(|e| JssError::Parse(format!("Failed to parse frappe.boot: {e}")))?;

    Ok((SecretString::new(Box::from(csrf_token)), boot))
}

fn extract_json_object(text: &str, key: &str) -> Option<String> {
    let start_marker = format!("{} = ", key);
    let pos = text.find(&start_marker)?;
    let after = &text[pos + start_marker.len()..];
    let first_brace = after.find('{')?;
    let slice = &after[first_brace..];

    let chars: Vec<char> = slice.chars().collect();
    let mut count: i32 = 0;
    let mut string_delim: Option<char> = None;
    let mut escape = false;
    let mut end_idx = None;

    for (i, &ch) in chars.iter().enumerate() {
        if escape {
            escape = false;
            continue;
        }

        if let Some(delim) = string_delim {
            if ch == '\\' {
                escape = true;
            } else if ch == delim {
                string_delim = None;
            }
        } else if ch == '"' || ch == '\'' {
            string_delim = Some(ch);
        } else if ch == '{' {
            count += 1;
        } else if ch == '}' {
            count -= 1;
            if count == 0 {
                end_idx = Some(i + 1);
                break;
            }
        }
    }

    end_idx.map(|idx| chars[..idx].iter().collect::<String>())
}

#[cfg(test)]
mod tests {
    use super::*;
    use secrecy::ExposeSecret;

    fn make_html(csrf: &str, boot_json: &str) -> String {
        format!(
            r#"<html><head></head><body>
            <script>frappe.csrf_token = "{csrf}";</script>
            <script>
            frappe.boot = {boot_json};
            </script>
            </body></html>"#
        )
    }

    #[test]
    fn test_extract_csrf_and_boot_valid() {
        let boot_json = r#"{
            "sitename":"test",
            "user":{"name":"dev","full_name":"Dev User","roles":["Admin"]},
            "csrf_token":"abc123",
            "versions":{},
            "lang_dict":{},
            "sidebar_pages":{"pages":[],"has_access":false,"has_create_access":false},
            "navbar_settings":null,
            "developer_mode":0,
            "read_only":false
        }"#;
        let html = make_html("abc123", boot_json);
        let (csrf, boot) = extract_app_data(&html).expect("Valid HTML");
        assert_eq!(csrf.expose_secret(), "abc123");
        assert_eq!(boot.sitename, "test");
        assert_eq!(boot.user.name, "dev");
        assert_eq!(boot.user.roles, vec!["Admin"]);
        assert_eq!(boot.developer_mode, 0);
        assert!(!boot.read_only);
    }

    #[test]
    fn test_extract_boot_with_curly_braces_in_string() {
        let boot_json = r#"{
            "sitename": "test",
            "data": "{ \"nested\": \"value\" }",
            "user": {"name": "dev"}
        }"#;
        let html = make_html("tok", boot_json);
        let (_, boot) = extract_app_data(&html).expect("Curly brace in string");
        assert_eq!(boot.sitename, "test");
        assert_eq!(boot.user.name, "dev");
    }

    #[test]
    fn test_extract_boot_with_unquoted_keys() {
        let js = r#"{
            sitename: "test",
            user: { name: "dev", full_name: "Dev User", roles: ["Admin"] },
            versions: { frappe: "15.0.0" },
            developer_mode: 0,
            read_only: false
        }"#;
        let html = make_html("tok", js);
        let (_, boot) = extract_app_data(&html).expect("JS object syntax");
        assert_eq!(boot.sitename, "test");
        assert_eq!(boot.user.name, "dev");
        assert_eq!(boot.user.roles, vec!["Admin"]);
    }

    #[test]
    fn test_extract_boot_with_single_quotes_and_trailing_comma() {
        let js = r#"{
            sitename: 'test',
            user: { name: 'dev', roles: ['Admin'], },
            versions: {},
            developer_mode: 0,
            read_only: false,
        }"#;
        let html = make_html("tok", js);
        let (_, boot) = extract_app_data(&html).expect("json5 features");
        assert_eq!(boot.sitename, "test");
        assert_eq!(boot.user.name, "dev");
    }

    #[test]
    fn test_extract_boot_with_braces_inside_single_quoted_string() {
        let js = r#"{
            sitename: 'test',
            template: '{"a": {"b": "c"}}',
            user: { name: 'dev' }
        }"#;
        let html = make_html("tok", js);
        let (_, boot) = extract_app_data(&html).expect("single-quoted braces");
        assert_eq!(boot.sitename, "test");
        assert_eq!(boot.user.name, "dev");
    }

    #[test]
    fn test_extract_boot_from_real_html() {
        let html = include_str!("../../../tests/fixtures/real_app_page.html");
        let (csrf, boot) = extract_app_data(html).expect("Failed to parse real HTML");
        assert!(!csrf.expose_secret().is_empty());
        assert!(!boot.sitename.is_empty());
        assert!(!boot.user.name.is_empty());
        assert!(!boot.versions.is_empty());
    }

    #[test]
    fn test_extract_csrf_no_token() {
        let html = r#"<html><script>frappe.csrf_token = ;</script>
        <script>
        frappe.boot = {"sitename":"x","user":{"name":"u","full_name":"","roles":[]},"versions":{},"lang_dict":{},"sidebar_pages":{"pages":[],"has_access":false,"has_create_access":false},"navbar_settings":null,"developer_mode":0,"read_only":false};
        </script></html>"#;
        let (csrf, _) = extract_app_data(html).expect("No token should be empty string");
        assert!(csrf.expose_secret().is_empty());
    }

    #[test]
    fn test_extract_missing_boot() {
        let html = r#"<html><script>frappe.csrf_token = "token";</script></html>"#;
        let result = extract_app_data(html);
        assert!(result.is_err());
        assert!(matches!(result.unwrap_err(), JssError::Parse(_)));
    }

    #[test]
    fn test_extract_invalid_boot_json() {
        let html = r#"<html><script>frappe.csrf_token = "token";</script>
        <script>
        frappe.boot = { = = = };
        </script></html>"#;
        let result = extract_app_data(html);
        assert!(result.is_err());
        assert!(matches!(result.unwrap_err(), JssError::Parse(_)));
    }
}
```
## ./src/client/methods/get.rs

```rust
use crate::client::RjssClient;
use crate::client::auth::http_helpers::{
    apply_auth_to_builder, backoff_config, build_join_url, classify_response,
};
use crate::handler::error::JssError;
use backoff::future::retry;
use sha2::{Digest, Sha256};
use tracing::debug;

pub(crate) async fn authenticated_get(client: &RjssClient, path: &str) -> Result<String, JssError> {
    let url = build_join_url(client, path)?;
    let http = client.http.clone();
    let auth_mode = client.config.auth_mode.clone();
    let backoff = backoff_config(client);
    let trace_id = client.trace_id.clone();

    let op = || {
        let http = http.clone();
        let auth_mode = auth_mode.clone();
        let url = url.clone();
        async move {
            let mut req = http.get(url);
            req = apply_auth_to_builder(&auth_mode, req);
            let resp = req
                .send()
                .await
                .map_err(|e| backoff::Error::transient(JssError::Network(e)))?;
            let status = resp.status();
            if !status.is_success() {
                let body = resp.text().await.unwrap_or_default();
                return Err(classify_response(status, &body));
            }
            Ok(resp)
        }
    };

    let resp = retry(backoff, op).await?;
    let status = resp.status();
    let body = resp.text().await?;
    debug!(trace_id = %trace_id, path = %path, status = %status, body_hash = format!("{:x}", Sha256::digest(body.as_bytes())));
    Ok(body)
}
```
## ./src/client/methods/delete.rs

```rust
use crate::client::RjssClient;
use crate::client::auth::http_helpers::{
    apply_auth_to_builder, backoff_config, build_join_url, classify_response,
};
use crate::handler::config::AuthMode;
use crate::handler::error::JssError;
use backoff::future::retry;
use secrecy::ExposeSecret;
use sha2::{Digest, Sha256};
use tracing::debug;

pub(crate) async fn authenticated_delete(
    client: &RjssClient,
    path: &str,
) -> Result<String, JssError> {
    client.guard_check("DELETE", path)?;
    let url = build_join_url(client, path)?;
    let http = client.http.clone();
    let auth_mode = client.config.auth_mode.clone();
    let backoff = backoff_config(client);
    let csrf_token = client
        .session
        .as_ref()
        .map(|s| s.csrf_token.expose_secret().to_owned());
    let is_session = matches!(&auth_mode, AuthMode::Session { .. });
    let trace_id = client.trace_id.clone();

    let op = || {
        let http = http.clone();
        let auth_mode = auth_mode.clone();
        let url = url.clone();
        let csrf = csrf_token.clone();
        async move {
            let mut req = http.delete(url);
            if is_session
                && let Some(token) = &csrf
                && !token.is_empty()
            {
                req = req.header("X-Frappe-CSRF-Token", token);
            }
            req = apply_auth_to_builder(&auth_mode, req);
            let resp = req
                .send()
                .await
                .map_err(|e| backoff::Error::transient(JssError::Network(e)))?;
            let status = resp.status();
            if !status.is_success() {
                let body = resp.text().await.unwrap_or_default();
                return Err(classify_response(status, &body));
            }
            Ok(resp)
        }
    };

    let resp = retry(backoff, op).await?;
    let status = resp.status();
    let body = resp.text().await?;
    debug!(trace_id = %trace_id, path = %path, status = %status, body_hash = format!("{:x}", Sha256::digest(body.as_bytes())));
    Ok(body)
}
```
## ./src/client/methods/mod.rs

```rust
pub mod delete;
pub mod get;
pub mod post;
pub mod post_form;
pub mod put;
pub mod workflow;
```
## ./src/client/methods/post.rs

```rust
use crate::client::RjssClient;
use crate::client::auth::http_helpers::{
    apply_auth_to_builder, backoff_config, build_join_url, classify_response,
};
use crate::handler::config::AuthMode;
use crate::handler::error::JssError;
use backoff::future::retry;
use secrecy::ExposeSecret;
use sha2::{Digest, Sha256};
use tracing::debug;

pub(crate) async fn authenticated_post(
    client: &RjssClient,
    path: &str,
    body_json: &str,
) -> Result<String, JssError> {
    client.guard_check("POST", path)?;
    let url = build_join_url(client, path)?;
    let http = client.http.clone();
    let auth_mode = client.config.auth_mode.clone();
    let backoff = backoff_config(client);
    let csrf_token = client
        .session
        .as_ref()
        .map(|s| s.csrf_token.expose_secret().to_owned());
    let is_session = matches!(&auth_mode, AuthMode::Session { .. });
    let trace_id = client.trace_id.clone();

    let op = || {
        let http = http.clone();
        let auth_mode = auth_mode.clone();
        let url = url.clone();
        let body = body_json.to_owned();
        let csrf = csrf_token.clone();
        async move {
            let mut req = http
                .post(url)
                .body(body)
                .header("Content-Type", "application/json");
            if is_session
                && let Some(token) = &csrf
                && !token.is_empty()
            {
                req = req.header("X-Frappe-CSRF-Token", token);
            }
            req = apply_auth_to_builder(&auth_mode, req);
            let resp = req
                .send()
                .await
                .map_err(|e| backoff::Error::transient(JssError::Network(e)))?;
            let status = resp.status();
            if !status.is_success() {
                let body = resp.text().await.unwrap_or_default();
                return Err(classify_response(status, &body));
            }
            Ok(resp)
        }
    };

    let resp = retry(backoff, op).await?;
    let status = resp.status();
    let body = resp.text().await?;
    debug!(trace_id = %trace_id, path = %path, status = %status, body_hash = format!("{:x}", Sha256::digest(body.as_bytes())));
    Ok(body)
}
```
## ./src/client/methods/post_form.rs

```rust
use crate::client::RjssClient;
use crate::client::auth::http_helpers::{
    apply_auth_to_builder, backoff_config, build_join_url, classify_response,
};
use crate::handler::config::AuthMode;
use crate::handler::error::JssError;
use backoff::future::retry;
use secrecy::ExposeSecret;
use sha2::{Digest, Sha256};
use tracing::debug;

pub(crate) async fn authenticated_post_form(
    client: &RjssClient,
    path: &str,
    form: &[(&str, &str)],
) -> Result<String, JssError> {
    client.guard_check("POST", path)?;
    let url = build_join_url(client, path)?;
    let http = client.http.clone();
    let auth_mode = client.config.auth_mode.clone();
    let backoff = backoff_config(client);
    let csrf_token = client
        .session
        .as_ref()
        .map(|s| s.csrf_token.expose_secret().to_owned());
    let is_session = matches!(&auth_mode, AuthMode::Session { .. });
    let trace_id = client.trace_id.clone();

    let op = || {
        let http = http.clone();
        let auth_mode = auth_mode.clone();
        let url = url.clone();
        let form = form.to_vec();
        let csrf = csrf_token.clone();
        async move {
            let mut req = http.post(url).form(&form);
            if is_session
                && let Some(token) = &csrf
                && !token.is_empty()
            {
                req = req.header("X-Frappe-CSRF-Token", token);
            }
            req = apply_auth_to_builder(&auth_mode, req);
            let resp = req
                .send()
                .await
                .map_err(|e| backoff::Error::transient(JssError::Network(e)))?;
            let status = resp.status();
            if !status.is_success() {
                let body = resp.text().await.unwrap_or_default();
                return Err(classify_response(status, &body));
            }
            Ok(resp)
        }
    };

    let resp = retry(backoff, op).await?;
    let status = resp.status();
    let body = resp.text().await?;
    debug!(trace_id = %trace_id, path = %path, status = %status, body_hash = format!("{:x}", Sha256::digest(body.as_bytes())));
    Ok(body)
}
```
## ./src/client/methods/put.rs

```rust
use crate::client::RjssClient;
use crate::client::auth::http_helpers::{
    apply_auth_to_builder, backoff_config, build_join_url, classify_response,
};
use crate::handler::config::AuthMode;
use crate::handler::error::JssError;
use backoff::future::retry;
use secrecy::ExposeSecret;
use sha2::{Digest, Sha256};
use tracing::debug;

pub(crate) async fn authenticated_put(
    client: &RjssClient,
    path: &str,
    body_json: &str,
) -> Result<String, JssError> {
    client.guard_check("PUT", path)?;
    let url = build_join_url(client, path)?;
    let http = client.http.clone();
    let auth_mode = client.config.auth_mode.clone();
    let backoff = backoff_config(client);
    let csrf_token = client
        .session
        .as_ref()
        .map(|s| s.csrf_token.expose_secret().to_owned());
    let is_session = matches!(&auth_mode, AuthMode::Session { .. });
    let trace_id = client.trace_id.clone();

    let op = || {
        let http = http.clone();
        let auth_mode = auth_mode.clone();
        let url = url.clone();
        let body = body_json.to_owned();
        let csrf = csrf_token.clone();
        async move {
            let mut req = http
                .put(url)
                .body(body)
                .header("Content-Type", "application/json");
            if is_session
                && let Some(token) = &csrf
                && !token.is_empty()
            {
                req = req.header("X-Frappe-CSRF-Token", token);
            }
            req = apply_auth_to_builder(&auth_mode, req);
            let resp = req
                .send()
                .await
                .map_err(|e| backoff::Error::transient(JssError::Network(e)))?;
            let status = resp.status();
            if !status.is_success() {
                let body = resp.text().await.unwrap_or_default();
                return Err(classify_response(status, &body));
            }
            Ok(resp)
        }
    };

    let resp = retry(backoff, op).await?;
    let status = resp.status();
    let body = resp.text().await?;
    debug!(trace_id = %trace_id, path = %path, status = %status, body_hash = format!("{:x}", Sha256::digest(body.as_bytes())));
    Ok(body)
}
```
## ./src/client/methods/workflow.rs

```rust
use crate::client::RjssClient;
use crate::handler::error::JssError;
use serde::{Deserialize, Serialize};
use tracing::instrument;

#[derive(Debug, Clone, Deserialize)]
pub struct WorkflowTransition {
    pub action: String,
    pub state: String,
    #[serde(default)]
    pub next_state: Option<String>,
    #[serde(default)]
    pub allowed: Option<String>,
    #[serde(default)]
    pub allow_self_approval: Option<i32>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DocRef<'a> {
    pub doctype: &'a str,
    pub name: &'a str,
}

impl RjssClient {
    #[instrument(skip(self))]
    pub async fn workflow_transitions(
        &self,
        doctype: &str,
        name: &str,
    ) -> Result<Vec<WorkflowTransition>, JssError> {
        let doc_json = serde_json::to_string(&DocRef { doctype, name })
            .map_err(|e| JssError::Parse(e.to_string()))?;
        let form = [("doc", doc_json.as_str())];
        let raw = self
            .post_form("/api/method/frappe.model.workflow.get_transitions", &form)
            .await?;
        #[derive(Deserialize)]
        struct Envelope {
            message: Vec<WorkflowTransition>,
        }
        let env: Envelope = serde_json::from_str(&raw)
            .map_err(|e| JssError::Parse(format!("workflow_transitions parse: {e}")))?;
        Ok(env.message)
    }

    #[instrument(skip(self))]
    pub async fn apply_workflow(
        &self,
        doctype: &str,
        name: &str,
        action: &str,
    ) -> Result<serde_json::Value, JssError> {
        #[derive(Serialize)]
        struct ApplyBody<'a> {
            doc: DocRef<'a>,
            action: &'a str,
        }
        let body = ApplyBody {
            doc: DocRef { doctype, name },
            action,
        };
        let body_str = serde_json::to_string(&body).map_err(|e| JssError::Parse(e.to_string()))?;
        let raw = self
            .authenticated_post(
                "/api/method/frappe.model.workflow.apply_workflow",
                &body_str,
            )
            .await?;
        serde_json::from_str(&raw).map_err(|e| JssError::Parse(e.to_string()))
    }

    #[instrument(skip(self))]
    pub async fn transition_to_state(
        &self,
        doctype: &str,
        name: &str,
        target_state: &str,
    ) -> Result<serde_json::Value, JssError> {
        let transitions = self.workflow_transitions(doctype, name).await?;
        let t = transitions
            .into_iter()
            .find(|t| t.next_state.as_deref() == Some(target_state))
            .ok_or_else(|| {
                JssError::Validation(format!(
                    "Tidak ada transisi ke state '{target_state}' untuk {doctype}/{name}"
                ))
            })?;
        self.apply_workflow(doctype, name, &t.action).await
    }
}
```
## ./src/client/report.rs

```rust
use crate::client::RjssClient;
use crate::handler::error::JssError;
use std::collections::HashMap;
use tracing::instrument;

pub struct ReportBuilder<'a> {
    client: &'a RjssClient,
    report_name: String,
    filters: HashMap<String, String>,
}

impl<'a> ReportBuilder<'a> {
    pub(crate) fn new(client: &'a RjssClient, report_name: &str) -> Self {
        ReportBuilder {
            client,
            report_name: report_name.to_string(),
            filters: HashMap::new(),
        }
    }

    pub fn add_filter(mut self, field: &str, value: &str) -> Self {
        self.filters.insert(field.to_string(), value.to_string());
        self
    }

    #[instrument(skip(self), fields(report = %self.report_name))]
    pub async fn run_raw(&self) -> Result<String, JssError> {
        let body = serde_json::json!({
            "report_name": self.report_name,
            "filters": self.filters,
        });
        let body_str = serde_json::to_string(&body)
            .map_err(|e| JssError::Parse(format!("Failed to serialize report data: {e}")))?;

        self.client
            .authenticated_post("/api/method/frappe.desk.query_report.run", &body_str)
            .await
    }

    pub async fn run<T: serde::de::DeserializeOwned>(&self) -> Result<T, JssError> {
        let body = self.run_raw().await?;
        serde_json::from_str(&body)
            .map_err(|e| JssError::Parse(format!("Failed to parse report result: {e}")))
    }
}

impl RjssClient {
    pub fn report(&self, name: &str) -> ReportBuilder<'_> {
        ReportBuilder::new(self, name)
    }
}
```
## ./src/client/resource.rs

```rust
use crate::client::RjssClient;
use crate::handler::error::JssError;
use serde::{Serialize, de::DeserializeOwned};
use std::collections::HashMap;
use tracing::instrument;

pub struct ResourceBuilder<'a> {
    client: &'a RjssClient,
    doctype: String,
    filters: Vec<(String, String, String)>,
    fields: Option<Vec<String>>,
    order_by: Option<String>,
    limit: Option<u32>,
    limit_start: Option<u32>,
}

impl<'a> ResourceBuilder<'a> {
    pub(crate) fn new(client: &'a RjssClient, doctype: &str) -> Self {
        ResourceBuilder {
            client,
            doctype: doctype.to_string(),
            filters: Vec::new(),
            fields: None,
            order_by: None,
            limit: None,
            limit_start: None,
        }
    }

    pub fn filter(mut self, field: &str, operator: &str, value: &str) -> Self {
        self.filters
            .push((field.to_string(), operator.to_string(), value.to_string()));
        self
    }

    pub fn fields(mut self, fields: Vec<&str>) -> Self {
        self.fields = Some(fields.into_iter().map(|s| s.to_string()).collect());
        self
    }

    pub fn order_by(mut self, order: &str) -> Self {
        self.order_by = Some(order.to_string());
        self
    }

    pub fn limit(mut self, limit: u32) -> Self {
        if limit == 0 {
            tracing::warn!("limit set to 0, using default 200");
            self.limit = Some(200);
        } else {
            self.limit = Some(limit);
        }
        self
    }

    pub fn limit_start(mut self, start: u32) -> Self {
        self.limit_start = Some(start);
        self
    }

    #[instrument(skip(self), fields(doctype = %self.doctype))]
    pub async fn execute_raw(&self) -> Result<String, JssError> {
        let mut path = format!("/api/resource/{}", self.doctype);
        let mut params = Vec::new();

        if !self.filters.is_empty() {
            let filters_json: Vec<[String; 3]> = self
                .filters
                .iter()
                .map(|(f, op, v)| [f.clone(), op.clone(), v.clone()])
                .collect();
            let filters_str = serde_json::to_string(&filters_json)
                .map_err(|e| JssError::Parse(format!("Failed to serialize filters: {e}")))?;
            params.push(format!("filters={}", urlencoding::encode(&filters_str)));
        }

        if let Some(ref fields) = self.fields {
            params.push(format!(
                "fields={}",
                urlencoding::encode(&serde_json::to_string(fields).unwrap_or_default())
            ));
        }

        if let Some(ref order) = self.order_by {
            params.push(format!("order_by={}", urlencoding::encode(order)));
        }

        if let Some(limit) = self.limit {
            params.push(format!("limit_page_length={limit}"));
        }

        if let Some(start) = self.limit_start {
            params.push(format!("limit_start={start}"));
        }

        if !params.is_empty() {
            path = format!("{path}?{}", params.join("&"));
        }

        self.client.authenticated_get(&path).await
    }

    pub async fn execute<T: DeserializeOwned>(&self) -> Result<T, JssError> {
        let body = self.execute_raw().await?;
        serde_json::from_str(&body)
            .map_err(|e| JssError::Parse(format!("Failed to parse response: {e}")))
    }

    pub async fn all<T: DeserializeOwned>(&self) -> Result<Vec<T>, JssError> {
        let page_size = 200u32;
        let mut all_data = Vec::new();
        let mut start = 0u32;

        loop {
            let builder = ResourceBuilder {
                client: self.client,
                doctype: self.doctype.clone(),
                filters: self.filters.clone(),
                fields: self.fields.clone(),
                order_by: self.order_by.clone(),
                limit: Some(page_size),
                limit_start: Some(start),
            };

            let response: serde_json::Value = builder.execute().await?;
            let data = response["data"].as_array().cloned().unwrap_or_default();
            if data.is_empty() {
                break;
            }

            all_data.extend(data);
            start += page_size;
        }

        let all_json = serde_json::Value::Array(all_data);
        serde_json::from_value(all_json)
            .map_err(|e| JssError::Parse(format!("Failed to deserialize all data: {e}")))
    }
}

impl RjssClient {
    pub fn doctype(&self, name: &str) -> ResourceBuilder<'_> {
        ResourceBuilder::new(self, name)
    }

    pub async fn get_doc(&self, doctype: &str, name: &str) -> Result<String, JssError> {
        let path = format!("/api/resource/{doctype}/{name}");
        self.authenticated_get(&path).await
    }

    pub async fn create_doc(
        &self,
        doctype: &str,
        data: &impl Serialize,
    ) -> Result<String, JssError> {
        let path = format!("/api/resource/{doctype}");
        let body = serde_json::to_string(data)
            .map_err(|e| JssError::Parse(format!("Failed to serialize data: {e}")))?;
        self.authenticated_post(&path, &body).await
    }

    pub async fn update_doc(
        &self,
        doctype: &str,
        name: &str,
        data: &impl Serialize,
    ) -> Result<String, JssError> {
        let path = format!("/api/resource/{doctype}/{name}");
        let body = serde_json::to_string(data)
            .map_err(|e| JssError::Parse(format!("Failed to serialize data: {e}")))?;
        self.authenticated_put(&path, &body).await
    }

    pub async fn delete_doc(&self, doctype: &str, name: &str) -> Result<String, JssError> {
        let path = format!("/api/resource/{doctype}/{name}");
        self.authenticated_delete(&path).await
    }

    pub async fn call_method(
        &self,
        method: &str,
        args: Option<HashMap<String, String>>,
    ) -> Result<String, JssError> {
        let path = format!("/api/method/{method}");
        let body = if let Some(args) = args {
            serde_json::to_string(&args)
                .map_err(|e| JssError::Parse(format!("Failed to serialize method args: {e}")))?
        } else {
            "{}".to_string()
        };
        self.authenticated_post(&path, &body).await
    }
}
```
## ./src/client/file.rs

```rust
use crate::client::RjssClient;
use crate::handler::error::JssError;
use std::path::Path;
use tracing::instrument;

impl RjssClient {
    #[instrument(skip(self, file_content))]
    pub async fn upload_file(
        &self,
        file_name: &str,
        file_content: Vec<u8>,
        doctype: &str,
        docname: &str,
        fieldname: &str,
    ) -> Result<String, JssError> {
        if file_name.contains('/') || file_name.contains('\\') || file_name.contains("..") {
            return Err(JssError::Validation("Invalid file name".into()));
        }

        let url = self
            .base_url()
            .join("/api/method/upload_file")
            .map_err(|e| JssError::Parse(format!("Invalid URL: {e}")))?;

        let part = reqwest::multipart::Part::bytes(file_content).file_name(file_name.to_string());

        let form = reqwest::multipart::Form::new()
            .part("file", part)
            .text("doctype", doctype.to_string())
            .text("docname", docname.to_string())
            .text("fieldname", fieldname.to_string());

        let response = self.http.post(url).multipart(form).send().await?;
        let status = response.status();
        let body = response.text().await?;

        if !status.is_success() {
            return Err(JssError::from_api_response(status, &body));
        }

        Ok(body)
    }

    #[instrument(skip(self))]
    pub async fn download_file(&self, file_url: &str) -> Result<Vec<u8>, JssError> {
        if file_url.contains("..") {
            return Err(JssError::Validation("Invalid file URL".into()));
        }

        let decoded = urlencoding::decode(file_url)
            .map_err(|_| JssError::Validation("Invalid encoding in file URL".into()))?;
        if decoded.contains("://") {
            return Err(JssError::Validation(
                "Absolute URL not allowed for file download".into(),
            ));
        }

        let url = self
            .base_url()
            .join(&decoded)
            .map_err(|e| JssError::Parse(format!("Invalid file URL: {e}")))?;

        self.config.validate_joined_url(&url)?;

        let response = self.http.get(url).send().await?;
        let status = response.status();
        if !status.is_success() {
            let body = response.text().await?;
            return Err(JssError::from_api_response(status, &body));
        }

        let bytes = response.bytes().await?;
        Ok(bytes.to_vec())
    }

    #[instrument(skip(self))]
    pub async fn download_file_to_path(
        &self,
        file_url: &str,
        save_path: &Path,
    ) -> Result<(), JssError> {
        if save_path.to_str().is_none_or(|s| s.contains("..")) {
            return Err(JssError::Validation("Invalid save path".into()));
        }

        let bytes = self.download_file(file_url).await?;
        std::fs::write(save_path, bytes)
            .map_err(|e| JssError::FileOperation(format!("Failed to save file: {e}")))?;
        Ok(())
    }
}
```
## ./src/client/guard.rs

```rust
use crate::handler::error::JssError;

pub struct ReadOnlyGuard {
    safe_post_paths: Vec<&'static str>,
}

impl ReadOnlyGuard {
    pub fn new() -> Self {
        Self {
            safe_post_paths: vec![
                "/api/method/login",
                "/api/method/logout",
                "/api/method/frappe.sessions.get_csrf_token",
                "/api/method/frappe.auth.get_logged_user",
                "/api/method/frappe.client.get_count",
                "/api/method/frappe.client.get_list",
                "/api/method/frappe.client.get_value",
                "/api/method/frappe.client.get",
                "/api/method/frappe.client.validate_link",
                "/api/method/frappe.desk.reportview.get_list",
                "/api/method/frappe.desk.reportview.get_count",
                "/api/method/frappe.desk.search.search_link",
                "/api/method/frappe.desk.form.load.getdoc",
                "/api/method/frappe.desk.form.load.getdoctype",
                "/api/method/frappe.desk.desktop.get_desktop_page",
                "/api/method/frappe.utils.global_search.search",
                "/api/method/frappe.model.workflow.get_transitions",
                "/api/method/juragan.collection.utils.get_pic_belum_lapor_hari_ini",
                "/api/method/juragan.collection.utils.get_dokumen_belum_dikonfirmasi",
                "/api/method/juragan.collection.utils.get_dokumen_overdue_collection",
                "/api/method/juragan.collection.utils.get_combined_collection_data",
                "/api/method/juragan.ops.doctype.master_data_nasabah.master_data_nasabah.cek_rincian_hutang_nasabah",
            ],
        }
    }

    pub fn check(&self, method: &str, path: &str) -> Result<(), JssError> {
        let m = method.to_ascii_uppercase();
        if m == "GET" || m == "HEAD" || m == "OPTIONS" {
            return Ok(());
        }
        for safe in &self.safe_post_paths {
            if path.starts_with(safe) {
                return Ok(());
            }
        }
        Err(JssError::Validation(format!(
            "🛡️  READ-ONLY GUARD menolak {} {}\n\
             Alasan: path tidak ada di whitelist read-only.\n\
             Kalau kamu memang mau mutasi, set `readonly_guard: false` di ClientConfig.",
            m, path
        )))
    }
}

impl Default for ReadOnlyGuard {
    fn default() -> Self {
        Self::new()
    }
}
```
## ./src/client/mod.rs

```rust
pub mod auth;
pub mod file;
pub mod guard;
pub mod methods;
pub mod report;
pub mod resource;

use reqwest::Client as ReqwestClient;
use reqwest::Url;
use reqwest::cookie::Jar;
use secrecy::SecretString;
use std::sync::Arc;
use tracing::info;
use uuid::Uuid;

use crate::api::auth::AuthEndpoints;
use crate::handler::config::ClientConfig;
use crate::handler::error::JssError;
use crate::handler::types::SessionInfo;
use crate::handler::types::boot::FrappeBoot;
use guard::ReadOnlyGuard;

pub struct RjssClient {
    pub(crate) config: ClientConfig,
    pub(crate) http: ReqwestClient,
    pub(crate) session: Option<SessionInfo>,
    pub(crate) trace_id: String,
    pub(crate) credentials: Option<(SecretString, SecretString)>,
    pub(crate) boot: Option<FrappeBoot>,
    pub(crate) guard: Option<ReadOnlyGuard>,
}

impl AuthEndpoints for RjssClient {}

impl RjssClient {
    pub fn new(config: ClientConfig) -> Result<Self, JssError> {
        config.validate()?;

        let cookie_jar = Arc::new(Jar::default());
        let http = ReqwestClient::builder()
            .cookie_provider(Arc::clone(&cookie_jar))
            .timeout(std::time::Duration::from_secs(config.timeout_secs))
            .danger_accept_invalid_certs(config.insecure_ssl)
            .user_agent(&config.user_agent)
            .build()?;

        let guard = if config.readonly_guard {
            Some(ReadOnlyGuard::new())
        } else {
            None
        };

        let trace_id = Uuid::new_v4().to_string();
        info!(
            trace_id,
            "Client created with base_url: {}", config.base_url
        );

        Ok(RjssClient {
            config,
            http,
            session: None,
            trace_id,
            credentials: None,
            boot: None,
            guard,
        })
    }

    pub fn base_url(&self) -> &Url {
        &self.config.base_url
    }

    pub fn trace_id(&self) -> &str {
        &self.trace_id
    }

    pub fn session_info(&self) -> Option<&SessionInfo> {
        self.session.as_ref()
    }

    pub fn boot(&self) -> Option<&FrappeBoot> {
        self.boot.as_ref()
    }

    pub(crate) fn guard_check(&self, method: &str, path: &str) -> Result<(), JssError> {
        if let Some(g) = &self.guard {
            g.check(method, path)?;
        }
        Ok(())
    }

    pub fn is_readonly_guard_on(&self) -> bool {
        self.guard.is_some()
    }

    pub fn can_read(&self, doctype: &str) -> bool {
        self.boot
            .as_ref()
            .map(|b| b.user.can_read.iter().any(|d| d == doctype))
            .unwrap_or(false)
    }

    pub fn can_write(&self, doctype: &str) -> bool {
        self.boot
            .as_ref()
            .map(|b| b.user.can_write.iter().any(|d| d == doctype))
            .unwrap_or(false)
    }

    pub fn can_create(&self, doctype: &str) -> bool {
        self.boot
            .as_ref()
            .map(|b| b.user.can_create.iter().any(|d| d == doctype))
            .unwrap_or(false)
    }

    pub fn can_submit(&self, doctype: &str) -> bool {
        self.boot
            .as_ref()
            .map(|b| b.user.can_submit.iter().any(|d| d == doctype))
            .unwrap_or(false)
    }

    pub fn can_delete(&self, doctype: &str) -> bool {
        self.boot
            .as_ref()
            .map(|b| b.user.can_delete.iter().any(|d| d == doctype))
            .unwrap_or(false)
    }

    pub fn accessible_doctypes(&self) -> Vec<String> {
        self.boot
            .as_ref()
            .map(|b| {
                let mut set = std::collections::BTreeSet::new();
                for d in &b.user.can_read {
                    set.insert(d.clone());
                }
                for d in &b.user.can_write {
                    set.insert(d.clone());
                }
                for d in &b.user.can_create {
                    set.insert(d.clone());
                }
                set.into_iter().collect()
            })
            .unwrap_or_default()
    }

    pub async fn authenticate(&mut self) -> Result<(), JssError> {
        match self.config.auth_mode.clone() {
            crate::handler::config::AuthMode::Session { email, password } => {
                self.credentials = Some((email.clone(), password.clone()));
                auth::login::login_with_credentials(self, email, password).await
            }
            crate::handler::config::AuthMode::Token { .. } => {
                let session =
                    auth::token::setup_token_session(self.config.expected_sitename.clone());
                self.session = Some(session);
                Ok(())
            }
        }
    }

    pub async fn logout(&mut self) -> Result<(), JssError> {
        auth::logout::logout(self).await
    }

    pub async fn ensure_session(&mut self) -> Result<(), JssError> {
        auth::session::ensure_session(self).await
    }

    pub async fn authenticated_get(&self, path: &str) -> Result<String, JssError> {
        methods::get::authenticated_get(self, path).await
    }

    pub async fn authenticated_post(
        &self,
        path: &str,
        body_json: &str,
    ) -> Result<String, JssError> {
        methods::post::authenticated_post(self, path, body_json).await
    }

    pub async fn authenticated_put(&self, path: &str, body_json: &str) -> Result<String, JssError> {
        methods::put::authenticated_put(self, path, body_json).await
    }

    pub async fn authenticated_delete(&self, path: &str) -> Result<String, JssError> {
        methods::delete::authenticated_delete(self, path).await
    }

    pub fn user_info_map(
        &self,
    ) -> Option<&std::collections::HashMap<String, crate::handler::types::BootUserInfo>> {
        self.boot.as_ref().map(|b| &b.user_info)
    }

    pub fn sidebar_pages(&self) -> Option<&crate::handler::types::SidebarPages> {
        self.boot.as_ref().map(|b| &b.sidebar_pages)
    }

    pub fn navbar_settings(&self) -> Option<&crate::handler::types::NavbarSettings> {
        self.boot.as_ref().and_then(|b| b.navbar_settings.as_ref())
    }

    pub fn versions(&self) -> Option<&std::collections::HashMap<String, String>> {
        self.boot.as_ref().map(|b| &b.versions)
    }

    pub fn lang_dict(&self) -> Option<&std::collections::HashMap<String, String>> {
        self.boot.as_ref().map(|b| &b.lang_dict)
    }

    pub fn frequent_links(&self) -> Option<&[crate::handler::types::FrequentLink]> {
        self.boot
            .as_ref()
            .map(|b| b.frequently_visited_links.as_slice())
    }

    pub fn is_developer_mode(&self) -> bool {
        self.boot
            .as_ref()
            .map(|b| b.developer_mode != 0)
            .unwrap_or(false)
    }

    pub fn is_read_only(&self) -> bool {
        self.boot.as_ref().map(|b| b.read_only).unwrap_or(false)
    }

    pub async fn post_form(&self, path: &str, form: &[(&str, &str)]) -> Result<String, JssError> {
        crate::client::methods::post_form::authenticated_post_form(self, path, form).await
    }

    pub async fn global_search(
        &self,
        query: &str,
        limit: u32,
        doctype: Option<&str>,
    ) -> Result<String, JssError> {
        let limit_str = limit.to_string();
        let form = [
            ("text", query),
            ("start", "0"),
            ("limit", &limit_str),
            ("doctype", doctype.unwrap_or("")),
        ];
        self.post_form("/api/method/frappe.utils.global_search.search", &form)
            .await
    }

    pub async fn search_link(
        &self,
        txt: &str,
        doctype: &str,
        reference_doctype: &str,
        page_length: u32,
    ) -> Result<String, JssError> {
        let plen = page_length.to_string();
        let form = [
            ("txt", txt),
            ("doctype", doctype),
            ("reference_doctype", reference_doctype),
            ("page_length", &plen),
        ];
        self.post_form("/api/method/frappe.desk.search.search_link", &form)
            .await
    }

    pub async fn get_transitions(&self, doc_json: &str) -> Result<String, JssError> {
        let form = [("doc", doc_json)];
        self.post_form("/api/method/frappe.model.workflow.get_transitions", &form)
            .await
    }

    pub async fn save_user_settings(
        &self,
        doctype: &str,
        user_settings: &str,
    ) -> Result<String, JssError> {
        let form = [("doctype", doctype), ("user_settings", user_settings)];
        self.post_form("/api/method/frappe.model.utils.user_settings.save", &form)
            .await
    }

    pub async fn get_count(
        &self,
        doctype: &str,
        filters_json: &str,
        fields_json: &str,
        distinct: bool,
    ) -> Result<String, JssError> {
        let distinct_str = distinct.to_string();
        let form = [
            ("doctype", doctype),
            ("filters", filters_json),
            ("fields", fields_json),
            ("distinct", &distinct_str),
        ];
        self.post_form("/api/method/frappe.desk.reportview.get_count", &form)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn get_list(
        &self,
        doctype: &str,
        fields_json: &str,
        filters_json: &str,
        or_filters_json: &str,
        order_by: &str,
        start: u32,
        page_length: u32,
        view: &str,
        group_by: &str,
        with_comment_count: bool,
    ) -> Result<String, JssError> {
        let params = vec![
            format!("doctype={}", urlencoding::encode(doctype)),
            format!("fields={}", urlencoding::encode(fields_json)),
            format!("filters={}", urlencoding::encode(filters_json)),
            format!("or_filters={}", urlencoding::encode(or_filters_json)),
            format!("order_by={}", urlencoding::encode(order_by)),
            format!("start={start}"),
            format!("page_length={page_length}"),
            format!("view={}", urlencoding::encode(view)),
            format!("group_by={}", urlencoding::encode(group_by)),
            format!("with_comment_count={}", with_comment_count as i32),
        ];
        let path = format!(
            "/api/method/frappe.desk.reportview.get_list?{}",
            params.join("&")
        );
        self.authenticated_get(&path).await
    }

    pub async fn get_list_settings(&self, doctype: &str) -> Result<String, JssError> {
        let form = [("doctype", doctype)];
        self.post_form("/api/method/frappe.desk.listview.get_list_settings", &form)
            .await
    }

    pub async fn get_doctype_meta(&self, doctype: &str) -> Result<String, JssError> {
        let path = format!(
            "/api/method/frappe.desk.form.load.getdoctype?doctype={}&with_parent=1",
            urlencoding::encode(doctype)
        );
        self.authenticated_get(&path).await
    }

    pub async fn file_list(
        &self,
        folder: &str,
        limit: u32,
        extra_filters: Option<Vec<(&str, &str, &str, &str)>>,
    ) -> Result<String, JssError> {
        let mut all_filters: Vec<(&str, &str, &str, &str)> = vec![("File", "folder", "=", folder)];

        if let Some(ef) = extra_filters {
            for f in ef {
                all_filters.push(f);
            }
        }

        let filters_formatted: Vec<[&str; 4]> = all_filters
            .iter()
            .map(|(d, f, o, v)| [*d, *f, *o, *v])
            .collect();

        let filters_json = serde_json::to_string(&filters_formatted).unwrap_or_default();

        let fields = [
            "file_name",
            "file_url",
            "file_size",
            "file_type",
            "is_private",
            "attached_to_doctype",
            "attached_to_name",
            "attached_to_field",
            "creation",
            "modified",
        ];
        let fields_json = serde_json::to_string(&fields).unwrap_or_default();

        let path = format!(
            "/api/resource/File?filters={}&fields={}&limit_page_length={limit}&order_by=creation%20desc",
            urlencoding::encode(&filters_json),
            urlencoding::encode(&fields_json)
        );

        self.authenticated_get(&path).await
    }

    pub async fn get_doc_json(
        &self,
        doctype: &str,
        name: &str,
    ) -> Result<serde_json::Value, JssError> {
        let body = self.get_doc(doctype, name).await?;
        serde_json::from_str(&body).map_err(|e| JssError::Parse(e.to_string()))
    }

    pub async fn run_report(
        &self,
        report_name: &str,
        filters: serde_json::Value,
    ) -> Result<String, JssError> {
        let body = serde_json::json!({ "report_name": report_name, "filters": filters });
        self.authenticated_post(
            "/api/method/frappe.desk.query_report.run",
            &body.to_string(),
        )
        .await
    }

    pub async fn get_notifications(&self, limit: u32) -> Result<String, JssError> {
        let path = format!(
            "/api/method/frappe.desk.doctype.notification_log.notification_log.get_notification_logs?limit={limit}"
        );
        self.authenticated_get(&path).await
    }

    pub async fn get_events(&self, start: &str, end: &str) -> Result<String, JssError> {
        let path = format!(
            "/api/method/frappe.desk.doctype.event.event.get_events?start={start}&end={end}"
        );
        self.authenticated_get(&path).await
    }

    pub async fn get_desktop_page(
        &self,
        name: &str,
        title: &str,
        public: bool,
    ) -> Result<String, JssError> {
        let page = serde_json::json!({ "name": name, "title": title, "public": public });
        let path = format!(
            "/api/method/frappe.desk.desktop.get_desktop_page?page={}",
            urlencoding::encode(&page.to_string())
        );
        self.authenticated_get(&path).await
    }

    pub async fn get_lazy_child_rows(&self, docname: &str, tab: &str) -> Result<String, JssError> {
        let form = [("docname", docname), ("tab", tab)];
        self.post_form(
            "/api/method/juragan.ops.doctype.master_data_nasabah.master_data_nasabah.get_lazy_child_rows",
            &form,
        )
        .await
    }

    pub async fn download_pdf_kartu_piutang(
        &self,
        doctype: &str,
        name: &str,
        format: &str,
        no_letterhead: bool,
    ) -> Result<Vec<u8>, JssError> {
        let no_letterhead_val = if no_letterhead { "1" } else { "0" };

        let path = format!(
            "/api/method/frappe.utils.print_format.download_pdf?doctype={}&name={}&format={}&no_letterhead={}",
            urlencoding::encode(doctype),
            urlencoding::encode(name),
            urlencoding::encode(format),
            no_letterhead_val
        );

        let url = self
            .config
            .base_url
            .join(&path)
            .map_err(|e| JssError::Parse(format!("Invalid PDF URL: {e}")))?;

        let mut req = self.http.get(url);

        if let Some(session) = &self.session {
            use secrecy::ExposeSecret;
            let csrf = session.csrf_token.expose_secret();
            if !csrf.is_empty() {
                req = req.header("X-Frappe-CSRF-Token", csrf);
            }
        }

        req = crate::client::auth::http_helpers::apply_auth_to_builder(&self.config.auth_mode, req);

        let resp = req.send().await?;
        let status = resp.status();

        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(JssError::from_api_response(status, &body));
        }

        let bytes = resp.bytes().await?;
        Ok(bytes.to_vec())
    }
}
```
## ./src/handler/config/auth_mode.rs

```rust
#[derive(Debug, Clone)]
pub enum AuthMode {
    Session {
        email: secrecy::SecretString,
        password: secrecy::SecretString,
    },
    Token {
        api_key: String,
        api_secret: secrecy::SecretString,
    },
}
```
## ./src/handler/config/client_config.rs

```rust
use crate::handler::config::auth_mode::AuthMode;
use reqwest::Url;

#[derive(Debug, Clone)]
pub struct ClientConfig {
    pub base_url: Url,
    pub auth_mode: AuthMode,
    pub expected_sitename: Option<String>,
    pub required_roles: Vec<String>,
    pub timeout_secs: u64,
    pub max_retries: u32,
    pub user_agent: String,
    pub insecure_ssl: bool,
    pub readonly_guard: bool,
}
```
## ./src/handler/config/env.rs

```rust
use crate::handler::config::{AuthMode, ClientConfig};
use crate::handler::error::JssError;
use secrecy::SecretString;
use std::env;
use url::Url;

impl ClientConfig {
    pub fn from_env() -> Result<Self, JssError> {
        let base_url_raw = read_env(&["JSS_BASE_URL", "JSS_URL"]).ok_or_else(|| {
            JssError::Config("JSS_BASE_URL (atau JSS_URL) belum di-set di environment".into())
        })?;

        let base_url = Url::parse(base_url_raw.trim_end_matches('/'))
            .map_err(|e| JssError::Config(format!("JSS_BASE_URL tidak valid: {e}")))?;

        let auth_mode = if let Some(api_key) = read_env(&["JSS_TOKEN_KEY"]) {
            let api_secret = read_env(&["JSS_TOKEN_SECRET"]).ok_or_else(|| {
                JssError::Config("JSS_TOKEN_KEY di-set tapi JSS_TOKEN_SECRET tidak ada".into())
            })?;
            AuthMode::Token {
                api_key,
                api_secret: SecretString::new(api_secret.into_boxed_str()),
            }
        } else {
            let email = read_env(&["JSS_EMAIL", "JSS_USR"]).ok_or_else(|| {
                JssError::Config(
                    "JSS_EMAIL (atau JSS_USR) belum di-set, dan JSS_TOKEN_KEY juga tidak ada"
                        .into(),
                )
            })?;
            let password = read_env(&["JSS_PASSWORD", "JSS_PWD"]).ok_or_else(|| {
                JssError::Config("JSS_PASSWORD (atau JSS_PWD) belum di-set".into())
            })?;
            AuthMode::Session {
                email: SecretString::new(email.into_boxed_str()),
                password: SecretString::new(password.into_boxed_str()),
            }
        };

        let required_roles = read_env(&["JSS_REQUIRED_ROLES"])
            .map(|s| {
                s.split(',')
                    .map(|x| x.trim().to_string())
                    .filter(|x| !x.is_empty())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();

        let timeout_secs = read_env(&["JSS_TIMEOUT_SECS"])
            .and_then(|s| s.parse().ok())
            .unwrap_or(30);

        let max_retries = read_env(&["JSS_MAX_RETRIES"])
            .and_then(|s| s.parse().ok())
            .unwrap_or(3);

        let user_agent = read_env(&["JSS_USER_AGENT"]).unwrap_or_else(|| "librjss/2.3.0".into());

        let insecure_ssl = read_env(&["JSS_INSECURE_SSL"])
            .map(|s| matches!(s.to_ascii_lowercase().as_str(), "true" | "1" | "yes"))
            .unwrap_or(false);

        let readonly_guard = read_env(&["JSS_READONLY_GUARD"])
            .map(|s| !matches!(s.to_ascii_lowercase().as_str(), "false" | "0" | "no"))
            .unwrap_or(true);

        Ok(ClientConfig {
            base_url,
            auth_mode,
            expected_sitename: read_env(&["JSS_EXPECTED_SITENAME"]),
            required_roles,
            timeout_secs,
            max_retries,
            user_agent,
            insecure_ssl,
            readonly_guard,
        })
    }
}

fn read_env(keys: &[&str]) -> Option<String> {
    for k in keys {
        if let Ok(v) = env::var(k)
            && !v.is_empty()
        {
            return Some(v);
        }
    }
    None
}
```
## ./src/handler/config/mod.rs

```rust
pub mod auth_mode;
pub mod client_config;
pub mod env;
pub mod validation;

pub use auth_mode::AuthMode;
pub use client_config::ClientConfig;
```
## ./src/handler/config/validation.rs

```rust
use crate::handler::config::auth_mode::AuthMode;
use crate::handler::config::client_config::ClientConfig;
use crate::handler::error::JssError;
use secrecy::ExposeSecret;
use url::Url;

impl ClientConfig {
    pub fn validate(&self) -> Result<(), JssError> {
        if self.base_url.scheme() != "https" && !self.insecure_ssl {
            return Err(JssError::Config(
                "HTTPS required unless insecure_ssl=true".into(),
            ));
        }
        if let AuthMode::Session { email, password } = &self.auth_mode
            && (email.expose_secret().is_empty() || password.expose_secret().is_empty())
        {
            return Err(JssError::Validation(
                "Email and password must not be empty".into(),
            ));
        }

        if matches!(self.base_url.scheme(), "data" | "javascript" | "vbscript") {
            return Err(JssError::Config(format!(
                "Unsupported URL scheme: {}",
                self.base_url.scheme()
            )));
        }

        Ok(())
    }

    pub(crate) fn validate_joined_url(&self, joined: &Url) -> Result<(), JssError> {
        if joined.scheme() != self.base_url.scheme()
            || joined.host_str() != self.base_url.host_str()
            || joined.port() != self.base_url.port()
        {
            return Err(JssError::Validation(
                "Path must be relative to base URL".into(),
            ));
        }
        Ok(())
    }
}
```
## ./src/handler/env.rs

```rust
pub use crate::handler::config::{AuthMode, ClientConfig};
```
## ./src/handler/mod.rs

```rust
pub mod config;
pub mod env;
pub mod error;
pub mod types;
```
## ./src/handler/types/login.rs

```rust
use serde::Deserialize;

#[derive(Debug, Deserialize)]
pub struct LoginApiResponse {
    pub message: LoginApiMessage,
}

#[derive(Debug, Deserialize)]
pub struct LoginApiMessage {
    pub sid: String,
    #[serde(default)]
    pub full_name: Option<String>,
}
```
## ./src/handler/types/session.rs

```rust
pub struct SessionInfo {
    pub sid: secrecy::SecretString,
    pub csrf_token: secrecy::SecretString,
    pub full_name: Option<String>,
    pub sitename: String,
    pub roles: Vec<String>,
}
```
## ./src/handler/types/user_info.rs

```rust
use serde::Deserialize;

#[derive(Debug, Deserialize)]
pub struct UserInfo {
    pub message: UserInfoMessage,
}

#[derive(Debug, Deserialize)]
pub struct UserInfoMessage {
    pub name: String,
    pub email: Option<String>,
    pub roles: Vec<String>,
}
```
## ./src/handler/types/mod.rs

```rust
pub mod boot;
pub mod login;
pub mod session;
pub mod user_info;

pub use boot::{
    AppData, BootUser, BootUserInfo, DashboardMeta, FrappeBoot, FrequentLink, NavbarItem,
    NavbarSettings, PageInfo, ReportMeta, SidebarPage, SidebarPages, SysDefaults,
};
pub use login::{LoginApiMessage, LoginApiResponse};
pub use session::SessionInfo;
pub use user_info::{UserInfo, UserInfoMessage};
```
## ./src/handler/types/boot.rs

```rust
use serde::Deserialize;
use std::collections::HashMap;

#[derive(Debug, Clone, Deserialize)]
pub struct FrappeBoot {
    #[serde(default)]
    pub user: BootUser,
    #[serde(default)]
    pub sitename: String,
    #[serde(default)]
    pub csrf_token: String,
    #[serde(default)]
    pub sysdefaults: SysDefaults,
    #[serde(default)]
    pub app_logo_url: Option<String>,
    #[serde(default)]
    pub home_page: Option<String>,

    #[serde(default)]
    pub allow_modules: Vec<String>,
    #[serde(default)]
    pub can_select: Vec<String>,
    #[serde(default)]
    pub can_create: Vec<String>,
    #[serde(default)]
    pub can_write: Vec<String>,
    #[serde(default)]
    pub can_read: Vec<String>,
    #[serde(default)]
    pub can_submit: Vec<String>,
    #[serde(default)]
    pub can_cancel: Vec<String>,
    #[serde(default)]
    pub can_delete: Vec<String>,
    #[serde(default)]
    pub can_get_report: Vec<String>,
    #[serde(default)]
    pub all_reports: HashMap<String, ReportMeta>,
    #[serde(default)]
    pub module_wise_workspaces: HashMap<String, Vec<String>>,
    #[serde(default)]
    pub dashboards: Vec<DashboardMeta>,
    #[serde(default)]
    pub single_types: Vec<String>,
    #[serde(default)]
    pub calendars: Vec<String>,
    #[serde(default)]
    pub treeviews: Vec<String>,
    #[serde(default)]
    pub module_app: HashMap<String, String>,
    #[serde(default)]
    pub app_data: Vec<AppData>,

    #[serde(default)]
    pub user_info: HashMap<String, BootUserInfo>,
    #[serde(default)]
    pub sidebar_pages: SidebarPages,
    #[serde(default)]
    pub navbar_settings: Option<NavbarSettings>,
    #[serde(default)]
    pub versions: HashMap<String, String>,
    #[serde(default)]
    pub lang_dict: HashMap<String, String>,
    #[serde(default)]
    pub lang: Option<String>,
    #[serde(default)]
    pub timezone_info: Option<serde_json::Value>,
    #[serde(default)]
    pub page_info: HashMap<String, PageInfo>,
    #[serde(default)]
    pub frequently_visited_links: Vec<FrequentLink>,
    #[serde(default)]
    pub developer_mode: i32,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default)]
    pub socketio_port: Option<u16>,
    #[serde(default)]
    pub desk_settings: HashMap<String, serde_json::Value>,
    #[serde(default)]
    pub desk_theme: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct BootUser {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub full_name: String,
    #[serde(default)]
    pub roles: Vec<String>,
    #[serde(default)]
    pub allow_modules: Vec<String>,
    #[serde(default)]
    pub user_type: String,
    #[serde(default)]
    pub permissions: HashMap<String, Vec<String>>,
    #[serde(default)]
    pub can_select: Vec<String>,
    #[serde(default)]
    pub can_create: Vec<String>,
    #[serde(default)]
    pub can_write: Vec<String>,
    #[serde(default)]
    pub can_read: Vec<String>,
    #[serde(default)]
    pub can_submit: Vec<String>,
    #[serde(default)]
    pub can_cancel: Vec<String>,
    #[serde(default)]
    pub can_delete: Vec<String>,
    #[serde(default)]
    pub can_get_report: Vec<String>,
    #[serde(default)]
    pub all_reports: HashMap<String, ReportMeta>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct SysDefaults {
    #[serde(default)]
    pub default_app: Option<String>,
    #[serde(default)]
    pub time_zone: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ReportMeta {
    #[serde(default)]
    pub modified: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub ref_doctype: String,
    #[serde(default)]
    pub report_type: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DashboardMeta {
    pub name: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AppData {
    pub app_name: String,
    pub app_title: String,
    pub app_route: String,
    #[serde(default)]
    pub app_logo_url: serde_json::Value,
    #[serde(default)]
    pub modules: Vec<String>,
    #[serde(default)]
    pub workspaces: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct BootUserInfo {
    #[serde(default)]
    pub fullname: String,
    #[serde(default)]
    pub image: Option<String>,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub time_zone: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct SidebarPages {
    #[serde(default)]
    pub workspace_setup_completed: Option<i32>,
    #[serde(default)]
    pub pages: Vec<SidebarPage>,
    #[serde(default)]
    pub has_access: bool,
    #[serde(default)]
    pub has_create_access: bool,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct SidebarPage {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub for_user: Option<String>,
    #[serde(default)]
    pub parent_page: Option<String>,
    #[serde(default)]
    pub content: Option<String>,
    #[serde(default)]
    pub public: Option<i32>,
    #[serde(default)]
    pub module: Option<String>,
    #[serde(default)]
    pub icon: Option<String>,
    #[serde(default)]
    pub indicator_color: Option<String>,
    #[serde(default)]
    pub is_hidden: Option<i32>,
    #[serde(default)]
    pub app: Option<String>,
    #[serde(default)]
    pub r#type: Option<String>,
    #[serde(default)]
    pub link_type: Option<String>,
    #[serde(default)]
    pub link_to: Option<String>,
    #[serde(default)]
    pub external_link: Option<String>,
    #[serde(default)]
    pub label: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct NavbarSettings {
    #[serde(default)]
    pub settings_dropdown: Vec<NavbarItem>,
    #[serde(default)]
    pub help_dropdown: Vec<NavbarItem>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct NavbarItem {
    #[serde(default)]
    pub item_label: String,
    #[serde(default)]
    pub item_type: String,
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default)]
    pub route: Option<String>,
    #[serde(default)]
    pub hidden: Option<i32>,
    #[serde(default)]
    pub is_standard: Option<i32>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct PageInfo {
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub modified: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct FrequentLink {
    pub route: String,
    pub count: i32,
}
```
## ./src/handler/error.rs

```rust
use http::StatusCode;
use thiserror::Error;

#[derive(Error, Debug)]
pub enum JssError {
    #[error("Invalid configuration: {0}")]
    Config(String),

    #[error("Validation failed: {0}")]
    Validation(String),

    #[error("Network error: {0}")]
    Network(#[from] reqwest::Error),

    #[error("HTTP {status}: {body}")]
    Http { status: StatusCode, body: String },

    #[error("API error: {exc_type}: {message}")]
    ApiError {
        exc_type: String,
        message: String,
        status: StatusCode,
    },

    #[error("Authentication failed: {0}")]
    Auth(String),

    #[error("CSRF token missing or invalid")]
    Csrf(String),

    #[error("Insufficient permissions: {0}")]
    Permission(String),

    #[error("Sitename mismatch: expected {expected}, got {actual}")]
    SitenameMismatch { expected: String, actual: String },

    #[error("No active session (not authenticated)")]
    NotAuthenticated,

    #[error("Rate limited; retry after {retry_after:?}")]
    RateLimited { retry_after: Option<u64> },

    #[error("Data parsing error: {0}")]
    Parse(String),

    #[error("Token/secret expired")]
    Expired,

    #[error("Operation cancelled")]
    Cancelled,

    #[error("File operation failed: {0}")]
    FileOperation(String),

    #[error("Internal error: {0}")]
    Internal(String),
}

impl JssError {
    pub fn status_code(&self) -> StatusCode {
        match self {
            JssError::Config(_) | JssError::Validation(_) | JssError::Internal(_) => {
                StatusCode::INTERNAL_SERVER_ERROR
            }
            JssError::Network(_) => StatusCode::BAD_GATEWAY,
            JssError::Http { status, .. } | JssError::ApiError { status, .. } => *status,
            JssError::Auth(_) | JssError::NotAuthenticated | JssError::Expired => {
                StatusCode::UNAUTHORIZED
            }
            JssError::Csrf(_) => StatusCode::FORBIDDEN,
            JssError::Permission(_) => StatusCode::FORBIDDEN,
            JssError::SitenameMismatch { .. } => StatusCode::FORBIDDEN,
            JssError::RateLimited { .. } => StatusCode::TOO_MANY_REQUESTS,
            JssError::Parse(_) => StatusCode::INTERNAL_SERVER_ERROR,
            JssError::Cancelled => StatusCode::SERVICE_UNAVAILABLE,
            JssError::FileOperation(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }

    pub fn from_api_response(status: StatusCode, body: &str) -> Self {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(body) {
            let exc_type = val["exc_type"]
                .as_str()
                .unwrap_or("UnknownError")
                .to_string();
            let message = val["exc"]
                .as_str()
                .or_else(|| val["_server_messages"].as_str())
                .unwrap_or("Unknown error")
                .to_string();

            return JssError::ApiError {
                exc_type,
                message,
                status,
            };
        }

        JssError::Http {
            status,
            body: body.to_string(),
        }
    }
}
```
## ./src/lib.rs

```rust
pub mod api;
pub mod client;
pub mod handler;

pub use client::RjssClient;
pub use handler::config::{AuthMode, ClientConfig};
pub use handler::error::JssError;
pub use handler::types::{
    AppData, BootUser, BootUserInfo, FrappeBoot, FrequentLink, NavbarItem, NavbarSettings,
    PageInfo, ReportMeta, SessionInfo, SidebarPage, SidebarPages, SysDefaults, UserInfo,
};
```
## ./src/bin/verify_readonly.rs

```rust
use librjss::{ClientConfig, JssError, RjssClient};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, env, fs};

const DOCTYPES_TO_CHECK: &[&str] = &[
    "BSTK",
    "TTS",
    "Data Pengajuan",
    "Master Data Nasabah",
    "Target dan Realisasi",
    "Deviasi",
    "Surat Diskresi",
    "Request Dokumen Collection",
    "Contact",
    "User",
    "File",
    "ToDo",
];

#[derive(Serialize, Deserialize, Debug)]
struct Snapshot {
    taken_at: String,
    counts: BTreeMap<String, u64>,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = env::args().collect();
    match args.get(1).map(|s| s.as_str()) {
        Some("snapshot") => {
            let out_file = args
                .get(2)
                .ok_or("pemakaian: verify_readonly snapshot <file.json>")?;
            let snap = take_snapshot().await?;
            fs::write(out_file, serde_json::to_string_pretty(&snap)?)?;
            println!("✓ Snapshot disimpan ke {}", out_file);
            for (dt, n) in &snap.counts {
                println!(
                    "  {:35} : {}",
                    dt,
                    if *n == u64::MAX {
                        "n/a".to_string()
                    } else {
                        n.to_string()
                    }
                );
            }
        }
        Some("compare") => {
            let before_file = args
                .get(2)
                .ok_or("pemakaian: verify_readonly compare <before.json> <after.json>")?;
            let after_file = args
                .get(3)
                .ok_or("pemakaian: verify_readonly compare <before.json> <after.json>")?;
            let before: Snapshot = serde_json::from_str(&fs::read_to_string(before_file)?)?;
            let after: Snapshot = serde_json::from_str(&fs::read_to_string(after_file)?)?;
            compare(&before, &after);
        }
        _ => {
            eprintln!("Pemakaian:");
            eprintln!("  verify_readonly snapshot <file.json>");
            eprintln!("  verify_readonly compare <before.json> <after.json>");
            std::process::exit(1);
        }
    }
    Ok(())
}

async fn take_snapshot() -> Result<Snapshot, JssError> {
    let cfg = ClientConfig::from_env()?;

    let mut client = RjssClient::new(cfg)?;
    client.authenticate().await?;

    let mut counts = BTreeMap::new();
    for dt in DOCTYPES_TO_CHECK {
        let mut args: std::collections::HashMap<String, String> = std::collections::HashMap::new();
        args.insert("doctype".into(), (*dt).into());

        let n = match client
            .call_method("frappe.client.get_count", Some(args))
            .await
        {
            Ok(raw) => serde_json::from_str::<serde_json::Value>(&raw)
                .ok()
                .and_then(|v| v["message"].as_u64())
                .unwrap_or(0),
            Err(_) => u64::MAX,
        };
        counts.insert((*dt).to_string(), n);
        println!(
            "  {:35} : {}",
            dt,
            if n == u64::MAX {
                "n/a".to_string()
            } else {
                n.to_string()
            }
        );
    }

    Ok(Snapshot {
        taken_at: chrono::Utc::now().to_rfc3339(),
        counts,
    })
}

fn compare(before: &Snapshot, after: &Snapshot) {
    println!("\n═══ PERBANDINGAN SNAPSHOT ═══");
    println!("  Before : {}", before.taken_at);
    println!("  After  : {}", after.taken_at);
    println!();

    let mut any_change = false;
    println!(
        "  {:35} {:>10} {:>10} {:>10}",
        "DocType", "Before", "After", "Delta"
    );
    println!("  {}", "─".repeat(70));

    for (dt, b) in &before.counts {
        let a = after.counts.get(dt).copied().unwrap_or(*b);
        let delta = if *b == u64::MAX || a == u64::MAX {
            "n/a".to_string()
        } else {
            format!("{:+}", a as i64 - *b as i64)
        };
        let flag = if delta.starts_with('+') || delta.starts_with('-') {
            any_change = true;
            " ⚠️"
        } else {
            ""
        };
        println!(
            "  {:35} {:>10} {:>10} {:>10}{}",
            dt,
            if *b == u64::MAX {
                "n/a".into()
            } else {
                b.to_string()
            },
            if a == u64::MAX {
                "n/a".into()
            } else {
                a.to_string()
            },
            delta,
            flag,
        );
    }

    println!();
    if any_change {
        println!("❌ ADA PERUBAHAN pada salah satu DocType. Investigasi!");
        println!("   Kemungkinan: user lain sedang bekerja, atau ada mutasi nyata.");
        std::process::exit(2);
    } else {
        println!("✅ TIDAK ADA PERUBAHAN. Server bersih.");
        println!("   Semua request dari client kita murni read-only.");
    }
}
```
## ./src/bin/cek_angsuran.rs

```rust
use librjss::{ClientConfig, RjssClient};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

// ==== SESUAIKAN INI ====
const METHOD: &str =
    "juragan.ops.doctype.master_data_nasabah.master_data_nasabah.cek_rincian_hutang_nasabah";
const ARG_KEY: &str = "nasabah"; // cek source jsscli: bisa "name" / "no_rekening"
// =======================

/// Parser angka tahan banting: terima "1,442,000.00" (string) maupun 1442000.0 (number)
mod flex {
    use serde::{Deserialize, Deserializer};
    pub fn f64<'de, D>(d: D) -> Result<f64, D::Error>
    where
        D: Deserializer<'de>,
    {
        let v = serde_json::Value::deserialize(d)?;
        Ok(match v {
            serde_json::Value::Number(n) => n.as_f64().unwrap_or(0.0),
            serde_json::Value::String(s) => s.replace(',', "").trim().parse::<f64>().unwrap_or(0.0),
            _ => 0.0,
        })
    }
}

#[derive(Debug, Clone, Deserialize)]
struct Angsuran {
    #[serde(rename = "No", default)]
    no: i32,
    #[serde(rename = "Tgl_Jatuh_Tempo", default)]
    tgl_jatuh_tempo: String,
    #[serde(rename = "Tgl_Lunas_Full", default)]
    tgl_bayar: String,
    #[serde(rename = "Status", default)]
    status: String,
    #[serde(rename = "J_Total", default, deserialize_with = "flex::f64")]
    nominal: f64,
    #[serde(rename = "Hari_Telat", default)]
    hari_telat: i64,
}

#[derive(Debug, Deserialize)]
struct Tunggakan {
    #[serde(default)]
    tabel_angsuran: Vec<Angsuran>,
}

#[derive(Deserialize)]
struct Envelope {
    message: Tunggakan,
}

#[derive(Debug, Serialize)]
struct Hasil {
    no_rek: String,
    nama: String,
    angsuran_ke: i32,
    status_akhir: String,
    tgl_jatuh_tempo: String,
    tgl_bayar: String,
    hari_telat: i64,
    nominal: f64,
    catatan: String,
}

fn klasifikasi(
    angsuran_ke: i32,
    tunggakan: &Tunggakan,
) -> (String, String, String, i64, f64, String) {
    // Cari baris yang No == angsuran_ke
    let baris = tunggakan
        .tabel_angsuran
        .iter()
        .find(|a| a.no == angsuran_ke);

    match baris {
        None => (
            "ERROR".to_string(),
            "-".to_string(),
            "-".to_string(),
            0,
            0.0,
            format!("Angsuran ke-{} tidak ditemukan di tabel", angsuran_ke),
        ),
        Some(a) => {
            let status_akhir = match a.status.to_uppercase().as_str() {
                "LUNAS" => "LUNAS",
                "TUNGGAKAN" => "GAGAL BAYAR",
                "-" => "BELUM JATUH TEMPO",
                _ => "UNKNOWN",
            };
            (
                status_akhir.to_string(),
                a.tgl_jatuh_tempo.clone(),
                a.tgl_bayar.clone(),
                a.hari_telat,
                a.nominal,
                String::new(),
            )
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("Pemakaian: cek_status <nasabah.csv> [out.csv]");
        eprintln!("CSV input: header wajib `no_rek,nama,angsuran_ke`");
        std::process::exit(1);
    }
    let out = args
        .get(2)
        .cloned()
        .unwrap_or_else(|| "status_nasabah.csv".into());

    // Login
    let cfg = ClientConfig::from_env()?;
    let mut c = RjssClient::new(cfg)?;
    c.authenticate().await?;
    println!("✓ Login OK");

    // Baca CSV
    let mut daftar: Vec<(String, String, i32)> = Vec::new();
    let mut rdr = csv::Reader::from_path(&args[1])?;
    for rec in rdr.deserialize::<HashMap<String, String>>() {
        let m = rec?;
        let no = m.get("no_rek").cloned().unwrap_or_default();
        let nama = m.get("nama").cloned().unwrap_or_default();
        let angsuran = m
            .get("angsuran_ke")
            .and_then(|s| s.parse::<i32>().ok())
            .unwrap_or(0);
        if !no.trim().is_empty() && angsuran > 0 {
            daftar.push((no.trim().to_string(), nama, angsuran));
        }
    }
    println!("✓ {} nasabah dimuat\n", daftar.len());

    // Proses satu per satu
    let mut hasil: Vec<Hasil> = Vec::new();
    for (i, (no, nama, angsuran)) in daftar.iter().enumerate() {
        print!("  [{}/{}] {} ... ", i + 1, daftar.len(), no);

        let mut args = HashMap::new();
        args.insert(ARG_KEY.to_string(), no.clone());

        match c.call_method(METHOD, Some(args)).await {
            Ok(raw) => match serde_json::from_str::<Envelope>(&raw) {
                Ok(env) => {
                    let (status, tgl_jt, tgl_bayar, telat, nominal, catatan) =
                        klasifikasi(*angsuran, &env.message);
                    println!("→ {}", status);
                    hasil.push(Hasil {
                        no_rek: no.clone(),
                        nama: nama.clone(),
                        angsuran_ke: *angsuran,
                        status_akhir: status,
                        tgl_jatuh_tempo: tgl_jt,
                        tgl_bayar,
                        hari_telat: telat,
                        nominal,
                        catatan,
                    });
                }
                Err(e) => {
                    println!("✗ parse error");
                    hasil.push(Hasil {
                        no_rek: no.clone(),
                        nama: nama.clone(),
                        angsuran_ke: *angsuran,
                        status_akhir: "ERROR".into(),
                        tgl_jatuh_tempo: "-".into(),
                        tgl_bayar: "-".into(),
                        hari_telat: 0,
                        nominal: 0.0,
                        catatan: format!("Parse: {}", e),
                    });
                }
            },
            Err(e) => {
                println!("✗ fetch error: {}", e);
                hasil.push(Hasil {
                    no_rek: no.clone(),
                    nama: nama.clone(),
                    angsuran_ke: *angsuran,
                    status_akhir: "ERROR".into(),
                    tgl_jatuh_tempo: "-".into(),
                    tgl_bayar: "-".into(),
                    hari_telat: 0,
                    nominal: 0.0,
                    catatan: format!("Fetch: {}", e),
                });
            }
        }

        // Jeda kecil biar tidak kena rate limit
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }

    // Tulis CSV output
    let mut w = csv::Writer::from_path(&out)?;
    for h in &hasil {
        w.serialize(h)?;
    }
    w.flush()?;

    // Ringkasan
    let mut ring: std::collections::BTreeMap<&str, usize> = Default::default();
    for h in &hasil {
        *ring.entry(h.status_akhir.as_str()).or_default() += 1;
    }

    println!("\n═══ RINGKASAN ═══");
    for (k, v) in &ring {
        println!("  {:20} : {}", k, v);
    }
    println!("\n✓ Laporan: {}", out);

    Ok(())
}
```
## ./src/bin/somasi_ksp.rs

```rust

use librjss::{ClientConfig, RjssClient};
use serde::Serialize;
use serde_json::Value;
use std::collections::HashSet;
use std::error::Error;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

const DOCTYPE: &str = "Somasi KSP";
const MASTER_DOCTYPE: &str = "Master Data Nasabah";

#[derive(Debug, Clone)]
struct InputRow {
    csv_row: usize,
    payload: SomasiPayload,
}

#[derive(Debug, Clone, Serialize)]
struct SomasiPayload {
    tipe_somasi: String,
    no_perjanjian: String,
    jangka_waktu: String,
}

#[derive(Debug, Serialize)]
struct Hasil {
    baris_csv: usize,
    no_perjanjian: String,
    tipe_somasi: String,
    jangka_waktu: String,
    status: String,
    doc_name: String,
    error: String,
}

struct Args {
    input: PathBuf,
    output: PathBuf,
    execute: bool,
}

fn invalid(message: impl Into<String>) -> Box<dyn Error> {
    Box::new(io::Error::new(
        ErrorKind::InvalidInput,
        message.into(),
    ))
}

fn usage() {
    println!(
        "Pemakaian:
  cargo run --release --bin somasi_ksp -- <input.csv> [OPTIONS]

Options:
  --execute       Membuat dokumen di JSS
  --out <FILE>    Lokasi laporan CSV
  -h, --help      Menampilkan bantuan

Default:
  Dry-run (tidak membuat dokumen)

Contoh:
  cargo run --release --bin somasi_ksp -- somasi.csv

  cargo run --release --bin somasi_ksp -- somasi.csv --execute

  cargo run --release --bin somasi_ksp -- somasi.csv --execute --out hasil.csv
"
    );
}

fn parse_args() -> Result<Args, Box<dyn Error>> {
    let mut args = std::env::args().skip(1);

    let mut input = None;
    let mut output = PathBuf::from("somasi_ksp_report.csv");
    let mut execute = false;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                usage();
                std::process::exit(0);
            }

            "--execute" => {
                execute = true;
            }

            "--out" => {
                let value = args
                    .next()
                    .ok_or_else(|| invalid("--out membutuhkan nama file"))?;

                output = PathBuf::from(value);
            }

            value if value.starts_with('-') => {
                return Err(invalid(format!(
                    "Argument tidak dikenal: {value}"
                )));
            }

            value => {
                if input.replace(PathBuf::from(value)).is_some() {
                    return Err(invalid(
                        "Hanya satu file input CSV yang diperbolehkan",
                    ));
                }
            }
        }
    }

    let input = input.ok_or_else(|| {
        invalid("File input wajib diberikan. Gunakan --help.")
    })?;

    Ok(Args {
        input,
        output,
        execute,
    })
}

// ============================================================
// CSV VALIDATION
// ============================================================

fn normalize_header(value: &str) -> String {
    let value = value
        .trim_start_matches('\u{feff}')
        .trim()
        .to_lowercase();

    let mut result = String::new();

    for character in value.chars() {
        if character.is_ascii_alphanumeric() {
            result.push(character);
        } else if !result.is_empty() && !result.ends_with('_') {
            result.push('_');
        }
    }

    result.trim_matches('_').to_string()
}

fn find_column(
    headers: &[String],
    aliases: &[&str],
    label: &str,
) -> Result<usize, Box<dyn Error>> {
    let matches: Vec<usize> = headers
        .iter()
        .enumerate()
        .filter_map(|(index, header)| {
            if aliases.iter().any(|alias| *alias == header.as_str()) {
                Some(index)
            } else {
                None
            }
        })
        .collect();

    match matches.as_slice() {
        [index] => Ok(*index),

        [] => Err(invalid(format!(
            "Kolom wajib tidak ditemukan: {label}"
        ))),

        _ => Err(invalid(format!(
            "Kolom {label} ambigu. Gunakan hanya satu nama kolom."
        ))),
    }
}

fn normalize_tipe(value: &str) -> Option<String> {
    match value.trim().to_lowercase().as_str() {
        "normal" => Some("Normal".to_string()),
        "penggelapan" => Some("Penggelapan".to_string()),
        _ => None,
    }
}

fn read_rows(path: &Path) -> Result<Vec<InputRow>, Box<dyn Error>> {
    if !path.is_file() {
        return Err(invalid(format!(
            "File input tidak ditemukan: {}",
            path.display()
        )));
    }

    if !path
        .extension()
        .and_then(|value| value.to_str())
        .is_some_and(|value| value.eq_ignore_ascii_case("csv"))
    {
        return Err(invalid("File input harus menggunakan ekstensi .csv"));
    }

    let mut reader = csv::ReaderBuilder::new()
        .trim(csv::Trim::All)
        .flexible(false)
        .from_path(path)?;

    let headers: Vec<String> = reader
        .headers()?
        .iter()
        .map(normalize_header)
        .collect();

    // Pastikan header tidak kosong atau duplikat.
    let mut unique_headers = HashSet::new();

    for header in &headers {
        if header.is_empty() {
            return Err(invalid("CSV memiliki header kosong"));
        }

        if !unique_headers.insert(header.clone()) {
            return Err(invalid(format!(
                "Header CSV duplikat: {header}"
            )));
        }
    }

    let tipe_idx = find_column(
        &headers,
        &["type_somasi", "tipe_somasi", "tipe", "type"],
        "Type Somasi",
    )?;

    let perjanjian_idx = find_column(
        &headers,
        &["no_perjanjian", "nomor_perjanjian"],
        "No Perjanjian",
    )?;

    let jangka_idx = find_column(
        &headers,
        &["jangka_waktu", "jangka"],
        "Jangka Waktu",
    )?;

    let mut rows = Vec::new();

    let mut unique_records: HashSet<(String, String, String)> =
        HashSet::new();

    for (index, record) in reader.records().enumerate() {
        let record = record?;
        let csv_row = index + 2;

        if record.iter().all(|value| value.trim().is_empty()) {
            continue;
        }

        let tipe_raw = record.get(tipe_idx).unwrap_or("").trim();

        let tipe_somasi = normalize_tipe(tipe_raw)
            .ok_or_else(|| {
                invalid(format!(
                    "Baris {csv_row}: Type Somasi tidak valid: {tipe_raw}"
                ))
            })?;

        let no_perjanjian = record
            .get(perjanjian_idx)
            .unwrap_or("")
            .trim()
            .to_string();

        if no_perjanjian.is_empty() {
            return Err(invalid(format!(
                "Baris {csv_row}: No Perjanjian kosong"
            )));
        }

        if no_perjanjian.chars().count() > 140 {
            return Err(invalid(format!(
                "Baris {csv_row}: No Perjanjian melebihi 140 karakter"
            )));
        }

        if no_perjanjian.chars().any(char::is_control) {
            return Err(invalid(format!(
                "Baris {csv_row}: No Perjanjian mengandung karakter kontrol"
            )));
        }

        let jangka_raw = record
            .get(jangka_idx)
            .unwrap_or("")
            .trim();

        let jangka: u8 = jangka_raw.parse()
            .map_err(|_| {
                invalid(format!(
                    "Baris {csv_row}: Jangka Waktu harus berupa angka 1-7"
                ))
            })?;

        if !(1..=7).contains(&jangka) {
            return Err(invalid(format!(
                "Baris {csv_row}: Jangka Waktu harus antara 1-7"
            )));
        }

        let payload = SomasiPayload {
            tipe_somasi,
            no_perjanjian,
            jangka_waktu: jangka.to_string(),
        };

        // Cegah dua baris dengan kombinasi data identik.
        let key = (
            payload.no_perjanjian.clone(),
            payload.tipe_somasi.clone(),
            payload.jangka_waktu.clone(),
        );

        if !unique_records.insert(key) {
            return Err(invalid(format!(
                "Baris {csv_row}: Data duplikat ditemukan untuk {}",
                payload.no_perjanjian
            )));
        }

        rows.push(InputRow {
            csv_row,
            payload,
        });
    }

    if rows.is_empty() {
        return Err(invalid("CSV tidak memiliki data yang bisa diproses"));
    }

    Ok(rows)
}

// ============================================================
// OUTPUT SAFETY
// ============================================================

fn validate_output_path(
    input: &Path,
    output: &Path,
) -> Result<(), Box<dyn Error>> {
    if output.exists() {
        return Err(invalid(format!(
            "File laporan sudah ada: {}\nGunakan nama output berbeda.",
            output.display()
        )));
    }

    if !output
        .extension()
        .and_then(|value| value.to_str())
        .is_some_and(|value| value.eq_ignore_ascii_case("csv"))
    {
        return Err(invalid("File laporan harus menggunakan ekstensi .csv"));
    }

    let input_absolute = fs::canonicalize(input)?;

    let parent = output
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));

    let parent_absolute = fs::canonicalize(parent)?;

    let filename = output
        .file_name()
        .ok_or_else(|| invalid("Nama file output tidak valid"))?;

    let output_absolute = parent_absolute.join(filename);

    if input_absolute == output_absolute {
        return Err(invalid(
            "Input dan output tidak boleh menggunakan file yang sama",
        ));
    }

    Ok(())
}

fn create_report(
    path: &Path,
) -> Result<csv::Writer<File>, Box<dyn Error>> {
    // create_new: tidak akan menimpa file yang sudah ada.
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;

    let mut writer = csv::WriterBuilder::new()
        .has_headers(false)
        .from_writer(file);

    writer.write_record([
        "baris_csv",
        "no_perjanjian",
        "tipe_somasi",
        "jangka_waktu",
        "status",
        "doc_name",
        "error",
    ])?;

    writer.flush()?;

    Ok(writer)
}

fn write_result(
    writer: &mut csv::Writer<File>,
    result: &Hasil,
) -> Result<(), Box<dyn Error>> {
    writer.serialize(result)?;
    writer.flush()?;

    Ok(())
}

// ============================================================
// JSS RESPONSE VALIDATION
// ============================================================

fn extract_names(raw: &str) -> Result<Vec<String>, Box<dyn Error>> {
    let value: Value = serde_json::from_str(raw)?;

    let data = value
        .get("data")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            invalid("Respons JSS tidak memiliki data array yang valid")
        })?;

    let mut names = Vec::new();

    for item in data {
        let name = item
            .get("name")
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .ok_or_else(|| {
                invalid("Respons JSS memiliki record tanpa nama dokumen")
            })?;

        names.push(name.to_string());
    }

    Ok(names)
}

fn extract_doc_name(raw: &str) -> Option<String> {
    let value: Value = serde_json::from_str(raw).ok()?;

    value
        .pointer("/data/name")
        .and_then(Value::as_str)
        .or_else(|| value.get("name").and_then(Value::as_str))
        .filter(|name| !name.is_empty())
        .map(String::from)
}

// ============================================================
// JSS PREFLIGHT VALIDATION
// ============================================================

async fn master_record_exists(
    client: &RjssClient,
    no_perjanjian: &str,
) -> Result<bool, Box<dyn Error>> {
    let raw = client
        .doctype(MASTER_DOCTYPE)
        .filter("name", "=", no_perjanjian)
        .fields(vec!["name"])
        .limit(1)
        .execute_raw()
        .await?;

    let names = extract_names(&raw)?;

    Ok(!names.is_empty())
}

async fn existing_somasi(
    client: &RjssClient,
    payload: &SomasiPayload,
) -> Result<Vec<String>, Box<dyn Error>> {
    let raw = client
        .doctype(DOCTYPE)
        .filter("no_perjanjian", "=", &payload.no_perjanjian)
        .filter("tipe_somasi", "=", &payload.tipe_somasi)
        .filter("jangka_waktu", "=", &payload.jangka_waktu)
        .fields(vec!["name"])
        .limit(2)
        .execute_raw()
        .await?;

    extract_names(&raw)
}

async fn preflight(
    client: &RjssClient,
    rows: &[InputRow],
) -> Result<(), Box<dyn Error>> {
    println!("\n========== PREFLIGHT ==========");

    if !client.can_read(MASTER_DOCTYPE) {
        return Err(invalid(
            "Akun tidak memiliki akses baca Master Data Nasabah",
        ));
    }

    if !client.can_read(DOCTYPE) {
        return Err(invalid(
            "Akun tidak memiliki akses baca Somasi KSP",
        ));
    }

    if !client.can_create(DOCTYPE) {
        return Err(invalid(
            "Akun tidak memiliki izin membuat Somasi KSP",
        ));
    }

    println!("✓ Permission OK");

    let mut checked_master = HashSet::new();

    for row in rows {
        let payload = &row.payload;

        if checked_master.insert(payload.no_perjanjian.clone()) {
            let exists = master_record_exists(
                client,
                &payload.no_perjanjian,
            )
            .await?;

            if !exists {
                return Err(invalid(format!(
                    "Baris {}: Nomor perjanjian tidak ditemukan di Master Data Nasabah: {}",
                    row.csv_row,
                    payload.no_perjanjian
                )));
            }
        }

        let existing = existing_somasi(client, payload).await?;

        if !existing.is_empty() {
            return Err(invalid(format!(
                "Baris {}: Somasi dengan kombinasi data ini sudah ada. Dokumen: {}",
                row.csv_row,
                existing.join(", ")
            )));
        }

        println!(
            "✓ Baris {} | {}",
            row.csv_row,
            payload.no_perjanjian
        );
    }

    println!("✓ Seluruh preflight berhasil");
    println!("===============================");

    Ok(())
}

// ============================================================
// EXECUTION CONFIRMATION
// ============================================================

fn confirm_execution(total: usize) -> Result<bool, Box<dyn Error>> {
    let confirmation = format!("BUAT {total} SOMASI");

    println!();
    println!("PERHATIAN:");
    println!("Program akan membuat {total} dokumen Somasi KSP.");
    println!("Operasi ini tidak memiliki rollback otomatis.");
    println!();
    println!("Untuk melanjutkan, ketik persis:");
    println!("{confirmation}");
    print!("Konfirmasi: ");

    io::stdout().flush()?;

    let mut answer = String::new();

    let bytes = io::stdin().read_line(&mut answer)?;

    if bytes == 0 {
        return Ok(false);
    }

    Ok(answer.trim() == confirmation)
}

// ============================================================
// DOCUMENT CREATION
// ============================================================

async fn execute_rows(
    client: &RjssClient,
    rows: &[InputRow],
    writer: &mut csv::Writer<File>,
) -> Result<usize, Box<dyn Error>> {
    let mut created = 0;

    for (index, row) in rows.iter().enumerate() {
        let payload = &row.payload;

        print!(
            "[{}/{}] {} | {} | {} ... ",
            index + 1,
            rows.len(),
            payload.tipe_somasi,
            payload.no_perjanjian,
            payload.jangka_waktu
        );

        // create_doc merupakan operasi POST.
        // Jangan lanjutkan batch apabila hasilnya tidak jelas.
        match client.create_doc(DOCTYPE, payload).await {
            Ok(raw) => {
                let Some(doc_name) = extract_doc_name(&raw) else {
                    let result = Hasil {
                        baris_csv: row.csv_row,
                        no_perjanjian: payload.no_perjanjian.clone(),
                        tipe_somasi: payload.tipe_somasi.clone(),
                        jangka_waktu: payload.jangka_waktu.clone(),
                        status: "CREATED_UNCONFIRMED".to_string(),
                        doc_name: "-".to_string(),
                        error: "POST berhasil tetapi nama dokumen tidak ditemukan dalam respons. Batch dihentikan.".to_string(),
                    };

                    println!("WARNING: Respons tidak lengkap");

                    write_result(writer, &result)?;

                    return Err(invalid(
                        "Hasil pembuatan tidak dapat diverifikasi. Batch dihentikan.",
                    ));
                };

                let result = Hasil {
                    baris_csv: row.csv_row,
                    no_perjanjian: payload.no_perjanjian.clone(),
                    tipe_somasi: payload.tipe_somasi.clone(),
                    jangka_waktu: payload.jangka_waktu.clone(),
                    status: "CREATED".to_string(),
                    doc_name: doc_name.clone(),
                    error: String::new(),
                };

                write_result(writer, &result)?;

                println!("✓ {}", doc_name);

                created += 1;
            }

            Err(error) => {
                // Request gagal tidak selalu berarti server belum
                // membuat dokumen. Periksa kembali sebelum berhenti.
                let reconciliation = existing_somasi(client, payload).await;

                let (status, doc_name, detail) = match reconciliation {
                    Ok(names) if names.len() == 1 => (
                        "CREATED_UNCONFIRMED",
                        names[0].clone(),
                        "Dokumen ditemukan setelah request error.".to_string(),
                    ),

                    Ok(names) if names.len() > 1 => (
                        "DUPLICATE_POSSIBLE",
                        names.join(";"),
                        "Lebih dari satu dokumen ditemukan setelah request error.".to_string(),
                    ),

                    Ok(_) => (
                        "OUTCOME_UNKNOWN",
                        "-".to_string(),
                        "Dokumen tidak ditemukan saat pemeriksaan ulang. Hasil request tetap tidak dapat dipastikan.".to_string(),
                    ),

                    Err(check_error) => (
                        "OUTCOME_UNKNOWN",
                        "-".to_string(),
                        format!(
                            "Pemeriksaan ulang juga gagal: {check_error}"
                        ),
                    ),
                };

                let result = Hasil {
                    baris_csv: row.csv_row,
                    no_perjanjian: payload.no_perjanjian.clone(),
                    tipe_somasi: payload.tipe_somasi.clone(),
                    jangka_waktu: payload.jangka_waktu.clone(),
                    status: status.to_string(),
                    doc_name,
                    error: format!("{error}; {detail}"),
                };

                println!("✗ {}", error);

                write_result(writer, &result)?;

                eprintln!(
                    "\nBATCH DIHENTIKAN pada baris CSV {}.",
                    row.csv_row
                );

                eprintln!(
                    "Jangan langsung menjalankan ulang CSV yang sama."
                );

                return Err(invalid(format!(
                    "Hasil request tidak pasti. Periksa laporan dan JSS. Status: {status}"
                )));
            }
        }

        tokio::time::sleep(Duration::from_millis(500)).await;
    }

    Ok(created)
}

// ============================================================
// MAIN
// ============================================================

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let args = parse_args()?;

    // Seluruh CSV divalidasi sebelum koneksi JSS.
    let rows = read_rows(&args.input)?;

    validate_output_path(&args.input, &args.output)?;

    println!("========== SOMASI KSP ==========");
    println!("Input  : {}", args.input.display());
    println!("Output : {}", args.output.display());
    println!("Total  : {}", rows.len());
    println!("Mode   : {}", if args.execute {
        "EXECUTE"
    } else {
        "DRY-RUN"
    });
    println!("================================");

    // Default: dry-run. Tidak ada koneksi atau POST.
    if !args.execute {
        let mut writer = create_report(&args.output)?;

        println!("\nDRY-RUN: Tidak ada dokumen yang dibuat.\n");

        for row in &rows {
            let payload = &row.payload;

            println!(
                "[{}] {} | {} | {}",
                row.csv_row,
                payload.tipe_somasi,
                payload.no_perjanjian,
                payload.jangka_waktu
            );

            write_result(
                &mut writer,
                &Hasil {
                    baris_csv: row.csv_row,
                    no_perjanjian: payload.no_perjanjian.clone(),
                    tipe_somasi: payload.tipe_somasi.clone(),
                    jangka_waktu: payload.jangka_waktu.clone(),
                    status: "DRY_RUN".to_string(),
                    doc_name: String::new(),
                    error: String::new(),
                },
            )?;
        }

        println!("\n✓ Dry-run selesai");
        println!("✓ Laporan: {}", args.output.display());

        return Ok(());
    }

    // ========================================================
    // ENVIRONMENT SAFETY
    // ========================================================

    let mut config = ClientConfig::from_env()?;

    // Wajib HTTPS.
    if config.base_url.scheme() != "https" {
        return Err(invalid(
            "Execution hanya diperbolehkan melalui HTTPS",
        ));
    }

    // Jangan menerima sertifikat TLS yang tidak valid.
    if config.insecure_ssl {
        return Err(invalid(
            "JSS_INSECURE_SSL tidak boleh aktif untuk execution",
        ));
    }

    // Pastikan identitas instance JSS sudah dikunci.
    let expected_site = config
        .expected_sitename
        .as_deref()
        .unwrap_or("")
        .trim();

    if expected_site.is_empty() {
        return Err(invalid(
            "JSS_EXPECTED_SITENAME wajib diisi sebelum execution",
        ));
    }

    // Read-only guard harus dimatikan secara eksplisit
    // melalui environment untuk mengizinkan pembuatan dokumen.
    if config.readonly_guard {
        return Err(invalid(
            "Read-only guard masih aktif. \
             Set JSS_READONLY_GUARD=false secara eksplisit \
             sebelum execution.",
        ));
    }

    let mut client = RjssClient::new(config)?;

    client.authenticate().await?;

    println!(
        "\n✓ Login OK: {}",
        client.base_url()
    );

    if client.is_readonly_guard_on() {
        return Err(invalid(
            "Read-only guard masih aktif pada client",
        ));
    }

    // Verifikasi permission dan seluruh referensi.
    preflight(&client, &rows).await?;

    // Konfirmasi manual wajib.
    if !confirm_execution(rows.len())? {
        println!("\nDibatalkan. Tidak ada dokumen yang dibuat.");
        return Ok(());
    }

    // File dibuat setelah semua validasi dan konfirmasi.
    // create_new mencegah penimpaan laporan sebelumnya.
    let mut writer = create_report(&args.output)?;

    println!("\n========== EXECUTION ==========");

    let created = execute_rows(
        &client,
        &rows,
        &mut writer,
    )
    .await?;

    println!("\n========== SELESAI ==========");
    println!("Total   : {}", rows.len());
    println!("Created : {}", created);
    println!("Error   : {}", rows.len() - created);
    println!("Laporan : {}", args.output.display());
    println!("==============================");

    Ok(())
}
```
## ./src/bin/download_somasi_pdf.rs

```rust
use librjss::{ClientConfig, RjssClient};
use serde::Serialize;
use std::collections::HashSet;
use std::error::Error;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

const DOCTYPE: &str = "Somasi KSP";
const PRINT_FORMAT: &str = "Somasi KSP";

#[derive(Debug)]
struct DownloadItem {
    csv_row: usize,
    no_perjanjian: String,
    nama_nasabah: String,
    doc_name: String,
    source_status: String,
    filename: String,
}

#[derive(Debug, Serialize)]
struct DownloadResult {
    baris_csv: usize,
    no_perjanjian: String,
    nama_nasabah: String,
    doc_name: String,
    status: String,
    bytes: usize,
    file_path: String,
    error: String,
}

struct Args {
    input: PathBuf,
    output_dir: PathBuf,
    report: PathBuf,
    dry_run: bool,
}

fn invalid(message: impl Into<String>) -> Box<dyn Error> {
    Box::new(io::Error::new(
        ErrorKind::InvalidInput,
        message.into(),
    ))
}

// ============================================================
// ARGUMENTS
// ============================================================

fn usage() {
    println!(
        "Pemakaian:
  download_somasi_pdf <report.csv> [OPTIONS]

Options:
  --out <DIR>       Folder PDF (default: pdf_somasi)
  --report <FILE>   Laporan download
  --dry-run         Simulasi tanpa download
  -h, --help        Bantuan

Contoh:
  cargo run --release --bin download_somasi_pdf -- somasi_ksp_report.csv --dry-run

  cargo run --release --bin download_somasi_pdf -- somasi_ksp_report.csv

  cargo run --release --bin download_somasi_pdf -- somasi_ksp_report.csv --out pdf_somasi
"
    );
}

fn parse_args() -> Result<Args, Box<dyn Error>> {
    let mut args = std::env::args().skip(1);

    let mut input = None;
    let mut output_dir = PathBuf::from("pdf_somasi");
    let mut report = PathBuf::from("download_somasi_report.csv");
    let mut dry_run = false;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                usage();
                std::process::exit(0);
            }

            "--out" => {
                output_dir = PathBuf::from(
                    args.next().ok_or("--out membutuhkan nilai")?,
                );
            }

            "--report" => {
                report = PathBuf::from(
                    args.next().ok_or("--report membutuhkan nilai")?,
                );
            }

            "--dry-run" => {
                dry_run = true;
            }

            value if value.starts_with('-') => {
                return Err(invalid(format!(
                    "Argumen tidak dikenal: {value}"
                )));
            }

            value => {
                if input.replace(PathBuf::from(value)).is_some() {
                    return Err(invalid(
                        "Hanya satu file input CSV diperbolehkan",
                    ));
                }
            }
        }
    }

    let input = input.ok_or("--input CSV wajib diberikan")?;

    Ok(Args {
        input,
        output_dir,
        report,
        dry_run,
    })
}

// ============================================================
// CSV
// ============================================================

fn normalize_header(value: &str) -> String {
    let mut result = String::new();

    for ch in value
        .trim_start_matches('\u{feff}')
        .trim()
        .to_lowercase()
        .chars()
    {
        if ch.is_ascii_alphanumeric() {
            result.push(ch);
        } else if !result.is_empty() && !result.ends_with('_') {
            result.push('_');
        }
    }

    result.trim_matches('_').to_string()
}

fn column_index(
    headers: &[String],
    name: &str,
) -> Result<usize, Box<dyn Error>> {
    let matches: Vec<usize> = headers
        .iter()
        .enumerate()
        .filter_map(|(index, header)| {
            (header == name).then_some(index)
        })
        .collect();

    match matches.as_slice() {
        [index] => Ok(*index),

        [] => Err(invalid(format!(
            "Kolom CSV tidak ditemukan: {name}"
        ))),

        _ => Err(invalid(format!(
            "Header CSV duplikat: {name}"
        ))),
    }
}

// ============================================================
// FILENAME
// ============================================================

fn sanitize_customer_name(value: &str) -> Result<String, Box<dyn Error>> {
    let mut result = String::new();

    for ch in value.trim().chars().take(120) {
        match ch {
            '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|' => {
                result.push('-');
            }

            ch if ch.is_control() => {
                result.push('-');
            }

            ch if ch.is_whitespace() => {
                if !result.is_empty() && !result.ends_with(' ') {
                    result.push(' ');
                }
            }

            ch => {
                result.push(ch);
            }
        }
    }

    let result = result
        .trim()
        .trim_end_matches(['.', ' '])
        .to_string();

    if result.is_empty() {
        return Err(invalid("Nama nasabah kosong atau tidak valid"));
    }

    Ok(result)
}

fn build_filename(
    doc_name: &str,
    nama_nasabah: &str,
) -> Result<String, Box<dyn Error>> {
    // Contoh:
    // 0516/IB-DZH&P/JGD/XII/2026
    //
    // Hasil:
    // 0516

    let (no_urut, document_identifier) = doc_name
        .split_once('/')
        .ok_or_else(|| invalid(format!(
            "Format doc_name tidak valid: {doc_name}"
        )))?;

    let no_urut = no_urut.trim();

    if no_urut.is_empty()
        || !no_urut.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(invalid(format!(
            "Nomor urut tidak valid pada doc_name: {doc_name}"
        )));
    }

    if document_identifier.trim().is_empty() {
        return Err(invalid(format!(
            "Identitas dokumen tidak lengkap: {doc_name}"
        )));
    }

    let nama = sanitize_customer_name(nama_nasabah)?;

    Ok(format!(
        "{no_urut} SOMASI {nama}.pdf"
    ))
}

// ============================================================
// READ CSV
// ============================================================

fn read_items(
    path: &Path,
) -> Result<Vec<DownloadItem>, Box<dyn Error>> {
    if !path.is_file() {
        return Err(invalid(format!(
            "CSV tidak ditemukan: {}",
            path.display()
        )));
    }

    if !path
        .extension()
        .and_then(|value| value.to_str())
        .is_some_and(|value| value.eq_ignore_ascii_case("csv"))
    {
        return Err(invalid("Input harus berupa file CSV"));
    }

    let mut reader = csv::ReaderBuilder::new()
        .trim(csv::Trim::All)
        .flexible(false)
        .from_path(path)?;

    let headers: Vec<String> = reader
        .headers()?
        .iter()
        .map(normalize_header)
        .collect();

    let mut unique_headers = HashSet::new();

    for header in &headers {
        if header.is_empty() || !unique_headers.insert(header.clone()) {
            return Err(invalid(
                "Header CSV kosong atau duplikat",
            ));
        }
    }

    let no_idx = column_index(&headers, "no_perjanjian")?;
    let nama_idx = column_index(&headers, "nama_nasabah")?;
    let doc_idx = column_index(&headers, "doc_name")?;
    let status_idx = column_index(&headers, "status")?;

    let mut items = Vec::new();

    let mut unique_documents = HashSet::new();
    let mut unique_filenames = HashSet::new();

    for (index, record) in reader.records().enumerate() {
        let record = record?;
        let csv_row = index + 2;

        if record.iter().all(|value| value.trim().is_empty()) {
            continue;
        }

        let source_status = record
            .get(status_idx)
            .unwrap_or("")
            .trim()
            .to_uppercase();

        let no_perjanjian = record
            .get(no_idx)
            .unwrap_or("")
            .trim()
            .to_string();

        let nama_nasabah = record
            .get(nama_idx)
            .unwrap_or("")
            .trim()
            .to_string();

        let doc_name = record
            .get(doc_idx)
            .unwrap_or("")
            .trim()
            .to_string();

        let filename = if source_status == "CREATED" {
            if no_perjanjian.is_empty() {
                return Err(invalid(format!(
                    "Baris {csv_row}: No Perjanjian kosong"
                )));
            }

            if nama_nasabah.is_empty() {
                return Err(invalid(format!(
                    "Baris {csv_row}: Nama Nasabah kosong"
                )));
            }

            if doc_name.is_empty() || doc_name == "-" {
                return Err(invalid(format!(
                    "Baris {csv_row}: doc_name kosong"
                )));
            }

            if doc_name.chars().any(char::is_control) {
                return Err(invalid(format!(
                    "Baris {csv_row}: doc_name mengandung karakter kontrol"
                )));
            }

            if doc_name.chars().count() > 140 {
                return Err(invalid(format!(
                    "Baris {csv_row}: doc_name terlalu panjang"
                )));
            }

            if !unique_documents.insert(doc_name.clone()) {
                return Err(invalid(format!(
                    "Dokumen duplikat pada CSV: {doc_name}"
                )));
            }

            let filename = build_filename(
                &doc_name,
                &nama_nasabah,
            )?;

            if !unique_filenames.insert(filename.clone()) {
                return Err(invalid(format!(
                    "Nama file PDF duplikat: {filename}"
                )));
            }

            filename
        } else {
            String::new()
        };

        items.push(DownloadItem {
            csv_row,
            no_perjanjian,
            nama_nasabah,
            doc_name,
            source_status,
            filename,
        });
    }

    if items.is_empty() {
        return Err(invalid("CSV tidak memiliki data"));
    }

    Ok(items)
}

// ============================================================
// FILE SAFETY
// ============================================================

fn is_pdf(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }

    let header = &bytes[..bytes.len().min(1024)];

    header
        .windows(5)
        .any(|window| window == b"%PDF-")
}

fn write_pdf(
    path: &Path,
    bytes: &[u8],
) -> Result<(), io::Error> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;

    let result = file
        .write_all(bytes)
        .and_then(|_| file.sync_all());

    if let Err(error) = result {
        drop(file);
        let _ = fs::remove_file(path);

        return Err(error);
    }

    Ok(())
}

// ============================================================
// REPORT PATH
// ============================================================

fn available_report_path(
    requested: &Path,
    input: &Path,
) -> Result<PathBuf, Box<dyn Error>> {
    let parent = requested
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));

    fs::create_dir_all(parent)?;

    let canonical_parent = fs::canonicalize(parent)?;
    let input_absolute = fs::canonicalize(input)?;

    let filename = requested
        .file_name()
        .ok_or("Nama laporan tidak valid")?;

    let original = canonical_parent.join(filename);

    if original == input_absolute {
        return Err(invalid(
            "File input dan laporan tidak boleh sama",
        ));
    }

    if !original.exists() {
        return Ok(original);
    }

    let stem = requested
        .file_stem()
        .and_then(|value| value.to_str())
        .ok_or("Nama laporan tidak valid")?;

    let extension = requested
        .extension()
        .and_then(|value| value.to_str());

    for number in 1..=9999 {
        let filename = match extension {
            Some(extension) if !extension.is_empty() => {
                format!("{stem}_{number:03}.{extension}")
            }

            _ => {
                format!("{stem}_{number:03}")
            }
        };

        let candidate = canonical_parent.join(filename);

        if candidate == input_absolute {
            return Err(invalid(
                "File laporan tidak boleh sama dengan file input",
            ));
        }

        if !candidate.exists() {
            return Ok(candidate);
        }
    }

    Err(invalid(
        "Tidak dapat menemukan nama file laporan yang tersedia",
    ))
}

// ============================================================
// REPORT
// ============================================================

fn create_report(
    path: &Path,
) -> Result<csv::Writer<File>, Box<dyn Error>> {
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;

    let mut writer = csv::WriterBuilder::new()
        .has_headers(false)
        .from_writer(file);

    writer.write_record([
        "baris_csv",
        "no_perjanjian",
        "nama_nasabah",
        "doc_name",
        "status",
        "bytes",
        "file_path",
        "error",
    ])?;

    writer.flush()?;

    Ok(writer)
}

fn save_result(
    writer: &mut csv::Writer<File>,
    result: &DownloadResult,
) -> Result<(), Box<dyn Error>> {
    writer.serialize(result)?;
    writer.flush()?;

    Ok(())
}

fn save_item_result(
    writer: &mut csv::Writer<File>,
    item: &DownloadItem,
    status: &str,
    bytes: usize,
    file_path: &str,
    error: &str,
) -> Result<(), Box<dyn Error>> {
    let result = DownloadResult {
        baris_csv: item.csv_row,
        no_perjanjian: item.no_perjanjian.clone(),
        nama_nasabah: item.nama_nasabah.clone(),
        doc_name: item.doc_name.clone(),
        status: status.to_string(),
        bytes,
        file_path: file_path.to_string(),
        error: error.to_string(),
    };

    save_result(writer, &result)
}

// ============================================================
// MAIN DOWNLOAD
// ============================================================

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let args = parse_args()?;

    let items = read_items(&args.input)?;

    let report_path = available_report_path(
        &args.report,
        &args.input,
    )?;

    println!("========== DOWNLOAD SOMASI ==========");
    println!("Input  : {}", args.input.display());
    println!("Output : {}", args.output_dir.display());
    println!("Total  : {}", items.len());

    println!(
        "Mode   : {}",
        if args.dry_run {
            "DRY-RUN"
        } else {
            "DOWNLOAD"
        }
    );

    println!("======================================");

    // --------------------------------------------------------
    // DRY RUN
    // --------------------------------------------------------

    if args.dry_run {
        let mut writer = create_report(&report_path)?;

        for item in &items {
            let status = if item.source_status == "CREATED" {
                println!(
                    "[{}] {} -> {}",
                    item.csv_row,
                    item.no_perjanjian,
                    item.filename,
                );

                "DRY_RUN"
            } else {
                "SKIPPED_SOURCE_STATUS"
            };

            save_item_result(
                &mut writer,
                item,
                status,
                0,
                "",
                "",
            )?;
        }

        println!("\n✓ Dry-run selesai");
        println!("✓ Laporan: {}", report_path.display());

        return Ok(());
    }

    // --------------------------------------------------------
    // ENVIRONMENT SAFETY
    // --------------------------------------------------------

    fs::create_dir_all(&args.output_dir)?;

    let mut config = ClientConfig::from_env()?;

    if config.base_url.scheme() != "https" {
        return Err(invalid(
            "Download hanya diperbolehkan melalui HTTPS",
        ));
    }

    if config.insecure_ssl {
        return Err(invalid(
            "JSS_INSECURE_SSL tidak boleh aktif",
        ));
    }

    let expected_site = config
        .expected_sitename
        .as_deref()
        .unwrap_or("")
        .trim();

    if expected_site.is_empty() {
        return Err(invalid(
            "JSS_EXPECTED_SITENAME wajib dikonfigurasi",
        ));
    }

    // Download hanya menggunakan GET.
    // Read-only guard tetap aktif.
    config.readonly_guard = true;

    let mut client = RjssClient::new(config)?;

    client.authenticate().await?;

    println!("\n✓ Login OK");

    println!(
        "✓ Read-only guard: {}",
        client.is_readonly_guard_on()
    );

    if !client.can_read(DOCTYPE) {
        return Err(invalid(
            "Akun tidak memiliki akses baca Somasi KSP",
        ));
    }

    println!("✓ Permission OK");

    // Laporan dibuat sebelum download dimulai.
    let mut writer = create_report(&report_path)?;

    let mut downloaded = 0usize;
    let mut skipped = 0usize;
    let mut failed = 0usize;

    // --------------------------------------------------------
    // PROCESS
    // --------------------------------------------------------

    for (index, item) in items.iter().enumerate() {
        if item.source_status != "CREATED" {
            println!(
                "[{}/{}] SKIP: {} ({})",
                index + 1,
                items.len(),
                item.no_perjanjian,
                item.source_status,
            );

            skipped += 1;

            save_item_result(
                &mut writer,
                item,
                "SKIPPED_SOURCE_STATUS",
                0,
                "",
                "",
            )?;

            continue;
        }

        let path = args.output_dir.join(&item.filename);

        print!(
            "[{}/{}] {} ... ",
            index + 1,
            items.len(),
            item.filename,
        );

        // Jangan download ulang jika file sudah tersedia.
        if path.exists() {
            println!("SKIP: file sudah ada");

            skipped += 1;

            save_item_result(
                &mut writer,
                item,
                "SKIPPED_EXISTS",
                0,
                &path.display().to_string(),
                "",
            )?;

            continue;
        }

        // Gunakan doc_name lengkap untuk meminta PDF ke JSS.
        //
        // Contoh:
        // 0516/IB-DZH&P/JGD/XII/2026
        //
        // Bukan:
        // 0516

        let result = client
            .download_pdf_kartu_piutang(
                DOCTYPE,
                &item.doc_name,
                PRINT_FORMAT,
                true,
            )
            .await;

        match result {
            Ok(bytes) => {
                if !is_pdf(&bytes) {
                    println!("ERROR: respons bukan PDF");

                    failed += 1;

                    save_item_result(
                        &mut writer,
                        item,
                        "INVALID_PDF",
                        bytes.len(),
                        "",
                        "Respons server bukan file PDF yang valid",
                    )?;
                } else {
                    match write_pdf(&path, &bytes) {
                        Ok(()) => {
                            println!(
                                "✓ {} bytes",
                                bytes.len(),
                            );

                            downloaded += 1;

                            save_item_result(
                                &mut writer,
                                item,
                                "DOWNLOADED",
                                bytes.len(),
                                &path.display().to_string(),
                                "",
                            )?;
                        }

                        Err(error)
                            if error.kind() == ErrorKind::AlreadyExists =>
                        {
                            println!(
                                "SKIP: file sudah dibuat proses lain"
                            );

                            skipped += 1;

                            save_item_result(
                                &mut writer,
                                item,
                                "SKIPPED_EXISTS",
                                0,
                                &path.display().to_string(),
                                "",
                            )?;
                        }

                        Err(error) => {
                            println!("ERROR: {}", error);

                            failed += 1;

                            save_item_result(
                                &mut writer,
                                item,
                                "FILE_ERROR",
                                bytes.len(),
                                "",
                                &error.to_string(),
                            )?;
                        }
                    }
                }
            }

            Err(error) => {
                println!("ERROR: {}", error);

                failed += 1;

                save_item_result(
                    &mut writer,
                    item,
                    "DOWNLOAD_ERROR",
                    0,
                    "",
                    &error.to_string(),
                )?;
            }
        }

        tokio::time::sleep(Duration::from_millis(300)).await;
    }

    // --------------------------------------------------------
    // SUMMARY
    // --------------------------------------------------------

    println!("\n========== RINGKASAN ==========");
    println!("Total      : {}", items.len());
    println!("Downloaded : {}", downloaded);
    println!("Skipped    : {}", skipped);
    println!("Failed     : {}", failed);
    println!("Folder     : {}", args.output_dir.display());
    println!("Laporan    : {}", report_path.display());
    println!("===============================");

    Ok(())
}
```
## ./LICENSE

```
MIT License

Copyright (c) 2026 mroczect <mroczect@proton.me>

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```
## ./tests/fixtures/real_app_page.html

```html
<!doctype html>
<html data-theme-mode="light" data-theme="light" dir="ltr" lang="en">
  <head>
    <meta charset="UTF-8" />
    <meta name="theme-color" content="#0089FF" />
    <meta name="msapplication-navbutton-color" content="#0089FF" />
    <meta name="apple-mobile-web-app-status-bar-style" content="#0089FF" />
    <meta content="text/html;charset=utf-8" http-equiv="Content-Type" />
    <meta content="utf-8" http-equiv="encoding" />
    <meta name="author" content="" />
    <meta
      name="viewport"
      content="width=device-width, initial-scale=1.0,
			maximum-scale=1.0, minimum-scale=1.0, user-scalable=no, minimal-ui"
    />
    <meta name="apple-mobile-web-app-capable" content="yes" />
    <meta name="apple-mobile-web-app-status-bar-style" content="white" />
    <meta name="mobile-web-app-capable" content="yes" />
    <title>Juragan Subsystem</title>
    <link rel="shortcut icon" href="/files/JSS.png" type="image/x-icon" />
    <link rel="icon" href="/files/JSS.png" type="image/x-icon" />
    <link
      type="text/css"
      rel="stylesheet"
      href="/assets/frappe/dist/css/desk.bundle.Z42LTNRZ.css"
    />
    <link
      type="text/css"
      rel="stylesheet"
      href="/assets/frappe/dist/css/report.bundle.DHXNL6F5.css"
    />
  </head>
  <body>
    <div class="centered splash">
      <img src="/files/JSS.png" style="width: auto; max-width: 200px" />
    </div>
    <div class="main-section">
      <header></header>
      <div id="body"></div>
      <footer></footer>
    </div>
    <div id="all-symbols" style="display: none"></div>
    <div id="build-events-overlay"></div>
    <script type="text/javascript">
      window._version_number = "1784176360.6704996";
      window.app = true;
      window.dev_server = 0;

      if (!window.frappe) window.frappe = {};

      frappe.boot = {
        user: {
          creation: "2026-05-29 11:05:40.637428",
          desk_theme: "Light",
          code_editor_type: "vscode",
          document_follow_notify: 0,
          email: "johndoe@example.com",
          email_signature: null,
          first_name: "John Doe",
          language: "en",
          last_name: null,
          mute_sounds: 0,
          show_absolute_datetime_in_timeline: 0,
          send_me_a_copy: 0,
          user_type: "System User",
          onboarding_status: {},
          default_workspace: null,
          name: "johndoe@example.com",
          roles: ["Admin Coll", "All User", "All", "Guest", "Desk User"],
          user_permissions: {},
          impersonated_by: null,
        },
        sitename: "testsite.example.com",
        sysdefaults: {
          default_app: "juragan",
          time_zone: "Asia/Jakarta",
        },
        user_info: {
          "johndoe@example.com": {
            fullname: "John Doe",
            image: null,
            name: "johndoe@example.com",
            email: "johndoe@example.com",
            time_zone: "Asia/Jakarta",
          },
        },
        versions: {
          frappe: "16.0.0-dev",
          juragan: "0.0.1",
        },
        lang_dict: {
          en: "English",
        },
        lang: "en",
        sidebar_pages: {
          pages: [],
          has_access: false,
          has_create_access: false,
        },
        navbar_settings: null,
        page_info: {},
        frequently_visited_links: [],
        developer_mode: 0,
        read_only: false,
        desk_theme: "Light",
      };
      frappe._messages = frappe.boot["__messages"];
      frappe.csrf_token = "abcdef1234567890abcdef1234567890abcdef12";
    </script>
  </body>
</html>
```
## ./tests/api_auth_tests.rs

```rust
use librjss::api::auth::AuthEndpoints;
use reqwest::Url;

struct TestEndpoints;
impl AuthEndpoints for TestEndpoints {}

#[test]
fn test_login_url() {
    let base = Url::parse("https://example.com").unwrap();
    let url = TestEndpoints::login_url(&base).unwrap();
    assert_eq!(url.as_str(), "https://example.com/api/method/login");

    let base_trailing = Url::parse("https://example.com/").unwrap();
    let url2 = TestEndpoints::login_url(&base_trailing).unwrap();
    assert_eq!(url2.as_str(), "https://example.com/api/method/login");
}

#[test]
fn test_logout_url() {
    let base = Url::parse("https://example.com").unwrap();
    let url = TestEndpoints::logout_url(&base).unwrap();
    assert_eq!(url.as_str(), "https://example.com/api/method/logout");
}

#[test]
fn test_csrf_token_url() {
    let base = Url::parse("https://example.com").unwrap();
    let url = TestEndpoints::csrf_token_url(&base).unwrap();
    assert_eq!(
        url.as_str(),
        "https://example.com/api/method/frappe.auth.get_csrf_token"
    );
}

#[test]
fn test_get_logged_user_url() {
    let base = Url::parse("https://example.com").unwrap();
    let url = TestEndpoints::get_logged_user_url(&base).unwrap();
    assert_eq!(
        url.as_str(),
        "https://example.com/api/method/frappe.auth.get_logged_user"
    );
}

#[test]
fn test_app_page_url() {
    let base = Url::parse("https://example.com").unwrap();
    let url = TestEndpoints::app_page_url(&base).unwrap();
    assert_eq!(url.as_str(), "https://example.com/app");
}
```
## ./tests/error_tests.rs

```rust
use http::StatusCode;
use librjss::handler::error::JssError;

#[test]
fn test_error_display() {
    let e = JssError::Config("bad config".into());
    assert_eq!(format!("{}", e), "Invalid configuration: bad config");

    let e = JssError::Auth("denied".into());
    assert_eq!(format!("{}", e), "Authentication failed: denied");

    let e = JssError::SitenameMismatch {
        expected: "a".into(),
        actual: "b".into(),
    };
    assert!(format!("{}", e).contains("Sitename mismatch"));

    let e = JssError::RateLimited {
        retry_after: Some(30),
    };
    assert!(format!("{}", e).contains("retry after"));
}

#[test]
fn test_error_status_code() {
    assert_eq!(
        JssError::Config("".into()).status_code(),
        StatusCode::INTERNAL_SERVER_ERROR
    );
    assert_eq!(
        JssError::Auth("".into()).status_code(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        JssError::NotAuthenticated.status_code(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        JssError::RateLimited { retry_after: None }.status_code(),
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(
        JssError::Parse("".into()).status_code(),
        StatusCode::INTERNAL_SERVER_ERROR
    );
    assert_eq!(
        JssError::Internal("".into()).status_code(),
        StatusCode::INTERNAL_SERVER_ERROR
    );
}

#[tokio::test]
async fn test_network_from_reqwest() {
    let result = reqwest::get("http://127.0.0.1:1").await;
    assert!(result.is_err());
    let reqwest_err = result.unwrap_err();
    let e: JssError = reqwest_err.into();
    assert!(matches!(e, JssError::Network(_)));
}

#[test]
fn test_from_api_response_valid_frappe_error() {
    let body = r#"{"exc_type":"ValidationError","exc":"Invalid data"}"#;
    let err = JssError::from_api_response(StatusCode::BAD_REQUEST, body);
    match err {
        JssError::ApiError {
            exc_type,
            message,
            status,
        } => {
            assert_eq!(exc_type, "ValidationError");
            assert_eq!(message, "Invalid data");
            assert_eq!(status, StatusCode::BAD_REQUEST);
        }
        _ => panic!("Expected ApiError"),
    }
}

#[test]
fn test_from_api_response_with_server_messages() {
    let body = r#"{"_server_messages":"[\"Error message\"]"}"#;
    let err = JssError::from_api_response(StatusCode::INTERNAL_SERVER_ERROR, body);
    match err {
        JssError::ApiError { message, .. } => {
            assert!(message.contains("Error message"));
        }
        _ => panic!("Expected ApiError"),
    }
}

#[test]
fn test_from_api_response_fallback() {
    let body = "plain text error";
    let err = JssError::from_api_response(StatusCode::INTERNAL_SERVER_ERROR, body);
    match err {
        JssError::Http { status, body } => {
            assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
            assert_eq!(body, "plain text error");
        }
        _ => panic!("Expected Http error"),
    }
}
```
## ./tests/types_tests.rs

```rust
use librjss::handler::types::*;
use serde_json::json;

#[test]
fn test_login_api_response_with_full_name() {
    let data = json!({
        "message": {
            "sid": "abc123",
            "full_name": "John Doe"
        }
    });
    let resp: LoginApiResponse = serde_json::from_value(data).unwrap();
    assert_eq!(resp.message.sid, "abc123");
    assert_eq!(resp.message.full_name, Some("John Doe".into()));
}

#[test]
fn test_login_api_response_without_full_name() {
    let data = json!({
        "message": {
            "sid": "abc123"
        }
    });
    let resp: LoginApiResponse = serde_json::from_value(data).unwrap();
    assert_eq!(resp.message.full_name, None);
}

#[test]
fn test_login_api_response_invalid() {
    let data = json!({"message": "not_an_object"});
    let result = serde_json::from_value::<LoginApiResponse>(data);
    assert!(result.is_err());
    let err = result.unwrap_err();
    assert!(
        err.to_string().contains("invalid type"),
        "Unexpected error message: {}",
        err
    );
}

#[test]
fn test_user_info() {
    let data = json!({
        "message": {
            "name": "admin",
            "email": "admin@example.com",
            "roles": ["System Manager", "Employee"]
        }
    });
    let info: UserInfo = serde_json::from_value(data).unwrap();
    assert_eq!(info.message.name, "admin");
    assert_eq!(info.message.email, Some("admin@example.com".into()));
    assert_eq!(info.message.roles.len(), 2);
}

#[test]
fn test_user_info_missing_email() {
    let data = json!({
        "message": {
            "name": "admin",
            "roles": []
        }
    });
    let info: UserInfo = serde_json::from_value(data).unwrap();
    assert_eq!(info.message.email, None);
}

#[test]
fn test_frappe_boot_default() {
    let data = json!({});
    let boot: FrappeBoot = serde_json::from_value(data).unwrap();
    assert_eq!(boot.sitename, "");
    assert_eq!(boot.csrf_token, "");
    assert!(boot.user.name.is_empty());
}

#[test]
fn test_frappe_boot_with_permissions() {
    let data = json!({
        "user": {
            "name": "testuser",
            "full_name": "Test User",
            "roles": ["System Manager"],
            "can_read": ["ToDo", "Customer"],
            "can_write": ["ToDo"]
        },
        "sitename": "testsite",
        "csrf_token": "test_csrf",
        "can_read": ["ToDo", "Customer"],
        "all_reports": {
            "Test Report": {
                "title": "Test Report",
                "ref_doctype": "ToDo",
                "report_type": "Script Report"
            }
        },
        "dashboards": [{"name": "My Dashboard"}],
        "single_types": ["System Settings"],
        "calendars": ["Event"],
        "treeviews": []
    });
    let boot: FrappeBoot = serde_json::from_value(data).unwrap();
    assert_eq!(boot.sitename, "testsite");
    assert_eq!(boot.csrf_token, "test_csrf");
    assert_eq!(boot.user.can_read.len(), 2);
    assert_eq!(boot.all_reports.len(), 1);
    assert_eq!(boot.dashboards.len(), 1);
    assert_eq!(boot.single_types.len(), 1);
    assert_eq!(boot.calendars.len(), 1);
}

#[test]
fn test_frappe_boot_with_new_fields() {
    let data = json!({
        "user": {
            "name": "test",
            "full_name": "Test User",
            "roles": ["Admin"]
        },
        "sitename": "test",
        "csrf_token": "token",
        "user_info": {
            "test@test.com": {
                "fullname": "Test User",
                "email": "test@test.com",
                "image": null,
                "name": "test",
                "time_zone": "Asia/Jakarta"
            }
        },
        "sidebar_pages": {
            "pages": [],
            "has_access": true,
            "has_create_access": false
        },
        "navbar_settings": {
            "settings_dropdown": [],
            "help_dropdown": []
        },
        "versions": {
            "frappe": "16.0.0"
        },
        "lang_dict": {
            "en": "English"
        },
        "lang": "en",
        "timezone_info": {},
        "page_info": {
            "desktop": {
                "title": "Desktop"
            }
        },
        "frequently_visited_links": [
            {"route": "/app", "count": 5}
        ],
        "developer_mode": 1,
        "read_only": false,
        "socketio_port": 9000,
        "desk_settings": {},
        "desk_theme": "Light"
    });

    let boot: FrappeBoot = serde_json::from_value(data).unwrap();
    assert_eq!(boot.user_info.len(), 1);
    assert!(boot.sidebar_pages.has_access);
    assert_eq!(boot.versions.get("frappe").unwrap(), "16.0.0");
    assert_eq!(boot.frequently_visited_links.len(), 1);
    assert_eq!(boot.developer_mode, 1);
    assert!(!boot.read_only);
    assert_eq!(boot.desk_theme.unwrap(), "Light");
}
```
## ./tests/client_tests.rs

```rust
use librjss::RjssClient;
use librjss::handler::config::{AuthMode, ClientConfig};
use librjss::handler::error::JssError;
use reqwest::Url;
use secrecy::{ExposeSecret, SecretString};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn session_auth(email: &str, password: &str) -> AuthMode {
    AuthMode::Session {
        email: SecretString::new(Box::from(email.to_string())),
        password: SecretString::new(Box::from(password.to_string())),
    }
}

fn token_auth(api_key: &str, api_secret: &str) -> AuthMode {
    AuthMode::Token {
        api_key: api_key.to_string(),
        api_secret: SecretString::new(Box::from(api_secret.to_string())),
    }
}

async fn setup_client(server: &MockServer, auth_mode: AuthMode) -> RjssClient {
    let config = ClientConfig {
        base_url: Url::parse(&server.uri()).unwrap(),
        auth_mode,
        expected_sitename: None,
        required_roles: vec![],
        timeout_secs: 5,
        max_retries: 1,
        user_agent: "test".into(),
        insecure_ssl: true,
        readonly_guard: false,
    };
    RjssClient::new(config).unwrap()
}

async fn mock_login_and_app(server: &MockServer) {
    Mock::given(method("POST"))
        .and(path("/api/method/login"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string("{\"message\":\"Logged In\",\"full_name\":\"Test User\"}"),
        )
        .mount(server)
        .await;

    Mock::given(method("GET"))
        .and(path("/app"))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            r#"<html>
            <script>frappe.csrf_token = "mock_csrf_token";</script>
            <script>
            frappe.boot = {
                "user": {
                    "name": "test@example.com",
                    "full_name": "Test User",
                    "roles": ["System Manager"],
                    "can_read": ["ToDo"]
                },
                "sitename": "testsite",
                "csrf_token": "mock_csrf_token",
                "user_info": {},
                "sidebar_pages": {"pages": [], "has_access": false, "has_create_access": false},
                "navbar_settings": null,
                "versions": {"frappe": "16.0.0"},
                "lang_dict": {},
                "lang": "en",
                "page_info": {},
                "frequently_visited_links": [],
                "developer_mode": 0,
                "read_only": false,
                "desk_theme": "Light"
            };
            </script>
            </html>"#,
        ))
        .mount(server)
        .await;
}

#[tokio::test]
async fn test_authenticate_session_success() {
    let server = MockServer::start().await;
    mock_login_and_app(&server).await;

    let mut client = setup_client(&server, session_auth("user", "pass")).await;
    client.authenticate().await.unwrap();

    let info = client.session_info().unwrap();
    assert_eq!(info.full_name, Some("Test User".into()));
    assert_eq!(info.sitename, "testsite");
    assert_eq!(info.roles, vec!["System Manager"]);
    assert_eq!(info.csrf_token.expose_secret(), "mock_csrf_token");
}

#[tokio::test]
async fn test_authenticate_token_mode() {
    let server = MockServer::start().await;
    let mut client = setup_client(&server, token_auth("key", "secret")).await;

    client.authenticate().await.unwrap();
    let info = client.session_info().unwrap();
    assert_eq!(info.sid.expose_secret(), "token-mode");
}

#[tokio::test]
async fn test_authenticate_rate_limited() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/api/method/login"))
        .respond_with(ResponseTemplate::new(429))
        .mount(&server)
        .await;

    let mut client = setup_client(&server, session_auth("user", "pass")).await;
    let result = client.authenticate().await;
    assert!(matches!(result, Err(JssError::RateLimited { .. })));
}

#[tokio::test]
async fn test_authenticate_login_http_error() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/api/method/login"))
        .respond_with(ResponseTemplate::new(403).set_body_string("Forbidden"))
        .mount(&server)
        .await;

    let mut client = setup_client(&server, session_auth("user", "pass")).await;
    let result = client.authenticate().await;
    assert!(matches!(result, Err(JssError::Auth(_))));
}

#[tokio::test]
async fn test_authenticated_get_success() {
    let server = MockServer::start().await;
    mock_login_and_app(&server).await;

    Mock::given(method("GET"))
        .and(path("/api/resource/test"))
        .respond_with(ResponseTemplate::new(200).set_body_string("resource data"))
        .mount(&server)
        .await;

    let mut client = setup_client(&server, session_auth("user", "pass")).await;
    client.authenticate().await.unwrap();

    let body = client
        .authenticated_get("/api/resource/test")
        .await
        .unwrap();
    assert_eq!(body, "resource data");
}

#[tokio::test]
async fn test_authenticated_post_with_csrf() {
    let server = MockServer::start().await;
    mock_login_and_app(&server).await;

    Mock::given(method("POST"))
        .and(path("/api/resource/test"))
        .and(wiremock::matchers::header(
            "X-Frappe-CSRF-Token",
            "mock_csrf_token",
        ))
        .respond_with(ResponseTemplate::new(200).set_body_string("created"))
        .mount(&server)
        .await;

    let mut client = setup_client(&server, session_auth("user", "pass")).await;
    client.authenticate().await.unwrap();

    let body = client
        .authenticated_post("/api/resource/test", "{}")
        .await
        .unwrap();
    assert_eq!(body, "created");
}

#[tokio::test]
async fn test_authenticated_request_path_traversal() {
    let server = MockServer::start().await;
    let client = setup_client(&server, token_auth("k", "s")).await;
    let result = client.authenticated_get("/../etc/passwd").await;
    assert!(matches!(result, Err(JssError::Validation(_))));
}

#[tokio::test]
async fn test_logout_success() {
    let server = MockServer::start().await;
    mock_login_and_app(&server).await;

    Mock::given(method("POST"))
        .and(path("/api/method/logout"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;

    let mut client = setup_client(&server, session_auth("user", "pass")).await;
    client.authenticate().await.unwrap();
    assert!(client.session_info().is_some());

    client.logout().await.unwrap();
    assert!(client.session_info().is_none());
}

#[tokio::test]
async fn test_logout_not_authenticated() {
    let server = MockServer::start().await;
    let mut client = setup_client(&server, session_auth("user", "pass")).await;
    let result = client.logout().await;
    assert!(matches!(result, Err(JssError::NotAuthenticated)));
}

#[tokio::test]
async fn test_ensure_session_valid() {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/api/method/frappe.auth.get_logged_user"))
        .respond_with(ResponseTemplate::new(200).set_body_string("{}"))
        .mount(&server)
        .await;

    mock_login_and_app(&server).await;

    let mut client = setup_client(&server, session_auth("user", "pass")).await;
    client.authenticate().await.unwrap();

    client.ensure_session().await.unwrap();
}

#[tokio::test]
async fn test_boot_data_public_api() {
    let server = MockServer::start().await;
    mock_login_and_app(&server).await;
    let mut client = setup_client(&server, session_auth("user", "pass")).await;
    client.authenticate().await.unwrap();

    assert!(client.boot().is_some());
    assert!(!client.is_developer_mode());
    assert!(!client.is_read_only());
    assert!(client.frequent_links().unwrap().is_empty());
    assert_eq!(client.versions().unwrap().get("frappe").unwrap(), "16.0.0");
}
```
## ./tests/env_tests.rs

```rust
use librjss::handler::config::{AuthMode, ClientConfig};
use secrecy::SecretString;
use url::Url;

fn make_config(scheme: &str, insecure: bool, email: &str, password: &str) -> ClientConfig {
    ClientConfig {
        base_url: Url::parse(&format!("{}://example.com", scheme)).unwrap(),
        auth_mode: AuthMode::Session {
            email: SecretString::new(Box::from(email.to_string())),
            password: SecretString::new(Box::from(password.to_string())),
        },
        expected_sitename: None,
        required_roles: vec![],
        timeout_secs: 30,
        max_retries: 3,
        user_agent: "test".into(),
        insecure_ssl: insecure,
        readonly_guard: false,
    }
}

#[test]
fn test_https_required() {
    let cfg = make_config("http", false, "a@b.com", "pass");
    assert!(cfg.validate().is_err());
}

#[test]
fn test_http_allowed_when_insecure() {
    let cfg = make_config("http", true, "a@b.com", "pass");
    assert!(cfg.validate().is_ok());
}

#[test]
fn test_https_always_ok() {
    let cfg = make_config("https", false, "a@b.com", "pass");
    assert!(cfg.validate().is_ok());
}

#[test]
fn test_empty_email() {
    let cfg = make_config("https", false, "", "pass");
    assert!(cfg.validate().is_err());
}

#[test]
fn test_empty_password() {
    let cfg = make_config("https", false, "a@b.com", "");
    assert!(cfg.validate().is_err());
}

#[test]
fn test_token_mode_no_validation() {
    let cfg = ClientConfig {
        base_url: Url::parse("http://example.com").unwrap(),
        auth_mode: AuthMode::Token {
            api_key: "key".into(),
            api_secret: SecretString::new(Box::from("secret".to_string())),
        },
        expected_sitename: None,
        required_roles: vec![],
        timeout_secs: 10,
        max_retries: 1,
        user_agent: "test".into(),
        insecure_ssl: true,
        readonly_guard: false,
    };
    assert!(cfg.validate().is_ok());
}
```
## ./tests/file_tests.rs

```rust
use librjss::RjssClient;
use librjss::handler::config::{AuthMode, ClientConfig};
use reqwest::Url;
use secrecy::SecretString;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn session_auth(email: &str, password: &str) -> AuthMode {
    AuthMode::Session {
        email: SecretString::new(Box::from(email.to_string())),
        password: SecretString::new(Box::from(password.to_string())),
    }
}

async fn setup_client(server: &MockServer) -> RjssClient {
    let config = ClientConfig {
        base_url: Url::parse(&server.uri()).unwrap(),
        auth_mode: session_auth("user", "pass"),
        expected_sitename: None,
        required_roles: vec![],
        timeout_secs: 1,
        max_retries: 1,
        user_agent: "test".into(),
        insecure_ssl: true,
        readonly_guard: false,
    };
    RjssClient::new(config).unwrap()
}

async fn mock_login_and_app(server: &MockServer) {
    Mock::given(method("POST"))
        .and(path("/api/method/login"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string("{\"message\":\"Logged In\",\"full_name\":\"Test User\"}"),
        )
        .mount(server)
        .await;

    Mock::given(method("GET"))
        .and(path("/app"))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            r#"<html>
            <script>frappe.csrf_token = "mock_csrf_token";</script>
            <script>
            frappe.boot = {
                "user": { "name": "t","full_name":"T","roles":["R"],"can_read":["ToDo"] },
                "sitename": "t","csrf_token": "mock_csrf_token",
                "user_info": {},
                "sidebar_pages": {"pages":[],"has_access":false,"has_create_access":false},
                "navbar_settings": null,
                "versions": {"frappe":"16"},
                "lang_dict": {},"lang":"en",
                "page_info": {},
                "frequently_visited_links": [],
                "developer_mode": 0, "read_only": false, "desk_theme": "Light"
            };
            </script></html>"#,
        ))
        .mount(server)
        .await;
}

#[tokio::test]
async fn test_upload_file() {
    let server = MockServer::start().await;
    mock_login_and_app(&server).await;

    Mock::given(method("POST"))
        .and(path("/api/method/upload_file"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string(r#"{"file_url":"/files/test.png"}"#),
        )
        .mount(&server)
        .await;

    let mut client = setup_client(&server).await;
    client.authenticate().await.unwrap();

    let result = client
        .upload_file("test.png", vec![1, 2, 3], "ToDo", "doc123", "image")
        .await
        .unwrap();
    assert!(result.contains("file_url"));
}
```
## ./tests/report_tests.rs

```rust
use librjss::RjssClient;
use librjss::handler::config::{AuthMode, ClientConfig};
use reqwest::Url;
use secrecy::SecretString;
use wiremock::matchers::{body_string_contains, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn session_auth(email: &str, password: &str) -> AuthMode {
    AuthMode::Session {
        email: SecretString::new(Box::from(email.to_string())),
        password: SecretString::new(Box::from(password.to_string())),
    }
}

async fn setup_client(server: &MockServer) -> RjssClient {
    let config = ClientConfig {
        base_url: Url::parse(&server.uri()).unwrap(),
        auth_mode: session_auth("user", "pass"),
        expected_sitename: None,
        required_roles: vec![],
        timeout_secs: 5,
        max_retries: 1,
        user_agent: "test".into(),
        insecure_ssl: true,
        readonly_guard: false,
    };
    RjssClient::new(config).unwrap()
}

async fn mock_login_and_app(server: &MockServer) {
    Mock::given(method("POST"))
        .and(path("/api/method/login"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string("{\"message\":\"Logged In\",\"full_name\":\"Test User\"}"),
        )
        .mount(server)
        .await;

    Mock::given(method("GET"))
        .and(path("/app"))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            r#"<html>
            <script>frappe.csrf_token = "mock_csrf_token";</script>
            <script>
            frappe.boot = {
                "user": {
                    "name": "test@example.com",
                    "full_name": "Test User",
                    "roles": ["System Manager"],
                    "can_read": ["ToDo"]
                },
                "sitename": "testsite",
                "csrf_token": "mock_csrf_token",
                "user_info": {},
                "sidebar_pages": {"pages": [], "has_access": false, "has_create_access": false},
                "navbar_settings": null,
                "versions": {"frappe": "16.0.0"},
                "lang_dict": {},
                "lang": "en",
                "page_info": {},
                "frequently_visited_links": [],
                "developer_mode": 0,
                "read_only": false,
                "desk_theme": "Light"
            };
            </script>
            </html>"#,
        ))
        .mount(server)
        .await;
}

#[tokio::test]
async fn test_run_report() {
    let server = MockServer::start().await;
    mock_login_and_app(&server).await;

    Mock::given(method("POST"))
        .and(path("/api/method/frappe.desk.query_report.run"))
        .and(body_string_contains("\"report_name\":\"Test Report\""))
        .respond_with(ResponseTemplate::new(200).set_body_string(r#"{"result": []}"#))
        .mount(&server)
        .await;

    let mut client = setup_client(&server).await;
    client.authenticate().await.unwrap();

    let result = client
        .report("Test Report")
        .add_filter("year", "2026")
        .run::<serde_json::Value>()
        .await
        .unwrap();
    assert!(result["result"].as_array().is_some());
}
```
## ./tests/resource_tests.rs

```rust
use librjss::RjssClient;
use librjss::handler::config::{AuthMode, ClientConfig};
use reqwest::Url;
use secrecy::SecretString;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn session_auth(email: &str, password: &str) -> AuthMode {
    AuthMode::Session {
        email: SecretString::new(Box::from(email.to_string())),
        password: SecretString::new(Box::from(password.to_string())),
    }
}

async fn setup_client(server: &MockServer) -> RjssClient {
    let config = ClientConfig {
        base_url: Url::parse(&server.uri()).unwrap(),
        auth_mode: session_auth("user", "pass"),
        expected_sitename: None,
        required_roles: vec![],
        timeout_secs: 5,
        max_retries: 1,
        user_agent: "test".into(),
        insecure_ssl: true,
        readonly_guard: false,
    };
    RjssClient::new(config).unwrap()
}

async fn mock_login_and_app(server: &MockServer) {
    Mock::given(method("POST"))
        .and(path("/api/method/login"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string("{\"message\":\"Logged In\",\"full_name\":\"Test User\"}"),
        )
        .mount(server)
        .await;

    Mock::given(method("GET"))
        .and(path("/app"))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            r#"<html>
            <script>frappe.csrf_token = "mock_csrf_token";</script>
            <script>
            frappe.boot = {
                "user": {
                    "name": "test@example.com",
                    "full_name": "Test User",
                    "roles": ["System Manager"],
                    "can_read": ["ToDo"]
                },
                "sitename": "testsite",
                "csrf_token": "mock_csrf_token",
                "user_info": {},
                "sidebar_pages": {"pages": [], "has_access": false, "has_create_access": false},
                "navbar_settings": null,
                "versions": {"frappe": "16.0.0"},
                "lang_dict": {},
                "lang": "en",
                "page_info": {},
                "frequently_visited_links": [],
                "developer_mode": 0,
                "read_only": false,
                "desk_theme": "Light"
            };
            </script>
            </html>"#,
        ))
        .mount(server)
        .await;
}

#[tokio::test]
async fn test_resource_list_with_filters() {
    let server = MockServer::start().await;
    mock_login_and_app(&server).await;

    Mock::given(method("GET"))
        .and(path("/api/resource/ToDo"))
        .respond_with(ResponseTemplate::new(200).set_body_string(r#"{"data": []}"#))
        .mount(&server)
        .await;

    let mut client = setup_client(&server).await;
    client.authenticate().await.unwrap();

    let builder = client
        .doctype("ToDo")
        .filter("status", "=", "Open")
        .limit(5);
    let raw_result = builder.execute_raw().await;
    println!("Raw result: {:?}", raw_result);

    let result = builder.execute::<serde_json::Value>().await.unwrap();
    assert_eq!(result["data"].as_array().unwrap().len(), 0);
}
#[tokio::test]
async fn test_get_doc() {
    let server = MockServer::start().await;
    mock_login_and_app(&server).await;

    Mock::given(method("GET"))
        .and(path("/api/resource/ToDo/testdoc"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string(r#"{"data": {"name": "testdoc"}}"#),
        )
        .mount(&server)
        .await;

    let mut client = setup_client(&server).await;
    client.authenticate().await.unwrap();

    let doc = client.get_doc("ToDo", "testdoc").await.unwrap();
    assert!(doc.contains("testdoc"));
}
```
## ./Cargo.lock

```
# This file is automatically @generated by Cargo.
# It is not intended for manual editing.
version = 4

[[package]]
name = "ahash"
version = "0.8.12"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "5a15f179cd60c4584b8a8c596927aadc462e27f2ca70c04e0071964a73ba7a75"
dependencies = [
 "cfg-if",
 "getrandom 0.3.4",
 "once_cell",
 "version_check",
 "zerocopy",
]

[[package]]
name = "aho-corasick"
version = "1.1.4"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "ddd31a130427c27518df266943a5308ed92d4b226cc639f5a8f1002816174301"
dependencies = [
 "memchr",
]

[[package]]
name = "android_system_properties"
version = "0.1.6"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "ae221649c9976a6f6c56ae1facf410f3ddb33cc661c4b7b61020a912d4237fbc"
dependencies = [
 "libc",
]

[[package]]
name = "anstream"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "824a212faf96e9acacdbd09febd34438f8f711fb84e09a8916013cd7815ca28d"
dependencies = [
 "anstyle",
 "anstyle-parse",
 "anstyle-query",
 "anstyle-wincon",
 "colorchoice",
 "is_terminal_polyfill",
 "utf8parse",
]

[[package]]
name = "anstyle"
version = "1.0.14"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "940b3a0ca603d1eade50a4846a2afffd5ef57a9feac2c0e2ec2e14f9ead76000"

[[package]]
name = "anstyle-parse"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "52ce7f38b242319f7cabaa6813055467063ecdc9d355bbb4ce0c68908cd8130e"
dependencies = [
 "utf8parse",
]

[[package]]
name = "anstyle-query"
version = "1.1.5"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "40c48f72fd53cd289104fc64099abca73db4166ad86ea0b4341abe65af83dadc"
dependencies = [
 "windows-sys 0.61.2",
]

[[package]]
name = "anstyle-wincon"
version = "3.0.11"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "291e6a250ff86cd4a820112fb8898808a366d8f9f58ce16d1f538353ad55747d"
dependencies = [
 "anstyle",
 "once_cell_polyfill",
 "windows-sys 0.61.2",
]

[[package]]
name = "anyhow"
version = "1.0.103"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "2a4385e2e34eb35d6b3efe798b9eb88096925d87726c0798709bf56d9ed84af3"

[[package]]
name = "assert-json-diff"
version = "2.0.2"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "47e4f2b81832e72834d7518d8487a0396a28cc408186a2e8854c0f98011faf12"
dependencies = [
 "serde",
 "serde_json",
]

[[package]]
name = "async-channel"
version = "1.9.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "81953c529336010edd6d8e358f886d9581267795c61b19475b71314bffa46d35"
dependencies = [
 "concurrent-queue",
 "event-listener",
 "futures-core",
]

[[package]]
name = "async-trait"
version = "0.1.89"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "9035ad2d096bed7955a320ee7e2230574d28fd3c3a0f186cbea1ff3c7eed5dbb"
dependencies = [
 "proc-macro2",
 "quote",
 "syn 2.0.119",
]

[[package]]
name = "atomic-waker"
version = "1.1.2"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "1505bd5d3d116872e7271a6d4e16d81d0c8570876c8de68093a09ac269d8aac0"

[[package]]
name = "autocfg"
version = "1.5.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "f2032f911046de80f0a198e0901378627c33f59ea0ac00e363d481118bd70a53"

[[package]]
name = "axum"
version = "0.8.9"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "31b698c5f9a010f6573133b09e0de5408834d0c82f8d7475a89fc1867a71cd90"
dependencies = [
 "axum-core",
 "bytes",
 "form_urlencoded",
 "futures-util",
 "http 1.4.2",
 "http-body 1.1.0",
 "http-body-util",
 "hyper 1.10.1",
 "hyper-util",
 "itoa",
 "matchit",
 "memchr",
 "mime",
 "percent-encoding",
 "pin-project-lite",
 "serde_core",
 "serde_json",
 "serde_path_to_error",
 "serde_urlencoded",
 "sync_wrapper",
 "tokio",
 "tower",
 "tower-layer",
 "tower-service",
 "tracing",
]

[[package]]
name = "axum-core"
version = "0.5.6"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "08c78f31d7b1291f7ee735c1c6780ccde7785daae9a9206026862dab7d8792d1"
dependencies = [
 "bytes",
 "futures-core",
 "http 1.4.2",
 "http-body 1.1.0",
 "http-body-util",
 "mime",
 "pin-project-lite",
 "sync_wrapper",
 "tower-layer",
 "tower-service",
 "tracing",
]

[[package]]
name = "backoff"
version = "0.4.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "b62ddb9cb1ec0a098ad4bbf9344d0713fa193ae1a80af55febcff2627b6a00c1"
dependencies = [
 "futures-core",
 "getrandom 0.2.17",
 "instant",
 "pin-project-lite",
 "rand 0.8.7",
 "tokio",
]

[[package]]
name = "base64"
version = "0.13.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "9e1b586273c5702936fe7b7d6896644d8be71e6314cfe09d3167c95f712589e8"

[[package]]
name = "base64"
version = "0.21.7"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "9d297deb1925b89f2ccc13d7635fa0714f12c87adce1c75356b39ca9b7178567"

[[package]]
name = "base64"
version = "0.22.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "72b3254f16251a8381aa12e40e3c4d2f0199f8c6508fbecb9d91f575e0fbb8c6"

[[package]]
name = "bitflags"
version = "2.13.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "b588b76d00fde79687d7646a9b5bdf3cc0f655e0bbd080335a95d7e96f3587da"

[[package]]
name = "block-buffer"
version = "0.10.4"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "3078c7629b62d3f0439517fa394996acacc5cbc91c5a20d8c658e77abd503a71"
dependencies = [
 "generic-array",
]

[[package]]
name = "bumpalo"
version = "3.20.3"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "72f5acc6cb2ba439de613abc23857ec3d78374d8ed5ac84e9d11336e87da8649"

[[package]]
name = "byteorder"
version = "1.5.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "1fd0f2584146f6f2ef48085050886acf353beff7305ebd1ae69500e27c67f64b"

[[package]]
name = "bytes"
version = "1.12.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "fc652a48c352aef3ea3aed32080501cf3ef6ed5da78602a020c991775b0aff04"

[[package]]
name = "cbindgen"
version = "0.28.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "eadd868a2ce9ca38de7eeafdcec9c7065ef89b42b32f0839278d55f35c54d1ff"
dependencies = [
 "clap",
 "heck",
 "indexmap",
 "log",
 "proc-macro2",
 "quote",
 "serde",
 "serde_json",
 "syn 2.0.119",
 "tempfile",
 "toml",
]

[[package]]
name = "cc"
version = "1.2.67"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "e17dd265a7d0f31ef544e1b20e03add05d3b45b491b633b10d67145d2acc1a38"
dependencies = [
 "find-msvc-tools",
 "shlex",
]

[[package]]
name = "cfg-if"
version = "1.0.4"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "9330f8b2ff13f34540b44e946ef35111825727b38d33286ef986142615121801"

[[package]]
name = "cfg_aliases"
version = "0.2.2"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "f079e83a288787bcd14a6aea84cee5c87a67c5a3e660c30f557a3d24761b3527"

[[package]]
name = "chacha20"
version = "0.10.2"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "65c35e4b699c7e15ccbe7ee35c005e4fc0a278d22238a2857e6ce2dadeda1b06"
dependencies = [
 "cfg-if",
 "cpufeatures 0.3.1",
 "rand_core 0.10.1",
]

[[package]]
name = "chrono"
version = "0.4.45"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "1aa79e62e7697b8e29b513a68abacf485adcd1fe8284a4316c5ae868e6633327"
dependencies = [
 "iana-time-zone",
 "js-sys",
 "num-traits",
 "serde",
 "wasm-bindgen",
 "windows-link",
]

[[package]]
name = "clap"
version = "4.6.7"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "aa8876b300ab35ba921adea3dfd70157a46249b33f95c9084ae5709785478946"
dependencies = [
 "clap_builder",
]

[[package]]
name = "clap_builder"
version = "4.6.7"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "ec0797fb7aeb1406c84efac526901f7ec3ead2124f946b494e72879d4b54704d"
dependencies = [
 "anstream",
 "anstyle",
 "clap_lex",
 "strsim",
]

[[package]]
name = "clap_lex"
version = "1.1.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "1c133bc6a41be0d194c306b5506d15e6feeea7b1d6604bd3f8310dfb2ca96486"

[[package]]
name = "colorchoice"
version = "1.0.5"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "1d07550c9036bf2ae0c684c4297d503f838287c83c53686d05370d0e139ae570"

[[package]]
name = "concurrent-queue"
version = "2.5.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "4ca0197aee26d1ae37445ee532fefce43251d24cc7c166799f4d46817f1d3973"
dependencies = [
 "crossbeam-utils",
]

[[package]]
name = "cookie"
version = "0.18.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "4ddef33a339a91ea89fb53151bd0a4689cfce27055c291dfa69945475d22c747"
dependencies = [
 "percent-encoding",
 "time",
 "version_check",
]

[[package]]
name = "cookie_store"
version = "0.22.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "15b2c103cf610ec6cae3da84a766285b42fd16aad564758459e6ecf128c75206"
dependencies = [
 "cookie",
 "document-features",
 "idna",
 "log",
 "publicsuffix",
 "serde",
 "serde_derive",
 "serde_json",
 "time",
 "url",
]

[[package]]
name = "core-foundation-sys"
version = "0.8.7"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "773648b94d0e5d620f64f280777445740e61fe701025087ec8b57f45c791888b"

[[package]]
name = "cpufeatures"
version = "0.2.17"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "59ed5838eebb26a2bb2e58f6d5b5316989ae9d08bab10e0e6d103e656d1b0280"
dependencies = [
 "libc",
]

[[package]]
name = "cpufeatures"
version = "0.3.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "5ca28b0ae3115b884660db4118d803791fd6756b6e88f39c0f3f7859060d7566"
dependencies = [
 "libc",
]

[[package]]
name = "crossbeam-utils"
version = "0.8.22"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "61803da095bee82a81bb1a452ecc25d3b2f1416d1897eb86430c6159ef717c17"

[[package]]
name = "crypto-common"
version = "0.1.7"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "78c8292055d1c1df0cce5d180393dc8cce0abec0a7102adb6c7b1eef6016d60a"
dependencies = [
 "generic-array",
 "typenum",
]

[[package]]
name = "cssparser"
version = "0.31.2"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "5b3df4f93e5fbbe73ec01ec8d3f68bba73107993a5b1e7519273c32db9b0d5be"
dependencies = [
 "cssparser-macros",
 "dtoa-short",
 "itoa",
 "phf 0.11.3",
 "smallvec",
]

[[package]]
name = "cssparser-macros"
version = "0.6.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "13b588ba4ac1a99f7f2964d24b3d896ddc6bf847ee3855dbd4366f058cfcd331"
dependencies = [
 "quote",
 "syn 2.0.119",
]

[[package]]
name = "csv"
version = "1.4.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "52cd9d68cf7efc6ddfaaee42e7288d3a99d613d4b50f76ce9827ae0c6e14f938"
dependencies = [
 "csv-core",
 "itoa",
 "ryu",
 "serde_core",
]

[[package]]
name = "csv-core"
version = "0.1.13"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "704a3c26996a80471189265814dbc2c257598b96b8a7feae2d31ace646bb9782"
dependencies = [
 "memchr",
]

[[package]]
name = "deadpool"
version = "0.9.5"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "421fe0f90f2ab22016f32a9881be5134fdd71c65298917084b0c7477cbc3856e"
dependencies = [
 "async-trait",
 "deadpool-runtime",
 "num_cpus",
 "retain_mut",
 "tokio",
]

[[package]]
name = "deadpool-runtime"
version = "0.1.4"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "092966b41edc516079bdf31ec78a2e0588d1d0c08f78b91d8307215928642b2b"

[[package]]
name = "deranged"
version = "0.5.8"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "7cd812cc2bc1d69d4764bd80df88b4317eaef9e773c75226407d9bc0876b211c"

[[package]]
name = "derive_more"
version = "0.99.20"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "6edb4b64a43d977b8e99788fe3a04d483834fba1215a7e02caa415b626497f7f"
dependencies = [
 "proc-macro2",
 "quote",
 "syn 2.0.119",
]

[[package]]
name = "digest"
version = "0.10.7"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "9ed9a281f7bc9b7576e61468ba615a66a5c8cfdff42420a70aa82701a3b1e292"
dependencies = [
 "block-buffer",
 "crypto-common",
]

[[package]]
name = "displaydoc"
version = "0.2.6"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "1ac70aa55017e108007fbaf5aa0f54b021c98f92ff8af59d42eda9da96e3dd4f"
dependencies = [
 "proc-macro2",
 "quote",
 "syn 2.0.119",
]

[[package]]
name = "document-features"
version = "0.2.12"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "d4b8a88685455ed29a21542a33abd9cb6510b6b129abadabdcef0f4c55bc8f61"
dependencies = [
 "litrs",
]

[[package]]
name = "dtoa"
version = "1.0.11"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "4c3cf4824e2d5f025c7b531afcb2325364084a16806f6d47fbc1f5fbd9960590"

[[package]]
name = "dtoa-short"
version = "0.3.5"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "cd1511a7b6a56299bd043a9c167a6d2bfb37bf84a6dfceaba651168adfb43c87"
dependencies = [
 "dtoa",
]

[[package]]
name = "ego-tree"
version = "0.6.3"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "12a0bb14ac04a9fcf170d0bbbef949b44cc492f4452bd20c095636956f653642"

[[package]]
name = "equivalent"
version = "1.0.2"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "877a4ace8713b0bcf2a4e7eec82529c029f1d0619886d18145fea96c3ffe5c0f"

[[package]]
name = "errno"
version = "0.3.14"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "39cab71617ae0d63f51a36d69f866391735b51691dbda63cf6f96d042b63efeb"
dependencies = [
 "libc",
 "windows-sys 0.61.2",
]

[[package]]
name = "event-listener"
version = "2.5.3"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "0206175f82b8d6bf6652ff7d71a1e27fd2e4efde587fd368662814d6ec1d9ce0"

[[package]]
name = "fastrand"
version = "1.9.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "e51093e27b0797c359783294ca4f0a911c270184cb10f85783b118614a1501be"
dependencies = [
 "instant",
]

[[package]]
name = "fastrand"
version = "2.4.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "9f1f227452a390804cdb637b74a86990f2a7d7ba4b7d5693aac9b4dd6defd8d6"

[[package]]
name = "find-msvc-tools"
version = "0.1.9"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "5baebc0774151f905a1a2cc41989300b1e6fbb29aff0ceffa1064fdd3088d582"

[[package]]
name = "fnv"
version = "1.0.7"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "3f9eec918d3f24069decb9af1554cad7c880e2da24a9afd88aca000531ab82c1"

[[package]]
name = "form_urlencoded"
version = "1.2.2"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "cb4cb245038516f5f85277875cdaa4f7d2c9a0fa0468de06ed190163b1581fcf"
dependencies = [
 "percent-encoding",
]

[[package]]
name = "futf"
version = "0.1.5"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "df420e2e84819663797d1ec6544b13c5be84629e7bb00dc960d6917db2987843"
dependencies = [
 "mac",
 "new_debug_unreachable",
]

[[package]]
name = "futures"
version = "0.3.32"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "8b147ee9d1f6d097cef9ce628cd2ee62288d963e16fb287bd9286455b241382d"
dependencies = [
 "futures-channel",
 "futures-core",
 "futures-executor",
 "futures-io",
 "futures-sink",
 "futures-task",
 "futures-util",
]

[[package]]
name = "futures-channel"
version = "0.3.32"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "07bbe89c50d7a535e539b8c17bc0b49bdb77747034daa8087407d655f3f7cc1d"
dependencies = [
 "futures-core",
 "futures-sink",
]

[[package]]
name = "futures-core"
version = "0.3.32"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "7e3450815272ef58cec6d564423f6e755e25379b217b0bc688e295ba24df6b1d"

[[package]]
name = "futures-executor"
version = "0.3.32"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "baf29c38818342a3b26b5b923639e7b1f4a61fc5e76102d4b1981c6dc7a7579d"
dependencies = [
 "futures-core",
 "futures-task",
 "futures-util",
]

[[package]]
name = "futures-io"
version = "0.3.32"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "cecba35d7ad927e23624b22ad55235f2239cfa44fd10428eecbeba6d6a717718"

[[package]]
name = "futures-lite"
version = "1.13.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "49a9d51ce47660b1e808d3c990b4709f2f415d928835a17dfd16991515c46bce"
dependencies = [
 "fastrand 1.9.0",
 "futures-core",
 "futures-io",
 "memchr",
 "parking",
 "pin-project-lite",
 "waker-fn",
]

[[package]]
name = "futures-macro"
version = "0.3.32"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "e835b70203e41293343137df5c0664546da5745f82ec9b84d40be8336958447b"
dependencies = [
 "proc-macro2",
 "quote",
 "syn 2.0.119",
]

[[package]]
name = "futures-sink"
version = "0.3.32"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "c39754e157331b013978ec91992bde1ac089843443c49cbc7f46150b0fad0893"

[[package]]
name = "futures-task"
version = "0.3.32"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "037711b3d59c33004d3856fbdc83b99d4ff37a24768fa1be9ce3538a1cde4393"

[[package]]
name = "futures-timer"
version = "3.0.4"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "af43fadb8a98512d547e37b4e92e0ced13e205c061b87b4623eff01d918d6968"

[[package]]
name = "futures-util"
version = "0.3.32"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "389ca41296e6190b48053de0321d02a77f32f8a5d2461dd38762c0593805c6d6"
dependencies = [
 "futures-channel",
 "futures-core",
 "futures-io",
 "futures-macro",
 "futures-sink",
 "futures-task",
 "memchr",
 "pin-project-lite",
 "slab",
]

[[package]]
name = "fxhash"
version = "0.2.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "c31b6d751ae2c7f11320402d34e41349dd1016f8d5d45e48c4312bc8625af50c"
dependencies = [
 "byteorder",
]

[[package]]
name = "generic-array"
version = "0.14.7"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "85649ca51fd72272d7821adaf274ad91c288277713d9c18820d8499a7ff69e9a"
dependencies = [
 "typenum",
 "version_check",
]

[[package]]
name = "getopts"
version = "0.2.24"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "cfe4fbac503b8d1f88e6676011885f34b7174f46e59956bba534ba83abded4df"
dependencies = [
 "unicode-width",
]

[[package]]
name = "getrandom"
version = "0.1.16"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "8fc3cb4d91f53b50155bdcfd23f6a4c39ae1969c2ae85982b135750cccaf5fce"
dependencies = [
 "cfg-if",
 "libc",
 "wasi 0.9.0+wasi-snapshot-preview1",
]

[[package]]
name = "getrandom"
version = "0.2.17"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "ff2abc00be7fca6ebc474524697ae276ad847ad0a6b3faa4bcb027e9a4614ad0"
dependencies = [
 "cfg-if",
 "js-sys",
 "libc",
 "wasi 0.11.1+wasi-snapshot-preview1",
 "wasm-bindgen",
]

[[package]]
name = "getrandom"
version = "0.3.4"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "899def5c37c4fd7b2664648c28120ecec138e4d395b459e5ca34f9cce2dd77fd"
dependencies = [
 "cfg-if",
 "libc",
 "r-efi 5.3.0",
 "wasip2",
]

[[package]]
name = "getrandom"
version = "0.4.3"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "300e883d756b2e4ec94e02791f39b04b522276138852cfc41d9fb7e904106099"
dependencies = [
 "cfg-if",
 "js-sys",
 "libc",
 "r-efi 6.0.0",
 "rand_core 0.10.1",
 "wasm-bindgen",
]

[[package]]
name = "h2"
version = "0.3.27"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "0beca50380b1fc32983fc1cb4587bfa4bb9e78fc259aad4a0032d2080309222d"
dependencies = [
 "bytes",
 "fnv",
 "futures-core",
 "futures-sink",
 "futures-util",
 "http 0.2.12",
 "indexmap",
 "slab",
 "tokio",
 "tokio-util",
 "tracing",
]

[[package]]
name = "hashbrown"
version = "0.17.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "ed5909b6e89a2db4456e54cd5f673791d7eca6732202bbf2a9cc504fe2f9b84a"

[[package]]
name = "heck"
version = "0.4.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "95505c38b4572b2d910cecb0281560f54b440a19336cbbcb27bf6ce6adc6f5a8"

[[package]]
name = "hermit-abi"
version = "0.5.2"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "fc0fef456e4baa96da950455cd02c081ca953b141298e41db3fc7e36b1da849c"

[[package]]
name = "html5ever"
version = "0.26.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "bea68cab48b8459f17cf1c944c67ddc572d272d9f2b274140f223ecb1da4a3b7"
dependencies = [
 "log",
 "mac",
 "markup5ever",
 "proc-macro2",
 "quote",
 "syn 1.0.109",
]

[[package]]
name = "http"
version = "0.2.12"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "601cbb57e577e2f5ef5be8e7b83f0f63994f25aa94d673e54a92d5c516d101f1"
dependencies = [
 "bytes",
 "fnv",
 "itoa",
]

[[package]]
name = "http"
version = "1.4.2"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "6970f50e31d6fc17d3fa27329444bfa74e196cf62e95052a3f6fee181dba6425"
dependencies = [
 "bytes",
 "itoa",
]

[[package]]
name = "http-body"
version = "0.4.6"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "7ceab25649e9960c0311ea418d17bee82c0dcec1bd053b5f9a66e265a693bed2"
dependencies = [
 "bytes",
 "http 0.2.12",
 "pin-project-lite",
]

[[package]]
name = "http-body"
version = "1.1.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "ca2a8f2913ee65f60facd6a5905613afaa448497a0230cc41ce022d93290bc2c"
dependencies = [
 "bytes",
 "http 1.4.2",
]

[[package]]
name = "http-body-util"
version = "0.1.4"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "e9f41fd6a08e4d4ec69df65976da761afd5ad5e58a9d4acb46bd1c953a9e3ff2"
dependencies = [
 "bytes",
 "futures-core",
 "http 1.4.2",
 "http-body 1.1.0",
 "pin-project-lite",
]

[[package]]
name = "http-types"
version = "2.12.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "6e9b187a72d63adbfba487f48095306ac823049cb504ee195541e91c7775f5ad"
dependencies = [
 "anyhow",
 "async-channel",
 "base64 0.13.1",
 "futures-lite",
 "http 0.2.12",
 "infer",
 "pin-project-lite",
 "rand 0.7.3",
 "serde",
 "serde_json",
 "serde_qs",
 "serde_urlencoded",
 "url",
]

[[package]]
name = "httparse"
version = "1.10.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "6dbf3de79e51f3d586ab4cb9d5c3e2c14aa28ed23d180cf89b4df0454a69cc87"

[[package]]
name = "httpdate"
version = "1.0.3"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "df3b46402a9d5adb4c86a0cf463f42e19994e3ee891101b1841f30a545cb49a9"

[[package]]
name = "hyper"
version = "0.14.32"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "41dfc780fdec9373c01bae43289ea34c972e40ee3c9f6b3c8801a35f35586ce7"
dependencies = [
 "bytes",
 "futures-channel",
 "futures-core",
 "futures-util",
 "h2",
 "http 0.2.12",
 "http-body 0.4.6",
 "httparse",
 "httpdate",
 "itoa",
 "pin-project-lite",
 "socket2 0.5.10",
 "tokio",
 "tower-service",
 "tracing",
 "want",
]

[[package]]
name = "hyper"
version = "1.10.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "55281c53a1894c864990125767da440a4e630446785086f52523b20033b74498"
dependencies = [
 "atomic-waker",
 "bytes",
 "futures-channel",
 "futures-core",
 "http 1.4.2",
 "http-body 1.1.0",
 "httparse",
 "httpdate",
 "itoa",
 "pin-project-lite",
 "smallvec",
 "tokio",
 "want",
]

[[package]]
name = "hyper-rustls"
version = "0.27.9"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "33ca68d021ef39cf6463ab54c1d0f5daf03377b70561305bb89a8f83aab66e0f"
dependencies = [
 "http 1.4.2",
 "hyper 1.10.1",
 "hyper-util",
 "rustls",
 "tokio",
 "tokio-rustls",
 "tower-service",
 "webpki-roots",
]

[[package]]
name = "hyper-util"
version = "0.1.20"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "96547c2556ec9d12fb1578c4eaf448b04993e7fb79cbaad930a656880a6bdfa0"
dependencies = [
 "base64 0.22.1",
 "bytes",
 "futures-channel",
 "futures-util",
 "http 1.4.2",
 "http-body 1.1.0",
 "hyper 1.10.1",
 "ipnet",
 "libc",
 "percent-encoding",
 "pin-project-lite",
 "socket2 0.6.5",
 "tokio",
 "tower-service",
 "tracing",
]

[[package]]
name = "iana-time-zone"
version = "0.1.65"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "e31bc9ad994ba00e440a8aa5c9ef0ec67d5cb5e5cb0cc7f8b744a35b389cc470"
dependencies = [
 "android_system_properties",
 "core-foundation-sys",
 "iana-time-zone-haiku",
 "js-sys",
 "log",
 "wasm-bindgen",
 "windows-core",
]

[[package]]
name = "iana-time-zone-haiku"
version = "0.1.2"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "f31827a206f56af32e590ba56d5d2d085f558508192593743f16b2306495269f"
dependencies = [
 "cc",
]

[[package]]
name = "icu_collections"
version = "2.2.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "2984d1cd16c883d7935b9e07e44071dca8d917fd52ecc02c04d5fa0b5a3f191c"
dependencies = [
 "displaydoc",
 "potential_utf",
 "utf8_iter",
 "yoke",
 "zerofrom",
 "zerovec",
]

[[package]]
name = "icu_locale_core"
version = "2.2.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "92219b62b3e2b4d88ac5119f8904c10f8f61bf7e95b640d25ba3075e6cac2c29"
dependencies = [
 "displaydoc",
 "litemap",
 "tinystr",
 "writeable",
 "zerovec",
]

[[package]]
name = "icu_normalizer"
version = "2.2.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "c56e5ee99d6e3d33bd91c5d85458b6005a22140021cc324cea84dd0e72cff3b4"
dependencies = [
 "icu_collections",
 "icu_normalizer_data",
 "icu_properties",
 "icu_provider",
 "smallvec",
 "zerovec",
]

[[package]]
name = "icu_normalizer_data"
version = "2.2.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "da3be0ae77ea334f4da67c12f149704f19f81d1adf7c51cf482943e84a2bad38"

[[package]]
name = "icu_properties"
version = "2.2.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "bee3b67d0ea5c2cca5003417989af8996f8604e34fb9ddf96208a033901e70de"
dependencies = [
 "icu_collections",
 "icu_locale_core",
 "icu_properties_data",
 "icu_provider",
 "zerotrie",
 "zerovec",
]

[[package]]
name = "icu_properties_data"
version = "2.2.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "8e2bbb201e0c04f7b4b3e14382af113e17ba4f63e2c9d2ee626b720cbce54a14"

[[package]]
name = "icu_provider"
version = "2.2.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "139c4cf31c8b5f33d7e199446eff9c1e02decfc2f0eec2c8d71f65befa45b421"
dependencies = [
 "displaydoc",
 "icu_locale_core",
 "writeable",
 "yoke",
 "zerofrom",
 "zerotrie",
 "zerovec",
]

[[package]]
name = "idna"
version = "1.1.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "3b0875f23caa03898994f6ddc501886a45c7d3d62d04d2d90788d47be1b1e4de"
dependencies = [
 "idna_adapter",
 "smallvec",
 "utf8_iter",
]

[[package]]
name = "idna_adapter"
version = "1.2.2"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "cb68373c0d6620ef8105e855e7745e18b0d00d3bdb07fb532e434244cdb9a714"
dependencies = [
 "icu_normalizer",
 "icu_properties",
]

[[package]]
name = "indexmap"
version = "2.14.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "d466e9454f08e4a911e14806c24e16fba1b4c121d1ea474396f396069cf949d9"
dependencies = [
 "equivalent",
 "hashbrown",
]

[[package]]
name = "infer"
version = "0.2.3"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "64e9829a50b42bb782c1df523f78d332fe371b10c661e78b7a3c34b0198e9fac"

[[package]]
name = "instant"
version = "0.1.13"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "e0242819d153cba4b4b05a5a8f2a7e9bbf97b6055b2a002b395c96b5ff3c0222"
dependencies = [
 "cfg-if",
]

[[package]]
name = "ipnet"
version = "2.12.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "d98f6fed1fde3f8c21bc40a1abb88dd75e67924f9cffc3ef95607bad8017f8e2"

[[package]]
name = "is_terminal_polyfill"
version = "1.70.2"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "a6cb138bb79a146c1bd460005623e142ef0181e3d0219cb493e02f7d08a35695"

[[package]]
name = "itoa"
version = "1.0.18"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "8f42a60cbdf9a97f5d2305f08a87dc4e09308d1276d28c869c684d7777685682"

[[package]]
name = "js-sys"
version = "0.3.103"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "53b44bfcdb3f8d5837a46dae1ca9660a837176eee74a28b229bc626816589102"
dependencies = [
 "cfg-if",
 "futures-util",
 "wasm-bindgen",
]

[[package]]
name = "json5"
version = "1.3.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "733a844dbd6fef128e98cb4487b887cb55454d92cd9994b1bafe004fabbe670c"
dependencies = [
 "serde",
 "ucd-trie",
]

[[package]]
name = "lazy_static"
version = "1.5.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "20870f649af7073d53e38067b2a84312175d56ea15217e1b15bc83506ec50afb"

[[package]]
name = "libc"
version = "0.2.186"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "68ab91017fe16c622486840e4c83c9a37afeff978bd239b5293d61ece587de66"

[[package]]
name = "librjss"
version = "2.3.0"
dependencies = [
 "anyhow",
 "axum",
 "backoff",
 "chrono",
 "csv",
 "http 1.4.2",
 "json5",
 "reqwest",
 "scraper",
 "secrecy",
 "serde",
 "serde_json",
 "sha2",
 "thiserror 2.0.18",
 "tokio",
 "tracing",
 "tracing-subscriber",
 "url",
 "urlencoding",
 "uuid",
 "wiremock",
]

[[package]]
name = "librjss-ffi"
version = "2.3.0"
dependencies = [
 "cbindgen",
 "librjss",
 "reqwest",
 "secrecy",
 "serde_json",
 "tokio",
]

[[package]]
name = "linux-raw-sys"
version = "0.12.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "32a66949e030da00e8c7d4434b251670a91556f4144941d37452769c25d58a53"

[[package]]
name = "litemap"
version = "0.8.2"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "92daf443525c4cce67b150400bc2316076100ce0b3686209eb8cf3c31612e6f0"

[[package]]
name = "litrs"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "11d3d7f243d5c5a8b9bb5d6dd2b1602c0cb0b9db1621bafc7ed66e35ff9fe092"

[[package]]
name = "lock_api"
version = "0.4.14"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "224399e74b87b5f3557511d98dff8b14089b3dadafcab6bb93eab67d3aace965"
dependencies = [
 "scopeguard",
]

[[package]]
name = "log"
version = "0.4.33"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "0ceec5bc11778974d1bcb055b18002eba7f4b3518b6a0081b3af5f21666da9ad"

[[package]]
name = "lru-slab"
version = "0.1.3"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "4050469837a6ff301cd14c1f8f24f88549e6d548f24f64e2148eb0f72cebc51f"

[[package]]
name = "mac"
version = "0.1.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "c41e0c4fef86961ac6d6f8a82609f55f31b05e4fce149ac5710e439df7619ba4"

[[package]]
name = "markup5ever"
version = "0.11.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "7a2629bb1404f3d34c2e921f21fd34ba00b206124c81f65c50b43b6aaefeb016"
dependencies = [
 "log",
 "phf 0.10.1",
 "phf_codegen",
 "string_cache",
 "string_cache_codegen",
 "tendril",
]

[[package]]
name = "matchers"
version = "0.2.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "d1525a2a28c7f4fa0fc98bb91ae755d1e2d1505079e05539e35bc876b5d65ae9"
dependencies = [
 "regex-automata",
]

[[package]]
name = "matchit"
version = "0.8.4"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "47e1ffaa40ddd1f3ed91f717a33c8c0ee23fff369e3aa8772b9605cc1d22f4c3"

[[package]]
name = "memchr"
version = "2.8.3"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "cf8baf1c55e62ffcace7a9f06f4bd9cd3f0c4beb022d3b367256b91b87513d98"

[[package]]
name = "mime"
version = "0.3.17"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "6877bb514081ee2a7ff5ef9de3281f14a4dd4bceac4c09388074a6b5df8a139a"

[[package]]
name = "mime_guess"
version = "2.0.5"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "f7c44f8e672c00fe5308fa235f821cb4198414e1c77935c1ab6948d3fd78550e"
dependencies = [
 "mime",
 "unicase",
]

[[package]]
name = "mio"
version = "1.2.2"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "30d65c71f1ce40ab09135ce117d742b9f8a19ff91a41a8b57ed50bc2de59c427"
dependencies = [
 "libc",
 "wasi 0.11.1+wasi-snapshot-preview1",
 "windows-sys 0.61.2",
]

[[package]]
name = "new_debug_unreachable"
version = "1.0.6"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "650eef8c711430f1a879fdd01d4745a7deea475becfb90269c06775983bbf086"

[[package]]
name = "nu-ansi-term"
version = "0.50.3"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "7957b9740744892f114936ab4a57b3f487491bbeafaf8083688b16841a4240e5"
dependencies = [
 "windows-sys 0.61.2",
]

[[package]]
name = "num-conv"
version = "0.2.2"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "521739c6d2bac4aa25192232afe6841231376b2b26d4d9fae5ecf8ca5772e441"

[[package]]
name = "num-traits"
version = "0.2.19"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "071dfc062690e90b734c0b2273ce72ad0ffa95f0c74596bc250dcfd960262841"
dependencies = [
 "autocfg",
]

[[package]]
name = "num_cpus"
version = "1.17.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "91df4bbde75afed763b708b7eee1e8e7651e02d97f6d5dd763e89367e957b23b"
dependencies = [
 "hermit-abi",
 "libc",
]

[[package]]
name = "once_cell"
version = "1.21.4"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "9f7c3e4beb33f85d45ae3e3a1792185706c8e16d043238c593331cc7cd313b50"

[[package]]
name = "once_cell_polyfill"
version = "1.70.2"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "384b8ab6d37215f3c5301a95a4accb5d64aa607f1fcb26a11b5303878451b4fe"

[[package]]
name = "parking"
version = "2.2.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "f38d5652c16fde515bb1ecef450ab0f6a219d619a7274976324d5e377f7dceba"

[[package]]
name = "parking_lot"
version = "0.12.5"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "93857453250e3077bd71ff98b6a65ea6621a19bb0f559a85248955ac12c45a1a"
dependencies = [
 "lock_api",
 "parking_lot_core",
]

[[package]]
name = "parking_lot_core"
version = "0.9.12"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "2621685985a2ebf1c516881c026032ac7deafcda1a2c9b7850dc81e3dfcb64c1"
dependencies = [
 "cfg-if",
 "libc",
 "redox_syscall",
 "smallvec",
 "windows-link",
]

[[package]]
name = "percent-encoding"
version = "2.3.2"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "9b4f627cb1b25917193a259e49bdad08f671f8d9708acfd5fe0a8c1455d87220"

[[package]]
name = "phf"
version = "0.10.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "fabbf1ead8a5bcbc20f5f8b939ee3f5b0f6f281b6ad3468b84656b658b455259"
dependencies = [
 "phf_shared 0.10.0",
]

[[package]]
name = "phf"
version = "0.11.3"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "1fd6780a80ae0c52cc120a26a1a42c1ae51b247a253e4e06113d23d2c2edd078"
dependencies = [
 "phf_macros",
 "phf_shared 0.11.3",
]

[[package]]
name = "phf_codegen"
version = "0.10.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "4fb1c3a8bc4dd4e5cfce29b44ffc14bedd2ee294559a294e2a4d4c9e9a6a13cd"
dependencies = [
 "phf_generator 0.10.0",
 "phf_shared 0.10.0",
]

[[package]]
name = "phf_generator"
version = "0.10.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "5d5285893bb5eb82e6aaf5d59ee909a06a16737a8970984dd7746ba9283498d6"
dependencies = [
 "phf_shared 0.10.0",
 "rand 0.8.7",
]

[[package]]
name = "phf_generator"
version = "0.11.3"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "3c80231409c20246a13fddb31776fb942c38553c51e871f8cbd687a4cfb5843d"
dependencies = [
 "phf_shared 0.11.3",
 "rand 0.8.7",
]

[[package]]
name = "phf_macros"
version = "0.11.3"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "f84ac04429c13a7ff43785d75ad27569f2951ce0ffd30a3321230db2fc727216"
dependencies = [
 "phf_generator 0.11.3",
 "phf_shared 0.11.3",
 "proc-macro2",
 "quote",
 "syn 2.0.119",
]

[[package]]
name = "phf_shared"
version = "0.10.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "b6796ad771acdc0123d2a88dc428b5e38ef24456743ddb1744ed628f9815c096"
dependencies = [
 "siphasher 0.3.11",
]

[[package]]
name = "phf_shared"
version = "0.11.3"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "67eabc2ef2a60eb7faa00097bd1ffdb5bd28e62bf39990626a582201b7a754e5"
dependencies = [
 "siphasher 1.0.3",
]

[[package]]
name = "pin-project-lite"
version = "0.2.17"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "a89322df9ebe1c1578d689c92318e070967d1042b512afbe49518723f4e6d5cd"

[[package]]
name = "potential_utf"
version = "0.1.5"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "0103b1cef7ec0cf76490e969665504990193874ea05c85ff9bab8b911d0a0564"
dependencies = [
 "zerovec",
]

[[package]]
name = "powerfmt"
version = "0.2.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "439ee305def115ba05938db6eb1644ff94165c5ab5e9420d1c1bcedbba909391"

[[package]]
name = "ppv-lite86"
version = "0.2.21"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "85eae3c4ed2f50dcfe72643da4befc30deadb458a9b590d720cde2f2b1e97da9"
dependencies = [
 "zerocopy",
]

[[package]]
name = "precomputed-hash"
version = "0.1.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "925383efa346730478fb4838dbe9137d2a47675ad789c546d150a6e1dd4ab31c"

[[package]]
name = "proc-macro2"
version = "1.0.106"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "8fd00f0bb2e90d81d1044c2b32617f68fcb9fa3bb7640c23e9c748e53fb30934"
dependencies = [
 "unicode-ident",
]

[[package]]
name = "psl-types"
version = "2.0.11"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "33cb294fe86a74cbcf50d4445b37da762029549ebeea341421c7c70370f86cac"

[[package]]
name = "publicsuffix"
version = "2.3.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "6f42ea446cab60335f76979ec15e12619a2165b5ae2c12166bef27d283a9fadf"
dependencies = [
 "idna",
 "psl-types",
]

[[package]]
name = "quinn"
version = "0.11.12"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "4051e23e9185c255a7e33ef59cdbca87a22d359052eecd22fc6b901fb37d9d11"
dependencies = [
 "bytes",
 "cfg_aliases",
 "pin-project-lite",
 "quinn-proto",
 "quinn-udp",
 "rustc-hash",
 "rustls",
 "socket2 0.6.5",
 "thiserror 2.0.18",
 "tokio",
 "tracing",
 "web-time",
]

[[package]]
name = "quinn-proto"
version = "0.11.19"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "0e750cca55fe4f0439a15d0bb529da9651e79993e8e72c61a899a36d462befbe"
dependencies = [
 "bytes",
 "getrandom 0.4.3",
 "lru-slab",
 "rand 0.10.3",
 "rand_pcg",
 "ring",
 "rustc-hash",
 "rustls",
 "rustls-pki-types",
 "slab",
 "thiserror 2.0.18",
 "tinyvec",
 "tracing",
 "web-time",
]

[[package]]
name = "quinn-udp"
version = "0.5.16"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "af66907df18639dcf4db56ca65490cabc4b27a97dbadd96f2926cca73298f016"
dependencies = [
 "cfg_aliases",
 "libc",
 "once_cell",
 "socket2 0.6.5",
 "tracing",
 "windows-sys 0.61.2",
]

[[package]]
name = "quote"
version = "1.0.46"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "dfbc457d0c7a0759a614551b11a6409e5951f6c7537be1f1b7682b9ae9230368"
dependencies = [
 "proc-macro2",
]

[[package]]
name = "r-efi"
version = "5.3.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "69cdb34c158ceb288df11e18b4bd39de994f6657d83847bdffdbd7f346754b0f"

[[package]]
name = "r-efi"
version = "6.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "f8dcc9c7d52a811697d2151c701e0d08956f92b0e24136cf4cf27b57a6a0d9bf"

[[package]]
name = "rand"
version = "0.7.3"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "6a6b1679d49b24bbfe0c803429aa1874472f50d9b363131f0e89fc356b544d03"
dependencies = [
 "getrandom 0.1.16",
 "libc",
 "rand_chacha 0.2.2",
 "rand_core 0.5.1",
 "rand_hc",
]

[[package]]
name = "rand"
version = "0.8.7"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "22f6172bdec972074665ed81ed53b71da00bfc44b65a753cfde883ec4c702a1a"
dependencies = [
 "libc",
 "rand_chacha 0.3.1",
 "rand_core 0.6.4",
]

[[package]]
name = "rand"
version = "0.10.3"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "65c9fb96cbc91e3478eaae79a69fcd3f1ae4ad052e471fe6732fff548984b4af"
dependencies = [
 "chacha20",
 "getrandom 0.4.3",
 "rand_core 0.10.1",
]

[[package]]
name = "rand_chacha"
version = "0.2.2"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "f4c8ed856279c9737206bf725bf36935d8666ead7aa69b52be55af369d193402"
dependencies = [
 "ppv-lite86",
 "rand_core 0.5.1",
]

[[package]]
name = "rand_chacha"
version = "0.3.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "e6c10a63a0fa32252be49d21e7709d4d4baf8d231c2dbce1eaa8141b9b127d88"
dependencies = [
 "ppv-lite86",
 "rand_core 0.6.4",
]

[[package]]
name = "rand_core"
version = "0.5.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "90bde5296fc891b0cef12a6d03ddccc162ce7b2aff54160af9338f8d40df6d19"
dependencies = [
 "getrandom 0.1.16",
]

[[package]]
name = "rand_core"
version = "0.6.4"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "ec0be4795e2f6a28069bec0b5ff3e2ac9bafc99e6a9a7dc3547996c5c816922c"
dependencies = [
 "getrandom 0.2.17",
]

[[package]]
name = "rand_core"
version = "0.10.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "63b8176103e19a2643978565ca18b50549f6101881c443590420e4dc998a3c69"

[[package]]
name = "rand_hc"
version = "0.2.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "ca3129af7b92a17112d59ad498c6f81eaf463253766b90396d39ea7a39d6613c"
dependencies = [
 "rand_core 0.5.1",
]

[[package]]
name = "rand_pcg"
version = "0.10.2"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "caa0f4137e1c0a72f4c651489402276c8e8e1cf081f3b0ba156d2cbeef09e86a"
dependencies = [
 "rand_core 0.10.1",
]

[[package]]
name = "redox_syscall"
version = "0.5.18"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "ed2bf2547551a7053d6fdfafda3f938979645c44812fbfcda098faae3f1a362d"
dependencies = [
 "bitflags",
]

[[package]]
name = "regex"
version = "1.13.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "f020237b6c8eed93db2e2cb53c00c60a8e1bc73da7d073199a1180401450218d"
dependencies = [
 "aho-corasick",
 "memchr",
 "regex-automata",
 "regex-syntax",
]

[[package]]
name = "regex-automata"
version = "0.4.16"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "8fcfdb36bda0c880c5931cdc7a2bcdc8ba4556847b9d912bca70bc94708711ad"
dependencies = [
 "aho-corasick",
 "memchr",
 "regex-syntax",
]

[[package]]
name = "regex-syntax"
version = "0.8.11"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "d6f6ff9a378485b298a5286656da665ba74413d36db0979633275d2e708145d4"

[[package]]
name = "reqwest"
version = "0.12.28"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "eddd3ca559203180a307f12d114c268abf583f59b03cb906fd0b3ff8646c1147"
dependencies = [
 "base64 0.22.1",
 "bytes",
 "cookie",
 "cookie_store",
 "futures-core",
 "futures-util",
 "http 1.4.2",
 "http-body 1.1.0",
 "http-body-util",
 "hyper 1.10.1",
 "hyper-rustls",
 "hyper-util",
 "js-sys",
 "log",
 "mime_guess",
 "percent-encoding",
 "pin-project-lite",
 "quinn",
 "rustls",
 "rustls-pki-types",
 "serde",
 "serde_json",
 "serde_urlencoded",
 "sync_wrapper",
 "tokio",
 "tokio-rustls",
 "tower",
 "tower-http",
 "tower-service",
 "url",
 "wasm-bindgen",
 "wasm-bindgen-futures",
 "web-sys",
 "webpki-roots",
]

[[package]]
name = "retain_mut"
version = "0.1.9"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "4389f1d5789befaf6029ebd9f7dac4af7f7e3d61b69d4f30e2ac02b57e7712b0"

[[package]]
name = "ring"
version = "0.17.14"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "a4689e6c2294d81e88dc6261c768b63bc4fcdb852be6d1352498b114f61383b7"
dependencies = [
 "cc",
 "cfg-if",
 "getrandom 0.2.17",
 "libc",
 "untrusted",
 "windows-sys 0.52.0",
]

[[package]]
name = "rustc-hash"
version = "2.1.3"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "6b1e7f9a428571be2dc5bc0505c13fb6bf936822b894ec87abf8a08a4e51742d"

[[package]]
name = "rustix"
version = "1.1.4"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "b6fe4565b9518b83ef4f91bb47ce29620ca828bd32cb7e408f0062e9930ba190"
dependencies = [
 "bitflags",
 "errno",
 "libc",
 "linux-raw-sys",
 "windows-sys 0.61.2",
]

[[package]]
name = "rustls"
version = "0.23.42"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "3c54fcab019b409d04215d3a17cb438fd7fbf192ee61461f20f4fe18704bc138"
dependencies = [
 "once_cell",
 "ring",
 "rustls-pki-types",
 "rustls-webpki",
 "subtle",
 "zeroize",
]

[[package]]
name = "rustls-pki-types"
version = "1.15.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "764899a24af3980067ee14bc143654f297b22eaebfe3c7b6b211920a5a59b046"
dependencies = [
 "web-time",
 "zeroize",
]

[[package]]
name = "rustls-webpki"
version = "0.103.13"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "61c429a8649f110dddef65e2a5ad240f747e85f7758a6bccc7e5777bd33f756e"
dependencies = [
 "ring",
 "rustls-pki-types",
 "untrusted",
]

[[package]]
name = "rustversion"
version = "1.0.23"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "cf54715a573b99ac80df0bc206da022bcd442c974952c7b9720069370852e21f"

[[package]]
name = "ryu"
version = "1.0.23"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "9774ba4a74de5f7b1c1451ed6cd5285a32eddb5cccb8cc655a4e50009e06477f"

[[package]]
name = "scopeguard"
version = "1.2.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "94143f37725109f92c262ed2cf5e59bce7498c01bcc1502d7b9afe439a4e9f49"

[[package]]
name = "scraper"
version = "0.18.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "585480e3719b311b78a573db1c9d9c4c1f8010c2dee4cc59c2efe58ea4dbc3e1"
dependencies = [
 "ahash",
 "cssparser",
 "ego-tree",
 "getopts",
 "html5ever",
 "once_cell",
 "selectors",
 "tendril",
]

[[package]]
name = "secrecy"
version = "0.10.3"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "e891af845473308773346dc847b2c23ee78fe442e0472ac50e22a18a93d3ae5a"
dependencies = [
 "serde",
 "zeroize",
]

[[package]]
name = "selectors"
version = "0.25.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "4eb30575f3638fc8f6815f448d50cb1a2e255b0897985c8c59f4d37b72a07b06"
dependencies = [
 "bitflags",
 "cssparser",
 "derive_more",
 "fxhash",
 "log",
 "new_debug_unreachable",
 "phf 0.10.1",
 "phf_codegen",
 "precomputed-hash",
 "servo_arc",
 "smallvec",
]

[[package]]
name = "serde"
version = "1.0.228"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "9a8e94ea7f378bd32cbbd37198a4a91436180c5bb472411e48b5ec2e2124ae9e"
dependencies = [
 "serde_core",
 "serde_derive",
]

[[package]]
name = "serde_core"
version = "1.0.228"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "41d385c7d4ca58e59fc732af25c3983b67ac852c1a25000afe1175de458b67ad"
dependencies = [
 "serde_derive",
]

[[package]]
name = "serde_derive"
version = "1.0.228"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "d540f220d3187173da220f885ab66608367b6574e925011a9353e4badda91d79"
dependencies = [
 "proc-macro2",
 "quote",
 "syn 2.0.119",
]

[[package]]
name = "serde_json"
version = "1.0.150"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "e8014e44b4736ed0538adeecded0fce2a272f22dc9578a7eb6b2d9993c74cfb9"
dependencies = [
 "itoa",
 "memchr",
 "serde",
 "serde_core",
 "zmij",
]

[[package]]
name = "serde_path_to_error"
version = "0.1.20"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "10a9ff822e371bb5403e391ecd83e182e0e77ba7f6fe0160b795797109d1b457"
dependencies = [
 "itoa",
 "serde",
 "serde_core",
]

[[package]]
name = "serde_qs"
version = "0.8.5"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "c7715380eec75f029a4ef7de39a9200e0a63823176b759d055b613f5a87df6a6"
dependencies = [
 "percent-encoding",
 "serde",
 "thiserror 1.0.69",
]

[[package]]
name = "serde_spanned"
version = "0.6.9"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "bf41e0cfaf7226dca15e8197172c295a782857fcb97fad1808a166870dee75a3"
dependencies = [
 "serde",
]

[[package]]
name = "serde_urlencoded"
version = "0.7.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "d3491c14715ca2294c4d6a88f15e84739788c1d030eed8c110436aafdaa2f3fd"
dependencies = [
 "form_urlencoded",
 "itoa",
 "ryu",
 "serde",
]

[[package]]
name = "servo_arc"
version = "0.3.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "d036d71a959e00c77a63538b90a6c2390969f9772b096ea837205c6bd0491a44"
dependencies = [
 "stable_deref_trait",
]

[[package]]
name = "sha2"
version = "0.10.9"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "a7507d819769d01a365ab707794a4084392c824f54a7a6a7862f8c3d0892b283"
dependencies = [
 "cfg-if",
 "cpufeatures 0.2.17",
 "digest",
]

[[package]]
name = "sharded-slab"
version = "0.1.7"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "f40ca3c46823713e0d4209592e8d6e826aa57e928f09752619fc696c499637f6"
dependencies = [
 "lazy_static",
]

[[package]]
name = "shlex"
version = "2.0.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "f8fadd59c855ef2080decdef8ff161eb6661b86933c9d82e5ba29dc602a55aba"

[[package]]
name = "signal-hook-registry"
version = "1.4.8"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "c4db69cba1110affc0e9f7bcd48bbf87b3f4fc7c61fc9155afd4c469eb3d6c1b"
dependencies = [
 "errno",
 "libc",
]

[[package]]
name = "siphasher"
version = "0.3.11"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "38b58827f4464d87d377d175e90bf58eb00fd8716ff0a62f80356b5e61555d0d"

[[package]]
name = "siphasher"
version = "1.0.3"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "8ee5873ec9cce0195efcb7a4e9507a04cd49aec9c83d0389df45b1ef7ba2e649"

[[package]]
name = "slab"
version = "0.4.12"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "0c790de23124f9ab44544d7ac05d60440adc586479ce501c1d6d7da3cd8c9cf5"

[[package]]
name = "smallvec"
version = "1.15.2"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "8ed6a63f02c8539c91a8685a86f4099661ba3da017932f6ebbea6de3f0fa7c90"

[[package]]
name = "socket2"
version = "0.5.10"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "e22376abed350d73dd1cd119b57ffccad95b4e585a7cda43e286245ce23c0678"
dependencies = [
 "libc",
 "windows-sys 0.52.0",
]

[[package]]
name = "socket2"
version = "0.6.5"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "c3d1e2c7f27f8d4cb10542a02c49005dbd6e93095799d6f3be745fae9f8fedd4"
dependencies = [
 "libc",
 "windows-sys 0.61.2",
]

[[package]]
name = "stable_deref_trait"
version = "1.2.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "6ce2be8dc25455e1f91df71bfa12ad37d7af1092ae736f3a6cd0e37bc7810596"

[[package]]
name = "string_cache"
version = "0.8.9"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "bf776ba3fa74f83bf4b63c3dcbbf82173db2632ed8452cb2d891d33f459de70f"
dependencies = [
 "new_debug_unreachable",
 "parking_lot",
 "phf_shared 0.11.3",
 "precomputed-hash",
 "serde",
]

[[package]]
name = "string_cache_codegen"
version = "0.5.4"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "c711928715f1fe0fe509c53b43e993a9a557babc2d0a3567d0a3006f1ac931a0"
dependencies = [
 "phf_generator 0.11.3",
 "phf_shared 0.11.3",
 "proc-macro2",
 "quote",
]

[[package]]
name = "strsim"
version = "0.11.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "7da8b5736845d9f2fcb837ea5d9e2628564b3b043a70948a3f0b778838c5fb4f"

[[package]]
name = "subtle"
version = "2.6.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "13c2bddecc57b384dee18652358fb23172facb8a2c51ccc10d74c157bdea3292"

[[package]]
name = "syn"
version = "1.0.109"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "72b64191b275b66ffe2469e8af2c1cfe3bafa67b529ead792a6d0160888b4237"
dependencies = [
 "proc-macro2",
 "quote",
 "unicode-ident",
]

[[package]]
name = "syn"
version = "2.0.119"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "872831b642d1a07999a962a351ed35b955ea2cfc8f3862091e2a240a84f17297"
dependencies = [
 "proc-macro2",
 "quote",
 "unicode-ident",
]

[[package]]
name = "sync_wrapper"
version = "1.0.2"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "0bf256ce5efdfa370213c1dabab5935a12e49f2c58d15e9eac2870d3b4f27263"
dependencies = [
 "futures-core",
]

[[package]]
name = "synstructure"
version = "0.13.2"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "728a70f3dbaf5bab7f0c4b1ac8d7ae5ea60a4b5549c8a5914361c99147a709d2"
dependencies = [
 "proc-macro2",
 "quote",
 "syn 2.0.119",
]

[[package]]
name = "tempfile"
version = "3.27.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "32497e9a4c7b38532efcdebeef879707aa9f794296a4f0244f6f69e9bc8574bd"
dependencies = [
 "fastrand 2.4.1",
 "getrandom 0.4.3",
 "once_cell",
 "rustix",
 "windows-sys 0.61.2",
]

[[package]]
name = "tendril"
version = "0.4.3"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "d24a120c5fc464a3458240ee02c299ebcb9d67b5249c8848b09d639dca8d7bb0"
dependencies = [
 "futf",
 "mac",
 "utf-8",
]

[[package]]
name = "thiserror"
version = "1.0.69"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "b6aaf5339b578ea85b50e080feb250a3e8ae8cfcdff9a461c9ec2904bc923f52"
dependencies = [
 "thiserror-impl 1.0.69",
]

[[package]]
name = "thiserror"
version = "2.0.18"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "4288b5bcbc7920c07a1149a35cf9590a2aa808e0bc1eafaade0b80947865fbc4"
dependencies = [
 "thiserror-impl 2.0.18",
]

[[package]]
name = "thiserror-impl"
version = "1.0.69"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "4fee6c4efc90059e10f81e6d42c60a18f76588c3d74cb83a0b242a2b6c7504c1"
dependencies = [
 "proc-macro2",
 "quote",
 "syn 2.0.119",
]

[[package]]
name = "thiserror-impl"
version = "2.0.18"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "ebc4ee7f67670e9b64d05fa4253e753e016c6c95ff35b89b7941d6b856dec1d5"
dependencies = [
 "proc-macro2",
 "quote",
 "syn 2.0.119",
]

[[package]]
name = "thread_local"
version = "1.1.10"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "1ad99c4c6d32803332c548b1af0540b357b3f5fc0be8f6c6bfe8b2e6ae784070"
dependencies = [
 "cfg-if",
]

[[package]]
name = "time"
version = "0.3.53"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "18dfaaeddcb932337b5e7866ee7d0ce9b76d2fd092997146f187ec09b4558a50"
dependencies = [
 "deranged",
 "num-conv",
 "powerfmt",
 "serde_core",
 "time-core",
 "time-macros",
]

[[package]]
name = "time-core"
version = "0.1.9"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "9e1c906769ad99c88eaa54e728060edef082f8e358ff32030cb7c7d315e81109"

[[package]]
name = "time-macros"
version = "0.2.31"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "c431b87111666e491a90baa837f914fb45cd5dc3c268591b0220ff5057f2085f"
dependencies = [
 "num-conv",
 "time-core",
]

[[package]]
name = "tinystr"
version = "0.8.3"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "c8323304221c2a851516f22236c5722a72eaa19749016521d6dff0824447d96d"
dependencies = [
 "displaydoc",
 "zerovec",
]

[[package]]
name = "tinyvec"
version = "1.13.3"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "fd3ca314f692efd6c868f8408f53fe444634a845f96c028b97d35f6a1f79f0ee"

[[package]]
name = "tokio"
version = "1.53.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "d988bcd52dbe076d3d46903332f58c912b87a2c49b1428419a5845154762ffee"
dependencies = [
 "bytes",
 "libc",
 "mio",
 "parking_lot",
 "pin-project-lite",
 "signal-hook-registry",
 "socket2 0.6.5",
 "tokio-macros",
 "windows-sys 0.61.2",
]

[[package]]
name = "tokio-macros"
version = "2.7.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "6328af13490e73a9b4694030fafd93f8c8c6a9dede33e821c3fc63eddf8042ba"
dependencies = [
 "proc-macro2",
 "quote",
 "syn 2.0.119",
]

[[package]]
name = "tokio-rustls"
version = "0.26.4"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "1729aa945f29d91ba541258c8df89027d5792d85a8841fb65e8bf0f4ede4ef61"
dependencies = [
 "rustls",
 "tokio",
]

[[package]]
name = "tokio-util"
version = "0.7.18"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "9ae9cec805b01e8fc3fd2fe289f89149a9b66dd16786abd8b19cfa7b48cb0098"
dependencies = [
 "bytes",
 "futures-core",
 "futures-sink",
 "pin-project-lite",
 "tokio",
]

[[package]]
name = "toml"
version = "0.8.23"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "dc1beb996b9d83529a9e75c17a1686767d148d70663143c7854d8b4a09ced362"
dependencies = [
 "serde",
 "serde_spanned",
 "toml_datetime",
 "toml_edit",
]

[[package]]
name = "toml_datetime"
version = "0.6.11"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "22cddaf88f4fbc13c51aebbf5f8eceb5c7c5a9da2ac40a13519eb5b0a0e8f11c"
dependencies = [
 "serde",
]

[[package]]
name = "toml_edit"
version = "0.22.27"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "41fe8c660ae4257887cf66394862d21dbca4a6ddd26f04a3560410406a2f819a"
dependencies = [
 "indexmap",
 "serde",
 "serde_spanned",
 "toml_datetime",
 "toml_write",
 "winnow",
]

[[package]]
name = "toml_write"
version = "0.1.2"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "5d99f8c9a7727884afe522e9bd5edbfc91a3312b36a77b5fb8926e4c31a41801"

[[package]]
name = "tower"
version = "0.5.3"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "ebe5ef63511595f1344e2d5cfa636d973292adc0eec1f0ad45fae9f0851ab1d4"
dependencies = [
 "futures-core",
 "futures-util",
 "pin-project-lite",
 "sync_wrapper",
 "tokio",
 "tower-layer",
 "tower-service",
 "tracing",
]

[[package]]
name = "tower-http"
version = "0.6.11"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "4cfcf7e2740e6fc6d4d688b4ef00650406bb94adf4731e43c096c3a19fe40840"
dependencies = [
 "bitflags",
 "bytes",
 "futures-util",
 "http 1.4.2",
 "http-body 1.1.0",
 "pin-project-lite",
 "tower",
 "tower-layer",
 "tower-service",
 "url",
]

[[package]]
name = "tower-layer"
version = "0.3.3"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "121c2a6cda46980bb0fcd1647ffaf6cd3fc79a013de288782836f6df9c48780e"

[[package]]
name = "tower-service"
version = "0.3.3"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "8df9b6e13f2d32c91b9bd719c00d1958837bc7dec474d94952798cc8e69eeec3"

[[package]]
name = "tracing"
version = "0.1.44"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "63e71662fa4b2a2c3a26f570f037eb95bb1f85397f3cd8076caed2f026a6d100"
dependencies = [
 "log",
 "pin-project-lite",
 "tracing-attributes",
 "tracing-core",
]

[[package]]
name = "tracing-attributes"
version = "0.1.31"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "7490cfa5ec963746568740651ac6781f701c9c5ea257c58e057f3ba8cf69e8da"
dependencies = [
 "proc-macro2",
 "quote",
 "syn 2.0.119",
]

[[package]]
name = "tracing-core"
version = "0.1.36"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "db97caf9d906fbde555dd62fa95ddba9eecfd14cb388e4f491a66d74cd5fb79a"
dependencies = [
 "once_cell",
 "valuable",
]

[[package]]
name = "tracing-log"
version = "0.2.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "ee855f1f400bd0e5c02d150ae5de3840039a3f54b025156404e34c23c03f47c3"
dependencies = [
 "log",
 "once_cell",
 "tracing-core",
]

[[package]]
name = "tracing-subscriber"
version = "0.3.23"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "cb7f578e5945fb242538965c2d0b04418d38ec25c79d160cd279bf0731c8d319"
dependencies = [
 "matchers",
 "nu-ansi-term",
 "once_cell",
 "regex-automata",
 "sharded-slab",
 "smallvec",
 "thread_local",
 "tracing",
 "tracing-core",
 "tracing-log",
]

[[package]]
name = "try-lock"
version = "0.2.5"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "e421abadd41a4225275504ea4d6566923418b7f05506fbc9c0fe86ba7396114b"

[[package]]
name = "typenum"
version = "1.20.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "b6f5e870be6c3b371b77fe0ee0bafb859fa4964b4404c27de1d380043c4dda20"

[[package]]
name = "ucd-trie"
version = "0.1.7"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "2896d95c02a80c6d6a5d6e953d479f5ddf2dfdb6a244441010e373ac0fb88971"

[[package]]
name = "unicase"
version = "2.9.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "dbc4bc3a9f746d862c45cb89d705aa10f187bb96c76001afab07a0d35ce60142"

[[package]]
name = "unicode-ident"
version = "1.0.24"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "e6e4313cd5fcd3dad5cafa179702e2b244f760991f45397d14d4ebf38247da75"

[[package]]
name = "unicode-width"
version = "0.2.2"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "b4ac048d71ede7ee76d585517add45da530660ef4390e49b098733c6e897f254"

[[package]]
name = "untrusted"
version = "0.9.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "8ecb6da28b8a351d773b68d5825ac39017e680750f980f3a1a85cd8dd28a47c1"

[[package]]
name = "url"
version = "2.5.8"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "ff67a8a4397373c3ef660812acab3268222035010ab8680ec4215f38ba3d0eed"
dependencies = [
 "form_urlencoded",
 "idna",
 "percent-encoding",
 "serde",
 "serde_derive",
]

[[package]]
name = "urlencoding"
version = "2.1.3"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "daf8dba3b7eb870caf1ddeed7bc9d2a049f3cfdfae7cb521b087cc33ae4c49da"

[[package]]
name = "utf-8"
version = "0.7.6"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "09cc8ee72d2a9becf2f2febe0205bbed8fc6615b7cb429ad062dc7b7ddd036a9"

[[package]]
name = "utf8_iter"
version = "1.0.4"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "b6c140620e7ffbb22c2dee59cafe6084a59b5ffc27a8859a5f0d494b5d52b6be"

[[package]]
name = "utf8parse"
version = "0.2.2"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "06abde3611657adf66d383f00b093d7faecc7fa57071cce2578660c9f1010821"

[[package]]
name = "uuid"
version = "1.24.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "bf3923a6f5c4c6382e0b653c4117f48d631ea17f38ed86e2a828e6f7412f5239"
dependencies = [
 "getrandom 0.4.3",
 "js-sys",
 "wasm-bindgen",
]

[[package]]
name = "valuable"
version = "0.1.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "ba73ea9cf16a25df0c8caa16c51acb937d5712a8429db78a3ee29d5dcacd3a65"

[[package]]
name = "version_check"
version = "0.9.5"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "0b928f33d975fc6ad9f86c8f283853ad26bdd5b10b7f1542aa2fa15e2289105a"

[[package]]
name = "waker-fn"
version = "1.2.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "317211a0dc0ceedd78fb2ca9a44aed3d7b9b26f81870d485c07122b4350673b7"

[[package]]
name = "want"
version = "0.3.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "bfa7760aed19e106de2c7c0b581b509f2f25d3dacaf737cb82ac61bc6d760b0e"
dependencies = [
 "try-lock",
]

[[package]]
name = "wasi"
version = "0.9.0+wasi-snapshot-preview1"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "cccddf32554fecc6acb585f82a32a72e28b48f8c4c1883ddfeeeaa96f7d8e519"

[[package]]
name = "wasi"
version = "0.11.1+wasi-snapshot-preview1"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "ccf3ec651a847eb01de73ccad15eb7d99f80485de043efb2f370cd654f4ea44b"

[[package]]
name = "wasip2"
version = "1.0.4+wasi-0.2.12"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "b67efb37e106e55ce722a510d6b5f9c17f083e5fc79afc2badeb12cc313d9487"
dependencies = [
 "wit-bindgen",
]

[[package]]
name = "wasm-bindgen"
version = "0.2.126"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "4b067c0c11094aef6b7a801c1e34a26affafdf3d051dba08456b868789aaf9a4"
dependencies = [
 "cfg-if",
 "once_cell",
 "rustversion",
 "wasm-bindgen-macro",
 "wasm-bindgen-shared",
]

[[package]]
name = "wasm-bindgen-futures"
version = "0.4.76"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "c62df1340f32221cb9c54d6a27b030e3dba64361d4a95bed55f9aacb44da291d"
dependencies = [
 "js-sys",
 "wasm-bindgen",
]

[[package]]
name = "wasm-bindgen-macro"
version = "0.2.126"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "167ce5e579f6bcf889c4f7175a8a5a585de84e8ff93976ce393efa5f2837aab1"
dependencies = [
 "quote",
 "wasm-bindgen-macro-support",
]

[[package]]
name = "wasm-bindgen-macro-support"
version = "0.2.126"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "f3997c7839262f4ef12cf90b818d6340c18e80f263f1a94bf157d0ec4420380e"
dependencies = [
 "bumpalo",
 "proc-macro2",
 "quote",
 "syn 2.0.119",
 "wasm-bindgen-shared",
]

[[package]]
name = "wasm-bindgen-shared"
version = "0.2.126"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "dc1b4cb0cc549fcf58d7dfc081778139b3d283a081644e833e84682ad71cea24"
dependencies = [
 "unicode-ident",
]

[[package]]
name = "web-sys"
version = "0.3.103"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "8622dcb61c0bcc9fffa6938bed81210af2da9a7e4a1a834b2e37a59b6dfb6141"
dependencies = [
 "js-sys",
 "wasm-bindgen",
]

[[package]]
name = "web-time"
version = "1.1.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "5a6580f308b1fad9207618087a65c04e7a10bc77e02c8e84e9b00dd4b12fa0bb"
dependencies = [
 "js-sys",
 "wasm-bindgen",
]

[[package]]
name = "webpki-roots"
version = "1.0.9"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "7dcd9d09a39985f5344844e66b0c530a33843579125f23e21e9f0f220850f22a"
dependencies = [
 "rustls-pki-types",
]

[[package]]
name = "windows-core"
version = "0.62.2"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "b8e83a14d34d0623b51dce9581199302a221863196a1dde71a7663a4c2be9deb"
dependencies = [
 "windows-implement",
 "windows-interface",
 "windows-link",
 "windows-result",
 "windows-strings",
]

[[package]]
name = "windows-implement"
version = "0.60.2"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "053e2e040ab57b9dc951b72c264860db7eb3b0200ba345b4e4c3b14f67855ddf"
dependencies = [
 "proc-macro2",
 "quote",
 "syn 2.0.119",
]

[[package]]
name = "windows-interface"
version = "0.59.3"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "3f316c4a2570ba26bbec722032c4099d8c8bc095efccdc15688708623367e358"
dependencies = [
 "proc-macro2",
 "quote",
 "syn 2.0.119",
]

[[package]]
name = "windows-link"
version = "0.2.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "f0805222e57f7521d6a62e36fa9163bc891acd422f971defe97d64e70d0a4fe5"

[[package]]
name = "windows-result"
version = "0.4.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "7781fa89eaf60850ac3d2da7af8e5242a5ea78d1a11c49bf2910bb5a73853eb5"
dependencies = [
 "windows-link",
]

[[package]]
name = "windows-strings"
version = "0.5.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "7837d08f69c77cf6b07689544538e017c1bfcf57e34b4c0ff58e6c2cd3b37091"
dependencies = [
 "windows-link",
]

[[package]]
name = "windows-sys"
version = "0.52.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "282be5f36a8ce781fad8c8ae18fa3f9beff57ec1b52cb3de0789201425d9a33d"
dependencies = [
 "windows-targets",
]

[[package]]
name = "windows-sys"
version = "0.61.2"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "ae137229bcbd6cdf0f7b80a31df61766145077ddf49416a728b02cb3921ff3fc"
dependencies = [
 "windows-link",
]

[[package]]
name = "windows-targets"
version = "0.52.6"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "9b724f72796e036ab90c1021d4780d4d3d648aca59e491e6b98e725b84e99973"
dependencies = [
 "windows_aarch64_gnullvm",
 "windows_aarch64_msvc",
 "windows_i686_gnu",
 "windows_i686_gnullvm",
 "windows_i686_msvc",
 "windows_x86_64_gnu",
 "windows_x86_64_gnullvm",
 "windows_x86_64_msvc",
]

[[package]]
name = "windows_aarch64_gnullvm"
version = "0.52.6"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "32a4622180e7a0ec044bb555404c800bc9fd9ec262ec147edd5989ccd0c02cd3"

[[package]]
name = "windows_aarch64_msvc"
version = "0.52.6"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "09ec2a7bb152e2252b53fa7803150007879548bc709c039df7627cabbd05d469"

[[package]]
name = "windows_i686_gnu"
version = "0.52.6"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "8e9b5ad5ab802e97eb8e295ac6720e509ee4c243f69d781394014ebfe8bbfa0b"

[[package]]
name = "windows_i686_gnullvm"
version = "0.52.6"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "0eee52d38c090b3caa76c563b86c3a4bd71ef1a819287c19d586d7334ae8ed66"

[[package]]
name = "windows_i686_msvc"
version = "0.52.6"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "240948bc05c5e7c6dabba28bf89d89ffce3e303022809e73deaefe4f6ec56c66"

[[package]]
name = "windows_x86_64_gnu"
version = "0.52.6"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "147a5c80aabfbf0c7d901cb5895d1de30ef2907eb21fbbab29ca94c5b08b1a78"

[[package]]
name = "windows_x86_64_gnullvm"
version = "0.52.6"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "24d5b23dc417412679681396f2b49f3de8c1473deb516bd34410872eff51ed0d"

[[package]]
name = "windows_x86_64_msvc"
version = "0.52.6"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "589f6da84c646204747d1270a2a5661ea66ed1cced2631d546fdfb155959f9ec"

[[package]]
name = "winnow"
version = "0.7.15"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "df79d97927682d2fd8adb29682d1140b343be4ac0f08fd68b7765d9c059d3945"
dependencies = [
 "memchr",
]

[[package]]
name = "wiremock"
version = "0.5.22"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "13a3a53eaf34f390dd30d7b1b078287dd05df2aa2e21a589ccb80f5c7253c2e9"
dependencies = [
 "assert-json-diff",
 "async-trait",
 "base64 0.21.7",
 "deadpool",
 "futures",
 "futures-timer",
 "http-types",
 "hyper 0.14.32",
 "log",
 "once_cell",
 "regex",
 "serde",
 "serde_json",
 "tokio",
]

[[package]]
name = "wit-bindgen"
version = "0.57.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "1ebf944e87a7c253233ad6766e082e3cd714b5d03812acc24c318f549614536e"

[[package]]
name = "writeable"
version = "0.6.3"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "1ffae5123b2d3fc086436f8834ae3ab053a283cfac8fe0a0b8eaae044768a4c4"

[[package]]
name = "yoke"
version = "0.8.3"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "709fe23a0424b6a435d82152b1bd3fdfb0833487d5fa90d05d42762a9891fef5"
dependencies = [
 "stable_deref_trait",
 "yoke-derive",
 "zerofrom",
]

[[package]]
name = "yoke-derive"
version = "0.8.2"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "de844c262c8848816172cef550288e7dc6c7b7814b4ee56b3e1553f275f1858e"
dependencies = [
 "proc-macro2",
 "quote",
 "syn 2.0.119",
 "synstructure",
]

[[package]]
name = "zerocopy"
version = "0.8.54"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "b7cbbc0a705a0fd05cc3676525980d2bf5a9bc4adac6d6475209a7887cf59d19"
dependencies = [
 "zerocopy-derive",
]

[[package]]
name = "zerocopy-derive"
version = "0.8.54"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "e2e817b7b52d0c7358d3246da9d69935ebb18116b2b102b4230dac079b4862f5"
dependencies = [
 "proc-macro2",
 "quote",
 "syn 2.0.119",
]

[[package]]
name = "zerofrom"
version = "0.1.8"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "0ec05a11813ea801ff6d75110ad09cd0824ddba17dfe17128ea0d5f68e6c5272"
dependencies = [
 "zerofrom-derive",
]

[[package]]
name = "zerofrom-derive"
version = "0.1.7"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "11532158c46691caf0f2593ea8358fed6bbf68a0315e80aae9bd41fbade684a1"
dependencies = [
 "proc-macro2",
 "quote",
 "syn 2.0.119",
 "synstructure",
]

[[package]]
name = "zeroize"
version = "1.9.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "e13c156562582aa81c60cb29407084cdb54c4164760106ab78e6c5b0858cf64e"

[[package]]
name = "zerotrie"
version = "0.2.4"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "0f9152d31db0792fa83f70fb2f83148effb5c1f5b8c7686c3459e361d9bc20bf"
dependencies = [
 "displaydoc",
 "yoke",
 "zerofrom",
]

[[package]]
name = "zerovec"
version = "0.11.6"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "90f911cbc359ab6af17377d242225f4d75119aec87ea711a880987b18cd7b239"
dependencies = [
 "yoke",
 "zerofrom",
 "zerovec-derive",
]

[[package]]
name = "zerovec-derive"
version = "0.11.3"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "625dc425cab0dca6dc3c3319506e6593dcb08a9f387ea3b284dbd52a92c40555"
dependencies = [
 "proc-macro2",
 "quote",
 "syn 2.0.119",
]

[[package]]
name = "zmij"
version = "1.0.23"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "29666d0abbfad1e3dc4dcf6144730dd3a3ab225bbbdac83319345b1b44ccfc1b"
```
## ./librjss-ffi/Cargo.toml

```toml
[package]
name = "librjss-ffi"
version.workspace = true
edition.workspace = true
rust-version.workspace = true
authors.workspace = true
license.workspace = true
repository.workspace = true
publish = false

[lib]
name = "librjss_ffi"
crate-type = ["cdylib", "staticlib", "rlib"]

[dependencies]
librjss   = { path = ".." }
reqwest.workspace   = true
secrecy.workspace   = true
serde_json.workspace = true
tokio.workspace     = true

[build-dependencies]
cbindgen = "0.28"
```
## ./librjss-ffi/src/lib.rs

```rust
#![allow(unsafe_op_in_unsafe_fn)]
#![allow(clippy::missing_safety_doc)]

use std::cell::RefCell;
use std::ffi::{CStr, CString, c_char};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::sync::OnceLock;

use librjss::{AuthMode, ClientConfig, JssError, RjssClient};
use secrecy::SecretString;
use tokio::runtime::Runtime;

pub const JSS_OK: i32 = 0;
pub const JSS_ERR_CONFIG: i32 = -1;
pub const JSS_ERR_VALIDATION: i32 = -2;
pub const JSS_ERR_NETWORK: i32 = -3;
pub const JSS_ERR_HTTP: i32 = -4;
pub const JSS_ERR_API: i32 = -5;
pub const JSS_ERR_AUTH: i32 = -6;
pub const JSS_ERR_CSRF: i32 = -7;
pub const JSS_ERR_PERMISSION: i32 = -8;
pub const JSS_ERR_SITENAME_MISMATCH: i32 = -9;
pub const JSS_ERR_NOT_AUTHENTICATED: i32 = -10;
pub const JSS_ERR_RATE_LIMITED: i32 = -11;
pub const JSS_ERR_PARSE: i32 = -12;
pub const JSS_ERR_EXPIRED: i32 = -13;
pub const JSS_ERR_CANCELLED: i32 = -14;
pub const JSS_ERR_FILE_OPERATION: i32 = -15;
pub const JSS_ERR_INTERNAL: i32 = -16;
pub const JSS_ERR_NULL_POINTER: i32 = -17;
pub const JSS_ERR_UTF8: i32 = -18;
pub const JSS_ERR_PANIC: i32 = -19;

pub const JSS_FLAG_INSECURE_SSL: u32 = 1 << 0;
pub const JSS_FLAG_NO_READONLY_GUARD: u32 = 1 << 1;

fn error_code(e: &JssError) -> i32 {
    match e {
        JssError::Config(_) => JSS_ERR_CONFIG,
        JssError::Validation(_) => JSS_ERR_VALIDATION,
        JssError::Network(_) => JSS_ERR_NETWORK,
        JssError::Http { .. } => JSS_ERR_HTTP,
        JssError::ApiError { .. } => JSS_ERR_API,
        JssError::Auth(_) => JSS_ERR_AUTH,
        JssError::Csrf(_) => JSS_ERR_CSRF,
        JssError::Permission(_) => JSS_ERR_PERMISSION,
        JssError::SitenameMismatch { .. } => JSS_ERR_SITENAME_MISMATCH,
        JssError::NotAuthenticated => JSS_ERR_NOT_AUTHENTICATED,
        JssError::RateLimited { .. } => JSS_ERR_RATE_LIMITED,
        JssError::Parse(_) => JSS_ERR_PARSE,
        JssError::Expired => JSS_ERR_EXPIRED,
        JssError::Cancelled => JSS_ERR_CANCELLED,
        JssError::FileOperation(_) => JSS_ERR_FILE_OPERATION,
        JssError::Internal(_) => JSS_ERR_INTERNAL,
    }
}

thread_local! {
    static LAST_ERROR: RefCell<Option<CString>> = const { RefCell::new(None) };
}

fn set_last_error(msg: impl Into<String>) {
    let s = msg.into().replace('\0', "\\0");
    let c = CString::new(s).unwrap_or_default();
    LAST_ERROR.with(|slot| *slot.borrow_mut() = Some(c));
}

#[unsafe(no_mangle)]
pub extern "C" fn jss_last_error() -> *const c_char {
    LAST_ERROR.with(|slot| match &*slot.borrow() {
        Some(c) => c.as_ptr(),
        None => ptr::null(),
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn jss_version() -> *const c_char {
    c"librjss-ffi 2.3.0".as_ptr()
}

fn runtime() -> &'static Runtime {
    static RT: OnceLock<Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("failed to build tokio runtime")
    })
}

fn block_on<F: std::future::Future>(f: F) -> F::Output {
    runtime().block_on(f)
}

pub struct JssClient {
    inner: RjssClient,
}

#[repr(C)]
pub struct JssClientConfig {
    pub base_url: *const c_char,
    pub auth_kind: *const c_char,
    pub principal: *const c_char,
    pub secret: *const c_char,
    pub expected_sitename: *const c_char,
    pub flags: u32,
    pub _reserved: u32,
    pub timeout_secs: u64,
    pub max_retries: u32,
    pub _reserved2: u32,
}

unsafe fn cstr<'a>(p: *const c_char, name: &str) -> Result<&'a str, JssError> {
    if p.is_null() {
        return Err(JssError::Validation(format!("{name} is NULL")));
    }
    CStr::from_ptr(p)
        .to_str()
        .map_err(|e| JssError::Validation(format!("{name} is not valid UTF-8: {e}")))
}

unsafe fn opt_cstr<'a>(p: *const c_char, name: &str) -> Result<Option<&'a str>, JssError> {
    if p.is_null() {
        return Ok(None);
    }
    CStr::from_ptr(p)
        .to_str()
        .map(Some)
        .map_err(|e| JssError::Validation(format!("{name} is not valid UTF-8: {e}")))
}

unsafe fn client_ref<'a>(p: *mut JssClient) -> Result<&'a JssClient, JssError> {
    if p.is_null() {
        return Err(JssError::Validation("JssClient* is NULL".into()));
    }
    Ok(&*p)
}

unsafe fn client_mut<'a>(p: *mut JssClient) -> Result<&'a mut JssClient, JssError> {
    if p.is_null() {
        return Err(JssError::Validation("JssClient* is NULL".into()));
    }
    Ok(&mut *p)
}

fn write_out_string(out: *mut *mut c_char, s: String) -> Result<(), JssError> {
    if out.is_null() {
        return Ok(());
    }
    let sanitized = s.replace('\0', "\\0");
    let c = CString::new(sanitized).map_err(|e| JssError::Internal(format!("CString: {e}")))?;
    unsafe { *out = c.into_raw() };
    Ok(())
}

fn write_out_bytes(
    out_data: *mut *mut u8,
    out_len: *mut usize,
    v: Vec<u8>,
) -> Result<(), JssError> {
    if out_data.is_null() || out_len.is_null() {
        return Err(JssError::Validation("out_data/out_len is NULL".into()));
    }
    let mut boxed = v.into_boxed_slice();
    let ptr = boxed.as_mut_ptr();
    let len = boxed.len();
    std::mem::forget(boxed);
    unsafe {
        *out_data = ptr;
        *out_len = len;
    }
    Ok(())
}

fn clear_string_out(out: *mut *mut c_char) {
    if !out.is_null() {
        unsafe { *out = ptr::null_mut() };
    }
}

fn clear_bytes_out(out_data: *mut *mut u8, out_len: *mut usize) {
    if !out_data.is_null() {
        unsafe { *out_data = ptr::null_mut() };
    }
    if !out_len.is_null() {
        unsafe { *out_len = 0 };
    }
}

fn handle_panic() -> i32 {
    set_last_error("panic in librjss-ffi (see stderr)");
    JSS_ERR_PANIC
}

// ───────────────────────── internal dispatchers ────────────────

fn run_string_op<F>(out: *mut *mut c_char, f: F) -> i32
where
    F: FnOnce() -> Result<String, JssError>,
{
    clear_string_out(out);
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(s)) => match write_out_string(out, s) {
            Ok(_) => JSS_OK,
            Err(e) => {
                set_last_error(e.to_string());
                error_code(&e)
            }
        },
        Ok(Err(e)) => {
            set_last_error(e.to_string());
            error_code(&e)
        }
        Err(_) => handle_panic(),
    }
}

fn run_bytes_op<F>(out_data: *mut *mut u8, out_len: *mut usize, f: F) -> i32
where
    F: FnOnce() -> Result<Vec<u8>, JssError>,
{
    clear_bytes_out(out_data, out_len);
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(b)) => match write_out_bytes(out_data, out_len, b) {
            Ok(_) => JSS_OK,
            Err(e) => {
                set_last_error(e.to_string());
                error_code(&e)
            }
        },
        Ok(Err(e)) => {
            set_last_error(e.to_string());
            error_code(&e)
        }
        Err(_) => handle_panic(),
    }
}

fn run_bool_op<F>(f: F) -> i32
where
    F: FnOnce() -> Result<bool, JssError>,
{
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(true)) => 1,
        Ok(Ok(false)) => 0,
        Ok(Err(e)) => {
            set_last_error(e.to_string());
            error_code(&e)
        }
        Err(_) => handle_panic(),
    }
}
fn run_unit_op<F>(f: F) -> i32
where
    F: FnOnce() -> Result<(), JssError>,
{
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(Ok(())) => JSS_OK,
        Ok(Err(e)) => {
            set_last_error(e.to_string());
            error_code(&e)
        }
        Err(_) => handle_panic(),
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn jss_client_new(cfg: *const JssClientConfig) -> *mut JssClient {
    let result = catch_unwind(AssertUnwindSafe(|| -> Result<*mut JssClient, JssError> {
        if cfg.is_null() {
            return Err(JssError::Validation("JssClientConfig* is NULL".into()));
        }
        let cfg = &*cfg;

        let base_url = cstr(cfg.base_url, "base_url")?
            .parse::<reqwest::Url>()
            .map_err(|e| JssError::Config(format!("base_url invalid: {e}")))?;
        let auth_kind = cstr(cfg.auth_kind, "auth_kind")?;
        let principal = cstr(cfg.principal, "principal")?;
        let secret = cstr(cfg.secret, "secret")?;
        let expected_sitename =
            opt_cstr(cfg.expected_sitename, "expected_sitename")?.map(|s| s.to_string());

        let auth_mode = match auth_kind {
            "session" => AuthMode::Session {
                email: SecretString::new(principal.to_string().into_boxed_str()),
                password: SecretString::new(secret.to_string().into_boxed_str()),
            },
            "token" => AuthMode::Token {
                api_key: principal.to_string(),
                api_secret: SecretString::new(secret.to_string().into_boxed_str()),
            },
            other => {
                return Err(JssError::Config(format!(
                    "auth_kind must be 'session' or 'token', got '{other}'"
                )));
            }
        };

        let config = ClientConfig {
            base_url,
            auth_mode,
            expected_sitename,
            required_roles: Vec::new(),
            timeout_secs: if cfg.timeout_secs == 0 {
                30
            } else {
                cfg.timeout_secs
            },
            max_retries: if cfg.max_retries == 0 {
                3
            } else {
                cfg.max_retries
            },
            user_agent: "librjss-ffi/2.3.0".into(),
            insecure_ssl: cfg.flags & JSS_FLAG_INSECURE_SSL != 0,
            readonly_guard: cfg.flags & JSS_FLAG_NO_READONLY_GUARD == 0,
        };

        let inner = RjssClient::new(config)?;
        Ok(Box::into_raw(Box::new(JssClient { inner })))
    }));

    match result {
        Ok(Ok(p)) => {
            set_last_error("");
            p
        }
        Ok(Err(e)) => {
            set_last_error(e.to_string());
            ptr::null_mut()
        }
        Err(_) => {
            handle_panic();
            ptr::null_mut()
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn jss_client_free(c: *mut JssClient) {
    if c.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        drop(Box::from_raw(c));
    }));
}

// ───────────────────────── simple info ─────────────────────────

#[unsafe(no_mangle)]
pub unsafe extern "C" fn jss_client_trace_id(c: *mut JssClient, out: *mut *mut c_char) -> i32 {
    run_string_op(out, || {
        let c = client_ref(c)?;
        Ok(c.inner.trace_id().to_string())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn jss_client_is_authenticated(c: *mut JssClient) -> i32 {
    run_bool_op(|| {
        let c = client_ref(c)?;
        Ok(c.inner.session_info().is_some())
    })
}

// ───────────────────────── auth lifecycle ──────────────────────

#[unsafe(no_mangle)]
pub unsafe extern "C" fn jss_client_authenticate(c: *mut JssClient) -> i32 {
    run_unit_op(|| {
        let c = client_mut(c)?;
        block_on(c.inner.authenticate())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn jss_client_logout(c: *mut JssClient) -> i32 {
    run_unit_op(|| {
        let c = client_mut(c)?;
        block_on(c.inner.logout())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn jss_client_ensure_session(c: *mut JssClient) -> i32 {
    run_unit_op(|| {
        let c = client_mut(c)?;
        block_on(c.inner.ensure_session())
    })
}

// ───────────────────────── HTTP verbs ──────────────────────────

#[unsafe(no_mangle)]
pub unsafe extern "C" fn jss_client_get(
    c: *mut JssClient,
    path: *const c_char,
    out_body: *mut *mut c_char,
) -> i32 {
    run_string_op(out_body, || {
        let client = client_ref(c)?;
        block_on(client.inner.authenticated_get(cstr(path, "path")?))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn jss_client_delete(
    c: *mut JssClient,
    path: *const c_char,
    out_body: *mut *mut c_char,
) -> i32 {
    run_string_op(out_body, || {
        let client = client_ref(c)?;
        block_on(client.inner.authenticated_delete(cstr(path, "path")?))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn jss_client_post(
    c: *mut JssClient,
    path: *const c_char,
    body_json: *const c_char,
    out_body: *mut *mut c_char,
) -> i32 {
    run_string_op(out_body, || {
        let client = client_ref(c)?;
        block_on(
            client
                .inner
                .authenticated_post(cstr(path, "path")?, cstr(body_json, "body_json")?),
        )
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn jss_client_put(
    c: *mut JssClient,
    path: *const c_char,
    body_json: *const c_char,
    out_body: *mut *mut c_char,
) -> i32 {
    run_string_op(out_body, || {
        let client = client_ref(c)?;
        block_on(
            client
                .inner
                .authenticated_put(cstr(path, "path")?, cstr(body_json, "body_json")?),
        )
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn jss_client_post_form(
    c: *mut JssClient,
    path: *const c_char,
    keys: *const *const c_char,
    values: *const *const c_char,
    n_pairs: usize,
    out_body: *mut *mut c_char,
) -> i32 {
    run_string_op(out_body, || {
        let client = client_ref(c)?;
        let path = cstr(path, "path")?;

        if n_pairs > 0 && (keys.is_null() || values.is_null()) {
            return Err(JssError::Validation("keys/values is NULL".into()));
        }

        let mut pairs: Vec<(&str, &str)> = Vec::with_capacity(n_pairs);
        for i in 0..n_pairs {
            let k = cstr(*keys.add(i), "keys[i]")?;
            let v = cstr(*values.add(i), "values[i]")?;
            pairs.push((k, v));
        }
        block_on(client.inner.post_form(path, &pairs))
    })
}

// ───────────────────────── method calls ────────────────────────

#[unsafe(no_mangle)]
pub unsafe extern "C" fn jss_client_call_method(
    c: *mut JssClient,
    method: *const c_char,
    args_json: *const c_char,
    out_body: *mut *mut c_char,
) -> i32 {
    run_string_op(out_body, || {
        let client = client_ref(c)?;
        let method = cstr(method, "method")?;

        let mut map = std::collections::HashMap::new();
        if !args_json.is_null() {
            let raw = cstr(args_json, "args_json")?;
            if !raw.trim().is_empty() {
                let v: std::collections::HashMap<String, serde_json::Value> =
                    serde_json::from_str(raw)
                        .map_err(|e| JssError::Parse(format!("args_json: {e}")))?;
                for (k, val) in v {
                    let s = match val {
                        serde_json::Value::String(s) => s,
                        other => other.to_string(),
                    };
                    map.insert(k, s);
                }
            }
        }

        let args = if map.is_empty() { None } else { Some(map) };
        block_on(client.inner.call_method(method, args))
    })
}

// ───────────────────────── resource CRUD ───────────────────────

#[unsafe(no_mangle)]
pub unsafe extern "C" fn jss_client_get_doc(
    c: *mut JssClient,
    doctype: *const c_char,
    name: *const c_char,
    out_body: *mut *mut c_char,
) -> i32 {
    run_string_op(out_body, || {
        let client = client_ref(c)?;
        block_on(
            client
                .inner
                .get_doc(cstr(doctype, "doctype")?, cstr(name, "name")?),
        )
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn jss_client_create_doc(
    c: *mut JssClient,
    doctype: *const c_char,
    data_json: *const c_char,
    out_body: *mut *mut c_char,
) -> i32 {
    run_string_op(out_body, || {
        let client = client_ref(c)?;
        let dt = cstr(doctype, "doctype")?;
        let v: serde_json::Value = serde_json::from_str(cstr(data_json, "data_json")?)
            .map_err(|e| JssError::Parse(format!("data_json: {e}")))?;
        block_on(client.inner.create_doc(dt, &v))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn jss_client_update_doc(
    c: *mut JssClient,
    doctype: *const c_char,
    name: *const c_char,
    data_json: *const c_char,
    out_body: *mut *mut c_char,
) -> i32 {
    run_string_op(out_body, || {
        let client = client_ref(c)?;
        let dt = cstr(doctype, "doctype")?;
        let n = cstr(name, "name")?;
        let v: serde_json::Value = serde_json::from_str(cstr(data_json, "data_json")?)
            .map_err(|e| JssError::Parse(format!("data_json: {e}")))?;
        block_on(client.inner.update_doc(dt, n, &v))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn jss_client_delete_doc(
    c: *mut JssClient,
    doctype: *const c_char,
    name: *const c_char,
    out_body: *mut *mut c_char,
) -> i32 {
    run_string_op(out_body, || {
        let client = client_ref(c)?;
        block_on(
            client
                .inner
                .delete_doc(cstr(doctype, "doctype")?, cstr(name, "name")?),
        )
    })
}

// ───────────────────────── files ───────────────────────────────

#[unsafe(no_mangle)]
pub unsafe extern "C" fn jss_client_upload_file(
    c: *mut JssClient,
    file_name: *const c_char,
    content: *const u8,
    content_len: usize,
    doctype: *const c_char,
    docname: *const c_char,
    fieldname: *const c_char,
    out_body: *mut *mut c_char,
) -> i32 {
    run_string_op(out_body, || {
        let client = client_ref(c)?;
        if content.is_null() && content_len > 0 {
            return Err(JssError::Validation("content is NULL".into()));
        }
        let bytes = std::slice::from_raw_parts(content, content_len).to_vec();
        block_on(client.inner.upload_file(
            cstr(file_name, "file_name")?,
            bytes,
            cstr(doctype, "doctype")?,
            cstr(docname, "docname")?,
            cstr(fieldname, "fieldname")?,
        ))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn jss_client_download_file(
    c: *mut JssClient,
    file_url: *const c_char,
    out_data: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    run_bytes_op(out_data, out_len, || {
        let client = client_ref(c)?;
        block_on(client.inner.download_file(cstr(file_url, "file_url")?))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn jss_client_download_pdf_kartu_piutang(
    c: *mut JssClient,
    doctype: *const c_char,
    name: *const c_char,
    format: *const c_char,
    no_letterhead: i32,
    out_data: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    run_bytes_op(out_data, out_len, || {
        let client = client_ref(c)?;
        block_on(client.inner.download_pdf_kartu_piutang(
            cstr(doctype, "doctype")?,
            cstr(name, "name")?,
            cstr(format, "format")?,
            no_letterhead != 0,
        ))
    })
}

// ───────────────────────── reports & search ────────────────────

#[unsafe(no_mangle)]
pub unsafe extern "C" fn jss_client_run_report(
    c: *mut JssClient,
    report_name: *const c_char,
    filters_json: *const c_char,
    out_body: *mut *mut c_char,
) -> i32 {
    run_string_op(out_body, || {
        let client = client_ref(c)?;
        let v: serde_json::Value = serde_json::from_str(cstr(filters_json, "filters_json")?)
            .map_err(|e| JssError::Parse(format!("filters_json: {e}")))?;
        block_on(
            client
                .inner
                .run_report(cstr(report_name, "report_name")?, v),
        )
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn jss_client_global_search(
    c: *mut JssClient,
    query: *const c_char,
    limit: u32,
    doctype: *const c_char,
    out_body: *mut *mut c_char,
) -> i32 {
    run_string_op(out_body, || {
        let client = client_ref(c)?;
        let q = cstr(query, "query")?;
        let dt = opt_cstr(doctype, "doctype")?;
        block_on(client.inner.global_search(q, limit, dt))
    })
}

// ───────────────────────── boot info getters ───────────────────

#[unsafe(no_mangle)]
pub unsafe extern "C" fn jss_client_boot_sitename(c: *mut JssClient, out: *mut *mut c_char) -> i32 {
    run_string_op(out, || {
        let client = client_ref(c)?;
        let boot = client.inner.boot().ok_or(JssError::NotAuthenticated)?;
        Ok(boot.sitename.clone())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn jss_client_boot_user_name(
    c: *mut JssClient,
    out: *mut *mut c_char,
) -> i32 {
    run_string_op(out, || {
        let client = client_ref(c)?;
        let boot = client.inner.boot().ok_or(JssError::NotAuthenticated)?;
        Ok(boot.user.name.clone())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn jss_client_boot_user_full_name(
    c: *mut JssClient,
    out: *mut *mut c_char,
) -> i32 {
    run_string_op(out, || {
        let client = client_ref(c)?;
        let boot = client.inner.boot().ok_or(JssError::NotAuthenticated)?;
        Ok(boot.user.full_name.clone())
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn jss_client_boot_user_roles(
    c: *mut JssClient,
    out_json: *mut *mut c_char,
) -> i32 {
    run_string_op(out_json, || {
        let client = client_ref(c)?;
        let boot = client.inner.boot().ok_or(JssError::NotAuthenticated)?;
        serde_json::to_string(&boot.user.roles).map_err(|e| JssError::Parse(e.to_string()))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn jss_client_accessible_doctypes(
    c: *mut JssClient,
    out_json: *mut *mut c_char,
) -> i32 {
    run_string_op(out_json, || {
        let client = client_ref(c)?;
        serde_json::to_string(&client.inner.accessible_doctypes())
            .map_err(|e| JssError::Parse(e.to_string()))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn jss_client_is_developer_mode(c: *mut JssClient) -> i32 {
    run_bool_op(|| Ok(client_ref(c)?.inner.is_developer_mode()))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn jss_client_is_read_only(c: *mut JssClient) -> i32 {
    run_bool_op(|| Ok(client_ref(c)?.inner.is_read_only()))
}

// ───────────────────────── permission checks ───────────────────

#[unsafe(no_mangle)]
pub unsafe extern "C" fn jss_client_can_read(c: *mut JssClient, doctype: *const c_char) -> i32 {
    run_bool_op(|| {
        let client = client_ref(c)?;
        Ok(client.inner.can_read(cstr(doctype, "doctype")?))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn jss_client_can_write(c: *mut JssClient, doctype: *const c_char) -> i32 {
    run_bool_op(|| {
        let client = client_ref(c)?;
        Ok(client.inner.can_write(cstr(doctype, "doctype")?))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn jss_client_can_create(c: *mut JssClient, doctype: *const c_char) -> i32 {
    run_bool_op(|| {
        let client = client_ref(c)?;
        Ok(client.inner.can_create(cstr(doctype, "doctype")?))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn jss_client_can_submit(c: *mut JssClient, doctype: *const c_char) -> i32 {
    run_bool_op(|| {
        let client = client_ref(c)?;
        Ok(client.inner.can_submit(cstr(doctype, "doctype")?))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn jss_client_can_delete(c: *mut JssClient, doctype: *const c_char) -> i32 {
    run_bool_op(|| {
        let client = client_ref(c)?;
        Ok(client.inner.can_delete(cstr(doctype, "doctype")?))
    })
}

// ───────────────────────── memory free ─────────────────────────

#[unsafe(no_mangle)]
pub unsafe extern "C" fn jss_string_free(s: *mut c_char) {
    if s.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        drop(CString::from_raw(s));
    }));
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn jss_bytes_free(p: *mut u8, len: usize) {
    if p.is_null() || len == 0 {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let slice = std::ptr::slice_from_raw_parts_mut(p, len);
        drop(Box::from_raw(slice));
    }));
}
```
## ./librjss-ffi/build.rs

```rust
fn main() {
    let crate_dir = std::env::var("CARGO_MANIFEST_DIR").unwrap();
    let out = std::path::Path::new(&crate_dir).join("include");
    std::fs::create_dir_all(&out).expect("failed to create include dir");

    cbindgen::Builder::new()
        .with_crate(&crate_dir)
        .with_language(cbindgen::Language::C)
        .with_include_guard("LIBRJSS_FFI_H")
        .with_documentation(true)
        .with_cpp_compat(true)
        .generate()
        .expect("cbindgen failed to generate bindings")
        .write_to_file(out.join("librjss.h"));

    println!("cargo:rerun-if-changed=src/lib.rs");
    println!("cargo:rerun-if-changed=cbindgen.toml");
}
```
## ./librjss-ffi/include/librjss.h

```c
#ifndef LIBRJSS_FFI_H
#define LIBRJSS_FFI_H

#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>

#define JSS_OK 0

#define JSS_ERR_CONFIG -1

#define JSS_ERR_VALIDATION -2

#define JSS_ERR_NETWORK -3

#define JSS_ERR_HTTP -4

#define JSS_ERR_API -5

#define JSS_ERR_AUTH -6

#define JSS_ERR_CSRF -7

#define JSS_ERR_PERMISSION -8

#define JSS_ERR_SITENAME_MISMATCH -9

#define JSS_ERR_NOT_AUTHENTICATED -10

#define JSS_ERR_RATE_LIMITED -11

#define JSS_ERR_PARSE -12

#define JSS_ERR_EXPIRED -13

#define JSS_ERR_CANCELLED -14

#define JSS_ERR_FILE_OPERATION -15

#define JSS_ERR_INTERNAL -16

#define JSS_ERR_NULL_POINTER -17

#define JSS_ERR_UTF8 -18

#define JSS_ERR_PANIC -19

#define JSS_FLAG_INSECURE_SSL (1 << 0)

#define JSS_FLAG_NO_READONLY_GUARD (1 << 1)

typedef struct JssClient JssClient;

typedef struct JssClientConfig {
  const char *base_url;
  const char *auth_kind;
  const char *principal;
  const char *secret;
  const char *expected_sitename;
  uint32_t flags;
  uint32_t _reserved;
  uint64_t timeout_secs;
  uint32_t max_retries;
  uint32_t _reserved2;
} JssClientConfig;

#ifdef __cplusplus
extern "C" {
#endif // __cplusplus

const char *jss_last_error(void);

const char *jss_version(void);

struct JssClient *jss_client_new(const struct JssClientConfig *cfg);

void jss_client_free(struct JssClient *c);

int32_t jss_client_trace_id(struct JssClient *c, char **out);

int32_t jss_client_is_authenticated(struct JssClient *c);

int32_t jss_client_authenticate(struct JssClient *c);

int32_t jss_client_logout(struct JssClient *c);

int32_t jss_client_ensure_session(struct JssClient *c);

int32_t jss_client_get(struct JssClient *c, const char *path, char **out_body);

int32_t jss_client_delete(struct JssClient *c, const char *path, char **out_body);

int32_t jss_client_post(struct JssClient *c,
                        const char *path,
                        const char *body_json,
                        char **out_body);

int32_t jss_client_put(struct JssClient *c,
                       const char *path,
                       const char *body_json,
                       char **out_body);

int32_t jss_client_post_form(struct JssClient *c,
                             const char *path,
                             const char *const *keys,
                             const char *const *values,
                             uintptr_t n_pairs,
                             char **out_body);

int32_t jss_client_call_method(struct JssClient *c,
                               const char *method,
                               const char *args_json,
                               char **out_body);

int32_t jss_client_get_doc(struct JssClient *c,
                           const char *doctype,
                           const char *name,
                           char **out_body);

int32_t jss_client_create_doc(struct JssClient *c,
                              const char *doctype,
                              const char *data_json,
                              char **out_body);

int32_t jss_client_update_doc(struct JssClient *c,
                              const char *doctype,
                              const char *name,
                              const char *data_json,
                              char **out_body);

int32_t jss_client_delete_doc(struct JssClient *c,
                              const char *doctype,
                              const char *name,
                              char **out_body);

int32_t jss_client_upload_file(struct JssClient *c,
                               const char *file_name,
                               const uint8_t *content,
                               uintptr_t content_len,
                               const char *doctype,
                               const char *docname,
                               const char *fieldname,
                               char **out_body);

int32_t jss_client_download_file(struct JssClient *c,
                                 const char *file_url,
                                 uint8_t **out_data,
                                 uintptr_t *out_len);

int32_t jss_client_download_pdf_kartu_piutang(struct JssClient *c,
                                              const char *doctype,
                                              const char *name,
                                              const char *format,
                                              int32_t no_letterhead,
                                              uint8_t **out_data,
                                              uintptr_t *out_len);

int32_t jss_client_run_report(struct JssClient *c,
                              const char *report_name,
                              const char *filters_json,
                              char **out_body);

int32_t jss_client_global_search(struct JssClient *c,
                                 const char *query,
                                 uint32_t limit,
                                 const char *doctype,
                                 char **out_body);

int32_t jss_client_boot_sitename(struct JssClient *c, char **out);

int32_t jss_client_boot_user_name(struct JssClient *c, char **out);

int32_t jss_client_boot_user_full_name(struct JssClient *c, char **out);

int32_t jss_client_boot_user_roles(struct JssClient *c, char **out_json);

int32_t jss_client_accessible_doctypes(struct JssClient *c, char **out_json);

int32_t jss_client_is_developer_mode(struct JssClient *c);

int32_t jss_client_is_read_only(struct JssClient *c);

int32_t jss_client_can_read(struct JssClient *c, const char *doctype);

int32_t jss_client_can_write(struct JssClient *c, const char *doctype);

int32_t jss_client_can_create(struct JssClient *c, const char *doctype);

int32_t jss_client_can_submit(struct JssClient *c, const char *doctype);

int32_t jss_client_can_delete(struct JssClient *c, const char *doctype);

void jss_string_free(char *s);

void jss_bytes_free(uint8_t *p, uintptr_t len);

#ifdef __cplusplus
}  // extern "C"
#endif  // __cplusplus

#endif  /* LIBRJSS_FFI_H */
```
## ./librjss-ffi/examples/hello.c

```c
#include "librjss.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void die(JssClient *c, int rc, const char *what) {
  fprintf(stderr, "%s failed: rc=%d, msg=%s\n", what, rc,
          jss_last_error() ? jss_last_error() : "(none)");
  if (c)
    jss_client_free(c);
  exit(1);
}

int main(void) {
  printf("librjss-ffi version: %s\n", jss_version());

  JssClientConfig cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.base_url = getenv("JSS_BASE_URL");
  cfg.auth_kind = "session";
  cfg.principal = getenv("JSS_EMAIL");
  cfg.secret = getenv("JSS_PASSWORD");
  cfg.flags = JSS_FLAG_INSECURE_SSL;
  cfg.timeout_secs = 30;
  cfg.max_retries = 3;

  if (!cfg.base_url || !cfg.principal || !cfg.secret) {
    fprintf(stderr, "Set JSS_BASE_URL, JSS_EMAIL, JSS_PASSWORD\n");
    return 1;
  }

  JssClient *c = jss_client_new(&cfg);
  if (!c)
    die(NULL, -1, "jss_client_new");

  int rc = jss_client_authenticate(c);
  if (rc != JSS_OK)
    die(c, rc, "authenticate");

  char *sitename = NULL;
  rc = jss_client_boot_sitename(c, &sitename);
  if (rc == JSS_OK) {
    printf("sitename: %s\n", sitename);
    jss_string_free(sitename);
  }

  char *roles = NULL;
  if (jss_client_boot_user_roles(c, &roles) == JSS_OK) {
    printf("roles: %s\n", roles);
    jss_string_free(roles);
  }

  char *body = NULL;
  rc = jss_client_get(c, "/api/resource/ToDo?limit_page_length=5", &body);
  if (rc == JSS_OK) {
    printf("ToDo: %s\n", body);
    jss_string_free(body);
  } else {
    fprintf(stderr, "GET failed: %s\n", jss_last_error());
  }

  char *resp = NULL;
  rc = jss_client_call_method(c, "frappe.client.get_count",
                              "{\"doctype\":\"ToDo\"}", &resp);
  if (rc == JSS_OK) {
    printf("count: %s\n", resp);
    jss_string_free(resp);
  }

  jss_client_logout(c);
  jss_client_free(c);
  return 0;
}
```
## ./librjss-ffi/Makefile

```
CARGO    ?= cargo
TARGET   ?= release
PROFILE  := $(if $(filter release,$(TARGET)),--release,)
TARGETDIR := $(shell $(CARGO) metadata --no-deps --format-version 1 \
              | python3 -c 'import sys,json;print(json.load(sys.stdin)["target_directory"])')

.PHONY: all clean run

all:
	$(CARGO) build -p librjss-ffi $(PROFILE)

# Build + compile example against the static lib
run: all
	cc -std=c11 -Wall -Wextra -O2 \
	   -I include \
	   examples/hello.c \
	   $(TARGETDIR)/$(if $(filter release,$(TARGET)),release,debug)/liblibrjss_ffi.a \
	   -lpthread -ldl -lm \
	   -o hello
	./hello

clean:
	$(CARGO) clean -p librjss-ffi
	rm -f hello
```
## ./librjss-ffi/cbindgen.toml

```toml
language = "C"
include_guard = "LIBRJSS_FFI_H"
documentation = true
cpp_compat = true
tab_width = 4

[export]
prefix = ""
include = []
item_types = ["constants", "enums", "functions", "structs", "unions", "typedefs"]

[fn]
args = "auto"
rename_args = "none"

[struct]
rename_fields = "none"
```
## ./librjss-ffi/hello

```
[Binary file, content omitted]
```
## ./Cargo.toml

```toml
[package]
name = "librjss"
version = "2.3.0"
edition = "2024"
rust-version = "1.85"
authors = ["mroczect <mroczect@proton.me>"]
description = "Robust async Rust client for Juragan Subsystem (JSS) / Frappe / ERPNext APIs"
license = "MIT"
repository = "https://github.com/mroczect/librjss"
# homepage = "https://github.com/mroczect/librjss"
documentation = "https://docs.rs/librjss"
readme = "README.md"
keywords = ["frappe", "erpnext", "api-client", "juragan-subsystem", "async"]
categories = ["web-programming", "api-bindings"]
exclude = ["/target", "/.git", "/.github", "/benches", "/examples", "/tests"]

[workspace]
members = ["librjss-ffi"]
resolver = "2"

[workspace.package]
version = "2.3.0"
edition = "2024"
rust-version = "1.85"
authors = ["mroczect <mroczect@proton.me>"]
license = "MIT"
repository = "https://github.com/mroczect/librjss"

[workspace.dependencies]
reqwest = { version = "0.12", default-features = false, features = [
    "json",
    "cookies",
    "multipart",
    "rustls-tls",
] }
serde = { version = "1", features = ["derive"] }
serde_json = "1"
thiserror = "2"
url = { version = "2", features = ["serde"] }
tracing = "0.1"
# tracing-subscriber = { version = "0.3", features = ["env-filter"] }
tokio = { version = "1", features = ["full"] }
uuid = { version = "1", features = ["v4"] }
sha2 = "0.10"
secrecy = { version = "0.10", features = ["serde"] }
backoff = { version = "0.4", features = ["tokio"] }
http = "1"
scraper = "0.18"
urlencoding = "2"
chrono = { version = "0.4", features = ["serde"] }
# futures = "0.3"
json5 = "1.3.1"

[dependencies]
reqwest.workspace = true
serde.workspace = true
serde_json.workspace = true
thiserror.workspace = true
url.workspace = true
tracing.workspace = true
tokio.workspace = true
uuid.workspace = true
sha2.workspace = true
secrecy.workspace = true
backoff.workspace = true
http.workspace = true
scraper.workspace = true
urlencoding.workspace = true
chrono.workspace = true
# futures.workspace = true
json5.workspace = true
csv = "1.4.0"

[dev-dependencies]
wiremock = "0.5"
axum = "0.8.9"
anyhow = "1"
tracing-subscriber = { version = "0.3", features = ["env-filter"] }   # <-- BARU

[[bin]]
name = "verify_readonly"
path = "src/bin/verify_readonly.rs"
```
## ./README.md

```markdown
# librjss & librjss-ffi

An asynchronous Rust client for Frappe / ERPNext / Juragan Subsystem (JSS), with complete C-ABI bindings.

This workspace contains two crates:

1. **`librjss`**: The core async Rust library.
2. **`librjss-ffi`**: A C-compatible wrapper (`cdylib` / `staticlib`) exposing a stable ABI for use in C, C++, Python (ctypes), Go (cgo), Java (JNI), and others.

## Core Features

- **Dual Authentication**: Supports Session-based (email/password) and Token-based (API Key/Secret).
- **Auto Re-Authentication**: Automatically intercepts expired sessions (HTTP 401) and logs back in if credentials are cached (max 3 attempts).
- **Automatic CSRF Extraction**: Scrapes the `/app` page to extract `csrf_token` and parses the `frappe.boot` JSON payload (using `json5` for non-strict JS object literals).
- **Read-Only Guard**: Intercepts and blocks `POST`, `PUT`, and `DELETE` requests by default to prevent accidental data mutations.
- **Fluent Builders**: Chainable APIs for DocType queries, pagination, and Reports.
- **Exponential Backoff**: Automatic retries on 5xx errors, 429 rate limits, and network failures.
- **Comprehensive FFI**: Full memory-safe C ABI with thread-local error states and panic catching.

---

## 1. Rust Library (`librjss`)

### Installation

Add this to your `Cargo.toml`:

```toml
[dependencies]
librjss    = { git = "https://github.com/mroczect/librjss", branch = "master" }
tokio      = { version = "1", features = ["full"] }
secrecy    = "0.10"
serde      = { version = "1", features = ["derive"] }
serde_json = "1"
```

### Configuration

You can construct `ClientConfig` manually or load it from environment variables using `ClientConfig::from_env()`.

| Environment Variable       | Required | Description                                      |
| :------------------------- | :------- | :----------------------------------------------- |
| `JSS_BASE_URL` / `JSS_URL` | Yes      | Base URL (e.g., `https://erp.example.com`).      |
| `JSS_EMAIL` / `JSS_USR`    | Yes*     | Email for session auth.                          |
| `JSS_PASSWORD` / `JSS_PWD` | Yes*     | Password for session auth.                       |
| `JSS_TOKEN_KEY`            | No       | API Key (overrides session auth).                |
| `JSS_TOKEN_SECRET`         | No       | API Secret (required if Token Key is set).       |
| `JSS_EXPECTED_SITENAME`    | No       | Validates `frappe.boot.sitename` on login.       |
| `JSS_REQUIRED_ROLES`       | No       | Comma-separated roles required to login.         |
| `JSS_TIMEOUT_SECS`         | No       | Request timeout (default: 30).                   |
| `JSS_MAX_RETRIES`          | No       | Max retries for transient errors (default: 3).   |
| `JSS_INSECURE_SSL`         | No       | Allow HTTP/self-signed certs (`true`/`1`/`yes`). |
| `JSS_READONLY_GUARD`       | No       | Disable mutation blocking (`false`/`0`/`no`).    |

_\* Required only if Token mode is not used._

```rust
use librjss::{ClientConfig, AuthMode};
use secrecy::SecretString;

let config = ClientConfig {
    base_url: "https://erp.example.com".parse().unwrap(),
    auth_mode: AuthMode::Session {
        email: SecretString::new("admin@example.com".into()),
        password: SecretString::new("secret".into()),
    },
    expected_sitename: Some("mycompany".into()),
    required_roles: vec!["System Manager".into()],
    timeout_secs: 30,
    max_retries: 3,
    user_agent: "my-app/1.0".into(),
    insecure_ssl: false,
    readonly_guard: true,
};
```

### Client Initialization & Auth

```rust
use librjss::RjssClient;

let mut client = RjssClient::new(config)?;

// Performs login and fetches /app to extract CSRF and Boot data.
client.authenticate().await?;

// Check session info
if let Some(session) = client.session_info() {
    println!("Logged in as: {:?}", session.full_name);
}

// Ensure session is alive (auto re-authenticates if expired)
client.ensure_session().await?;

// Logout (clears cookies and state)
client.logout().await?;
```

### Resource Builder (DocType Queries)

Provides a fluent interface to query, filter, and paginate DocTypes.

```rust
// Basic Fetch
let todos = client.doctype("ToDo")
    .filter("status", "=", "Open")
    .fields(vec!["name", "description", "owner"])
    .order_by("creation desc")
    .limit(10)
    .execute_raw()
    .await?;

// Auto-pagination (Fetches all pages until empty)
let all_todos: Vec<serde_json::Value> = client.doctype("ToDo")
    .filter("status", "=", "Cancelled")
    .all()
    .await?;
```

**Direct Document Operations:**

```rust
let doc = client.get_doc("ToDo", "TODO-001").await?;
let new_doc = client.create_doc("ToDo", &serde_json::json!({"description": "Task"})).await?;
client.update_doc("ToDo", "TODO-001", &serde_json::json!({"status": "Closed"})).await?;
client.delete_doc("ToDo", "TODO-001").await?;
```

### Report Builder

```rust
let report_data = client.report("Sales Invoice")
    .add_filter("from_date", "2023-01-01")
    .add_filter("to_date", "2023-12-31")
    .run_raw()
    .await?;
```

### Workflow Engine

```rust
// Get available transitions
let transitions = client.workflow_transitions("Sales Invoice", "SINV-001").await?;

// Apply an action
client.apply_workflow("Sales Invoice", "SINV-001", "Submit").await?;

// Transition directly to a specific state
client.transition_to_state("Sales Invoice", "SINV-001", "Approved").await?;
```

### File Operations

```rust
// Upload (Multipart)
let file_bytes = std::fs::read("invoice.pdf")?;
client.upload_file("invoice.pdf", file_bytes, "Sales Invoice", "SINV-001", "attachment").await?;

// Download to memory
let bytes = client.download_file("/files/invoice.pdf").await?;

// Download directly to disk
client.download_file_to_path("/files/invoice.pdf", std::path::Path::new("./local.pdf")).await?;
```

### Utility & Frappe-Specific Methods

```rust
// Global search
client.global_search("John Doe", 10, Some("User")).await?;

// Link field search (Autocomplete)
client.search_link("John", "User", "Sales Invoice", 5).await?;

// Get count
client.get_count("ToDo", "[]", "[\"name\"]", false).await?;

// Get notifications
client.get_notifications(10).await?;

// Get calendar events
client.get_events("2023-01-01", "2023-12-31").await?;
```

### Boot Data & Permissions

After `authenticate()`, the client caches the `frappe.boot` object. You can query permissions locally without hitting the network.

```rust
if client.can_read("Sales Invoice") {
    println!("User can read invoices");
}

if client.can_create("Sales Invoice") {
    println!("User can create invoices");
}

let versions = client.versions();
let accessible = client.accessible_doctypes();
```

---

## 2. The Read-Only Guard

By default, the client blocks all `POST`, `PUT`, and `DELETE` requests unless the endpoint is explicitly whitelisted. This prevents accidental data mutations when you only intend to read.

**Whitelisted endpoints** include `/api/method/login`, `/api/method/logout`, and various `GET`-via-`POST` methods like `frappe.client.get_list` and `frappe.desk.reportview.get_list`.

If the guard blocks a request, it returns `JssError::Validation` with a message explaining the whitelist policy.

**To bypass the guard:**

1. Set `readonly_guard: false` in `ClientConfig`.
2. Set `JSS_READONLY_GUARD=false` in your environment.
3. For FFI, use `JSS_FLAG_NO_READONLY_GUARD`.

---

## 3. C FFI API (`librjss-ffi`)

The `librjss-ffi` crate compiles to `liblibrjss_ffi.so` (or `.dylib`/`.dll`), `liblibrjss_ffi.a`, and generates a C header `librjss.h` via `cbindgen`.

### Build

```bash
cargo build -p librjss-ffi --release
```

### C Configuration Struct

```c
typedef struct JssClientConfig {
    const char *base_url;
    const char *auth_kind;        /* "session" | "token"    */
    const char *principal;        /* email     | api_key    */
    const char *secret;           /* password  | api_secret */
    const char *expected_sitename;
    uint32_t    flags;            /* JSS_FLAG_*             */
    uint32_t    _reserved;        /* MUST BE ZERO           */
    uint64_t    timeout_secs;
    uint32_t    max_retries;
    uint32_t    _reserved2;       /* MUST BE ZERO           */
} JssClientConfig;
```

_Always initialize with `memset(&cfg, 0, sizeof(cfg))` before filling it._

### Flags

- `JSS_FLAG_INSECURE_SSL`: Accepts invalid TLS certificates.
- `JSS_FLAG_NO_READONLY_GUARD`: Disables the read-only guard.

### Error Codes

Any function returning `int32_t` will return `JSS_OK` (0) on success, or a negative error code.

```c
JSS_OK                         0
JSS_ERR_CONFIG                -1
JSS_ERR_VALIDATION            -2
JSS_ERR_NETWORK               -3
JSS_ERR_HTTP                  -4
JSS_ERR_API                   -5
JSS_ERR_AUTH                  -6
JSS_ERR_CSRF                  -7
JSS_ERR_PERMISSION            -8
JSS_ERR_SITENAME_MISMATCH     -9
JSS_ERR_NOT_AUTHENTICATED    -10
JSS_ERR_RATE_LIMITED         -11
JSS_ERR_PARSE                -12
JSS_ERR_EXPIRED              -13
JSS_ERR_CANCELLED            -14
JSS_ERR_FILE_OPERATION       -15
JSS_ERR_INTERNAL             -16
JSS_ERR_NULL_POINTER         -17
JSS_ERR_UTF8                 -18
JSS_ERR_PANIC                -19
```

### Memory Management (CRITICAL)

- Every `out_body` filled with `JSS_OK` must be freed with **`jss_string_free()`**.
- Every `out_data` filled with `JSS_OK` must be freed with **`jss_bytes_free()`**.
- `jss_last_error()` and `jss_version()` return static/thread-local pointers; **do not free**.
- `JssClient*` is freed with **`jss_client_free()`**.
- All `out` parameters are initialized to `NULL`/`0` by the library if an error occurs. You can safely check the return code before reading them.

### Thread Safety

- The `JssClient*` itself is not protected by a mutex. If using multi-threaded C, protect it with your own mutex.
- `jss_last_error()` is **thread-local**, so each thread has its own error slot.
- Every FFI call catches Rust panics and returns `JSS_ERR_PANIC`.

### FFI Function List

**Lifecycle & Auth:**

- `jss_client_new(cfg)`
- `jss_client_free(c)`
- `jss_client_authenticate(c)`
- `jss_client_logout(c)`
- `jss_client_ensure_session(c)`
- `jss_client_is_authenticated(c)`
- `jss_client_trace_id(c, out)`

**HTTP & Methods:**

- `jss_client_get(c, path, out_body)`
- `jss_client_post(c, path, body_json, out_body)`
- `jss_client_put(c, path, body_json, out_body)`
- `jss_client_delete(c, path, out_body)`
- `jss_client_post_form(c, path, keys, values, n_pairs, out_body)`
- `jss_client_call_method(c, method, args_json, out_body)`

**Docs & Files:**

- `jss_client_get_doc(...)`
- `jss_client_create_doc(...)`
- `jss_client_update_doc(...)`
- `jss_client_delete_doc(...)`
- `jss_client_upload_file(...)`
- `jss_client_download_file(...)`
- `jss_client_download_pdf_kartu_piutang(...)`

**Boot & Permissions:**

- `jss_client_boot_sitename(c, out)`
- `jss_client_boot_user_name(c, out)`
- `jss_client_boot_user_roles(c, out_json)`
- `jss_client_accessible_doctypes(c, out_json)`
- `jss_client_can_read(...)`, `can_write(...)`, `can_create(...)`, `can_submit(...)`, `can_delete(...)`

---

## 4. C Usage Example

```c
#include "librjss.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void) {
    printf("version: %s\n", jss_version());

    JssClientConfig cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.base_url     = getenv("JSS_BASE_URL");
    cfg.auth_kind    = "session";
    cfg.principal    = getenv("JSS_EMAIL");
    cfg.secret       = getenv("JSS_PASSWORD");
    cfg.flags        = JSS_FLAG_INSECURE_SSL;
    cfg.timeout_secs = 30;

    JssClient *c = jss_client_new(&cfg);
    if (!c) {
        fprintf(stderr, "create: %s\n", jss_last_error());
        return 1;
    }

    if (jss_client_authenticate(c) != JSS_OK) {
        fprintf(stderr, "auth:   %s\n", jss_last_error());
        jss_client_free(c);
        return 1;
    }

    char *sitename = NULL;
    if (jss_client_boot_sitename(c, &sitename) == JSS_OK) {
        printf("sitename: %s\n", sitename);
        jss_string_free(sitename);
    }

    char *body = NULL;
    if (jss_client_get(c, "/api/resource/ToDo?limit_page_length=5", &body) == JSS_OK) {
        puts(body);
        jss_string_free(body);
    }

    jss_client_logout(c);
    jss_client_free(c);
    return 0;
}
```

Compile with:

```bash
cc app.c -I include target/release/liblibrjss_ffi.a -lpthread -ldl -lm -o app
```

---

## 5. CLI Tools (Binaries)

The workspace provides two utility binaries located in `src/bin/`.

### 1. `verify_readonly`

A tool to ensure your application is strictly performing read operations. It snapshots document counts across multiple DocTypes, allows you to run your test suite, and then compares the snapshots.

```bash
# 1. Take snapshot before running tests
cargo run --bin verify_readonly -- snapshot before.json

# 2. Run your test suite or app

# 3. Take snapshot after and compare
cargo run --bin verify_readonly -- compare before.json after.json
```

_Exit codes: `0` (clean), `1` (error), `2` (mutations detected)._

### 2. `cek_angsuran`

A batch processing tool for checking installment statuses via CSV input.

```bash
# Expects CSV: no_rek,nama,angsuran_ke
cargo run --bin cek_angsuran -- input_nasabah.csv output_status.csv
```

_It hits `juragan.ops...cek_rincian_hutang_nasabah`, parses the installment table, classifies the status (LUNAS, TUNGGAKAN, etc.), and outputs to another CSV._

---

## 6. Testing & Development

**Unit Tests (No server required):**

```bash
cargo test --lib
```

**Integration Tests (Wiremock):**

```bash
cargo test --workspace --all-targets --all-features
```

## 7. License & Author

**Author:** mroczect <mroczect@proton.me>  
**License:** MIT  
**Repository:** [https://github.com/mroczect/librjss](https://github.com/mroczect/librjss)
```
## ./pdf_som

```

```
## ./somasi.csv

```
no_perjanjian	nama_nasabah	type_somasi	jangka_waktu
SP-26-6001-0002647-0001	JESSY PRASETYAWAN RUDI	normal	3
SP-26-6001-0003665-0001	RONALDO PANDAPOTAN SIMORANGKIR	normal	3
SP-26-6001-0002238-0001	LAMTORANG TAMBUNAN	normal	3
SP-26-6001-0001867-0001	M HAMBALI	normal	3
SP-26-6001-0001864-0001	HERIANTO SIMARMATA	normal	3
SP-26-6001-0003619-0001	RIFAD ILHAM EFFENDY HARAHAP	normal	3
SP-26-6001-0003563-0001	SANDUEL TAMPUBOLON	normal	3
SP-26-6001-0003561-0001	ARISMAN HULU	normal	3
SP-26-6001-0003228-0001	RAMLAH SARI HASIBUAN	normal	3
SP-26-6001-0003172-0001	NURHAYATI INA	normal	3
SP-26-6001-0002751-0001	MUHAMMAD AZIS KOTO	normal	3
SP-26-6001-0002759-0001	LESLIANI	normal	3
SP-26-6001-0001079-0001	RANI WULANDARI	normal	3
```
## ./somasi_out.csv

```
no_perjanjian,nama_nasabah,tipe_somasi,jangka_waktu,status,doc_name,error
SP-26-6001-0002647-0001,JESSY PRASETYAWAN RUDI,Normal,3,CREATED,0504/IB-DZH&P/JGD/XII/2026,
SP-26-6001-0003665-0001,RONALDO PANDAPOTAN SIMORANGKIR,Normal,3,CREATED,0505/IB-DZH&P/JGD/XII/2026,
SP-26-6001-0002238-0001,LAMTORANG TAMBUNAN,Normal,3,CREATED,0506/IB-DZH&P/JGD/XII/2026,
SP-26-6001-0001867-0001,M HAMBALI,Normal,3,CREATED,0507/IB-DZH&P/JGD/XII/2026,
SP-26-6001-0001864-0001,HERIANTO SIMARMATA,Normal,3,CREATED,0508/IB-DZH&P/JGD/XII/2026,
SP-26-6001-0003619-0001,RIFAD ILHAM EFFENDY HARAHAP,Normal,3,CREATED,0509/IB-DZH&P/JGD/XII/2026,
SP-26-6001-0003563-0001,SANDUEL TAMPUBOLON,Normal,3,CREATED,0510/IB-DZH&P/JGD/XII/2026,
SP-26-6001-0003561-0001,ARISMAN HULU,Normal,3,CREATED,0511/IB-DZH&P/JGD/XII/2026,
SP-26-6001-0003228-0001,RAMLAH SARI HASIBUAN,Normal,3,CREATED,0512/IB-DZH&P/JGD/XII/2026,
SP-26-6001-0003172-0001,NURHAYATI INA,Normal,3,CREATED,0513/IB-DZH&P/JGD/XII/2026,
SP-26-6001-0002751-0001,MUHAMMAD AZIS KOTO,Normal,3,CREATED,0514/IB-DZH&P/JGD/XII/2026,
SP-26-6001-0002759-0001,LESLIANI,Normal,3,CREATED,0515/IB-DZH&P/JGD/XII/2026,
SP-26-6001-0001079-0001,RANI WULANDARI,Normal,3,CREATED,0516/IB-DZH&P/JGD/XII/2026,
```
## ./somasi_created.tsv

```
ID	Tipe Somasi	No Perjanjian	Nama Nasabah
0516/IB-DZH&P/JGD/XII/2026	Normal	SP-26-6001-0001079-0001	RANI WULANDARI
0515/IB-DZH&P/JGD/XII/2026	Normal	SP-26-6001-0002759-0001	LESLIANI
0514/IB-DZH&P/JGD/XII/2026	Normal	SP-26-6001-0002751-0001	MUHAMMAD AZIS KOTO
0513/IB-DZH&P/JGD/XII/2026	Normal	SP-26-6001-0003172-0001	NURHAYATI INA
0512/IB-DZH&P/JGD/XII/2026	Normal	SP-26-6001-0003228-0001	RAMLAH SARI HASIBUAN
0511/IB-DZH&P/JGD/XII/2026	Normal	SP-26-6001-0003561-0001	ARISMAN HULU
0510/IB-DZH&P/JGD/XII/2026	Normal	SP-26-6001-0003563-0001	SANDUEL TAMPUBOLON
0509/IB-DZH&P/JGD/XII/2026	Normal	SP-26-6001-0003619-0001	RIFAD ILHAM EFFENDY HARAHAP
0508/IB-DZH&P/JGD/XII/2026	Normal	SP-26-6001-0001864-0001	HERIANTO SIMARMATA
0507/IB-DZH&P/JGD/XII/2026	Normal	SP-26-6001-0001867-0001	M HAMBALI
0506/IB-DZH&P/JGD/XII/2026	Normal	SP-26-6001-0002238-0001	LAMTORANG TAMBUNAN
0505/IB-DZH&P/JGD/XII/2026	Normal	SP-26-6001-0003665-0001	RONALDO PANDAPOTAN SIMORANGKIR
0504/IB-DZH&P/JGD/XII/2026	Normal	SP-26-6001-0002647-0001	JESSY PRASETYAWAN RUDI
```
## ./somasi_input.csv

```
Type Somasi,No Perjanjian,Jangka Waktu
Normal,OD-26-6003-0000484-0002,3
Normal,SP-26-6001-0003509-0001,3
Normal,OD-26-6003-0001614-0001,3
Normal,SP-26-6001-0003192-0001,3
Normal,OD-26-6003-0001269-0001,3
Normal,OD-26-6003-0001273-0001,3
Normal,OD-26-6003-0001432-0001,3
Normal,SP-26-6001-0003289-0001,3
Normal,SP-26-6001-0003326-0001,3
Normal,SP-26-6001-0003229-0001,3
Normal,OD-26-6003-0001681-0001,3
Normal,SP-26-6001-0002551-0001,3
Normal,SP-26-6001-0002927-0001,3
Normal,OD-26-6003-0001326-0001,3
Normal,SP-26-6001-0002957-0001,3
Normal,SP-26-6001-0003353-0001,3
Normal,OD-26-6003-0001730-0001,3
Normal,SP-26-6001-0002609-0001,3
```
## ./somasi_ksp_report.csv

```
baris_csv,no_perjanjian,tipe_somasi,jangka_waktu,status,doc_name,error
2,OD-26-6003-0000484-0002,Normal,3,CREATED,0517/IB-DZH&P/JGD/XII/2026,
3,SP-26-6001-0003509-0001,Normal,3,CREATED,0518/IB-DZH&P/JGD/XII/2026,
4,OD-26-6003-0001614-0001,Normal,3,CREATED,0519/IB-DZH&P/JGD/XII/2026,
5,SP-26-6001-0003192-0001,Normal,3,CREATED,0520/IB-DZH&P/JGD/XII/2026,
6,OD-26-6003-0001269-0001,Normal,3,CREATED,0521/IB-DZH&P/JGD/XII/2026,
7,OD-26-6003-0001273-0001,Normal,3,CREATED,0522/IB-DZH&P/JGD/XII/2026,
8,OD-26-6003-0001432-0001,Normal,3,CREATED,0523/IB-DZH&P/JGD/XII/2026,
9,SP-26-6001-0003289-0001,Normal,3,CREATED,0524/IB-DZH&P/JGD/XII/2026,
10,SP-26-6001-0003326-0001,Normal,3,CREATED,0525/IB-DZH&P/JGD/XII/2026,
11,SP-26-6001-0003229-0001,Normal,3,CREATED,0526/IB-DZH&P/JGD/XII/2026,
12,OD-26-6003-0001681-0001,Normal,3,CREATED,0527/IB-DZH&P/JGD/XII/2026,
13,SP-26-6001-0002551-0001,Normal,3,CREATED,0528/IB-DZH&P/JGD/XII/2026,
14,SP-26-6001-0002927-0001,Normal,3,CREATED,0529/IB-DZH&P/JGD/XII/2026,
15,OD-26-6003-0001326-0001,Normal,3,CREATED,0530/IB-DZH&P/JGD/XII/2026,
16,SP-26-6001-0002957-0001,Normal,3,CREATED,0531/IB-DZH&P/JGD/XII/2026,
17,SP-26-6001-0003353-0001,Normal,3,CREATED,0532/IB-DZH&P/JGD/XII/2026,
18,OD-26-6003-0001730-0001,Normal,3,CREATED,0533/IB-DZH&P/JGD/XII/2026,
19,SP-26-6001-0002609-0001,Normal,3,CREATED,0534/IB-DZH&P/JGD/XII/2026,
```
