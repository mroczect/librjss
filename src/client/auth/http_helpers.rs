use crate::client::RjssClient;
use crate::handler::config::AuthMode;
use crate::handler::error::JssError;
use backoff::ExponentialBackoff;
use reqwest::RequestBuilder;
use reqwest::Response;
use reqwest::StatusCode;
use reqwest::header::HeaderValue;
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
        let value = format!(
            "token {}:{}",
            api_key.expose_secret(),
            api_secret.expose_secret()
        );
        if let Ok(mut hv) = HeaderValue::from_str(&value) {
            hv.set_sensitive(true);
            req = req.header("Authorization", hv);
        }
    }
    req
}

pub(crate) fn apply_csrf_to_builder(
    auth_mode: &AuthMode,
    csrf_token: Option<&str>,
    mut req: RequestBuilder,
) -> RequestBuilder {
    if matches!(auth_mode, AuthMode::Session { .. })
        && let Some(token) = csrf_token.filter(|token| !token.is_empty())
    {
        if let Ok(mut hv) = HeaderValue::from_str(token) {
            hv.set_sensitive(true);
            req = req.header("X-Frappe-CSRF-Token", hv);
        }
    }
    req
}

pub(crate) fn required_session_csrf_token(client: &RjssClient) -> Result<Option<String>, JssError> {
    match &client.config.auth_mode {
        AuthMode::Token { .. } => Ok(None),

        AuthMode::Session { .. } => {
            let session = client.session.as_ref().ok_or(JssError::NotAuthenticated)?;

            let token = session.csrf_token.expose_secret();

            if token.is_empty() {
                return Err(JssError::Csrf(
                    "A valid CSRF token is required for session-authenticated uploads".into(),
                ));
            }

            Ok(Some(token.to_owned()))
        }
    }
}

pub(crate) fn build_join_url(client: &RjssClient, path: &str) -> Result<reqwest::Url, JssError> {
    let suffix_start = path
        .char_indices()
        .find(|(_, ch)| matches!(ch, '?' | '#'))
        .map(|(index, _)| index)
        .unwrap_or(path.len());

    let (raw_path, suffix) = path.split_at(suffix_start);

    let mut decoded_path = raw_path.to_owned();
    let mut fully_decoded = false;

    for _ in 0..=8 {
        let next = urlencoding::decode(&decoded_path)
            .map_err(|_| JssError::Validation("Invalid URL path encoding".into()))?
            .into_owned();

        if next == decoded_path {
            fully_decoded = true;
            break;
        }

        decoded_path = next;
    }

    if !fully_decoded {
        return Err(JssError::Validation("Excessively encoded URL path".into()));
    }

    if decoded_path.contains("://")
        || decoded_path.contains('\\')
        || decoded_path.contains('?')
        || decoded_path.contains('#')
    {
        return Err(JssError::Validation("Invalid URL path".into()));
    }

    if decoded_path
        .split('/')
        .any(|segment| matches!(segment, "." | ".."))
    {
        return Err(JssError::Validation("Path traversal not allowed".into()));
    }

    let normalized = format!("{decoded_path}{suffix}");

    let joined = client
        .config
        .base_url
        .join(&normalized)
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
