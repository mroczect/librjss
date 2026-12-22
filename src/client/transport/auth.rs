use crate::handler::config::AuthMode;
use crate::handler::error::JssError;
use crate::handler::types::SessionInfo;
use reqwest::RequestBuilder;
use reqwest::header::HeaderValue;
use secrecy::ExposeSecret;

pub(crate) fn resolve_csrf(
    auth_mode: &AuthMode,
    session: Option<&SessionInfo>,
    needs_csrf: bool,
) -> Result<Option<String>, JssError> {
    match auth_mode {
        AuthMode::Token { .. } => Ok(None),
        AuthMode::Session { .. } => {
            if !needs_csrf {
                return Ok(None);
            }
            let session = session.ok_or(JssError::NotAuthenticated)?;
            let token = session.csrf_token.expose_secret();
            if token.is_empty() {
                return Err(JssError::Csrf(
                    "A valid CSRF token is required for session-authenticated non-GET requests"
                        .into(),
                ));
            }
            Ok(Some(token.to_owned()))
        }
    }
}

pub(crate) fn apply_auth(auth_mode: &AuthMode, mut req: RequestBuilder) -> RequestBuilder {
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

pub(crate) fn apply_csrf(mut req: RequestBuilder, token: &str) -> RequestBuilder {
    if let Ok(mut hv) = HeaderValue::from_str(token) {
        hv.set_sensitive(true);
        req = req.header("X-Frappe-CSRF-Token", hv);
    }
    req
}
