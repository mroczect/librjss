use serde::Deserialize;
use std::fmt;

#[derive(Debug, Deserialize)]
pub struct LoginApiResponse {
    pub message: LoginApiMessage,
}

#[derive(Deserialize)]
pub struct LoginApiMessage {
    pub sid: String,
    #[serde(default)]
    pub full_name: Option<String>,
}

impl fmt::Debug for LoginApiMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoginApiMessage")
            .field("sid", &"[REDACTED]")
            .field("full_name", &self.full_name.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sid_not_in_debug() {
        let msg = LoginApiMessage {
            sid: "super-secret-sid-12345".to_string(),
            full_name: Some("John Doe".to_string()),
        };
        let debug = format!("{:?}", msg);
        assert!(!debug.contains("super-secret-sid-12345"));
        assert!(!debug.contains("John Doe"));
        assert!(debug.contains("[REDACTED]"));
    }
}
