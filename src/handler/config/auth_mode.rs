use std::fmt;

#[derive(Clone)]
pub enum AuthMode {
    Session {
        email: secrecy::SecretString,
        password: secrecy::SecretString,
    },
    Token {
        api_key: secrecy::SecretString,
        api_secret: secrecy::SecretString,
    },
}

impl fmt::Debug for AuthMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AuthMode::Session { .. } => f
                .debug_struct("Session")
                .field("email", &"[REDACTED]")
                .field("password", &"[REDACTED]")
                .finish(),
            AuthMode::Token { .. } => f
                .debug_struct("Token")
                .field("api_key", &"[REDACTED]")
                .field("api_secret", &"[REDACTED]")
                .finish(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use secrecy::SecretString;

    #[test]
    fn test_token_auth_redacted() {
        let mode = AuthMode::Token {
            api_key: SecretString::new(Box::from("api-key-value")),
            api_secret: SecretString::new(Box::from("api-secret-value")),
        };
        let debug = format!("{:?}", mode);
        assert!(!debug.contains("api-key-value"));
        assert!(!debug.contains("api-secret-value"));
        assert!(debug.contains("[REDACTED]"));
    }

    #[test]
    fn test_session_auth_redacted() {
        let mode = AuthMode::Session {
            email: SecretString::new(Box::from("user@example.com")),
            password: SecretString::new(Box::from("hunter2")),
        };
        let debug = format!("{:?}", mode);
        assert!(!debug.contains("user@example.com"));
        assert!(!debug.contains("hunter2"));
        assert!(debug.contains("[REDACTED]"));
    }
}
