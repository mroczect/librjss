use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use std::fmt;

#[derive(Clone)]
pub struct RedactedString(SecretString);

impl RedactedString {
    pub fn new(value: String) -> Self {
        Self(SecretString::new(value.into_boxed_str()))
    }

    pub fn expose(&self) -> &str {
        self.0.expose_secret()
    }

    pub fn is_empty(&self) -> bool {
        self.0.expose_secret().is_empty()
    }
}

impl Default for RedactedString {
    fn default() -> Self {
        Self::new(String::new())
    }
}

impl fmt::Debug for RedactedString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl<'de> Deserialize<'de> for RedactedString {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        Ok(Self::new(s))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_redacted_string_debug_hides_value() {
        let s = RedactedString::new("super-secret-value".to_string());
        let debug = format!("{:?}", s);
        assert!(!debug.contains("super-secret-value"));
        assert_eq!(debug, "[REDACTED]");
    }

    #[test]
    fn test_redacted_string_expose_returns_value() {
        let s = RedactedString::new("value".to_string());
        assert_eq!(s.expose(), "value");
    }

    #[test]
    fn test_redacted_string_deserialize() {
        let s: RedactedString = serde_json::from_str("\"hello\"").unwrap();
        assert_eq!(s.expose(), "hello");
    }
}
