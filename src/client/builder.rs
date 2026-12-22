use crate::client::RjssClient;
use crate::handler::config::{AuthMode, ClientConfig};
use crate::handler::error::JssError;
use reqwest::Url;
use secrecy::SecretString;

pub struct ClientBuilder {
    base_url: String,
    auth_mode: Option<AuthMode>,
    timeout_secs: u64,
    max_retries: u32,
    readonly_guard: bool,
    insecure_ssl: bool,
    user_agent: String,
}

impl ClientBuilder {
    pub fn new(base_url: &str) -> Self {
        Self {
            base_url: base_url.to_string(),
            auth_mode: None,
            timeout_secs: 30,
            max_retries: 3,
            readonly_guard: true,
            insecure_ssl: false,
            user_agent: "Mozilla/5.0 (Linux; Android 16; Pixel 10) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Mobile Safari/537.36".into(),
        }
    }

    pub fn with_token_auth(mut self, api_key: &str, api_secret: &str) -> Self {
        self.auth_mode = Some(AuthMode::Token {
            api_key: SecretString::new(api_key.to_owned().into_boxed_str()),
            api_secret: SecretString::new(api_secret.to_owned().into_boxed_str()),
        });
        self
    }

    pub fn with_session_auth(mut self, email: &str, password: &str) -> Self {
        self.auth_mode = Some(AuthMode::Session {
            email: SecretString::new(email.to_owned().into_boxed_str()),
            password: SecretString::new(password.to_owned().into_boxed_str()),
        });
        self
    }

    pub fn timeout(mut self, secs: u64) -> Self {
        self.timeout_secs = secs;
        self
    }

    pub fn disable_readonly_guard(mut self) -> Self {
        self.readonly_guard = false;
        self
    }

    pub fn allow_insecure_ssl(mut self) -> Self {
        self.insecure_ssl = true;
        self
    }

    pub fn user_agent(mut self, agent: &str) -> Self {
        self.user_agent = agent.to_string();
        self
    }

    pub async fn build_and_authenticate(self) -> Result<RjssClient, JssError> {
        let auth_mode = self.auth_mode.ok_or_else(|| {
            JssError::Config(
                "Auth mode must be set using with_token_auth or with_session_auth".into(),
            )
        })?;

        let config = ClientConfig {
            base_url: Url::parse(&self.base_url)
                .map_err(|e| JssError::Config(format!("Invalid base URL: {e}")))?,
            auth_mode,
            expected_sitename: None,
            required_roles: vec![],
            timeout_secs: self.timeout_secs,
            max_retries: self.max_retries,
            user_agent: self.user_agent,
            insecure_ssl: self.insecure_ssl,
            readonly_guard: self.readonly_guard,
        };

        let mut client = RjssClient::new(config)?;

        client.authenticate().await?;

        Ok(client)
    }
}
