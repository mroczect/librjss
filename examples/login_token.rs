use std::process::ExitCode;

use librjss::ClientBuilder;
use secrecy::ExposeSecret;
use tracing::{Instrument, error, info, warn};

const EXIT_CONFIG: u8 = 78;
const EXIT_AUTH: u8 = 77;

#[tokio::main]
async fn main() -> ExitCode {
    init_logging();

    let config = match load_config() {
        Ok(c) => c,
        Err(e) => {
            error!(error = %e, "configuration validation failed");
            return ExitCode::from(EXIT_CONFIG);
        }
    };

    info!(
        base_url = %config.base_url,
        api_key = %redact_api_key(&config.api_key),
        "initiating token authentication"
    );

    let client = match ClientBuilder::new(&config.base_url)
        .with_token_auth(&config.api_key, config.api_secret.expose_secret())
        .timeout(config.timeout_secs)
        .build_and_authenticate()
        .instrument(tracing::info_span!("auth_token"))
        .await
    {
        Ok(c) => c,
        Err(e) => {
            error!(error = %e, "token authentication failed");
            return ExitCode::from(EXIT_AUTH);
        }
    };

    info!(
        trace_id = %client.trace_id(),
        "token authentication successful"
    );

    match client.get_count("User", "[]", "[\"name\"]", false).await {
        Ok(response) => {
            info!(
                response_bytes = response.len(),
                "get_count operation completed"
            );
        }
        Err(e) => {
            warn!(error = %e, "get_count operation failed");
        }
    }

    info!("token authentication does not require explicit logout");
    ExitCode::SUCCESS
}

struct Config {
    base_url: String,
    api_key: String,
    api_secret: secrecy::SecretString,
    timeout_secs: u64,
}

fn load_config() -> Result<Config, ConfigError> {
    dotenvy::dotenv().ok();

    let base_url =
        std::env::var("JSS_BASE_URL").map_err(|_| ConfigError::Missing("JSS_BASE_URL"))?;

    if !base_url.starts_with("https://") {
        let insecure = std::env::var("JSS_INSECURE_SSL")
            .map(|v| v == "true" || v == "1")
            .unwrap_or(false);
        if !insecure {
            return Err(ConfigError::Invalid(
                "JSS_BASE_URL must use HTTPS (set JSS_INSECURE_SSL=true to override)",
            ));
        }
    }

    let api_key =
        std::env::var("JSS_TOKEN_KEY").map_err(|_| ConfigError::Missing("JSS_TOKEN_KEY"))?;

    if api_key.len() < 10 {
        return Err(ConfigError::Invalid("JSS_TOKEN_KEY appears too short"));
    }

    let api_secret =
        std::env::var("JSS_TOKEN_SECRET").map_err(|_| ConfigError::Missing("JSS_TOKEN_SECRET"))?;

    if api_secret.len() < 20 {
        return Err(ConfigError::Invalid(
            "JSS_TOKEN_SECRET must be at least 20 characters",
        ));
    }

    let timeout_secs = std::env::var("JSS_TIMEOUT_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(30);

    Ok(Config {
        base_url,
        api_key,
        api_secret: secrecy::SecretString::new(api_secret.into_boxed_str()),
        timeout_secs,
    })
}

#[derive(Debug, thiserror::Error)]
enum ConfigError {
    #[error("missing required variable: {0}")]
    Missing(&'static str),
    #[error("{0}")]
    Invalid(&'static str),
}

fn init_logging() {
    use tracing_subscriber::{EnvFilter, fmt};

    fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_target(true)
        .init();
}

fn redact_api_key(key: &str) -> String {
    if key.len() <= 8 {
        "[redacted]".into()
    } else {
        let prefix = &key[..4];
        format!("{prefix}...[redacted]")
    }
}
