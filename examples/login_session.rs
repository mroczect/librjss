use std::process::ExitCode;

use librjss::ClientBuilder;
use secrecy::ExposeSecret;
use tracing::{Instrument, error, info, warn};

const EXIT_CONFIG: u8 = 78;
const EXIT_AUTH: u8 = 77;
// const EXIT_SOFTWARE: u8 = 70;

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
        email = %redact_email(&config.email),
        "initiating session authentication"
    );

    let mut client = match ClientBuilder::new(&config.base_url)
        .with_session_auth(&config.email, config.password.expose_secret())
        .timeout(config.timeout_secs)
        .build_and_authenticate()
        .instrument(tracing::info_span!("auth_session"))
        .await
    {
        Ok(c) => c,
        Err(e) => {
            error!(
                error = %e,
                error_type = %std::any::type_name_of_val(&e),
                "authentication failed"
            );
            return ExitCode::from(EXIT_AUTH);
        }
    };

    info!(
        trace_id = %client.trace_id(),
        sitename = %client.session_info().map(|s| s.sitename.as_str()).unwrap_or("unknown"),
        roles_count = client.session_info().map(|s| s.roles.len()).unwrap_or(0),
        "authentication successful"
    );

    match client.accessible_doctypes().len() {
        0 => warn!("no accessible doctypes found for this user"),
        count => info!(count, "accessible doctypes enumerated"),
    }

    info!("initiating logout");
    if let Err(e) = client.logout().await {
        warn!(error = %e, "logout failed (non-fatal)");
    } else {
        info!("logout completed");
    }

    ExitCode::SUCCESS
}

struct Config {
    base_url: String,
    email: String,
    password: secrecy::SecretString,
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

    let email = std::env::var("JSS_EMAIL").map_err(|_| ConfigError::Missing("JSS_EMAIL"))?;

    if !email.contains('@') {
        return Err(ConfigError::Invalid(
            "JSS_EMAIL is not a valid email address",
        ));
    }

    let password =
        std::env::var("JSS_PASSWORD").map_err(|_| ConfigError::Missing("JSS_PASSWORD"))?;

    if password.len() < 8 {
        return Err(ConfigError::Invalid(
            "JSS_PASSWORD must be at least 8 characters",
        ));
    }

    let timeout_secs = std::env::var("JSS_TIMEOUT_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(30);

    if !(5..=300).contains(&timeout_secs) {
        return Err(ConfigError::Invalid(
            "JSS_TIMEOUT_SECS must be between 5 and 300",
        ));
    }

    Ok(Config {
        base_url,
        email,
        password: secrecy::SecretString::new(password.into_boxed_str()),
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
        .with_thread_ids(false)
        .with_file(false)
        .with_line_number(false)
        .init();
}

fn redact_email(email: &str) -> String {
    match email.split_once('@') {
        Some((local, domain)) => {
            let visible = local.chars().take(2).collect::<String>();
            format!("{visible}...@{domain}")
        }
        None => "[invalid-email]".into(),
    }
}
