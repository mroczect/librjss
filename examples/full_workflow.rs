use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use librjss::{JssError, RjssClient};
use secrecy::ExposeSecret;
use tokio::sync::watch;
use tracing::{Instrument, error, info, warn};

const EXIT_CONFIG: u8 = 78;
const EXIT_AUTH: u8 = 77;
const EXIT_SOFTWARE: u8 = 70;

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

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let shutdown_rx_clone = shutdown_rx.clone();

    tokio::spawn(async move {
        if let Err(e) = wait_for_signal().await {
            error!(error = %e, "signal handler failed");
        }
        let _ = shutdown_tx.send(true);
    });

    info!("starting workflow");

    let exit_code = match run_workflow(&config, shutdown_rx).await {
        Ok(()) => {
            info!("workflow completed successfully");
            ExitCode::SUCCESS
        }
        Err(WorkflowError::Shutdown) => {
            warn!("workflow interrupted by shutdown signal");
            ExitCode::SUCCESS
        }
        Err(WorkflowError::Auth(e)) => {
            error!(error = %e, "authentication failed");
            ExitCode::from(EXIT_AUTH)
        }
        Err(WorkflowError::Operation(e)) => {
            error!(error = %e, "workflow operation failed");
            ExitCode::from(EXIT_SOFTWARE)
        }
    };

    drop(shutdown_rx_clone);
    exit_code
}

async fn wait_for_signal() -> Result<(), std::io::Error> {
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;

    tokio::select! {
        _ = sigterm.recv() => info!(signal = "SIGTERM", "received termination signal"),
        _ = sigint.recv() => info!(signal = "SIGINT", "received interrupt signal"),
    }

    Ok(())
}

async fn run_workflow(
    config: &Config,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), WorkflowError> {
    info!(
        base_url = %config.base_url,
        email = %redact_email(&config.email),
        "initiating authentication"
    );

    let mut client = librjss::ClientBuilder::new(&config.base_url)
        .with_session_auth(&config.email, config.password.expose_secret())
        .timeout(config.timeout_secs)
        .build_and_authenticate()
        .instrument(tracing::info_span!("auth"))
        .await
        .map_err(WorkflowError::Auth)?;

    info!(
        trace_id = %client.trace_id(),
        "authentication successful"
    );

    let circuit_breaker = Arc::new(CircuitBreaker::new(3, Duration::from_secs(30)));
    let audit = AuditLogger::new(config.enable_audit);

    let result = execute_operations(&client, &circuit_breaker, &audit, &mut shutdown_rx).await;

    info!("initiating logout");
    match tokio::time::timeout(Duration::from_secs(5), client.logout()).await {
        Ok(Ok(())) => info!("logout completed"),
        Ok(Err(e)) => warn!(error = %e, "logout failed (non-fatal)"),
        Err(_) => warn!("logout timed out"),
    }

    result
}

async fn execute_operations(
    client: &RjssClient,
    circuit_breaker: &Arc<CircuitBreaker>,
    audit: &AuditLogger,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> Result<(), WorkflowError> {
    let mut operation_error: Option<JssError> = None;

    check_shutdown(shutdown_rx)?;
    audit.log("get_doctype_meta", "User");

    let op1 = async {
        circuit_breaker
            .execute(|| client.get_doctype_meta("User"))
            .await
    };

    match tokio::time::timeout(Duration::from_secs(10), op1).await {
        Ok(Ok(meta)) => {
            info!(
                operation = "get_doctype_meta",
                size_bytes = meta.len(),
                "operation completed"
            );
        }
        Ok(Err(e)) => {
            warn!(operation = "get_doctype_meta", error = %e, "operation failed");
            operation_error.get_or_insert(e);
        }
        Err(_) => {
            warn!(operation = "get_doctype_meta", "operation timed out");
            operation_error
                .get_or_insert_with(|| JssError::Internal("get_doctype_meta timed out".into()));
        }
    }

    check_shutdown(shutdown_rx)?;
    audit.log("get_count", "User");

    let op2 = async {
        circuit_breaker
            .execute(|| client.get_count("User", "[]", "[\"name\"]", false))
            .await
    };

    match tokio::time::timeout(Duration::from_secs(10), op2).await {
        Ok(Ok(response)) => {
            info!(
                operation = "get_count",
                response_bytes = response.len(),
                "operation completed"
            );
        }
        Ok(Err(e)) => {
            warn!(operation = "get_count", error = %e, "operation failed");
            operation_error.get_or_insert(e);
        }
        Err(_) => {
            warn!(operation = "get_count", "operation timed out");
            operation_error.get_or_insert_with(|| JssError::Internal("get_count timed out".into()));
        }
    }

    check_shutdown(shutdown_rx)?;
    audit.log("get_logged_user", "");

    let op3 = async {
        circuit_breaker
            .execute(|| client.authenticated_get("/api/method/frappe.auth.get_logged_user"))
            .await
    };

    match tokio::time::timeout(Duration::from_secs(10), op3).await {
        Ok(Ok(response)) => {
            info!(
                operation = "get_logged_user",
                response_bytes = response.len(),
                "operation completed"
            );
        }
        Ok(Err(e)) => {
            warn!(operation = "get_logged_user", error = %e, "operation failed");
            operation_error.get_or_insert(e);
        }
        Err(_) => {
            warn!(operation = "get_logged_user", "operation timed out");
            operation_error
                .get_or_insert_with(|| JssError::Internal("get_logged_user timed out".into()));
        }
    }

    match operation_error {
        Some(error) => Err(WorkflowError::Operation(error)),
        None => Ok(()),
    }
}

fn check_shutdown(rx: &mut watch::Receiver<bool>) -> Result<(), WorkflowError> {
    if *rx.borrow() {
        Err(WorkflowError::Shutdown)
    } else {
        Ok(())
    }
}

#[derive(Debug, thiserror::Error)]
enum WorkflowError {
    #[error("shutdown requested")]
    Shutdown,
    #[error("authentication error: {0}")]
    Auth(JssError),
    #[error("operation error: {0}")]
    Operation(JssError),
}

struct Config {
    base_url: String,
    email: String,
    password: secrecy::SecretString,
    timeout_secs: u64,
    enable_audit: bool,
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

    let enable_audit = std::env::var("JSS_ENABLE_AUDIT")
        .map(|v| v == "true" || v == "1")
        .unwrap_or(true);

    Ok(Config {
        base_url,
        email,
        password: secrecy::SecretString::new(password.into_boxed_str()),
        timeout_secs,
        enable_audit,
    })
}

#[derive(Debug, thiserror::Error)]
enum ConfigError {
    #[error("missing required variable: {0}")]
    Missing(&'static str),
    #[error("{0}")]
    Invalid(&'static str),
}

struct CircuitBreaker {
    failure_count: AtomicU32,
    last_failure: std::sync::Mutex<Option<Instant>>,
    threshold: u32,
    reset_timeout: Duration,
}

impl CircuitBreaker {
    fn new(threshold: u32, reset_timeout: Duration) -> Self {
        Self {
            failure_count: AtomicU32::new(0),
            last_failure: std::sync::Mutex::new(None),
            threshold,
            reset_timeout,
        }
    }

    async fn execute<F, Fut, T>(&self, operation: F) -> Result<T, JssError>
    where
        F: Fn() -> Fut,
        Fut: std::future::Future<Output = Result<T, JssError>>,
    {
        if self.is_open() {
            warn!("circuit breaker is open, rejecting operation");
            return Err(JssError::Internal("circuit breaker open".into()));
        }

        match operation().await {
            Ok(result) => {
                self.record_success();
                Ok(result)
            }
            Err(e) => {
                self.record_failure();
                Err(e)
            }
        }
    }

    fn is_open(&self) -> bool {
        let count = self.failure_count.load(Ordering::Acquire);
        if count < self.threshold {
            return false;
        }

        let last_failure = self.last_failure.lock().unwrap();
        if let Some(instant) = *last_failure {
            instant.elapsed() < self.reset_timeout
        } else {
            false
        }
    }

    fn record_success(&self) {
        self.failure_count.store(0, Ordering::Release);
    }

    fn record_failure(&self) {
        self.failure_count.fetch_add(1, Ordering::AcqRel);
        *self.last_failure.lock().unwrap() = Some(Instant::now());
    }
}

struct AuditLogger {
    enabled: bool,
}

impl AuditLogger {
    fn new(enabled: bool) -> Self {
        Self { enabled }
    }

    fn log(&self, operation: &str, target: &str) {
        if self.enabled {
            info!(
                audit = true,
                operation = %operation,
                target = %target,
                "audit: operation initiated"
            );
        }
    }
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

fn redact_email(email: &str) -> String {
    match email.split_once('@') {
        Some((local, domain)) => {
            let visible = local.chars().take(2).collect::<String>();
            format!("{visible}...@{domain}")
        }
        None => "[invalid-email]".into(),
    }
}
