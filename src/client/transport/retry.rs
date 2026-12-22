use crate::handler::config::ClientConfig;
use crate::handler::error::JssError;
use backoff::ExponentialBackoff;
use reqwest::StatusCode;
use std::time::Duration;

pub(crate) fn backoff_config(config: &ClientConfig) -> ExponentialBackoff {
    ExponentialBackoff {
        max_elapsed_time: Some(Duration::from_secs(
            config.timeout_secs * (config.max_retries as u64 + 1),
        )),
        ..Default::default()
    }
}

pub(crate) fn classify(status: StatusCode, body: &str) -> backoff::Error<JssError> {
    if status.is_server_error() || status == StatusCode::TOO_MANY_REQUESTS {
        backoff::Error::transient(JssError::from_api_response(status, body))
    } else if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
        backoff::Error::permanent(JssError::from_api_response(status, body))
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
