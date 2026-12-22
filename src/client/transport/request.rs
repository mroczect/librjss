use crate::handler::error::JssError;
use reqwest::{Method, RequestBuilder};

pub(crate) const DEFAULT_MAX_RESPONSE_SIZE: u64 = 100 * 1024 * 1024;

#[derive(Clone, Debug)]
pub(crate) enum RequestBody {
    None,
    Json(String),
    Form(Vec<(String, String)>),
}

impl RequestBody {
    pub(crate) fn apply(self, builder: RequestBuilder) -> Result<RequestBuilder, JssError> {
        match self {
            RequestBody::None => Ok(builder),
            RequestBody::Json(body) => Ok(builder
                .body(body)
                .header("Content-Type", "application/json")),
            RequestBody::Form(form) => Ok(builder.form(&form)),
        }
    }
}

#[derive(Clone, Debug)]
pub struct TransportRequest {
    pub(crate) method: Method,
    pub(crate) path: String,
    pub(crate) body: RequestBody,
    pub(crate) retryable: bool,
    pub(crate) max_response_size: u64,
}

impl TransportRequest {
    pub fn get(path: impl Into<String>) -> Self {
        Self {
            method: Method::GET,
            path: path.into(),
            body: RequestBody::None,
            retryable: true,
            max_response_size: DEFAULT_MAX_RESPONSE_SIZE,
        }
    }

    pub fn post_json(path: impl Into<String>, body: impl Into<String>) -> Self {
        Self {
            method: Method::POST,
            path: path.into(),
            body: RequestBody::Json(body.into()),
            retryable: true,
            max_response_size: DEFAULT_MAX_RESPONSE_SIZE,
        }
    }

    pub fn post_form(path: impl Into<String>, form: &[(&str, &str)]) -> Self {
        Self {
            method: Method::POST,
            path: path.into(),
            body: RequestBody::Form(
                form.iter()
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .collect(),
            ),
            retryable: true,
            max_response_size: DEFAULT_MAX_RESPONSE_SIZE,
        }
    }

    pub fn post_empty(path: impl Into<String>) -> Self {
        Self {
            method: Method::POST,
            path: path.into(),
            body: RequestBody::None,
            retryable: true,
            max_response_size: DEFAULT_MAX_RESPONSE_SIZE,
        }
    }

    pub fn put_json(path: impl Into<String>, body: impl Into<String>) -> Self {
        Self {
            method: Method::PUT,
            path: path.into(),
            body: RequestBody::Json(body.into()),
            retryable: true,
            max_response_size: DEFAULT_MAX_RESPONSE_SIZE,
        }
    }

    pub fn delete(path: impl Into<String>) -> Self {
        Self {
            method: Method::DELETE,
            path: path.into(),
            body: RequestBody::None,
            retryable: true,
            max_response_size: DEFAULT_MAX_RESPONSE_SIZE,
        }
    }

    pub fn no_retry(mut self) -> Self {
        self.retryable = false;
        self
    }

    pub fn max_response_size(mut self, bytes: u64) -> Self {
        self.max_response_size = bytes;
        self
    }

    pub(crate) fn needs_csrf(&self) -> bool {
        matches!(
            self.method,
            Method::POST | Method::PUT | Method::PATCH | Method::DELETE
        )
    }
}

pub(crate) struct MultipartUpload {
    pub file_name: String,
    pub file_content: Vec<u8>,
    pub fields: Vec<(String, String)>,
}
