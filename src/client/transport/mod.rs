mod auth;
mod request;
mod response;
mod retry;
mod url;

pub(crate) use request::MultipartUpload;
pub use request::TransportRequest;
pub use response::TransportResponse;

use crate::client::guard::ReadOnlyGuard;
use crate::handler::config::ClientConfig;
use crate::handler::error::JssError;
use crate::handler::types::SessionInfo;
use request::{DEFAULT_MAX_RESPONSE_SIZE, RequestBody};
use reqwest::{Client, Method, Response, Url};

pub struct Transport {
    http: Client,
    config: ClientConfig,
    guard: Option<ReadOnlyGuard>,
    trace_id: String,
}

impl Transport {
    pub(crate) fn new(
        http: Client,
        config: ClientConfig,
        guard: Option<ReadOnlyGuard>,
        trace_id: String,
    ) -> Self {
        Self {
            http,
            config,
            guard,
            trace_id,
        }
    }

    pub(crate) async fn execute(
        &self,
        request: TransportRequest,
        session: Option<&SessionInfo>,
    ) -> Result<TransportResponse, JssError> {
        let url = url::build_join_url(&self.config, &request.path)?;
        self.check_guard(&request.method, &url)?;

        let csrf = auth::resolve_csrf(&self.config.auth_mode, session, request.needs_csrf())?;

        let response = if request.retryable {
            self.execute_with_retry(&request.method, url, &request.body, csrf)
                .await?
        } else {
            self.execute_once(&request.method, url, &request.body, csrf)
                .await?
        };

        let status = response.status();
        let body = response::read_with_limit(response, request.max_response_size).await?;

        tracing::debug!(
            trace_id = %self.trace_id,
            method = %request.method,
            path = %request.path,
            status = %status,
            response_bytes = body.len(),
            "Request completed"
        );

        Ok(TransportResponse { status, body })
    }

    pub(crate) async fn execute_multipart(
        &self,
        path: &str,
        upload: MultipartUpload,
        session: Option<&SessionInfo>,
    ) -> Result<TransportResponse, JssError> {
        let method = Method::POST;
        let url = url::build_join_url(&self.config, path)?;
        self.check_guard(&method, &url)?;

        let csrf = auth::resolve_csrf(&self.config.auth_mode, session, true)?;

        let response = self.execute_multipart_once(url, upload, csrf).await?;

        let status = response.status();
        let body = response::read_with_limit(response, DEFAULT_MAX_RESPONSE_SIZE).await?;

        tracing::debug!(
            trace_id = %self.trace_id,
            method = %method,
            path = %path,
            status = %status,
            response_bytes = body.len(),
            "Multipart request completed"
        );

        Ok(TransportResponse { status, body })
    }

    pub(crate) fn check_guard(&self, method: &Method, url: &Url) -> Result<(), JssError> {
        if let Some(guard) = &self.guard {
            guard.check(method, url)
        } else {
            Ok(())
        }
    }

    pub(crate) fn is_guard_on(&self) -> bool {
        self.guard.is_some()
    }

    async fn execute_once(
        &self,
        method: &Method,
        url: Url,
        body: &RequestBody,
        csrf: Option<String>,
    ) -> Result<Response, JssError> {
        let mut builder = self.http.request(method.clone(), url);
        builder = body.clone().apply(builder)?;
        builder = auth::apply_auth(&self.config.auth_mode, builder);
        if let Some(token) = csrf {
            builder = auth::apply_csrf(builder, &token);
        }

        let response = builder.send().await?;
        let status = response.status();
        if !status.is_success() {
            let bytes = response.bytes().await.unwrap_or_default();
            let body_str = String::from_utf8_lossy(&bytes).into_owned();
            return Err(JssError::from_api_response(status, &body_str));
        }
        Ok(response)
    }

    async fn execute_with_retry(
        &self,
        method: &Method,
        url: Url,
        body: &RequestBody,
        csrf: Option<String>,
    ) -> Result<Response, JssError> {
        let backoff = retry::backoff_config(&self.config);
        let method = method.clone();
        let http = self.http.clone();
        let auth_mode = self.config.auth_mode.clone();
        let body = body.clone();
        let csrf = csrf.clone();

        let op = || {
            let method = method.clone();
            let http = http.clone();
            let auth_mode = auth_mode.clone();
            let url = url.clone();
            let body = body.clone();
            let csrf = csrf.clone();

            async move {
                let mut builder = http.request(method, url);
                builder = body
                    .clone()
                    .apply(builder)
                    .map_err(backoff::Error::permanent)?;
                builder = auth::apply_auth(&auth_mode, builder);
                if let Some(token) = &csrf {
                    builder = auth::apply_csrf(builder, token);
                }

                let response = builder
                    .send()
                    .await
                    .map_err(|e| backoff::Error::transient(JssError::Network(e)))?;

                let status = response.status();
                if !status.is_success() {
                    let bytes = response.bytes().await.unwrap_or_default();
                    let body_str = String::from_utf8_lossy(&bytes).into_owned();
                    return Err(retry::classify(status, &body_str));
                }
                Ok(response)
            }
        };

        backoff::future::retry(backoff, op).await
    }

    async fn execute_multipart_once(
        &self,
        url: Url,
        upload: MultipartUpload,
        csrf: Option<String>,
    ) -> Result<Response, JssError> {
        let mut form = reqwest::multipart::Form::new();
        for (key, value) in upload.fields {
            form = form.text(key, value);
        }
        let part = reqwest::multipart::Part::bytes(upload.file_content).file_name(upload.file_name);
        form = form.part("file", part);

        let mut builder = self.http.post(url).multipart(form);
        builder = auth::apply_auth(&self.config.auth_mode, builder);
        if let Some(token) = csrf {
            builder = auth::apply_csrf(builder, &token);
        }

        let response = builder.send().await?;
        let status = response.status();
        if !status.is_success() {
            let bytes = response.bytes().await.unwrap_or_default();
            let body_str = String::from_utf8_lossy(&bytes).into_owned();
            return Err(JssError::from_api_response(status, &body_str));
        }
        Ok(response)
    }
}
