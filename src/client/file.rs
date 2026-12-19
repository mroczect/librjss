use crate::client::RjssClient;
use crate::client::auth::http_helpers::{
    apply_auth_to_builder, apply_csrf_to_builder, build_join_url, required_session_csrf_token,
};
use crate::handler::error::JssError;
use std::path::Path;
use tracing::instrument;

impl RjssClient {
    #[instrument(skip(self, file_content))]
    pub async fn upload_file(
        &self,
        file_name: &str,
        file_content: Vec<u8>,
        doctype: &str,
        docname: &str,
        fieldname: &str,
    ) -> Result<String, JssError> {
        if file_name.contains('/') || file_name.contains('\\') || file_name.contains("..") {
            return Err(JssError::Validation("Invalid file name".into()));
        }

        let url = build_join_url(self, "/api/method/upload_file")?;

        self.guard_check(&reqwest::Method::POST, &url)?;

        let csrf_token = required_session_csrf_token(self)?;

        let part = reqwest::multipart::Part::bytes(file_content).file_name(file_name.to_string());

        let form = reqwest::multipart::Form::new()
            .part("file", part)
            .text("doctype", doctype.to_string())
            .text("docname", docname.to_string())
            .text("fieldname", fieldname.to_string());

        let request = self.http.post(url).multipart(form);

        let request = apply_csrf_to_builder(&self.config.auth_mode, csrf_token.as_deref(), request);

        let request = apply_auth_to_builder(&self.config.auth_mode, request);

        let response = request.send().await?;

        let status = response.status();
        let body = response.text().await?;

        if !status.is_success() {
            return Err(JssError::from_api_response(status, &body));
        }

        Ok(body)
    }

    #[instrument(skip(self))]
    pub async fn download_file(&self, file_url: &str) -> Result<Vec<u8>, JssError> {
        let url = build_join_url(self, file_url)?;

        self.guard_check(&reqwest::Method::GET, &url)?;

        let request = self.http.get(url);

        let request = apply_auth_to_builder(&self.config.auth_mode, request);

        let response = request.send().await?;

        let status = response.status();

        if !status.is_success() {
            let body = response.text().await?;
            return Err(JssError::from_api_response(status, &body));
        }

        let bytes = response.bytes().await?;

        Ok(bytes.to_vec())
    }

    #[instrument(skip(self))]
    pub async fn download_file_to_path(
        &self,
        file_url: &str,
        save_path: &Path,
    ) -> Result<(), JssError> {
        if save_path.to_str().is_none_or(|s| s.contains("..")) {
            return Err(JssError::Validation("Invalid save path".into()));
        }

        let bytes = self.download_file(file_url).await?;

        std::fs::write(save_path, bytes)
            .map_err(|e| JssError::FileOperation(format!("Failed to save file: {e}")))?;

        Ok(())
    }
}
