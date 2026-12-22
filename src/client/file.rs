use crate::client::RjssClient;
use crate::client::transport::MultipartUpload;
use crate::client::transport::TransportRequest;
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

        let upload = MultipartUpload {
            file_name: file_name.to_string(),
            file_content,
            fields: vec![
                ("doctype".to_string(), doctype.to_string()),
                ("docname".to_string(), docname.to_string()),
                ("fieldname".to_string(), fieldname.to_string()),
            ],
        };

        let response = self
            .transport()
            .execute_multipart("/api/method/upload_file", upload, self.session.as_ref())
            .await?;
        Ok(response.body_string())
    }

    #[instrument(skip(self))]
    pub async fn download_file(&self, file_url: &str) -> Result<Vec<u8>, JssError> {
        let response = self
            .transport()
            .execute(TransportRequest::get(file_url), self.session.as_ref())
            .await?;
        Ok(response.into_bytes())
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
