use crate::handler::error::JssError;
use reqwest::StatusCode;

pub struct TransportResponse {
    pub(crate) status: StatusCode,
    pub(crate) body: Vec<u8>,
}

impl TransportResponse {
    pub fn status(&self) -> StatusCode {
        self.status
    }

    pub fn body_bytes(&self) -> &[u8] {
        &self.body
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.body
    }

    pub fn body_string(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    pub fn into_string(self) -> Result<String, JssError> {
        String::from_utf8(self.body)
            .map_err(|e| JssError::Parse(format!("Invalid UTF-8 in response: {e}")))
    }
}

pub(crate) async fn read_with_limit(
    mut response: reqwest::Response,
    max_size: u64,
) -> Result<Vec<u8>, JssError> {
    if let Some(content_length) = response.content_length() {
        if content_length > max_size {
            return Err(JssError::Validation(format!(
                "Response too large: {content_length} bytes exceeds {max_size} byte limit"
            )));
        }
    }

    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if body.len() as u64 + chunk.len() as u64 > max_size {
            return Err(JssError::Validation(format!(
                "Response exceeded {max_size} byte limit during streaming"
            )));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}
