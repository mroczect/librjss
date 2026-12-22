use crate::client::RjssClient;
use crate::client::transport::TransportRequest;
use crate::handler::error::JssError;
use tracing::warn;

const MAX_REAUTH_ATTEMPTS: u8 = 3;

pub(crate) async fn ensure_session(client: &mut RjssClient) -> Result<(), JssError> {
    let mut attempts = 0;
    loop {
        if client.session.is_none() {
            if let Some((email, password)) = client.credentials.clone() {
                if attempts >= MAX_REAUTH_ATTEMPTS {
                    return Err(JssError::Auth(
                        "Re-authentication failed after maximum attempts".into(),
                    ));
                }
                super::login::login_with_credentials(client, email, password).await?;
                return Ok(());
            }
            return Err(JssError::NotAuthenticated);
        }

        let result = client
            .transport()
            .execute(
                TransportRequest::get("/api/method/frappe.auth.get_logged_user"),
                client.session.as_ref(),
            )
            .await;

        match result {
            Ok(_) => return Ok(()),
            Err(JssError::ApiError { status, .. }) | Err(JssError::Http { status, .. })
                if status == http::StatusCode::UNAUTHORIZED =>
            {
                warn!(
                    trace_id = client.trace_id,
                    "Session expired, will re-login (attempt {})",
                    attempts + 1
                );
                client.session = None;
                attempts += 1;
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            }
            Err(e) => return Err(e),
        }
    }
}
