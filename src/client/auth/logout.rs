use crate::client::RjssClient;
use crate::client::transport::TransportRequest;
use crate::handler::error::JssError;
use tracing::{info, instrument, warn};

#[instrument(skip(client), fields(trace_id = client.trace_id))]
pub(crate) async fn logout(client: &mut RjssClient) -> Result<(), JssError> {
    if client.session.is_none() {
        return Err(JssError::NotAuthenticated);
    }

    let result = client
        .transport()
        .execute(
            TransportRequest::post_empty("/api/method/logout"),
            client.session.as_ref(),
        )
        .await;

    match result {
        Ok(_) => {
            info!(trace_id = client.trace_id, "Logout successful");
            client.session = None;
            client.credentials = None;
            Ok(())
        }
        Err(e) => {
            warn!(trace_id = client.trace_id, "Logout failed");
            Err(e)
        }
    }
}
