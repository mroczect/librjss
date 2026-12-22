use serde::Deserialize;
use std::fmt;

#[derive(Debug, Deserialize)]
pub struct UserInfo {
    pub message: UserInfoMessage,
}

#[derive(Deserialize)]
pub struct UserInfoMessage {
    pub name: String,
    pub email: Option<String>,
    pub roles: Vec<String>,
}

impl fmt::Debug for UserInfoMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UserInfoMessage")
            .field("name", &"[REDACTED]")
            .field("email", &self.email.as_ref().map(|_| "[REDACTED]"))
            .field("roles", &self.roles)
            .finish()
    }
}
