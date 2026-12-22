#![deny(unsafe_op_in_unsafe_fn)]
#![deny(clippy::missing_safety_doc)]

pub mod api;
pub mod client;
mod handler;

pub use api::*;
pub use client::{JssClient, JssClientConfig, jss_client_free, jss_client_new};
pub use handler::{
    JSS_ERR_API, JSS_ERR_AUTH, JSS_ERR_CANCELLED, JSS_ERR_CONFIG, JSS_ERR_CSRF, JSS_ERR_EXPIRED,
    JSS_ERR_FILE_OPERATION, JSS_ERR_HTTP, JSS_ERR_INTERNAL, JSS_ERR_NETWORK,
    JSS_ERR_NOT_AUTHENTICATED, JSS_ERR_NULL_POINTER, JSS_ERR_PANIC, JSS_ERR_PARSE,
    JSS_ERR_PERMISSION, JSS_ERR_RATE_LIMITED, JSS_ERR_SITENAME_MISMATCH, JSS_ERR_UTF8,
    JSS_ERR_VALIDATION, JSS_FLAG_INSECURE_SSL, JSS_FLAG_NO_READONLY_GUARD, JSS_OK, jss_last_error,
    jss_version,
};
