#![deny(clippy::missing_safety_doc)]

use std::ffi::{CStr, c_char};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::sync::OnceLock;

use librjss::{AuthMode, ClientConfig, JssError, RjssClient};
use secrecy::SecretString;
use tokio::runtime::Runtime;

use crate::handler::{
    FfiError, FfiResult, JSS_FLAG_INSECURE_SSL, JSS_FLAG_NO_READONLY_GUARD, JSS_KNOWN_FLAGS,
    clear_last_error, set_last_error,
};

pub struct JssClient {
    pub(crate) inner: RjssClient,
}

#[repr(C)]
pub struct JssClientConfig {
    pub base_url: *const c_char,
    pub auth_kind: *const c_char,
    pub principal: *const c_char,
    pub secret: *const c_char,
    pub expected_sitename: *const c_char,
    pub flags: u32,
    pub _reserved: u32,
    pub timeout_secs: u64,
    pub max_retries: u32,
    pub _reserved2: u32,
}

pub(crate) const MAX_FORM_PAIRS: usize = 4_096;

pub(crate) fn block_on<F: std::future::Future>(future: F) -> F::Output {
    static RUNTIME: OnceLock<Runtime> = OnceLock::new();
    let runtime = RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("failed to build Tokio runtime for librjss-ffi")
    });
    runtime.block_on(future)
}

pub(crate) unsafe fn cstr<'a>(value: *const c_char, name: &str) -> FfiResult<&'a str> {
    if value.is_null() {
        return Err(FfiError::NullPointer(name.to_owned()));
    }

    let value = unsafe { CStr::from_ptr(value) };
    value
        .to_str()
        .map_err(|_| FfiError::InvalidUtf8(name.to_owned()))
}

pub(crate) unsafe fn opt_cstr<'a>(value: *const c_char, name: &str) -> FfiResult<Option<&'a str>> {
    if value.is_null() {
        return Ok(None);
    }

    let value = unsafe { CStr::from_ptr(value) };
    value
        .to_str()
        .map(Some)
        .map_err(|_| FfiError::InvalidUtf8(name.to_owned()))
}

pub(crate) unsafe fn copy_input_bytes(data: *const u8, len: usize) -> FfiResult<Vec<u8>> {
    if len == 0 {
        return Ok(Vec::new());
    }
    if data.is_null() {
        return Err(FfiError::NullPointer("content".into()));
    }
    if len > isize::MAX as usize {
        return Err(FfiError::Limit(
            "content_len exceeds Rust slice size limit".into(),
        ));
    }

    Ok(unsafe { std::slice::from_raw_parts(data, len) }.to_vec())
}

pub(crate) unsafe fn client_ref<'a>(client: *mut JssClient) -> FfiResult<&'a JssClient> {
    if client.is_null() {
        return Err(FfiError::NullPointer("JssClient*".into()));
    }

    Ok(unsafe { &*client })
}

pub(crate) unsafe fn client_mut<'a>(client: *mut JssClient) -> FfiResult<&'a mut JssClient> {
    if client.is_null() {
        return Err(FfiError::NullPointer("JssClient*".into()));
    }

    Ok(unsafe { &mut *client })
}

/// # Safety
///
/// - `cfg` must be NULL or a valid pointer to a [`JssClientConfig`] struct whose
///   lifetime covers this call.
/// - All pointer fields within the struct (`base_url`, `auth_kind`, `principal`,
///   `secret`, `expected_sitename`) must be NULL or valid NUL-terminated UTF-8
///   C strings.
///
/// Returns NULL on error; consult [`jss_last_error`] for details.
/// On success, the returned pointer must eventually be freed with
/// [`jss_client_free`
#[unsafe(no_mangle)]
pub unsafe extern "C" fn jss_client_new(cfg: *const JssClientConfig) -> *mut JssClient {
    if cfg.is_null() {
        set_last_error("JssClientConfig* is NULL");
        return ptr::null_mut();
    }

    let result = catch_unwind(AssertUnwindSafe(|| -> FfiResult<*mut JssClient> {
        let cfg = unsafe { &*cfg };

        if cfg.flags & !JSS_KNOWN_FLAGS != 0 {
            return Err(FfiError::Library(JssError::Config(
                "Unknown JSS FFI configuration flag".into(),
            )));
        }

        if cfg._reserved != 0 || cfg._reserved2 != 0 {
            return Err(FfiError::Library(JssError::Config(
                "Reserved JssClientConfig fields must be zero".into(),
            )));
        }

        let base_url = unsafe { cstr(cfg.base_url, "base_url")? }
            .parse::<reqwest::Url>()
            .map_err(|error| {
                FfiError::Library(JssError::Config(format!("base_url invalid: {error}")))
            })?;

        let auth_kind = unsafe { cstr(cfg.auth_kind, "auth_kind")? };
        let principal = unsafe { cstr(cfg.principal, "principal")? };
        let secret = unsafe { cstr(cfg.secret, "secret")? };
        let expected_sitename =
            unsafe { opt_cstr(cfg.expected_sitename, "expected_sitename")? }.map(str::to_owned);

        let auth_mode = match auth_kind {
            "session" => AuthMode::Session {
                email: SecretString::new(principal.to_owned().into_boxed_str()),
                password: SecretString::new(secret.to_owned().into_boxed_str()),
            },
            "token" => AuthMode::Token {
                api_key: SecretString::new(principal.to_owned().into_boxed_str()),
                api_secret: SecretString::new(secret.to_owned().into_boxed_str()),
            },
            other => {
                return Err(FfiError::Library(JssError::Config(format!(
                    "auth_kind must be 'session' or 'token', got '{other}'"
                ))));
            }
        };

        let config = ClientConfig {
            base_url,
            auth_mode,
            expected_sitename,
            required_roles: Vec::new(),
            timeout_secs: if cfg.timeout_secs == 0 {
                30
            } else {
                cfg.timeout_secs
            },
            max_retries: if cfg.max_retries == 0 {
                3
            } else {
                cfg.max_retries
            },
            user_agent: "librjss-ffi/2.3.0".into(),
            insecure_ssl: cfg.flags & JSS_FLAG_INSECURE_SSL != 0,
            readonly_guard: cfg.flags & JSS_FLAG_NO_READONLY_GUARD == 0,
        };

        let inner = RjssClient::new(config).map_err(FfiError::from)?;
        Ok(Box::into_raw(Box::new(JssClient { inner })))
    }));

    match result {
        Ok(Ok(client)) => {
            clear_last_error();
            client
        }
        Ok(Err(error)) => {
            set_last_error(error.to_string());
            ptr::null_mut()
        }
        Err(_) => {
            set_last_error("panic in librjss-ffi while creating client");
            ptr::null_mut()
        }
    }
}

/// # Safety
///
/// `client` must be NULL, or a pointer previously returned by [`jss_client_new`]
/// that has not yet been freed.
///
/// After this call the pointer is invalidated and must not be used or freed
/// again. Passing an already-freed pointer is undefined behavior.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn jss_client_free(client: *mut JssClient) {
    if client.is_null() {
        clear_last_error();
        return;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        unsafe { drop(Box::from_raw(client)) };
    }));

    if result.is_ok() {
        clear_last_error();
    } else {
        set_last_error("panic in librjss-ffi while freeing client");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;

    #[test]
    fn null_c_string_is_reported_as_null_pointer() {
        let result = unsafe { cstr(ptr::null(), "test") };
        assert!(matches!(result, Err(FfiError::NullPointer(_))));
    }

    #[test]
    fn invalid_utf8_is_reported_with_its_own_error() {
        let bytes = [0xff_u8, 0];
        let pointer = bytes.as_ptr().cast::<c_char>();

        let result = unsafe { cstr(pointer, "test") };
        assert!(matches!(result, Err(FfiError::InvalidUtf8(_))));
    }

    #[test]
    fn valid_c_string_is_borrowed() {
        let value = CString::new("synthetic").unwrap();

        let result = unsafe { cstr(value.as_ptr(), "test") };
        assert_eq!(result.unwrap(), "synthetic");
    }

    #[test]
    fn null_pointer_with_zero_length_is_a_valid_empty_buffer() {
        let bytes = unsafe { copy_input_bytes(ptr::null(), 0) }.unwrap();
        assert!(bytes.is_empty());
    }

    #[test]
    fn null_pointer_with_nonzero_length_is_rejected() {
        let result = unsafe { copy_input_bytes(ptr::null(), 1) };
        assert!(matches!(result, Err(FfiError::NullPointer(_))));
    }

    #[test]
    fn input_bytes_are_copied() {
        let input = [1_u8, 2, 3, 4];
        let copied = unsafe { copy_input_bytes(input.as_ptr(), input.len()) }.unwrap();
        assert_eq!(copied, input.to_vec());
    }

    #[test]
    fn null_client_handles_are_rejected() {
        assert!(matches!(
            unsafe { client_ref(ptr::null_mut()) },
            Err(FfiError::NullPointer(_))
        ));
    }
}
