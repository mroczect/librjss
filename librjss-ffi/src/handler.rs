use std::cell::RefCell;
use std::ffi::{CString, c_char};
use std::fmt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;

use librjss::JssError;

pub const JSS_OK: i32 = 0;
pub const JSS_ERR_CONFIG: i32 = -1;
pub const JSS_ERR_VALIDATION: i32 = -2;
pub const JSS_ERR_NETWORK: i32 = -3;
pub const JSS_ERR_HTTP: i32 = -4;
pub const JSS_ERR_API: i32 = -5;
pub const JSS_ERR_AUTH: i32 = -6;
pub const JSS_ERR_CSRF: i32 = -7;
pub const JSS_ERR_PERMISSION: i32 = -8;
pub const JSS_ERR_SITENAME_MISMATCH: i32 = -9;
pub const JSS_ERR_NOT_AUTHENTICATED: i32 = -10;
pub const JSS_ERR_RATE_LIMITED: i32 = -11;
pub const JSS_ERR_PARSE: i32 = -12;
pub const JSS_ERR_EXPIRED: i32 = -13;
pub const JSS_ERR_CANCELLED: i32 = -14;
pub const JSS_ERR_FILE_OPERATION: i32 = -15;
pub const JSS_ERR_INTERNAL: i32 = -16;
pub const JSS_ERR_NULL_POINTER: i32 = -17;
pub const JSS_ERR_UTF8: i32 = -18;
pub const JSS_ERR_PANIC: i32 = -19;

pub const JSS_FLAG_INSECURE_SSL: u32 = 1 << 0;
pub const JSS_FLAG_NO_READONLY_GUARD: u32 = 1 << 1;
pub const JSS_KNOWN_FLAGS: u32 = JSS_FLAG_INSECURE_SSL | JSS_FLAG_NO_READONLY_GUARD;

pub(crate) enum FfiError {
    NullPointer(String),
    InvalidUtf8(String),
    Limit(String),
    Internal(String),
    Library(JssError),
}

impl fmt::Debug for FfiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FfiError")
            .field("message", &self.to_string())
            .finish()
    }
}

impl fmt::Display for FfiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NullPointer(name) => write!(f, "{name} is NULL"),
            Self::InvalidUtf8(name) => write!(f, "{name} is not valid UTF-8"),
            Self::Limit(message) | Self::Internal(message) => f.write_str(message),
            Self::Library(error) => match error {
                JssError::Http { status, .. } => {
                    write!(f, "HTTP request failed with status {status}")
                }
                JssError::ApiError {
                    exc_type, status, ..
                } => {
                    write!(f, "API request failed ({exc_type}, HTTP {status})")
                }
                JssError::Network(_) => f.write_str("Network request failed"),
                JssError::SitenameMismatch { .. } => {
                    f.write_str("Configured sitename does not match the server")
                }
                JssError::FileOperation(_) => f.write_str("File operation failed"),
                other => fmt::Display::fmt(other, f),
            },
        }
    }
}

impl From<JssError> for FfiError {
    fn from(value: JssError) -> Self {
        Self::Library(value)
    }
}

pub(crate) type FfiResult<T> = Result<T, FfiError>;

pub(crate) fn error_code(error: &FfiError) -> i32 {
    match error {
        FfiError::NullPointer(_) => JSS_ERR_NULL_POINTER,
        FfiError::InvalidUtf8(_) => JSS_ERR_UTF8,
        FfiError::Limit(_) => JSS_ERR_VALIDATION,
        FfiError::Internal(_) => JSS_ERR_INTERNAL,
        FfiError::Library(error) => match error {
            JssError::Config(_) => JSS_ERR_CONFIG,
            JssError::Validation(_) => JSS_ERR_VALIDATION,
            JssError::Network(_) => JSS_ERR_NETWORK,
            JssError::Http { .. } => JSS_ERR_HTTP,
            JssError::ApiError { .. } => JSS_ERR_API,
            JssError::Auth(_) => JSS_ERR_AUTH,
            JssError::Csrf(_) => JSS_ERR_CSRF,
            JssError::Permission(_) => JSS_ERR_PERMISSION,
            JssError::SitenameMismatch { .. } => JSS_ERR_SITENAME_MISMATCH,
            JssError::NotAuthenticated => JSS_ERR_NOT_AUTHENTICATED,
            JssError::RateLimited { .. } => JSS_ERR_RATE_LIMITED,
            JssError::Parse(_) => JSS_ERR_PARSE,
            JssError::Expired => JSS_ERR_EXPIRED,
            JssError::Cancelled => JSS_ERR_CANCELLED,
            JssError::FileOperation(_) => JSS_ERR_FILE_OPERATION,
            JssError::Internal(_) => JSS_ERR_INTERNAL,
        },
    }
}

thread_local! {
    static LAST_ERROR: RefCell<Option<CString>> = const { RefCell::new(None) };
}

pub(crate) fn set_last_error(message: impl Into<String>) {
    let sanitized = message.into().replace('\0', "\\0");
    let error = CString::new(sanitized).unwrap_or_default();
    LAST_ERROR.with(|slot| *slot.borrow_mut() = Some(error));
}

pub(crate) fn clear_last_error() {
    LAST_ERROR.with(|slot| *slot.borrow_mut() = None);
}

#[unsafe(no_mangle)]
pub extern "C" fn jss_last_error() -> *const c_char {
    LAST_ERROR.with(|slot| match &*slot.borrow() {
        Some(error) => error.as_ptr(),
        None => ptr::null(),
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn jss_version() -> *const c_char {
    c"librjss-ffi 2.3.0".as_ptr()
}

fn record_error(error: FfiError) -> i32 {
    let code = error_code(&error);
    set_last_error(error.to_string());
    code
}

fn record_panic() -> i32 {
    set_last_error("panic in librjss-ffi");
    JSS_ERR_PANIC
}

pub(crate) unsafe fn run_string_op<F>(out: *mut *mut c_char, operation: F) -> i32
where
    F: FnOnce() -> FfiResult<String>,
{
    if out.is_null() {
        return record_error(FfiError::NullPointer("out".into()));
    }

    unsafe { *out = ptr::null_mut() };

    match catch_unwind(AssertUnwindSafe(operation)) {
        Ok(Ok(value)) => {
            let value = value.replace('\0', "\\0");
            match CString::new(value) {
                Ok(value) => {
                    unsafe { *out = value.into_raw() };
                    clear_last_error();
                    JSS_OK
                }
                Err(error) => record_error(FfiError::Internal(format!(
                    "failed to create output CString: {error}"
                ))),
            }
        }
        Ok(Err(error)) => record_error(error),
        Err(_) => record_panic(),
    }
}

pub(crate) unsafe fn run_bytes_op<F>(
    out_data: *mut *mut u8,
    out_len: *mut usize,
    operation: F,
) -> i32
where
    F: FnOnce() -> FfiResult<Vec<u8>>,
{
    if out_data.is_null() || out_len.is_null() {
        if !out_data.is_null() {
            unsafe { *out_data = ptr::null_mut() };
        }
        if !out_len.is_null() {
            unsafe { *out_len = 0 };
        }
        return record_error(FfiError::NullPointer("out_data/out_len".into()));
    }

    unsafe {
        *out_data = ptr::null_mut();
        *out_len = 0;
    }

    match catch_unwind(AssertUnwindSafe(operation)) {
        Ok(Ok(bytes)) => {
            let len = bytes.len();
            let data = if bytes.is_empty() {
                ptr::null_mut()
            } else {
                Box::into_raw(bytes.into_boxed_slice()) as *mut u8
            };

            unsafe {
                *out_data = data;
                *out_len = len;
            }

            clear_last_error();
            JSS_OK
        }
        Ok(Err(error)) => record_error(error),
        Err(_) => record_panic(),
    }
}

pub(crate) fn run_bool_op<F>(operation: F) -> i32
where
    F: FnOnce() -> FfiResult<bool>,
{
    match catch_unwind(AssertUnwindSafe(operation)) {
        Ok(Ok(true)) => {
            clear_last_error();
            1
        }
        Ok(Ok(false)) => {
            clear_last_error();
            0
        }
        Ok(Err(error)) => record_error(error),
        Err(_) => record_panic(),
    }
}

pub(crate) fn run_unit_op<F>(operation: F) -> i32
where
    F: FnOnce() -> FfiResult<()>,
{
    match catch_unwind(AssertUnwindSafe(operation)) {
        Ok(Ok(())) => {
            clear_last_error();
            JSS_OK
        }
        Ok(Err(error)) => record_error(error),
        Err(_) => record_panic(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[test]
    fn ffi_error_codes_are_distinct() {
        assert_eq!(
            error_code(&FfiError::NullPointer("input".into())),
            JSS_ERR_NULL_POINTER
        );
        assert_eq!(
            error_code(&FfiError::InvalidUtf8("input".into())),
            JSS_ERR_UTF8
        );
        assert_eq!(
            error_code(&FfiError::Limit("limit".into())),
            JSS_ERR_VALIDATION
        );
    }

    #[test]
    fn server_response_body_is_not_exposed_through_ffi_error() {
        let error = FfiError::from(JssError::Http {
            status: reqwest::StatusCode::INTERNAL_SERVER_ERROR,
            body: "synthetic-customer-data-secret".into(),
        });

        let message = error.to_string();
        assert!(message.contains("500"));
        assert!(!message.contains("synthetic-customer-data-secret"));

        let debug = format!("{error:?}");
        assert!(!debug.contains("synthetic-customer-data-secret"));
    }

    #[test]
    fn null_string_output_is_rejected_before_operation() {
        static CALLED: AtomicBool = AtomicBool::new(false);
        CALLED.store(false, Ordering::SeqCst);

        let result = unsafe {
            run_string_op(ptr::null_mut(), || {
                CALLED.store(true, Ordering::SeqCst);
                Ok("must not run".to_owned())
            })
        };

        assert_eq!(result, JSS_ERR_NULL_POINTER);
        assert!(!CALLED.load(Ordering::SeqCst));
    }

    #[test]
    fn null_byte_output_is_rejected_before_operation() {
        static CALLED: AtomicBool = AtomicBool::new(false);
        CALLED.store(false, Ordering::SeqCst);

        let result = unsafe {
            run_bytes_op(ptr::null_mut(), ptr::null_mut(), || {
                CALLED.store(true, Ordering::SeqCst);
                Ok(vec![1, 2, 3])
            })
        };

        assert_eq!(result, JSS_ERR_NULL_POINTER);
        assert!(!CALLED.load(Ordering::SeqCst));
    }

    #[test]
    fn successful_operation_clears_stale_last_error() {
        set_last_error("stale synthetic error");
        let mut output = ptr::null_mut();

        let result = unsafe { run_string_op(&mut output, || Ok("ok".to_owned())) };

        assert_eq!(result, JSS_OK);
        assert!(jss_last_error().is_null());

        unsafe { drop(CString::from_raw(output)) };
    }
}
