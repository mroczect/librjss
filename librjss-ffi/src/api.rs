use std::ffi::{CString, c_char};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;

use librjss::JssError;

use crate::client::{
    JssClient, MAX_FORM_PAIRS, block_on, client_mut, client_ref, copy_input_bytes, cstr, opt_cstr,
};
use crate::handler::{
    FfiError, clear_last_error, run_bool_op, run_bytes_op, run_string_op, run_unit_op,
    set_last_error,
};

/// # Safety
///
/// - `client` must be a valid pointer from [`jss_client_new`] that has not been freed.
/// - `out` must be a valid non-null pointer to `*mut c_char`. On success, `*out` receives a
///   heap-allocated C string that must be freed with [`jss_string_free`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn jss_client_trace_id(client: *mut JssClient, out: *mut *mut c_char) -> i32 {
    unsafe {
        run_string_op(out, || {
            let client = client_ref(client)?;
            Ok(client.inner.trace_id().to_owned())
        })
    }
}

/// # Safety
///
/// `client` must be a valid pointer from [`jss_client_new`] that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn jss_client_is_authenticated(client: *mut JssClient) -> i32 {
    run_bool_op(|| {
        let client = unsafe { client_ref(client)? };
        Ok(client.inner.session_info().is_some())
    })
}

/// # Safety
///
/// `client` must be a valid pointer from [`jss_client_new`] that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn jss_client_authenticate(client: *mut JssClient) -> i32 {
    run_unit_op(|| {
        let client = unsafe { client_mut(client)? };
        block_on(client.inner.authenticate()).map_err(FfiError::from)
    })
}

/// # Safety
///
/// `client` must be a valid pointer from [`jss_client_new`] that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn jss_client_logout(client: *mut JssClient) -> i32 {
    run_unit_op(|| {
        let client = unsafe { client_mut(client)? };
        block_on(client.inner.logout()).map_err(FfiError::from)
    })
}

/// # Safety
///
/// `client` must be a valid pointer from [`jss_client_new`] that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn jss_client_ensure_session(client: *mut JssClient) -> i32 {
    run_unit_op(|| {
        let client = unsafe { client_mut(client)? };
        block_on(client.inner.ensure_session()).map_err(FfiError::from)
    })
}

/// # Safety
///
/// - `client` must be a valid pointer from [`jss_client_new`] that has not been freed.
/// - `path` must be NULL or a valid NUL-terminated UTF-8 C string.
/// - `out_body` must be a valid non-null pointer to `*mut c_char`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn jss_client_get(
    client: *mut JssClient,
    path: *const c_char,
    out_body: *mut *mut c_char,
) -> i32 {
    unsafe {
        run_string_op(out_body, || {
            let client = client_ref(client)?;
            let path = cstr(path, "path")?;
            block_on(client.inner.authenticated_get(path)).map_err(FfiError::from)
        })
    }
}

/// # Safety
///
/// - `client` must be a valid pointer from [`jss_client_new`] that has not been freed.
/// - `path` must be NULL or a valid NUL-terminated UTF-8 C string.
/// - `out_body` must be a valid non-null pointer to `*mut c_char`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn jss_client_delete(
    client: *mut JssClient,
    path: *const c_char,
    out_body: *mut *mut c_char,
) -> i32 {
    unsafe {
        run_string_op(out_body, || {
            let client = client_ref(client)?;
            let path = cstr(path, "path")?;
            block_on(client.inner.authenticated_delete(path)).map_err(FfiError::from)
        })
    }
}

/// # Safety
///
/// - `client` must be a valid pointer from [`jss_client_new`] that has not been freed.
/// - `path` and `body_json` must be NULL or valid NUL-terminated UTF-8 C strings.
/// - `out_body` must be a valid non-null pointer to `*mut c_char`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn jss_client_post(
    client: *mut JssClient,
    path: *const c_char,
    body_json: *const c_char,
    out_body: *mut *mut c_char,
) -> i32 {
    unsafe {
        run_string_op(out_body, || {
            let client = client_ref(client)?;
            let path = cstr(path, "path")?;
            let body = cstr(body_json, "body_json")?;
            block_on(client.inner.authenticated_post(path, body)).map_err(FfiError::from)
        })
    }
}

/// # Safety
///
/// - `client` must be a valid pointer from [`jss_client_new`] that has not been freed.
/// - `path` and `body_json` must be NULL or valid NUL-terminated UTF-8 C strings.
/// - `out_body` must be a valid non-null pointer to `*mut c_char`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn jss_client_put(
    client: *mut JssClient,
    path: *const c_char,
    body_json: *const c_char,
    out_body: *mut *mut c_char,
) -> i32 {
    unsafe {
        run_string_op(out_body, || {
            let client = client_ref(client)?;
            let path = cstr(path, "path")?;
            let body = cstr(body_json, "body_json")?;
            block_on(client.inner.authenticated_put(path, body)).map_err(FfiError::from)
        })
    }
}

/// # Safety
///
/// - `client` must be a valid pointer from [`jss_client_new`] that has not been freed.
/// - `path` must be NULL or a valid NUL-terminated UTF-8 C string.
/// - `keys` and `values` must be NULL or valid pointers to arrays of `n_pairs` C string pointers.
/// - `out_body` must be a valid non-null pointer to `*mut c_char`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn jss_client_post_form(
    client: *mut JssClient,
    path: *const c_char,
    keys: *const *const c_char,
    values: *const *const c_char,
    n_pairs: usize,
    out_body: *mut *mut c_char,
) -> i32 {
    unsafe {
        run_string_op(out_body, || {
            let client = client_ref(client)?;
            let path = cstr(path, "path")?;

            if n_pairs > MAX_FORM_PAIRS {
                return Err(FfiError::Limit(format!(
                    "n_pairs exceeds maximum of {MAX_FORM_PAIRS}"
                )));
            }

            if n_pairs > 0 && (keys.is_null() || values.is_null()) {
                return Err(FfiError::NullPointer("keys/values".into()));
            }

            let mut pairs: Vec<(&str, &str)> = Vec::with_capacity(n_pairs);
            for index in 0..n_pairs {
                let key_ptr = *keys.add(index);
                let value_ptr = *values.add(index);
                let key = cstr(key_ptr, "keys[i]")?;
                let value = cstr(value_ptr, "values[i]")?;
                pairs.push((key, value));
            }

            block_on(client.inner.post_form(path, &pairs)).map_err(FfiError::from)
        })
    }
}

/// # Safety
///
/// - `client` must be a valid pointer from [`jss_client_new`] that has not been freed.
/// - `method` must be NULL or a valid NUL-terminated UTF-8 C string.
/// - `args_json` must be NULL or a valid NUL-terminated UTF-8 C string.
/// - `out_body` must be a valid non-null pointer to `*mut c_char`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn jss_client_call_method(
    client: *mut JssClient,
    method: *const c_char,
    args_json: *const c_char,
    out_body: *mut *mut c_char,
) -> i32 {
    unsafe {
        run_string_op(out_body, || {
            let client = client_ref(client)?;
            let method = cstr(method, "method")?;

            let mut arguments = std::collections::HashMap::new();
            if !args_json.is_null() {
                let raw = cstr(args_json, "args_json")?;
                if !raw.trim().is_empty() {
                    let values: std::collections::HashMap<String, serde_json::Value> =
                        serde_json::from_str(raw).map_err(|error| {
                            FfiError::Library(JssError::Parse(format!("args_json: {error}")))
                        })?;
                    for (key, value) in values {
                        let value = match value {
                            serde_json::Value::String(value) => value,
                            other => other.to_string(),
                        };
                        arguments.insert(key, value);
                    }
                }
            }

            let arguments = if arguments.is_empty() {
                None
            } else {
                Some(arguments)
            };

            block_on(client.inner.call_method(method, arguments)).map_err(FfiError::from)
        })
    }
}

/// # Safety
///
/// - `client` must be a valid pointer from [`jss_client_new`] that has not been freed.
/// - `doctype` and `name` must be NULL or valid NUL-terminated UTF-8 C strings.
/// - `out_body` must be a valid non-null pointer to `*mut c_char`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn jss_client_get_doc(
    client: *mut JssClient,
    doctype: *const c_char,
    name: *const c_char,
    out_body: *mut *mut c_char,
) -> i32 {
    unsafe {
        run_string_op(out_body, || {
            let client = client_ref(client)?;
            let doctype = cstr(doctype, "doctype")?;
            let name = cstr(name, "name")?;
            block_on(client.inner.get_doc(doctype, name)).map_err(FfiError::from)
        })
    }
}

/// # Safety
///
/// - `client` must be a valid pointer from [`jss_client_new`] that has not been freed.
/// - `doctype` and `data_json` must be NULL or valid NUL-terminated UTF-8 C strings.
/// - `out_body` must be a valid non-null pointer to `*mut c_char`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn jss_client_create_doc(
    client: *mut JssClient,
    doctype: *const c_char,
    data_json: *const c_char,
    out_body: *mut *mut c_char,
) -> i32 {
    unsafe {
        run_string_op(out_body, || {
            let client = client_ref(client)?;
            let doctype = cstr(doctype, "doctype")?;
            let data_json = cstr(data_json, "data_json")?;
            let data: serde_json::Value = serde_json::from_str(data_json).map_err(|error| {
                FfiError::Library(JssError::Parse(format!("data_json: {error}")))
            })?;
            block_on(client.inner.create_doc(doctype, &data)).map_err(FfiError::from)
        })
    }
}

/// # Safety
///
/// - `client` must be a valid pointer from [`jss_client_new`] that has not been freed.
/// - `doctype`, `name` and `data_json` must be NULL or valid NUL-terminated UTF-8 C strings.
/// - `out_body` must be a valid non-null pointer to `*mut c_char`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn jss_client_update_doc(
    client: *mut JssClient,
    doctype: *const c_char,
    name: *const c_char,
    data_json: *const c_char,
    out_body: *mut *mut c_char,
) -> i32 {
    unsafe {
        run_string_op(out_body, || {
            let client = client_ref(client)?;
            let doctype = cstr(doctype, "doctype")?;
            let name = cstr(name, "name")?;
            let data_json = cstr(data_json, "data_json")?;
            let data: serde_json::Value = serde_json::from_str(data_json).map_err(|error| {
                FfiError::Library(JssError::Parse(format!("data_json: {error}")))
            })?;
            block_on(client.inner.update_doc(doctype, name, &data)).map_err(FfiError::from)
        })
    }
}

/// # Safety
///
/// - `client` must be a valid pointer from [`jss_client_new`] that has not been freed.
/// - `doctype` and `name` must be NULL or valid NUL-terminated UTF-8 C strings.
/// - `out_body` must be a valid non-null pointer to `*mut c_char`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn jss_client_delete_doc(
    client: *mut JssClient,
    doctype: *const c_char,
    name: *const c_char,
    out_body: *mut *mut c_char,
) -> i32 {
    unsafe {
        run_string_op(out_body, || {
            let client = client_ref(client)?;
            let doctype = cstr(doctype, "doctype")?;
            let name = cstr(name, "name")?;
            block_on(client.inner.delete_doc(doctype, name)).map_err(FfiError::from)
        })
    }
}

/// # Safety
///
/// - `client` must be a valid pointer from [`jss_client_new`] that has not been freed.
/// - `file_name`, `doctype`, `docname` and `fieldname` must be NULL or valid NUL-terminated
///   UTF-8 C strings.
/// - `content` must be NULL when `content_len == 0`, otherwise a valid pointer to
///   `content_len` readable bytes.
/// - `out_body` must be a valid non-null pointer to `*mut c_char`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn jss_client_upload_file(
    client: *mut JssClient,
    file_name: *const c_char,
    content: *const u8,
    content_len: usize,
    doctype: *const c_char,
    docname: *const c_char,
    fieldname: *const c_char,
    out_body: *mut *mut c_char,
) -> i32 {
    unsafe {
        run_string_op(out_body, || {
            let client = client_ref(client)?;

            let bytes = copy_input_bytes(content, content_len)?;

            let file_name = cstr(file_name, "file_name")?;
            let doctype = cstr(doctype, "doctype")?;
            let docname = cstr(docname, "docname")?;
            let fieldname = cstr(fieldname, "fieldname")?;

            block_on(
                client
                    .inner
                    .upload_file(file_name, bytes, doctype, docname, fieldname),
            )
            .map_err(FfiError::from)
        })
    }
}

/// # Safety
///
/// - `client` must be a valid pointer from [`jss_client_new`] that has not been freed.
/// - `file_url` must be NULL or a valid NUL-terminated UTF-8 C string.
/// - `out_data` and `out_len` must be valid non-null pointers. On success, `*out_data`
///   receives a heap-allocated buffer of `*out_len` bytes that must be freed with
///   [`jss_bytes_free`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn jss_client_download_file(
    client: *mut JssClient,
    file_url: *const c_char,
    out_data: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    unsafe {
        run_bytes_op(out_data, out_len, || {
            let client = client_ref(client)?;
            let file_url = cstr(file_url, "file_url")?;
            block_on(client.inner.download_file(file_url)).map_err(FfiError::from)
        })
    }
}

/// # Safety
///
/// - `client` must be a valid pointer from [`jss_client_new`] that has not been freed.
/// - `doctype`, `name` and `format` must be NULL or valid NUL-terminated UTF-8 C strings.
/// - `out_data` and `out_len` must be valid non-null pointers. On success, `*out_data`
///   receives a heap-allocated buffer of `*out_len` bytes that must be freed with
///   [`jss_bytes_free`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn jss_client_download_pdf_kartu_piutang(
    client: *mut JssClient,
    doctype: *const c_char,
    name: *const c_char,
    format: *const c_char,
    no_letterhead: i32,
    out_data: *mut *mut u8,
    out_len: *mut usize,
) -> i32 {
    unsafe {
        run_bytes_op(out_data, out_len, || {
            let client = client_ref(client)?;
            let doctype = cstr(doctype, "doctype")?;
            let name = cstr(name, "name")?;
            let format = cstr(format, "format")?;
            block_on(client.inner.download_pdf_kartu_piutang(
                doctype,
                name,
                format,
                no_letterhead != 0,
            ))
            .map_err(FfiError::from)
        })
    }
}

/// # Safety
///
/// - `client` must be a valid pointer from [`jss_client_new`] that has not been freed.
/// - `report_name` and `filters_json` must be NULL or valid NUL-terminated UTF-8 C strings.
/// - `out_body` must be a valid non-null pointer to `*mut c_char`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn jss_client_run_report(
    client: *mut JssClient,
    report_name: *const c_char,
    filters_json: *const c_char,
    out_body: *mut *mut c_char,
) -> i32 {
    unsafe {
        run_string_op(out_body, || {
            let client = client_ref(client)?;
            let report_name = cstr(report_name, "report_name")?;
            let filters_json = cstr(filters_json, "filters_json")?;
            let filters: serde_json::Value =
                serde_json::from_str(filters_json).map_err(|error| {
                    FfiError::Library(JssError::Parse(format!("filters_json: {error}")))
                })?;
            block_on(client.inner.run_report(report_name, filters)).map_err(FfiError::from)
        })
    }
}

/// # Safety
///
/// - `client` must be a valid pointer from [`jss_client_new`] that has not been freed.
/// - `query` must be NULL or a valid NUL-terminated UTF-8 C string.
/// - `doctype` must be NULL or a valid NUL-terminated UTF-8 C string (optional filter).
/// - `out_body` must be a valid non-null pointer to `*mut c_char`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn jss_client_global_search(
    client: *mut JssClient,
    query: *const c_char,
    limit: u32,
    doctype: *const c_char,
    out_body: *mut *mut c_char,
) -> i32 {
    unsafe {
        run_string_op(out_body, || {
            let client = client_ref(client)?;
            let query = cstr(query, "query")?;
            let doctype = opt_cstr(doctype, "doctype")?;
            block_on(client.inner.global_search(query, limit, doctype)).map_err(FfiError::from)
        })
    }
}

/// # Safety
///
/// - `client` must be a valid pointer from [`jss_client_new`] that has not been freed.
/// - `out` must be a valid non-null pointer to `*mut c_char`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn jss_client_boot_sitename(
    client: *mut JssClient,
    out: *mut *mut c_char,
) -> i32 {
    unsafe {
        run_string_op(out, || {
            let client = client_ref(client)?;
            let boot = client.inner.boot().ok_or(JssError::NotAuthenticated)?;
            Ok(boot.sitename.clone())
        })
    }
}

/// # Safety
///
/// - `client` must be a valid pointer from [`jss_client_new`] that has not been freed.
/// - `out` must be a valid non-null pointer to `*mut c_char`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn jss_client_boot_user_name(
    client: *mut JssClient,
    out: *mut *mut c_char,
) -> i32 {
    unsafe {
        run_string_op(out, || {
            let client = client_ref(client)?;
            let boot = client.inner.boot().ok_or(JssError::NotAuthenticated)?;
            Ok(boot.user.name.clone())
        })
    }
}

/// # Safety
///
/// - `client` must be a valid pointer from [`jss_client_new`] that has not been freed.
/// - `out` must be a valid non-null pointer to `*mut c_char`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn jss_client_boot_user_full_name(
    client: *mut JssClient,
    out: *mut *mut c_char,
) -> i32 {
    unsafe {
        run_string_op(out, || {
            let client = client_ref(client)?;
            let boot = client.inner.boot().ok_or(JssError::NotAuthenticated)?;
            Ok(boot.user.full_name.clone())
        })
    }
}

/// # Safety
///
/// - `client` must be a valid pointer from [`jss_client_new`] that has not been freed.
/// - `out_json` must be a valid non-null pointer to `*mut c_char`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn jss_client_boot_user_roles(
    client: *mut JssClient,
    out_json: *mut *mut c_char,
) -> i32 {
    unsafe {
        run_string_op(out_json, || {
            let client = client_ref(client)?;
            let boot = client.inner.boot().ok_or(JssError::NotAuthenticated)?;
            serde_json::to_string(&boot.user.roles)
                .map_err(|error| FfiError::Library(JssError::Parse(error.to_string())))
        })
    }
}

/// # Safety
///
/// - `client` must be a valid pointer from [`jss_client_new`] that has not been freed.
/// - `out_json` must be a valid non-null pointer to `*mut c_char`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn jss_client_accessible_doctypes(
    client: *mut JssClient,
    out_json: *mut *mut c_char,
) -> i32 {
    unsafe {
        run_string_op(out_json, || {
            let client = client_ref(client)?;
            serde_json::to_string(&client.inner.accessible_doctypes())
                .map_err(|error| FfiError::Library(JssError::Parse(error.to_string())))
        })
    }
}

/// # Safety
///
/// `client` must be a valid pointer from [`jss_client_new`] that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn jss_client_is_developer_mode(client: *mut JssClient) -> i32 {
    run_bool_op(|| {
        let client = unsafe { client_ref(client)? };
        Ok(client.inner.is_developer_mode())
    })
}

/// # Safety
///
/// `client` must be a valid pointer from [`jss_client_new`] that has not been freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn jss_client_is_read_only(client: *mut JssClient) -> i32 {
    run_bool_op(|| {
        let client = unsafe { client_ref(client)? };
        Ok(client.inner.is_read_only())
    })
}

/// # Safety
///
/// - `client` must be a valid pointer from [`jss_client_new`] that has not been freed.
/// - `doctype` must be NULL or a valid NUL-terminated UTF-8 C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn jss_client_can_read(
    client: *mut JssClient,
    doctype: *const c_char,
) -> i32 {
    run_bool_op(|| {
        let client = unsafe { client_ref(client)? };
        let doctype = unsafe { cstr(doctype, "doctype")? };
        Ok(client.inner.can_read(doctype))
    })
}

/// # Safety
///
/// - `client` must be a valid pointer from [`jss_client_new`] that has not been freed.
/// - `doctype` must be NULL or a valid NUL-terminated UTF-8 C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn jss_client_can_write(
    client: *mut JssClient,
    doctype: *const c_char,
) -> i32 {
    run_bool_op(|| {
        let client = unsafe { client_ref(client)? };
        let doctype = unsafe { cstr(doctype, "doctype")? };
        Ok(client.inner.can_write(doctype))
    })
}

/// # Safety
///
/// - `client` must be a valid pointer from [`jss_client_new`] that has not been freed.
/// - `doctype` must be NULL or a valid NUL-terminated UTF-8 C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn jss_client_can_create(
    client: *mut JssClient,
    doctype: *const c_char,
) -> i32 {
    run_bool_op(|| {
        let client = unsafe { client_ref(client)? };
        let doctype = unsafe { cstr(doctype, "doctype")? };
        Ok(client.inner.can_create(doctype))
    })
}

/// # Safety
///
/// - `client` must be a valid pointer from [`jss_client_new`] that has not been freed.
/// - `doctype` must be NULL or a valid NUL-terminated UTF-8 C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn jss_client_can_submit(
    client: *mut JssClient,
    doctype: *const c_char,
) -> i32 {
    run_bool_op(|| {
        let client = unsafe { client_ref(client)? };
        let doctype = unsafe { cstr(doctype, "doctype")? };
        Ok(client.inner.can_submit(doctype))
    })
}

/// # Safety
///
/// - `client` must be a valid pointer from [`jss_client_new`] that has not been freed.
/// - `doctype` must be NULL or a valid NUL-terminated UTF-8 C string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn jss_client_can_delete(
    client: *mut JssClient,
    doctype: *const c_char,
) -> i32 {
    run_bool_op(|| {
        let client = unsafe { client_ref(client)? };
        let doctype = unsafe { cstr(doctype, "doctype")? };
        Ok(client.inner.can_delete(doctype))
    })
}

/// # Safety
///
/// `value` must be NULL, or a pointer previously returned by this library via an output
/// parameter that has not yet been freed. After this call the pointer is invalidated and
/// must not be used or freed again.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn jss_string_free(value: *mut c_char) {
    if value.is_null() {
        return;
    }

    let _ = catch_unwind(AssertUnwindSafe(|| {
        unsafe { drop(CString::from_raw(value)) };
    }));
}

/// # Safety
///
/// `data` must be NULL (when `len == 0`), or a pointer previously returned by this library
/// via an output parameter with the same `len` value, and has not yet been freed. After this
/// call the pointer is invalidated and must not be used or freed again.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn jss_bytes_free(data: *mut u8, len: usize) {
    if data.is_null() || len == 0 {
        return;
    }

    if len > isize::MAX as usize {
        set_last_error("jss_bytes_free length exceeds Rust slice size limit");
        return;
    }

    let _ = catch_unwind(AssertUnwindSafe(|| {
        let slice = ptr::slice_from_raw_parts_mut(data, len);
        unsafe { drop(Box::from_raw(slice)) };
    }));
    clear_last_error();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handler::JSS_ERR_NULL_POINTER;

    #[test]
    fn null_output_does_not_allow_request_dispatch() {
        let result = unsafe {
            run_string_op(ptr::null_mut(), || {
                panic!("operation must not execute when output is null")
            })
        };
        assert_eq!(result, JSS_ERR_NULL_POINTER);
    }
}
