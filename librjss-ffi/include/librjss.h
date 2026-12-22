#ifndef LIBRJSS_FFI_H
#define LIBRJSS_FFI_H

#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>

#define JSS_OK 0

#define JSS_ERR_CONFIG -1

#define JSS_ERR_VALIDATION -2

#define JSS_ERR_NETWORK -3

#define JSS_ERR_HTTP -4

#define JSS_ERR_API -5

#define JSS_ERR_AUTH -6

#define JSS_ERR_CSRF -7

#define JSS_ERR_PERMISSION -8

#define JSS_ERR_SITENAME_MISMATCH -9

#define JSS_ERR_NOT_AUTHENTICATED -10

#define JSS_ERR_RATE_LIMITED -11

#define JSS_ERR_PARSE -12

#define JSS_ERR_EXPIRED -13

#define JSS_ERR_CANCELLED -14

#define JSS_ERR_FILE_OPERATION -15

#define JSS_ERR_INTERNAL -16

#define JSS_ERR_NULL_POINTER -17

#define JSS_ERR_UTF8 -18

#define JSS_ERR_PANIC -19

#define JSS_FLAG_INSECURE_SSL (1 << 0)

#define JSS_FLAG_NO_READONLY_GUARD (1 << 1)

#define JSS_KNOWN_FLAGS (JSS_FLAG_INSECURE_SSL | JSS_FLAG_NO_READONLY_GUARD)

typedef struct JssClient JssClient;

typedef struct JssClientConfig {
  const char *base_url;
  const char *auth_kind;
  const char *principal;
  const char *secret;
  const char *expected_sitename;
  uint32_t flags;
  uint32_t _reserved;
  uint64_t timeout_secs;
  uint32_t max_retries;
  uint32_t _reserved2;
} JssClientConfig;

#ifdef __cplusplus
extern "C" {
#endif // __cplusplus

/**
 * # Safety
 *
 * - `client` must be a valid pointer from [`jss_client_new`] that has not been freed.
 * - `out` must be a valid non-null pointer to `*mut c_char`. On success, `*out` receives a
 *   heap-allocated C string that must be freed with [`jss_string_free`].
 */
int32_t jss_client_trace_id(struct JssClient *client, char **out);

/**
 * # Safety
 *
 * `client` must be a valid pointer from [`jss_client_new`] that has not been freed.
 */
int32_t jss_client_is_authenticated(struct JssClient *client);

/**
 * # Safety
 *
 * `client` must be a valid pointer from [`jss_client_new`] that has not been freed.
 */
int32_t jss_client_authenticate(struct JssClient *client);

/**
 * # Safety
 *
 * `client` must be a valid pointer from [`jss_client_new`] that has not been freed.
 */
int32_t jss_client_logout(struct JssClient *client);

/**
 * # Safety
 *
 * `client` must be a valid pointer from [`jss_client_new`] that has not been freed.
 */
int32_t jss_client_ensure_session(struct JssClient *client);

/**
 * # Safety
 *
 * - `client` must be a valid pointer from [`jss_client_new`] that has not been freed.
 * - `path` must be NULL or a valid NUL-terminated UTF-8 C string.
 * - `out_body` must be a valid non-null pointer to `*mut c_char`.
 */
int32_t jss_client_get(struct JssClient *client, const char *path, char **out_body);

/**
 * # Safety
 *
 * - `client` must be a valid pointer from [`jss_client_new`] that has not been freed.
 * - `path` must be NULL or a valid NUL-terminated UTF-8 C string.
 * - `out_body` must be a valid non-null pointer to `*mut c_char`.
 */
int32_t jss_client_delete(struct JssClient *client, const char *path, char **out_body);

/**
 * # Safety
 *
 * - `client` must be a valid pointer from [`jss_client_new`] that has not been freed.
 * - `path` and `body_json` must be NULL or valid NUL-terminated UTF-8 C strings.
 * - `out_body` must be a valid non-null pointer to `*mut c_char`.
 */
int32_t jss_client_post(struct JssClient *client,
                        const char *path,
                        const char *body_json,
                        char **out_body);

/**
 * # Safety
 *
 * - `client` must be a valid pointer from [`jss_client_new`] that has not been freed.
 * - `path` and `body_json` must be NULL or valid NUL-terminated UTF-8 C strings.
 * - `out_body` must be a valid non-null pointer to `*mut c_char`.
 */
int32_t jss_client_put(struct JssClient *client,
                       const char *path,
                       const char *body_json,
                       char **out_body);

/**
 * # Safety
 *
 * - `client` must be a valid pointer from [`jss_client_new`] that has not been freed.
 * - `path` must be NULL or a valid NUL-terminated UTF-8 C string.
 * - `keys` and `values` must be NULL or valid pointers to arrays of `n_pairs` C string pointers.
 * - `out_body` must be a valid non-null pointer to `*mut c_char`.
 */
int32_t jss_client_post_form(struct JssClient *client,
                             const char *path,
                             const char *const *keys,
                             const char *const *values,
                             uintptr_t n_pairs,
                             char **out_body);

/**
 * # Safety
 *
 * - `client` must be a valid pointer from [`jss_client_new`] that has not been freed.
 * - `method` must be NULL or a valid NUL-terminated UTF-8 C string.
 * - `args_json` must be NULL or a valid NUL-terminated UTF-8 C string.
 * - `out_body` must be a valid non-null pointer to `*mut c_char`.
 */
int32_t jss_client_call_method(struct JssClient *client,
                               const char *method,
                               const char *args_json,
                               char **out_body);

/**
 * # Safety
 *
 * - `client` must be a valid pointer from [`jss_client_new`] that has not been freed.
 * - `doctype` and `name` must be NULL or valid NUL-terminated UTF-8 C strings.
 * - `out_body` must be a valid non-null pointer to `*mut c_char`.
 */
int32_t jss_client_get_doc(struct JssClient *client,
                           const char *doctype,
                           const char *name,
                           char **out_body);

/**
 * # Safety
 *
 * - `client` must be a valid pointer from [`jss_client_new`] that has not been freed.
 * - `doctype` and `data_json` must be NULL or valid NUL-terminated UTF-8 C strings.
 * - `out_body` must be a valid non-null pointer to `*mut c_char`.
 */
int32_t jss_client_create_doc(struct JssClient *client,
                              const char *doctype,
                              const char *data_json,
                              char **out_body);

/**
 * # Safety
 *
 * - `client` must be a valid pointer from [`jss_client_new`] that has not been freed.
 * - `doctype`, `name` and `data_json` must be NULL or valid NUL-terminated UTF-8 C strings.
 * - `out_body` must be a valid non-null pointer to `*mut c_char`.
 */
int32_t jss_client_update_doc(struct JssClient *client,
                              const char *doctype,
                              const char *name,
                              const char *data_json,
                              char **out_body);

/**
 * # Safety
 *
 * - `client` must be a valid pointer from [`jss_client_new`] that has not been freed.
 * - `doctype` and `name` must be NULL or valid NUL-terminated UTF-8 C strings.
 * - `out_body` must be a valid non-null pointer to `*mut c_char`.
 */
int32_t jss_client_delete_doc(struct JssClient *client,
                              const char *doctype,
                              const char *name,
                              char **out_body);

/**
 * # Safety
 *
 * - `client` must be a valid pointer from [`jss_client_new`] that has not been freed.
 * - `file_name`, `doctype`, `docname` and `fieldname` must be NULL or valid NUL-terminated
 *   UTF-8 C strings.
 * - `content` must be NULL when `content_len == 0`, otherwise a valid pointer to
 *   `content_len` readable bytes.
 * - `out_body` must be a valid non-null pointer to `*mut c_char`.
 */
int32_t jss_client_upload_file(struct JssClient *client,
                               const char *file_name,
                               const uint8_t *content,
                               uintptr_t content_len,
                               const char *doctype,
                               const char *docname,
                               const char *fieldname,
                               char **out_body);

/**
 * # Safety
 *
 * - `client` must be a valid pointer from [`jss_client_new`] that has not been freed.
 * - `file_url` must be NULL or a valid NUL-terminated UTF-8 C string.
 * - `out_data` and `out_len` must be valid non-null pointers. On success, `*out_data`
 *   receives a heap-allocated buffer of `*out_len` bytes that must be freed with
 *   [`jss_bytes_free`].
 */
int32_t jss_client_download_file(struct JssClient *client,
                                 const char *file_url,
                                 uint8_t **out_data,
                                 uintptr_t *out_len);

/**
 * # Safety
 *
 * - `client` must be a valid pointer from [`jss_client_new`] that has not been freed.
 * - `doctype`, `name` and `format` must be NULL or valid NUL-terminated UTF-8 C strings.
 * - `out_data` and `out_len` must be valid non-null pointers. On success, `*out_data`
 *   receives a heap-allocated buffer of `*out_len` bytes that must be freed with
 *   [`jss_bytes_free`].
 */
int32_t jss_client_download_pdf_kartu_piutang(struct JssClient *client,
                                              const char *doctype,
                                              const char *name,
                                              const char *format,
                                              int32_t no_letterhead,
                                              uint8_t **out_data,
                                              uintptr_t *out_len);

/**
 * # Safety
 *
 * - `client` must be a valid pointer from [`jss_client_new`] that has not been freed.
 * - `report_name` and `filters_json` must be NULL or valid NUL-terminated UTF-8 C strings.
 * - `out_body` must be a valid non-null pointer to `*mut c_char`.
 */
int32_t jss_client_run_report(struct JssClient *client,
                              const char *report_name,
                              const char *filters_json,
                              char **out_body);

/**
 * # Safety
 *
 * - `client` must be a valid pointer from [`jss_client_new`] that has not been freed.
 * - `query` must be NULL or a valid NUL-terminated UTF-8 C string.
 * - `doctype` must be NULL or a valid NUL-terminated UTF-8 C string (optional filter).
 * - `out_body` must be a valid non-null pointer to `*mut c_char`.
 */
int32_t jss_client_global_search(struct JssClient *client,
                                 const char *query,
                                 uint32_t limit,
                                 const char *doctype,
                                 char **out_body);

/**
 * # Safety
 *
 * - `client` must be a valid pointer from [`jss_client_new`] that has not been freed.
 * - `out` must be a valid non-null pointer to `*mut c_char`.
 */
int32_t jss_client_boot_sitename(struct JssClient *client, char **out);

/**
 * # Safety
 *
 * - `client` must be a valid pointer from [`jss_client_new`] that has not been freed.
 * - `out` must be a valid non-null pointer to `*mut c_char`.
 */
int32_t jss_client_boot_user_name(struct JssClient *client, char **out);

/**
 * # Safety
 *
 * - `client` must be a valid pointer from [`jss_client_new`] that has not been freed.
 * - `out` must be a valid non-null pointer to `*mut c_char`.
 */
int32_t jss_client_boot_user_full_name(struct JssClient *client, char **out);

/**
 * # Safety
 *
 * - `client` must be a valid pointer from [`jss_client_new`] that has not been freed.
 * - `out_json` must be a valid non-null pointer to `*mut c_char`.
 */
int32_t jss_client_boot_user_roles(struct JssClient *client, char **out_json);

/**
 * # Safety
 *
 * - `client` must be a valid pointer from [`jss_client_new`] that has not been freed.
 * - `out_json` must be a valid non-null pointer to `*mut c_char`.
 */
int32_t jss_client_accessible_doctypes(struct JssClient *client, char **out_json);

/**
 * # Safety
 *
 * `client` must be a valid pointer from [`jss_client_new`] that has not been freed.
 */
int32_t jss_client_is_developer_mode(struct JssClient *client);

/**
 * # Safety
 *
 * `client` must be a valid pointer from [`jss_client_new`] that has not been freed.
 */
int32_t jss_client_is_read_only(struct JssClient *client);

/**
 * # Safety
 *
 * - `client` must be a valid pointer from [`jss_client_new`] that has not been freed.
 * - `doctype` must be NULL or a valid NUL-terminated UTF-8 C string.
 */
int32_t jss_client_can_read(struct JssClient *client, const char *doctype);

/**
 * # Safety
 *
 * - `client` must be a valid pointer from [`jss_client_new`] that has not been freed.
 * - `doctype` must be NULL or a valid NUL-terminated UTF-8 C string.
 */
int32_t jss_client_can_write(struct JssClient *client, const char *doctype);

/**
 * # Safety
 *
 * - `client` must be a valid pointer from [`jss_client_new`] that has not been freed.
 * - `doctype` must be NULL or a valid NUL-terminated UTF-8 C string.
 */
int32_t jss_client_can_create(struct JssClient *client, const char *doctype);

/**
 * # Safety
 *
 * - `client` must be a valid pointer from [`jss_client_new`] that has not been freed.
 * - `doctype` must be NULL or a valid NUL-terminated UTF-8 C string.
 */
int32_t jss_client_can_submit(struct JssClient *client, const char *doctype);

/**
 * # Safety
 *
 * - `client` must be a valid pointer from [`jss_client_new`] that has not been freed.
 * - `doctype` must be NULL or a valid NUL-terminated UTF-8 C string.
 */
int32_t jss_client_can_delete(struct JssClient *client, const char *doctype);

/**
 * # Safety
 *
 * `value` must be NULL, or a pointer previously returned by this library via an output
 * parameter that has not yet been freed. After this call the pointer is invalidated and
 * must not be used or freed again.
 */
void jss_string_free(char *value);

/**
 * # Safety
 *
 * `data` must be NULL (when `len == 0`), or a pointer previously returned by this library
 * via an output parameter with the same `len` value, and has not yet been freed. After this
 * call the pointer is invalidated and must not be used or freed again.
 */
void jss_bytes_free(uint8_t *data, uintptr_t len);

/**
 * # Safety
 *
 * - `cfg` must be NULL or a valid pointer to a [`JssClientConfig`] struct whose
 *   lifetime covers this call.
 * - All pointer fields within the struct (`base_url`, `auth_kind`, `principal`,
 *   `secret`, `expected_sitename`) must be NULL or valid NUL-terminated UTF-8
 *   C strings.
 *
 * Returns NULL on error; consult [`jss_last_error`] for details.
 * On success, the returned pointer must eventually be freed with
 * [`jss_client_free`
 */
struct JssClient *jss_client_new(const struct JssClientConfig *cfg);

/**
 * # Safety
 *
 * `client` must be NULL, or a pointer previously returned by [`jss_client_new`]
 * that has not yet been freed.
 *
 * After this call the pointer is invalidated and must not be used or freed
 * again. Passing an already-freed pointer is undefined behavior.
 */
void jss_client_free(struct JssClient *client);

const char *jss_last_error(void);

const char *jss_version(void);

#ifdef __cplusplus
}  // extern "C"
#endif  // __cplusplus

#endif  /* LIBRJSS_FFI_H */
