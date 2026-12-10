# librjss & librjss-ffi

An asynchronous Rust client for Frappe / ERPNext / Juragan Subsystem (JSS), with complete C-ABI bindings.

This workspace contains two crates:

1. **`librjss`**: The core async Rust library.
2. **`librjss-ffi`**: A C-compatible wrapper (`cdylib` / `staticlib`) exposing a stable ABI for use in C, C++, Python (ctypes), Go (cgo), Java (JNI), and others.

## Core Features

- **Dual Authentication**: Supports Session-based (email/password) and Token-based (API Key/Secret).
- **Auto Re-Authentication**: Automatically intercepts expired sessions (HTTP 401) and logs back in if credentials are cached (max 3 attempts).
- **Automatic CSRF Extraction**: Scrapes the `/app` page to extract `csrf_token` and parses the `frappe.boot` JSON payload (using `json5` for non-strict JS object literals).
- **Read-Only Guard**: Intercepts and blocks `POST`, `PUT`, and `DELETE` requests by default to prevent accidental data mutations.
- **Fluent Builders**: Chainable APIs for DocType queries, pagination, and Reports.
- **Exponential Backoff**: Automatic retries on 5xx errors, 429 rate limits, and network failures.
- **Comprehensive FFI**: Full memory-safe C ABI with thread-local error states and panic catching.

---

## 1. Rust Library (`librjss`)

### Installation

Add this to your `Cargo.toml`:

```toml
[dependencies]
librjss    = { git = "https://github.com/mroczect/librjss", branch = "master" }
tokio      = { version = "1", features = ["full"] }
secrecy    = "0.10"
serde      = { version = "1", features = ["derive"] }
serde_json = "1"
```

### Configuration

You can construct `ClientConfig` manually or load it from environment variables using `ClientConfig::from_env()`.

| Environment Variable       | Required | Description                                      |
| :------------------------- | :------- | :----------------------------------------------- |
| `JSS_BASE_URL` / `JSS_URL` | Yes      | Base URL (e.g., `https://erp.example.com`).      |
| `JSS_EMAIL` / `JSS_USR`    | Yes*     | Email for session auth.                          |
| `JSS_PASSWORD` / `JSS_PWD` | Yes*     | Password for session auth.                       |
| `JSS_TOKEN_KEY`            | No       | API Key (overrides session auth).                |
| `JSS_TOKEN_SECRET`         | No       | API Secret (required if Token Key is set).       |
| `JSS_EXPECTED_SITENAME`    | No       | Validates `frappe.boot.sitename` on login.       |
| `JSS_REQUIRED_ROLES`       | No       | Comma-separated roles required to login.         |
| `JSS_TIMEOUT_SECS`         | No       | Request timeout (default: 30).                   |
| `JSS_MAX_RETRIES`          | No       | Max retries for transient errors (default: 3).   |
| `JSS_INSECURE_SSL`         | No       | Allow HTTP/self-signed certs (`true`/`1`/`yes`). |
| `JSS_READONLY_GUARD`       | No       | Disable mutation blocking (`false`/`0`/`no`).    |

_\* Required only if Token mode is not used._

```rust
use librjss::{ClientConfig, AuthMode};
use secrecy::SecretString;

let config = ClientConfig {
    base_url: "https://erp.example.com".parse().unwrap(),
    auth_mode: AuthMode::Session {
        email: SecretString::new("admin@example.com".into()),
        password: SecretString::new("secret".into()),
    },
    expected_sitename: Some("mycompany".into()),
    required_roles: vec!["System Manager".into()],
    timeout_secs: 30,
    max_retries: 3,
    user_agent: "my-app/1.0".into(),
    insecure_ssl: false,
    readonly_guard: true,
};
```

### Client Initialization & Auth

```rust
use librjss::RjssClient;

let mut client = RjssClient::new(config)?;

// Performs login and fetches /app to extract CSRF and Boot data.
client.authenticate().await?;

// Check session info
if let Some(session) = client.session_info() {
    println!("Logged in as: {:?}", session.full_name);
}

// Ensure session is alive (auto re-authenticates if expired)
client.ensure_session().await?;

// Logout (clears cookies and state)
client.logout().await?;
```

### Resource Builder (DocType Queries)

Provides a fluent interface to query, filter, and paginate DocTypes.

```rust
// Basic Fetch
let todos = client.doctype("ToDo")
    .filter("status", "=", "Open")
    .fields(vec!["name", "description", "owner"])
    .order_by("creation desc")
    .limit(10)
    .execute_raw()
    .await?;

// Auto-pagination (Fetches all pages until empty)
let all_todos: Vec<serde_json::Value> = client.doctype("ToDo")
    .filter("status", "=", "Cancelled")
    .all()
    .await?;
```

**Direct Document Operations:**

```rust
let doc = client.get_doc("ToDo", "TODO-001").await?;
let new_doc = client.create_doc("ToDo", &serde_json::json!({"description": "Task"})).await?;
client.update_doc("ToDo", "TODO-001", &serde_json::json!({"status": "Closed"})).await?;
client.delete_doc("ToDo", "TODO-001").await?;
```

### Report Builder

```rust
let report_data = client.report("Sales Invoice")
    .add_filter("from_date", "2023-01-01")
    .add_filter("to_date", "2023-12-31")
    .run_raw()
    .await?;
```

### Workflow Engine

```rust
// Get available transitions
let transitions = client.workflow_transitions("Sales Invoice", "SINV-001").await?;

// Apply an action
client.apply_workflow("Sales Invoice", "SINV-001", "Submit").await?;

// Transition directly to a specific state
client.transition_to_state("Sales Invoice", "SINV-001", "Approved").await?;
```

### File Operations

```rust
// Upload (Multipart)
let file_bytes = std::fs::read("invoice.pdf")?;
client.upload_file("invoice.pdf", file_bytes, "Sales Invoice", "SINV-001", "attachment").await?;

// Download to memory
let bytes = client.download_file("/files/invoice.pdf").await?;

// Download directly to disk
client.download_file_to_path("/files/invoice.pdf", std::path::Path::new("./local.pdf")).await?;
```

### Utility & Frappe-Specific Methods

```rust
// Global search
client.global_search("John Doe", 10, Some("User")).await?;

// Link field search (Autocomplete)
client.search_link("John", "User", "Sales Invoice", 5).await?;

// Get count
client.get_count("ToDo", "[]", "[\"name\"]", false).await?;

// Get notifications
client.get_notifications(10).await?;

// Get calendar events
client.get_events("2023-01-01", "2023-12-31").await?;
```

### Boot Data & Permissions

After `authenticate()`, the client caches the `frappe.boot` object. You can query permissions locally without hitting the network.

```rust
if client.can_read("Sales Invoice") {
    println!("User can read invoices");
}

if client.can_create("Sales Invoice") {
    println!("User can create invoices");
}

let versions = client.versions();
let accessible = client.accessible_doctypes();
```

---

## 2. The Read-Only Guard

By default, the client blocks all `POST`, `PUT`, and `DELETE` requests unless the endpoint is explicitly whitelisted. This prevents accidental data mutations when you only intend to read.

**Whitelisted endpoints** include `/api/method/login`, `/api/method/logout`, and various `GET`-via-`POST` methods like `frappe.client.get_list` and `frappe.desk.reportview.get_list`.

If the guard blocks a request, it returns `JssError::Validation` with a message explaining the whitelist policy.

**To bypass the guard:**

1. Set `readonly_guard: false` in `ClientConfig`.
2. Set `JSS_READONLY_GUARD=false` in your environment.
3. For FFI, use `JSS_FLAG_NO_READONLY_GUARD`.

---

## 3. C FFI API (`librjss-ffi`)

The `librjss-ffi` crate compiles to `liblibrjss_ffi.so` (or `.dylib`/`.dll`), `liblibrjss_ffi.a`, and generates a C header `librjss.h` via `cbindgen`.

### Build

```bash
cargo build -p librjss-ffi --release
```

### C Configuration Struct

```c
typedef struct JssClientConfig {
    const char *base_url;
    const char *auth_kind;        /* "session" | "token"    */
    const char *principal;        /* email     | api_key    */
    const char *secret;           /* password  | api_secret */
    const char *expected_sitename;
    uint32_t    flags;            /* JSS_FLAG_*             */
    uint32_t    _reserved;        /* MUST BE ZERO           */
    uint64_t    timeout_secs;
    uint32_t    max_retries;
    uint32_t    _reserved2;       /* MUST BE ZERO           */
} JssClientConfig;
```

_Always initialize with `memset(&cfg, 0, sizeof(cfg))` before filling it._

### Flags

- `JSS_FLAG_INSECURE_SSL`: Accepts invalid TLS certificates.
- `JSS_FLAG_NO_READONLY_GUARD`: Disables the read-only guard.

### Error Codes

Any function returning `int32_t` will return `JSS_OK` (0) on success, or a negative error code.

```c
JSS_OK                         0
JSS_ERR_CONFIG                -1
JSS_ERR_VALIDATION            -2
JSS_ERR_NETWORK               -3
JSS_ERR_HTTP                  -4
JSS_ERR_API                   -5
JSS_ERR_AUTH                  -6
JSS_ERR_CSRF                  -7
JSS_ERR_PERMISSION            -8
JSS_ERR_SITENAME_MISMATCH     -9
JSS_ERR_NOT_AUTHENTICATED    -10
JSS_ERR_RATE_LIMITED         -11
JSS_ERR_PARSE                -12
JSS_ERR_EXPIRED              -13
JSS_ERR_CANCELLED            -14
JSS_ERR_FILE_OPERATION       -15
JSS_ERR_INTERNAL             -16
JSS_ERR_NULL_POINTER         -17
JSS_ERR_UTF8                 -18
JSS_ERR_PANIC                -19
```

### Memory Management (CRITICAL)

- Every `out_body` filled with `JSS_OK` must be freed with **`jss_string_free()`**.
- Every `out_data` filled with `JSS_OK` must be freed with **`jss_bytes_free()`**.
- `jss_last_error()` and `jss_version()` return static/thread-local pointers; **do not free**.
- `JssClient*` is freed with **`jss_client_free()`**.
- All `out` parameters are initialized to `NULL`/`0` by the library if an error occurs. You can safely check the return code before reading them.

### Thread Safety

- The `JssClient*` itself is not protected by a mutex. If using multi-threaded C, protect it with your own mutex.
- `jss_last_error()` is **thread-local**, so each thread has its own error slot.
- Every FFI call catches Rust panics and returns `JSS_ERR_PANIC`.

### FFI Function List

**Lifecycle & Auth:**

- `jss_client_new(cfg)`
- `jss_client_free(c)`
- `jss_client_authenticate(c)`
- `jss_client_logout(c)`
- `jss_client_ensure_session(c)`
- `jss_client_is_authenticated(c)`
- `jss_client_trace_id(c, out)`

**HTTP & Methods:**

- `jss_client_get(c, path, out_body)`
- `jss_client_post(c, path, body_json, out_body)`
- `jss_client_put(c, path, body_json, out_body)`
- `jss_client_delete(c, path, out_body)`
- `jss_client_post_form(c, path, keys, values, n_pairs, out_body)`
- `jss_client_call_method(c, method, args_json, out_body)`

**Docs & Files:**

- `jss_client_get_doc(...)`
- `jss_client_create_doc(...)`
- `jss_client_update_doc(...)`
- `jss_client_delete_doc(...)`
- `jss_client_upload_file(...)`
- `jss_client_download_file(...)`
- `jss_client_download_pdf_kartu_piutang(...)`

**Boot & Permissions:**

- `jss_client_boot_sitename(c, out)`
- `jss_client_boot_user_name(c, out)`
- `jss_client_boot_user_roles(c, out_json)`
- `jss_client_accessible_doctypes(c, out_json)`
- `jss_client_can_read(...)`, `can_write(...)`, `can_create(...)`, `can_submit(...)`, `can_delete(...)`

---

## 4. C Usage Example

```c
#include "librjss.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void) {
    printf("version: %s\n", jss_version());

    JssClientConfig cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.base_url     = getenv("JSS_BASE_URL");
    cfg.auth_kind    = "session";
    cfg.principal    = getenv("JSS_EMAIL");
    cfg.secret       = getenv("JSS_PASSWORD");
    cfg.flags        = JSS_FLAG_INSECURE_SSL;
    cfg.timeout_secs = 30;

    JssClient *c = jss_client_new(&cfg);
    if (!c) {
        fprintf(stderr, "create: %s\n", jss_last_error());
        return 1;
    }

    if (jss_client_authenticate(c) != JSS_OK) {
        fprintf(stderr, "auth:   %s\n", jss_last_error());
        jss_client_free(c);
        return 1;
    }

    char *sitename = NULL;
    if (jss_client_boot_sitename(c, &sitename) == JSS_OK) {
        printf("sitename: %s\n", sitename);
        jss_string_free(sitename);
    }

    char *body = NULL;
    if (jss_client_get(c, "/api/resource/ToDo?limit_page_length=5", &body) == JSS_OK) {
        puts(body);
        jss_string_free(body);
    }

    jss_client_logout(c);
    jss_client_free(c);
    return 0;
}
```

Compile with:

```bash
cc app.c -I include target/release/liblibrjss_ffi.a -lpthread -ldl -lm -o app
```

---

## 5. CLI Tools (Binaries)

The workspace provides two utility binaries located in `src/bin/`.

### 1. `verify_readonly`

A tool to ensure your application is strictly performing read operations. It snapshots document counts across multiple DocTypes, allows you to run your test suite, and then compares the snapshots.

```bash
# 1. Take snapshot before running tests
cargo run --bin verify_readonly -- snapshot before.json

# 2. Run your test suite or app

# 3. Take snapshot after and compare
cargo run --bin verify_readonly -- compare before.json after.json
```

_Exit codes: `0` (clean), `1` (error), `2` (mutations detected)._

### 2. `cek_angsuran`

A batch processing tool for checking installment statuses via CSV input.

```bash
# Expects CSV: no_rek,nama,angsuran_ke
cargo run --bin cek_angsuran -- input_nasabah.csv output_status.csv
```

_It hits `juragan.ops...cek_rincian_hutang_nasabah`, parses the installment table, classifies the status (LUNAS, TUNGGAKAN, etc.), and outputs to another CSV._

---

## 6. Testing & Development

**Unit Tests (No server required):**

```bash
cargo test --lib
```

**Integration Tests (Wiremock):**

```bash
cargo test --workspace --all-targets --all-features
```

## 7. License & Author

**Author:** mroczect <mroczect@proton.me>  
**License:** MIT  
**Repository:** [https://github.com/mroczect/librjss](https://github.com/mroczect/librjss)
