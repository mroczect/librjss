use axum::{
    Router,
    extract::{Request, State},
    http::StatusCode,
    response::IntoResponse,
};
use librjss::{AuthMode, ClientConfig, JssError, RjssClient, client::guard::ReadOnlyGuard};
use reqwest::{Method, Url};
use secrecy::SecretString;
use std::{
    fmt::Debug,
    sync::{Arc, Mutex},
};
use tokio::{net::TcpListener, task::JoinHandle};

#[derive(Debug, Clone, PartialEq, Eq)]
struct RequestRecord {
    method: String,
    uri: String,
}

type RequestLog = Arc<Mutex<Vec<RequestRecord>>>;

struct TestServer {
    base_url: Url,
    requests: RequestLog,
    server_task: JoinHandle<()>,
}

impl TestServer {
    async fn spawn() -> Self {
        let requests: RequestLog = Arc::new(Mutex::new(Vec::new()));

        let app = Router::new()
            .fallback(record_request)
            .with_state(requests.clone());

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("Failed to bind test server");

        let address = listener
            .local_addr()
            .expect("Failed to obtain test server address");

        let server_task = tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("Test server failed");
        });

        let base_url = Url::parse(&format!("http://{address}/")).expect("Invalid test server URL");

        Self {
            base_url,
            requests,
            server_task,
        }
    }

    fn records(&self) -> Vec<RequestRecord> {
        self.requests
            .lock()
            .expect("Request log mutex poisoned")
            .clone()
    }

    fn request_count(&self) -> usize {
        self.requests
            .lock()
            .expect("Request log mutex poisoned")
            .len()
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.server_task.abort();
    }
}

async fn record_request(State(requests): State<RequestLog>, request: Request) -> impl IntoResponse {
    let record = RequestRecord {
        method: request.method().as_str().to_string(),
        uri: request.uri().to_string(),
    };

    requests
        .lock()
        .expect("Request log mutex poisoned")
        .push(record);

    (StatusCode::OK, r#"{"data":[],"message":[]}"#)
}

fn make_client(server: &TestServer, readonly_guard: bool) -> RjssClient {
    let config = ClientConfig {
        base_url: server.base_url.clone(),

        auth_mode: AuthMode::Token {
            api_key: "test-api-key".to_string(),
            api_secret: SecretString::new(Box::from("test-api-secret")),
        },

        expected_sitename: None,
        required_roles: vec![],
        timeout_secs: 2,
        max_retries: 0,
        user_agent: "librjss-guard-tests/1.0".to_string(),

        insecure_ssl: true,

        readonly_guard,
    };

    RjssClient::new(config).expect("Failed to create test client")
}

fn assert_validation<T: Debug>(result: Result<T, JssError>, context: &str) {
    assert!(
        matches!(&result, Err(JssError::Validation(_))),
        "{context}: expected JssError::Validation, got {result:?}"
    );
}

fn assert_request_count(server: &TestServer, expected: usize, context: &str) {
    let actual = server.request_count();

    assert_eq!(
        actual, expected,
        "{context}: expected {expected} HTTP requests, got {actual}"
    );
}

#[test]
fn safe_http_methods_are_allowed() {
    let guard = ReadOnlyGuard::new();

    let url = Url::parse("https://jss.example/api/method/example.mutation").unwrap();

    for method_name in ["GET", "HEAD", "OPTIONS"] {
        let method = Method::from_bytes(method_name.as_bytes()).unwrap();

        assert!(
            guard.check(&method, &url).is_ok(),
            "{method_name} should be allowed"
        );
    }
}

const ALLOWED_POST_ENDPOINTS: &[&str] = &[
    "/api/method/login",
    "/api/method/logout",
    "/api/method/frappe.sessions.get_csrf_token",
    "/api/method/frappe.client.get_count",
    "/api/method/frappe.client.get_list",
    "/api/method/frappe.client.get_value",
    "/api/method/frappe.client.get",
    "/api/method/frappe.client.validate_link",
    "/api/method/frappe.desk.reportview.get_list",
    "/api/method/frappe.desk.reportview.get_count",
    "/api/method/frappe.desk.search.search_link",
    "/api/method/frappe.utils.global_search.search",
    "/api/method/frappe.desk.form.load.getdoc",
    "/api/method/frappe.desk.form.load.getdoctype",
    "/api/method/frappe.desk.listview.get_list_settings",
    "/api/method/frappe.desk.desktop.get_desktop_page",
    "/api/method/frappe.model.workflow.get_transitions",
];

#[test]
fn every_allowlisted_post_endpoint_is_allowed() {
    let guard = ReadOnlyGuard::new();

    for path in ALLOWED_POST_ENDPOINTS {
        let url = Url::parse(&format!("https://jss.example{path}")).unwrap();

        assert!(
            guard.check(&Method::POST, &url).is_ok(),
            "POST {path} should be allowed"
        );
    }
}

#[tokio::test]
async fn every_allowlisted_post_endpoint_reaches_http_server() {
    let server = TestServer::spawn().await;
    let client = make_client(&server, true);

    for path in ALLOWED_POST_ENDPOINTS {
        let result = client.authenticated_post(path, "{}").await;

        assert!(result.is_ok(), "POST {path} should succeed, got {result:?}");
    }

    assert_request_count(
        &server,
        ALLOWED_POST_ENDPOINTS.len(),
        "Allowlisted POST endpoints",
    );

    let records = server.records();

    for (index, record) in records.iter().enumerate() {
        assert_eq!(
            record.method, "POST",
            "Unexpected method for request {index}"
        );

        assert_eq!(
            record.uri, ALLOWED_POST_ENDPOINTS[index],
            "Unexpected endpoint for request {index}"
        );
    }
}

#[test]
fn allowlisted_endpoint_only_allows_post() {
    let guard = ReadOnlyGuard::new();

    let url = Url::parse("https://jss.example/api/method/frappe.client.get_list").unwrap();

    assert!(guard.check(&Method::POST, &url).is_ok());

    for method_name in [
        "PUT", "DELETE", "PATCH", "TRACE", "CONNECT", "PROPFIND", "CUSTOM", "post",
    ] {
        let method = Method::from_bytes(method_name.as_bytes()).unwrap();

        assert!(
            matches!(guard.check(&method, &url), Err(JssError::Validation(_))),
            "{method_name} must not inherit POST permission"
        );
    }
}

#[test]
fn unknown_post_endpoints_are_denied() {
    let guard = ReadOnlyGuard::new();

    let paths = [
        "/api/method/custom.write_data",
        "/api/method/custom.delete_document",
        "/api/method/custom.update_record",
        "/api/method/frappe.model.workflow.apply_workflow",
        "/api/method/frappe.model.utils.user_settings.save",
        "/api/method/frappe.desk.query_report.run",
        "/api/method/upload_file",
        "/api/resource/Customer",
        "/api/resource/File",
    ];

    for path in paths {
        let url = Url::parse(&format!("https://jss.example{path}")).unwrap();

        assert!(
            matches!(
                guard.check(&Method::POST, &url),
                Err(JssError::Validation(_))
            ),
            "POST {path} should be denied"
        );
    }
}

#[test]
fn endpoint_matching_rejects_path_prefix_bypass() {
    let guard = ReadOnlyGuard::new();

    let paths = [
        "/api/method/frappe.client.get_list.evil",
        "/api/method/frappe.client.get_list/extra",
        "/api/method/frappe.client.get_list/",
        "/api/method/frappe.client.get_lis",
        "/api/method/frappe.client.get_list_extra",
        "/api/method/frappe.client.get_list;evil",
        "/api//method/frappe.client.get_list",
        "/API/method/frappe.client.get_list",
        "/api/method/frappe.client.get_list%2Fevil",
    ];

    for path in paths {
        let url = Url::parse(&format!("https://jss.example{path}")).unwrap();

        assert!(
            matches!(
                guard.check(&Method::POST, &url),
                Err(JssError::Validation(_))
            ),
            "Modified endpoint must be denied: {path}"
        );
    }
}

#[test]
fn query_parameters_do_not_change_endpoint_identity() {
    let guard = ReadOnlyGuard::new();

    let url = Url::parse(
        "https://jss.example/api/method/frappe.client.get_list?limit_page_length=20&start=0",
    )
    .unwrap();

    assert!(
        guard.check(&Method::POST, &url).is_ok(),
        "Query parameters should not invalidate an exact endpoint"
    );
}

#[test]
fn encoded_endpoint_aliases_are_denied() {
    let guard = ReadOnlyGuard::new();

    let paths = [
        "/api/method/frappe.client.%67et_list",
        "/api/method/frappe.client.get%5flist",
        "/api/method/frappe.client.get_list%2Fextra",
    ];

    for path in paths {
        let url = Url::parse(&format!("https://jss.example{path}")).unwrap();

        assert!(
            matches!(
                guard.check(&Method::POST, &url),
                Err(JssError::Validation(_))
            ),
            "Encoded endpoint alias must be denied: {path}"
        );
    }
}

#[tokio::test]
async fn authenticated_post_blocks_unlisted_endpoint() {
    let server = TestServer::spawn().await;
    let client = make_client(&server, true);

    let result = client
        .authenticated_post("/api/method/custom.write_data", "{}")
        .await;

    assert_validation(result, "authenticated_post");

    assert_request_count(&server, 0, "Denied JSON POST");
}

#[tokio::test]
async fn post_form_blocks_unlisted_endpoint() {
    let server = TestServer::spawn().await;
    let client = make_client(&server, true);

    let form = [("doctype", "Customer"), ("name", "TEST-001")];

    let result = client
        .post_form("/api/method/custom.write_data", &form)
        .await;

    assert_validation(result, "post_form");

    assert_request_count(&server, 0, "Denied form POST");
}

#[tokio::test]
async fn post_form_allows_verified_allowlisted_endpoint() {
    let server = TestServer::spawn().await;
    let client = make_client(&server, true);

    let form = [("doc", "{}")];

    let result = client
        .post_form("/api/method/frappe.model.workflow.get_transitions", &form)
        .await;

    assert!(
        result.is_ok(),
        "Allowlisted form POST should succeed: {result:?}"
    );

    assert_request_count(&server, 1, "Allowed form POST");

    let records = server.records();

    assert_eq!(records[0].method, "POST");
    assert_eq!(
        records[0].uri,
        "/api/method/frappe.model.workflow.get_transitions"
    );
}

#[tokio::test]
async fn post_form_does_not_inherit_permission_from_similar_endpoint() {
    let server = TestServer::spawn().await;
    let client = make_client(&server, true);

    let form = [("doctype", "Customer")];

    let result = client
        .post_form("/api/method/frappe.client.get_list.evil", &form)
        .await;

    assert_validation(result, "post_form path matching");

    assert_request_count(&server, 0, "Modified form endpoint");
}

#[tokio::test]
async fn all_mutating_entry_points_are_blocked_before_network_io() {
    let server = TestServer::spawn().await;
    let client = make_client(&server, true);

    assert_validation(
        client
            .authenticated_post("/api/method/custom.write_data", "{}")
            .await,
        "authenticated_post",
    );

    let form = [("name", "TEST-001")];

    assert_validation(
        client
            .post_form("/api/method/custom.write_data", &form)
            .await,
        "post_form",
    );

    assert_validation(
        client
            .authenticated_put("/api/resource/Customer/TEST-001", "{}")
            .await,
        "authenticated_put",
    );

    assert_validation(
        client
            .authenticated_delete("/api/resource/Customer/TEST-001")
            .await,
        "authenticated_delete",
    );

    assert_validation(
        client
            .upload_file("test.pdf", vec![1, 2, 3], "File", "TEST-001", "file_url")
            .await,
        "upload_file",
    );

    let payload = serde_json::json!({
        "customer_name": "Test Customer"
    });

    assert_validation(client.create_doc("Customer", &payload).await, "create_doc");

    assert_validation(
        client.update_doc("Customer", "TEST-001", &payload).await,
        "update_doc",
    );

    assert_validation(
        client.delete_doc("Customer", "TEST-001").await,
        "delete_doc",
    );

    assert_validation(
        client.call_method("custom.write_data", None).await,
        "call_method",
    );

    assert_validation(
        client
            .apply_workflow("Customer", "TEST-001", "Approve")
            .await,
        "apply_workflow",
    );

    assert_validation(
        client.report("Custom Report").run_raw().await,
        "ReportBuilder::run_raw",
    );

    assert_validation(
        client
            .save_user_settings("Customer", r#"{"filters":[]}"#)
            .await,
        "save_user_settings",
    );

    assert_validation(
        client.get_lazy_child_rows("TEST-001", "child_table").await,
        "get_lazy_child_rows",
    );

    assert_request_count(&server, 0, "All denied mutation operations");
}

#[tokio::test]
async fn put_is_blocked_before_network_io() {
    let server = TestServer::spawn().await;
    let client = make_client(&server, true);

    let result = client
        .authenticated_put("/api/resource/Customer/TEST-001", "{}")
        .await;

    assert_validation(result, "PUT");

    assert_request_count(&server, 0, "PUT");
}

#[tokio::test]
async fn delete_is_blocked_before_network_io() {
    let server = TestServer::spawn().await;
    let client = make_client(&server, true);

    let result = client
        .authenticated_delete("/api/resource/Customer/TEST-001")
        .await;

    assert_validation(result, "DELETE");

    assert_request_count(&server, 0, "DELETE");
}

#[tokio::test]
async fn safe_get_operations_continue_to_work() {
    let server = TestServer::spawn().await;
    let client = make_client(&server, true);

    let result = client
        .authenticated_get("/api/method/custom.read_data")
        .await;

    assert!(result.is_ok(), "authenticated_get failed: {result:?}");

    let result = client
        .doctype("Customer")
        .fields(vec!["name"])
        .limit(10)
        .execute_raw()
        .await;

    assert!(result.is_ok(), "Resource read failed: {result:?}");

    let result = client.get_doc("Customer", "TEST-001").await;

    assert!(result.is_ok(), "get_doc failed: {result:?}");

    let result = client.download_file("/files/test.pdf").await;

    assert!(result.is_ok(), "download_file failed: {result:?}");

    let result = client
        .download_pdf_kartu_piutang("Customer", "TEST-001", "Standard", true)
        .await;

    assert!(
        result.is_ok(),
        "download_pdf_kartu_piutang failed: {result:?}"
    );

    assert_request_count(&server, 5, "Safe GET operations");

    for record in server.records() {
        assert_eq!(record.method, "GET", "Unexpected HTTP method: {record:?}");
    }
}

#[tokio::test]
async fn allowlisted_post_with_query_string_reaches_server() {
    let server = TestServer::spawn().await;
    let client = make_client(&server, true);

    let result = client
        .authenticated_post(
            "/api/method/frappe.client.get_list?limit_page_length=20&start=0",
            "{}",
        )
        .await;

    assert!(
        result.is_ok(),
        "Allowlisted endpoint with query string failed: {result:?}"
    );

    assert_request_count(&server, 1, "POST with query string");

    let records = server.records();

    assert_eq!(records[0].method, "POST");
    assert!(
        records[0]
            .uri
            .starts_with("/api/method/frappe.client.get_list?"),
        "Unexpected URI: {}",
        records[0].uri
    );
}

#[tokio::test]
async fn absolute_and_traversal_paths_are_rejected() {
    let server = TestServer::spawn().await;
    let client = make_client(&server, true);

    let invalid_paths = [
        "https://attacker.example/api/method/custom.write",
        "//attacker.example/api/method/custom.write",
        "/api/resource/../Customer",
        "/api/resource/%2e%2e/Customer",
        "/api/resource/Customer/../../etc/passwd",
    ];

    for path in invalid_paths {
        let result = client.authenticated_post(path, "{}").await;

        assert_validation(result, &format!("Invalid URL path: {path}"));
    }

    assert_request_count(&server, 0, "Absolute URLs and traversal paths");
}

#[tokio::test]
async fn disabling_guard_allows_mutating_operations() {
    let server = TestServer::spawn().await;
    let client = make_client(&server, false);

    assert!(!client.is_readonly_guard_on(), "Guard should be disabled");

    assert!(
        client
            .authenticated_post("/api/method/custom.write_data", "{}",)
            .await
            .is_ok()
    );

    let form = [("name", "TEST-001")];

    assert!(
        client
            .post_form("/api/method/custom.write_data", &form,)
            .await
            .is_ok()
    );

    assert!(
        client
            .authenticated_put("/api/resource/Customer/TEST-001", "{}",)
            .await
            .is_ok()
    );

    assert!(
        client
            .authenticated_delete("/api/resource/Customer/TEST-001",)
            .await
            .is_ok()
    );

    assert!(
        client
            .upload_file("test.pdf", vec![1, 2, 3], "File", "TEST-001", "file_url",)
            .await
            .is_ok()
    );

    assert_request_count(&server, 5, "Mutations with guard disabled");

    let records = server.records();

    let expected_methods = ["POST", "POST", "PUT", "DELETE", "POST"];

    for (record, expected) in records.iter().zip(expected_methods) {
        assert_eq!(record.method, expected, "Unexpected request: {record:?}");
    }
}
