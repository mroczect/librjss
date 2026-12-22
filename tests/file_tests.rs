use librjss::{AuthMode, ClientConfig, JssError, RjssClient};
use reqwest::Url;
use secrecy::SecretString;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use wiremock::matchers::{header, header_exists, method, path};
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

const UPLOAD_PATH: &str = "/api/method/upload_file";
const SESSION_COOKIE: &str = "sid=session-test-value";
const CSRF_TOKEN: &str = "csrf-test-value";
const TOKEN_KEY: &str = "test-key";
const TOKEN_SECRET: &str = "test-secret";
const AUTHORIZATION: &str = "token test-key:test-secret";
const FILE_CONTENT: &[u8] = b"librjss-file-upload-test-content";

static TEMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

fn session_auth(email: &str, password: &str) -> AuthMode {
    AuthMode::Session {
        email: SecretString::new(email.to_owned().into_boxed_str()),
        password: SecretString::new(password.to_owned().into_boxed_str()),
    }
}

fn token_auth(api_key: &str, api_secret: &str) -> AuthMode {
    AuthMode::Token {
        api_key: SecretString::new(api_key.to_owned().into_boxed_str()),
        api_secret: SecretString::new(api_secret.to_owned().into_boxed_str()),
    }
}

fn setup_client(server: &MockServer, auth_mode: AuthMode, readonly_guard: bool) -> RjssClient {
    let config = ClientConfig {
        base_url: Url::parse(&server.uri()).expect("Valid mock server URL"),
        auth_mode,
        expected_sitename: None,
        required_roles: vec![],
        timeout_secs: 5,
        max_retries: 1,
        user_agent: "librjss-file-tests/1.0".into(),
        insecure_ssl: true,
        readonly_guard,
    };

    RjssClient::new(config).expect("Client initialization must succeed")
}

async fn mock_login_and_app(server: &MockServer) {
    mock_login_and_app_with_csrf(server, CSRF_TOKEN).await;
}

async fn mock_login_and_app_with_csrf(server: &MockServer, csrf_token: &str) {
    Mock::given(method("POST"))
        .and(path("/api/method/login"))
        .respond_with(
            ResponseTemplate::new(200)
                .append_header("set-cookie", "sid=session-test-value; Path=/; HttpOnly")
                .set_body_string(r#"{"message":"Logged In"}"#),
        )
        .mount(server)
        .await;

    let html = format!(
        r#"
        <html>
            <script>
                frappe.csrf_token = "{csrf_token}";
            </script>
            <script>
                frappe.boot = {{
                    "user": {{
                        "name": "tester",
                        "full_name": "Test User",
                        "roles": []
                    }},
                    "sitename": "test",
                    "csrf_token": "{csrf_token}"
                }};
            </script>
        </html>
        "#
    );

    Mock::given(method("GET"))
        .and(path("/app"))
        .respond_with(ResponseTemplate::new(200).set_body_string(html))
        .mount(server)
        .await;
}

async fn authenticate_session(client: &mut RjssClient) {
    client
        .authenticate()
        .await
        .expect("Session authentication must succeed");
}

async fn authenticate_token(client: &mut RjssClient) {
    client
        .authenticate()
        .await
        .expect("Token authentication must succeed");
}

async fn received_requests(server: &MockServer) -> Vec<Request> {
    server
        .received_requests()
        .await
        .expect("Wiremock request recording must be enabled")
}

fn request_header(request: &Request, name: &str) -> Option<String> {
    let header_name = wiremock::http::HeaderName::from_bytes(name.as_bytes().to_vec()).ok()?;

    request
        .headers
        .get(&header_name)
        .and_then(|values| values.iter().next())
        .map(|value| value.to_string())
}

fn assert_request_method(request: &Request, expected: &str) {
    assert_eq!(
        request.method.to_string(),
        expected,
        "Unexpected HTTP method"
    );
}

fn assert_request_path(request: &Request, expected: &str) {
    assert_eq!(request.url.path(), expected, "Unexpected request path");
}

fn assert_no_requests(requests: &[Request]) {
    assert!(
        requests.is_empty(),
        "Expected zero HTTP requests, received {}: {requests:#?}",
        requests.len()
    );
}

fn assert_no_upload_request(requests: &[Request]) {
    assert!(
        requests
            .iter()
            .all(|request| request.url.path() != UPLOAD_PATH),
        "Upload request must not reach the server: {requests:#?}"
    );
}

fn assert_multipart_request(
    request: &Request,
    file_name: &str,
    doctype: &str,
    docname: &str,
    fieldname: &str,
    file_content: &[u8],
) {
    assert_request_method(request, "POST");
    assert_request_path(request, UPLOAD_PATH);

    let content_type =
        request_header(request, "content-type").expect("Multipart Content-Type header must exist");

    assert!(
        content_type.starts_with("multipart/form-data; boundary="),
        "Expected multipart/form-data, got {content_type}"
    );

    let body = String::from_utf8_lossy(&request.body);

    let expected_parts = [
        format!("name=\"file\"; filename=\"{file_name}\""),
        "name=\"doctype\"".to_string(),
        "name=\"docname\"".to_string(),
        "name=\"fieldname\"".to_string(),
        doctype.to_string(),
        docname.to_string(),
        fieldname.to_string(),
    ];

    for expected in expected_parts {
        assert!(
            body.contains(&expected),
            "Multipart body is missing {expected:?}"
        );
    }

    assert!(
        request
            .body
            .windows(file_content.len())
            .any(|window| window == file_content),
        "Uploaded file content is missing from multipart body"
    );
}

fn assert_http_error<T>(result: Result<T, JssError>, expected_status: u16) {
    match result {
        Err(JssError::Http { status, .. }) => {
            assert_eq!(status.as_u16(), expected_status);
        }
        Err(JssError::ApiError { status, .. }) => {
            assert_eq!(status.as_u16(), expected_status);
        }
        Err(error) => {
            panic!("Expected HTTP {expected_status}, received {error:?}");
        }
        Ok(_) => {
            panic!("Expected HTTP {expected_status}, received success");
        }
    }
}

fn unique_temp_file() -> PathBuf {
    let id = TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("librjss-file-test-{}-{id}.bin", std::process::id()))
}

#[tokio::test]
async fn test_session_upload_includes_cookie_and_csrf() {
    let server = MockServer::start().await;
    mock_login_and_app(&server).await;

    Mock::given(method("POST"))
        .and(path(UPLOAD_PATH))
        .and(header("cookie", SESSION_COOKIE))
        .and(header("X-Frappe-CSRF-Token", CSRF_TOKEN))
        .and(header_exists("content-type"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string(r#"{"file_url":"/files/test.png"}"#),
        )
        .mount(&server)
        .await;

    let mut client = setup_client(&server, session_auth("user", "pass"), false);
    authenticate_session(&mut client).await;

    let result = client
        .upload_file("test.png", FILE_CONTENT.to_vec(), "ToDo", "doc123", "image")
        .await
        .expect("Session upload must succeed");

    assert!(result.contains("file_url"));

    let requests = received_requests(&server).await;
    assert_eq!(requests.len(), 3);

    assert_request_path(&requests[0], "/api/method/login");
    assert_request_path(&requests[1], "/app");

    let upload = &requests[2];
    assert_eq!(
        request_header(upload, "cookie").as_deref(),
        Some(SESSION_COOKIE)
    );
    assert_eq!(
        request_header(upload, "x-frappe-csrf-token").as_deref(),
        Some(CSRF_TOKEN)
    );
    assert_eq!(
        request_header(upload, "authorization"),
        None,
        "Session authentication must not use token Authorization"
    );

    assert_multipart_request(upload, "test.png", "ToDo", "doc123", "image", FILE_CONTENT);
}

#[tokio::test]
async fn test_token_upload_includes_authorization() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path(UPLOAD_PATH))
        .and(header("Authorization", AUTHORIZATION))
        .and(header_exists("content-type"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string(r#"{"file_url":"/files/test.png"}"#),
        )
        .mount(&server)
        .await;

    let mut client = setup_client(&server, token_auth(TOKEN_KEY, TOKEN_SECRET), false);
    authenticate_token(&mut client).await;

    let result = client
        .upload_file("test.png", FILE_CONTENT.to_vec(), "ToDo", "doc123", "image")
        .await
        .expect("Token upload must succeed");

    assert!(result.contains("file_url"));

    let requests = received_requests(&server).await;
    assert_eq!(requests.len(), 1);

    let upload = &requests[0];
    assert_eq!(
        request_header(upload, "authorization").as_deref(),
        Some(AUTHORIZATION)
    );
    assert_eq!(
        request_header(upload, "x-frappe-csrf-token"),
        None,
        "Token authentication must not require CSRF"
    );
    assert_eq!(
        request_header(upload, "cookie"),
        None,
        "Token authentication must not depend on session cookies"
    );

    assert_multipart_request(upload, "test.png", "ToDo", "doc123", "image", FILE_CONTENT);
}

#[tokio::test]
async fn test_session_download_includes_cookie() {
    let server = MockServer::start().await;
    mock_login_and_app(&server).await;

    Mock::given(method("GET"))
        .and(path("/files/test.pdf"))
        .and(header("cookie", SESSION_COOKIE))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![1, 2, 3, 4, 5]))
        .mount(&server)
        .await;

    let mut client = setup_client(&server, session_auth("user", "pass"), true);
    authenticate_session(&mut client).await;

    let bytes = client
        .download_file("/files/test.pdf")
        .await
        .expect("Session download must succeed");

    assert_eq!(bytes, vec![1, 2, 3, 4, 5]);

    let requests = received_requests(&server).await;
    assert_eq!(requests.len(), 3);

    let download = &requests[2];
    assert_request_method(download, "GET");
    assert_request_path(download, "/files/test.pdf");
    assert_eq!(
        request_header(download, "cookie").as_deref(),
        Some(SESSION_COOKIE)
    );
    assert_eq!(
        request_header(download, "x-frappe-csrf-token"),
        None,
        "GET requests must not attach CSRF unnecessarily"
    );
    assert_eq!(request_header(download, "authorization"), None);
}

#[tokio::test]
async fn test_token_download_includes_authorization() {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/files/test.pdf"))
        .and(header("Authorization", AUTHORIZATION))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![1, 2, 3, 4, 5]))
        .mount(&server)
        .await;

    let mut client = setup_client(&server, token_auth(TOKEN_KEY, TOKEN_SECRET), true);
    authenticate_token(&mut client).await;

    let bytes = client
        .download_file("/files/test.pdf")
        .await
        .expect("Token download must succeed");

    assert_eq!(bytes, vec![1, 2, 3, 4, 5]);

    let requests = received_requests(&server).await;
    assert_eq!(requests.len(), 1);

    let download = &requests[0];
    assert_request_method(download, "GET");
    assert_request_path(download, "/files/test.pdf");
    assert_eq!(
        request_header(download, "authorization").as_deref(),
        Some(AUTHORIZATION)
    );
    assert_eq!(request_header(download, "x-frappe-csrf-token"), None);
    assert_eq!(request_header(download, "cookie"), None);
}

#[tokio::test]
async fn test_session_upload_without_active_session_is_rejected() {
    let server = MockServer::start().await;
    let client = setup_client(&server, session_auth("user", "pass"), false);

    let result = client
        .upload_file("test.png", FILE_CONTENT.to_vec(), "ToDo", "doc123", "image")
        .await;

    assert!(
        matches!(result, Err(JssError::NotAuthenticated)),
        "Expected NotAuthenticated, received {result:?}"
    );

    let requests = received_requests(&server).await;
    assert_no_requests(&requests);
}

#[tokio::test]
async fn test_session_upload_with_empty_csrf_is_rejected() {
    let server = MockServer::start().await;
    mock_login_and_app_with_csrf(&server, "").await;

    let mut client = setup_client(&server, session_auth("user", "pass"), false);
    authenticate_session(&mut client).await;

    assert!(
        client.session_info().is_some(),
        "Session must be active for this test"
    );

    let result = client
        .upload_file("test.png", FILE_CONTENT.to_vec(), "ToDo", "doc123", "image")
        .await;

    assert!(
        matches!(result, Err(JssError::Csrf(_))),
        "Expected CSRF rejection, received {result:?}"
    );

    let requests = received_requests(&server).await;
    assert_eq!(
        requests.len(),
        2,
        "Only login and /app requests should reach the server"
    );
    assert_request_path(&requests[0], "/api/method/login");
    assert_request_path(&requests[1], "/app");
    assert_no_upload_request(&requests);
}

#[tokio::test]
async fn test_upload_rejected_by_readonly_guard_before_network_io() {
    let server = MockServer::start().await;
    let client = setup_client(&server, token_auth(TOKEN_KEY, TOKEN_SECRET), true);

    let result = client
        .upload_file("test.png", FILE_CONTENT.to_vec(), "ToDo", "doc123", "image")
        .await;

    assert!(
        matches!(result, Err(JssError::Validation(_))),
        "Read-only guard must reject upload, received {result:?}"
    );

    let requests = received_requests(&server).await;
    assert_no_requests(&requests);
}

#[tokio::test]
async fn test_upload_rejects_invalid_file_names_before_network_io() {
    let server = MockServer::start().await;
    let client = setup_client(&server, token_auth(TOKEN_KEY, TOKEN_SECRET), false);

    let invalid_names = [
        "../secret.pdf",
        "../../etc/passwd",
        "folder/file.pdf",
        r"folder\file.pdf",
        "document..pdf",
    ];

    for file_name in invalid_names {
        let result = client
            .upload_file(file_name, FILE_CONTENT.to_vec(), "ToDo", "doc123", "image")
            .await;

        assert!(
            matches!(result, Err(JssError::Validation(_))),
            "Invalid filename {file_name:?} was not rejected: {result:?}"
        );
    }

    let requests = received_requests(&server).await;
    assert_no_requests(&requests);
}

#[tokio::test]
async fn test_download_external_absolute_url_is_rejected() {
    let server = MockServer::start().await;
    let client = setup_client(&server, token_auth(TOKEN_KEY, TOKEN_SECRET), true);

    let result = client.download_file("https://attacker.com/evil.pdf").await;
    assert!(
        matches!(result, Err(JssError::Validation(_))),
        "External URL must be rejected: {result:?}"
    );

    let requests = received_requests(&server).await;
    assert_no_requests(&requests);
}

#[tokio::test]
async fn test_download_protocol_relative_external_url_is_rejected() {
    let server = MockServer::start().await;
    let client = setup_client(&server, token_auth(TOKEN_KEY, TOKEN_SECRET), true);

    let result = client.download_file("//attacker.com/evil.pdf").await;
    assert!(
        matches!(result, Err(JssError::Validation(_))),
        "Protocol-relative URL must be rejected: {result:?}"
    );

    let requests = received_requests(&server).await;
    assert_no_requests(&requests);
}

#[tokio::test]
async fn test_download_literal_path_traversal_is_rejected() {
    let server = MockServer::start().await;
    let client = setup_client(&server, token_auth(TOKEN_KEY, TOKEN_SECRET), true);

    let result = client.download_file("/files/../etc/passwd").await;
    assert!(
        matches!(result, Err(JssError::Validation(_))),
        "Literal traversal must be rejected: {result:?}"
    );

    let requests = received_requests(&server).await;
    assert_no_requests(&requests);
}

#[tokio::test]
async fn test_download_encoded_path_traversal_is_rejected() {
    let server = MockServer::start().await;
    let client = setup_client(&server, token_auth(TOKEN_KEY, TOKEN_SECRET), true);

    let result = client.download_file("/files/%2e%2e/etc/passwd").await;
    assert!(
        matches!(result, Err(JssError::Validation(_))),
        "Encoded traversal must be rejected: {result:?}"
    );

    let requests = received_requests(&server).await;
    assert_no_requests(&requests);
}

#[tokio::test]
async fn test_download_double_encoded_path_traversal_is_rejected() {
    let server = MockServer::start().await;
    let client = setup_client(&server, token_auth(TOKEN_KEY, TOKEN_SECRET), true);

    let result = client.download_file("/files/%252e%252e/etc/passwd").await;
    assert!(
        matches!(result, Err(JssError::Validation(_))),
        "Double-encoded traversal must be rejected: {result:?}"
    );

    let requests = received_requests(&server).await;
    assert_no_requests(&requests);
}

#[tokio::test]
async fn test_download_encoded_backslash_traversal_is_rejected() {
    let server = MockServer::start().await;
    let client = setup_client(&server, token_auth(TOKEN_KEY, TOKEN_SECRET), true);

    let result = client.download_file("/files/%5c..%5cetc/passwd").await;
    assert!(
        matches!(result, Err(JssError::Validation(_))),
        "Encoded backslash traversal must be rejected: {result:?}"
    );

    let requests = received_requests(&server).await;
    assert_no_requests(&requests);
}

#[tokio::test]
async fn test_download_preserves_query_parameters() {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/files/report.pdf"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![10, 20, 30]))
        .mount(&server)
        .await;

    let client = setup_client(&server, token_auth(TOKEN_KEY, TOKEN_SECRET), true);

    let bytes = client
        .download_file("/files/report.pdf?download=1&name=report")
        .await
        .expect("Download with query parameters must succeed");

    assert_eq!(bytes, vec![10, 20, 30]);

    let requests = received_requests(&server).await;
    assert_eq!(requests.len(), 1);

    let request = &requests[0];
    assert_eq!(request.url.query(), Some("download=1&name=report"));
    assert_eq!(
        request_header(request, "authorization").as_deref(),
        Some(AUTHORIZATION)
    );
}

#[tokio::test]
async fn test_upload_http_error_is_returned() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path(UPLOAD_PATH))
        .respond_with(ResponseTemplate::new(413).set_body_string("File payload too large"))
        .mount(&server)
        .await;

    let client = setup_client(&server, token_auth(TOKEN_KEY, TOKEN_SECRET), false);

    let result = client
        .upload_file(
            "large.pdf",
            FILE_CONTENT.to_vec(),
            "ToDo",
            "doc123",
            "image",
        )
        .await;

    assert_http_error(result, 413);

    let requests = received_requests(&server).await;
    assert_eq!(requests.len(), 1);
    assert_request_method(&requests[0], "POST");
    assert_request_path(&requests[0], UPLOAD_PATH);
}

#[tokio::test]
async fn test_download_http_error_is_returned() {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/files/missing.pdf"))
        .respond_with(ResponseTemplate::new(404).set_body_string("File not found"))
        .mount(&server)
        .await;

    let client = setup_client(&server, token_auth(TOKEN_KEY, TOKEN_SECRET), true);

    let result = client.download_file("/files/missing.pdf").await;
    assert_http_error(result, 404);

    let requests = received_requests(&server).await;
    assert_eq!(requests.len(), 1);
    assert_request_method(&requests[0], "GET");
    assert_request_path(&requests[0], "/files/missing.pdf");
}

#[tokio::test]
async fn test_download_file_to_path_writes_expected_bytes() {
    let server = MockServer::start().await;
    let expected_content = b"PDF-CONTENT-FOR-LOCAL-FILE-TEST";

    Mock::given(method("GET"))
        .and(path("/files/report.pdf"))
        .and(header("Authorization", AUTHORIZATION))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(expected_content.to_vec()))
        .mount(&server)
        .await;

    let client = setup_client(&server, token_auth(TOKEN_KEY, TOKEN_SECRET), true);
    let save_path = unique_temp_file();

    let result = client
        .download_file_to_path("/files/report.pdf", &save_path)
        .await;

    assert!(result.is_ok(), "Download to local path failed: {result:?}");

    let saved_content = fs::read(&save_path).expect("Downloaded file must exist");
    assert_eq!(
        saved_content, expected_content,
        "Saved content does not match downloaded content"
    );

    fs::remove_file(&save_path).expect("Temporary test file must be removable");

    let requests = received_requests(&server).await;
    assert_eq!(requests.len(), 1);
}

#[tokio::test]
async fn test_download_file_to_path_rejects_traversal_before_network_io() {
    let server = MockServer::start().await;
    let client = setup_client(&server, token_auth(TOKEN_KEY, TOKEN_SECRET), true);

    let invalid_path = Path::new("nested/../outside.pdf");
    let result = client
        .download_file_to_path("/files/report.pdf", invalid_path)
        .await;

    assert!(
        matches!(result, Err(JssError::Validation(_))),
        "Invalid local save path must be rejected: {result:?}"
    );

    let requests = received_requests(&server).await;
    assert_no_requests(&requests);
}
