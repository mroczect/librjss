use librjss::{AuthMode, ClientConfig, JssError, RjssClient};
use reqwest::Url;
use secrecy::SecretString;
use wiremock::matchers::{header, header_exists, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn session_auth(email: &str, password: &str) -> AuthMode {
    AuthMode::Session {
        email: SecretString::new(Box::from(email.to_string())),
        password: SecretString::new(Box::from(password.to_string())),
    }
}

fn token_auth(api_key: &str, api_secret: &str) -> AuthMode {
    AuthMode::Token {
        api_key: api_key.to_string(),
        api_secret: SecretString::new(Box::from(api_secret.to_string())),
    }
}

async fn setup_client(
    server: &MockServer,
    auth_mode: AuthMode,
    readonly_guard: bool,
) -> RjssClient {
    let config = ClientConfig {
        base_url: Url::parse(&server.uri()).unwrap(),
        auth_mode,
        expected_sitename: None,
        required_roles: vec![],
        timeout_secs: 5,
        max_retries: 1,
        user_agent: "test".into(),
        insecure_ssl: true,
        readonly_guard,
    };
    RjssClient::new(config).unwrap()
}

async fn mock_login_and_app(server: &MockServer) {
    Mock::given(method("POST"))
        .and(path("/api/method/login"))
        .respond_with(
            ResponseTemplate::new(200)
                .append_header("set-cookie", "sid=session-test-value; Path=/; HttpOnly")
                .set_body_string(r#"{"message": "Logged In"}"#),
        )
        .mount(server)
        .await;

    Mock::given(method("GET"))
        .and(path("/app"))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            r#"<html>
            <script>frappe.csrf_token = "csrf-test-value";</script>
            <script>
            frappe.boot = {
                "user": { "name": "tester", "full_name": "Test User", "roles": [] },
                "sitename": "test",
                "csrf_token": "csrf-test-value"
            };
            </script></html>"#,
        ))
        .mount(server)
        .await;
}

#[tokio::test]
async fn test_session_upload_includes_cookie_and_csrf() {
    let server = MockServer::start().await;
    mock_login_and_app(&server).await;

    Mock::given(method("POST"))
        .and(path("/api/method/upload_file"))
        .and(header_exists("cookie"))
        .and(header("X-Frappe-CSRF-Token", "csrf-test-value"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string(r#"{"file_url":"/files/test.png"}"#),
        )
        .mount(&server)
        .await;

    // Guard HARUS false agar upload diizinkan untuk pengujian header
    let mut client = setup_client(&server, session_auth("user", "pass"), false).await;
    client.authenticate().await.unwrap();

    let result = client
        .upload_file("test.png", vec![1, 2, 3], "ToDo", "doc123", "image")
        .await
        .unwrap();

    assert!(result.contains("file_url"));
}

#[tokio::test]
async fn test_token_upload_includes_authorization_no_csrf() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/api/method/upload_file"))
        .and(header("Authorization", "token test-key:test-secret"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string(r#"{"file_url":"/files/test.png"}"#),
        )
        .mount(&server)
        .await;

    // Guard HARUS false agar upload diizinkan untuk pengujian header
    let client = setup_client(&server, token_auth("test-key", "test-secret"), false).await;

    let result = client
        .upload_file("test.png", vec![1, 2, 3], "ToDo", "doc123", "image")
        .await
        .unwrap();

    assert!(result.contains("file_url"));
}

#[tokio::test]
async fn test_session_download_includes_cookie() {
    let server = MockServer::start().await;
    mock_login_and_app(&server).await;

    Mock::given(method("GET"))
        .and(path("/files/test.pdf"))
        .and(header_exists("cookie"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![1, 2, 3]))
        .mount(&server)
        .await;

    let mut client = setup_client(&server, session_auth("user", "pass"), true).await;
    client.authenticate().await.unwrap();

    let bytes = client.download_file("/files/test.pdf").await.unwrap();
    assert_eq!(bytes, vec![1, 2, 3]);
}

#[tokio::test]
async fn test_token_download_includes_authorization() {
    let server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/files/test.pdf"))
        .and(header("Authorization", "token test-key:test-secret"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![1, 2, 3]))
        .mount(&server)
        .await;

    let client = setup_client(&server, token_auth("test-key", "test-secret"), true).await;
    let bytes = client.download_file("/files/test.pdf").await.unwrap();
    assert_eq!(bytes, vec![1, 2, 3]);
}

#[tokio::test]
async fn test_upload_rejected_by_readonly_guard() {
    let server = MockServer::start().await;
    mock_login_and_app(&server).await;

    let client = setup_client(&server, session_auth("user", "pass"), true).await;

    let result = client
        .upload_file("test.png", vec![1, 2, 3], "ToDo", "doc123", "image")
        .await;

    assert!(matches!(result, Err(JssError::Validation(_))));
}

#[tokio::test]
async fn test_session_upload_without_csrf_rejected() {
    let server = MockServer::start().await;

    // Setup client dengan session auth tapi TANPA login (sehingga tidak ada session/CSRF)
    // Hapus 'mut' karena tidak diubah
    let client = setup_client(&server, session_auth("user", "pass"), false).await;

    let result = client
        .upload_file("test.png", vec![1, 2, 3], "ToDo", "doc123", "image")
        .await;

    // Akan ditolak karena NotAuthenticated (atau Csrf jika session ada tapi token kosong)
    assert!(matches!(
        result,
        Err(JssError::NotAuthenticated) | Err(JssError::Csrf(_))
    ));
}

#[tokio::test]
async fn test_download_external_url_rejected() {
    let server = MockServer::start().await;
    let client = setup_client(&server, token_auth("k", "s"), true).await;

    let result = client.download_file("https://attacker.com/evil.pdf").await;
    assert!(matches!(result, Err(JssError::Validation(_))));
}

#[tokio::test]
async fn test_download_encoded_traversal_rejected() {
    let server = MockServer::start().await;
    let client = setup_client(&server, token_auth("k", "s"), true).await;

    let result = client.download_file("/files/%2e%2e/etc/passwd").await;
    assert!(matches!(result, Err(JssError::Validation(_))));
}
