use librjss::RjssClient;
use librjss::handler::config::{AuthMode, ClientConfig};
use librjss::handler::error::JssError;
use reqwest::Url;
use secrecy::SecretString;
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn token_client(
    server: &MockServer,
    readonly_guard: bool,
    timeout_secs: u64,
    max_retries: u32,
) -> RjssClient {
    let config = ClientConfig {
        base_url: Url::parse(&server.uri()).unwrap(),
        auth_mode: AuthMode::Token {
            api_key: SecretString::new(Box::from("key")),
            api_secret: SecretString::new(Box::from("secret")),
        },
        expected_sitename: None,
        required_roles: vec![],
        timeout_secs,
        max_retries,
        user_agent: "transport-tests".into(),
        insecure_ssl: true,
        readonly_guard,
    };
    RjssClient::new(config).unwrap()
}

#[tokio::test]
async fn transport_retries_5xx() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/resource/Flaky"))
        .respond_with(ResponseTemplate::new(500).set_body_string("boom"))
        .mount(&server)
        .await;

    let client = token_client(&server, false, 2, 1);
    let _ = client.authenticated_get("/api/resource/Flaky").await;

    let requests = server.received_requests().await.unwrap();
    assert!(
        requests.len() >= 2,
        "5xx must be retried, got {} request(s)",
        requests.len()
    );
}

#[tokio::test]
async fn transport_does_not_retry_4xx() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/resource/NotFound"))
        .respond_with(ResponseTemplate::new(404).set_body_string("not found"))
        .mount(&server)
        .await;

    let client = token_client(&server, false, 2, 3);
    let result = client.authenticated_get("/api/resource/NotFound").await;

    assert!(
        matches!(result, Err(JssError::Http { status, .. }) if status == 404),
        "Expected 404 error"
    );

    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1, "404 must not be retried");
}

#[tokio::test]
async fn transport_blocks_all_mutations_with_guard_on() {
    let server = MockServer::start().await;
    let client = token_client(&server, true, 2, 0);

    assert!(matches!(
        client
            .authenticated_post("/api/method/custom.write", "{}")
            .await,
        Err(JssError::Validation(_))
    ));
    assert!(matches!(
        client
            .post_form("/api/method/custom.write", &[("a", "b")])
            .await,
        Err(JssError::Validation(_))
    ));
    assert!(matches!(
        client.authenticated_put("/api/resource/X/1", "{}").await,
        Err(JssError::Validation(_))
    ));
    assert!(matches!(
        client.authenticated_delete("/api/resource/X/1").await,
        Err(JssError::Validation(_))
    ));
    assert!(matches!(
        client
            .upload_file("a.pdf", vec![1, 2], "File", "1", "file_url")
            .await,
        Err(JssError::Validation(_))
    ));

    let requests = server.received_requests().await.unwrap();
    assert!(
        requests.is_empty(),
        "Guard must reject before any network IO, got {} request(s)",
        requests.len()
    );
}

#[tokio::test]
async fn transport_allows_allowlisted_post() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/method/frappe.desk.reportview.get_count"))
        .respond_with(ResponseTemplate::new(200).set_body_string(r#"{"message":5}"#))
        .mount(&server)
        .await;

    let client = token_client(&server, true, 2, 0);
    let result = client
        .post_form(
            "/api/method/frappe.desk.reportview.get_count",
            &[("doctype", "ToDo")],
        )
        .await;
    assert!(
        result.is_ok(),
        "Allowlisted POST should succeed: {result:?}"
    );
}

#[tokio::test]
async fn transport_applies_auth_uniformly() {
    let server = MockServer::start().await;
    let auth = "token key:secret";

    for setup in [
        Mock::given(method("GET")).and(path("/api/resource/A")),
        Mock::given(method("POST")).and(path("/api/resource/A")),
        Mock::given(method("PUT")).and(path("/api/resource/A/1")),
        Mock::given(method("DELETE")).and(path("/api/resource/A/1")),
    ] {
        setup
            .and(header("Authorization", auth))
            .respond_with(ResponseTemplate::new(200).set_body_string("{}"))
            .mount(&server)
            .await;
    }

    let client = token_client(&server, false, 2, 0);
    assert!(client.authenticated_get("/api/resource/A").await.is_ok());
    assert!(
        client
            .authenticated_post("/api/resource/A", "{}")
            .await
            .is_ok()
    );
    assert!(
        client
            .authenticated_put("/api/resource/A/1", "{}")
            .await
            .is_ok()
    );
    assert!(
        client
            .authenticated_delete("/api/resource/A/1")
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn transport_rejects_traversal_for_all_methods() {
    let server = MockServer::start().await;
    let client = token_client(&server, false, 2, 0);

    let paths = ["/../etc/passwd", "/api/../admin", "/a/%2e%2e/b"];
    for p in paths {
        assert!(matches!(
            client.authenticated_get(p).await,
            Err(JssError::Validation(_))
        ));
        assert!(matches!(
            client.authenticated_post(p, "{}").await,
            Err(JssError::Validation(_))
        ));
        assert!(matches!(
            client.authenticated_delete(p).await,
            Err(JssError::Validation(_))
        ));
    }

    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn transport_file_ops_obey_guard() {
    let server = MockServer::start().await;
    let client = token_client(&server, true, 2, 0);

    Mock::given(method("GET"))
        .and(path("/files/ok.pdf"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![1, 2, 3]))
        .mount(&server)
        .await;

    assert!(client.download_file("/files/ok.pdf").await.is_ok());

    assert!(matches!(
        client
            .upload_file("x.pdf", vec![1], "File", "1", "file_url")
            .await,
        Err(JssError::Validation(_))
    ));
}

#[tokio::test]
async fn transport_enforces_response_size_limit() {
    let server = MockServer::start().await;
    let body = "x".repeat(2 * 1024 * 1024);
    Mock::given(method("GET"))
        .and(path("/api/resource/Big"))
        .respond_with(ResponseTemplate::new(200).set_body_string(body))
        .mount(&server)
        .await;

    let client = token_client(&server, false, 5, 0);
    let result = client.authenticated_get("/api/resource/Big").await;
    assert!(result.is_ok(), "2 MB within 100 MB default limit");
}
