use crate::handler::error::JssError;
use reqwest::{Method, Url};

const ALLOWED_READ_ONLY_ENDPOINTS: &[(&str, &str)] = &[
    ("POST", "/api/method/login"),
    ("POST", "/api/method/logout"),
    ("POST", "/api/method/frappe.desk.reportview.get_count"),
    ("POST", "/api/method/frappe.desk.search.search_link"),
    ("POST", "/api/method/frappe.utils.global_search.search"),
    ("POST", "/api/method/frappe.desk.listview.get_list_settings"),
    ("POST", "/api/method/frappe.model.workflow.get_transitions"),
];

#[derive(Debug, Default)]
pub struct ReadOnlyGuard;

impl ReadOnlyGuard {
    pub fn new() -> Self {
        Self
    }

    pub fn check(&self, method: &Method, url: &Url) -> Result<(), JssError> {
        let method_name = method.as_str();
        let path = url.path();

        if matches!(method_name, "GET" | "HEAD" | "OPTIONS") {
            return Ok(());
        }

        let allowed = ALLOWED_READ_ONLY_ENDPOINTS
            .iter()
            .any(|(allowed_method, allowed_path)| {
                *allowed_method == method_name && *allowed_path == path
            });

        if allowed {
            return Ok(());
        }

        Err(JssError::Validation(format!(
            "READ-ONLY GUARD blocked {method_name} {path}. \
             This HTTP method and endpoint combination is not allowed. \
             Disable readonly_guard in ClientConfig if mutation is required."
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::RjssClient;
    use crate::handler::config::{AuthMode, ClientConfig};
    use secrecy::SecretString;

    fn make_url(path: &str) -> Url {
        Url::parse(&format!("https://example.test{path}")).unwrap()
    }

    fn assert_denied(guard: &ReadOnlyGuard, method: &str, path: &str) {
        let method = Method::from_bytes(method.as_bytes()).unwrap();
        let url = make_url(path);

        let result = guard.check(&method, &url);

        assert!(
            matches!(result, Err(JssError::Validation(_))),
            "Expected {method} {path} to be denied"
        );
    }

    fn make_test_client() -> RjssClient {
        let config = ClientConfig {
            base_url: Url::parse("https://127.0.0.1:1").unwrap(),

            auth_mode: AuthMode::Token {
                api_key: SecretString::new(Box::from("test-key")),
                api_secret: SecretString::new(Box::from("test-secret")),
            },

            expected_sitename: None,
            required_roles: vec![],
            timeout_secs: 1,
            max_retries: 0,
            user_agent: "librjss-test".to_string(),
            insecure_ssl: false,
            readonly_guard: true,
        };

        RjssClient::new(config).unwrap()
    }

    #[test]
    fn test_safe_http_methods_are_allowed() {
        let guard = ReadOnlyGuard::new();
        let url = make_url("/api/method/example.mutate");

        for method in [Method::GET, Method::HEAD, Method::OPTIONS] {
            assert!(
                guard.check(&method, &url).is_ok(),
                "{method} should be allowed"
            );
        }
    }

    #[test]
    fn test_every_whitelisted_endpoint_is_post_only() {
        let guard = ReadOnlyGuard::new();

        for &(method_name, path) in ALLOWED_READ_ONLY_ENDPOINTS {
            let method = Method::from_bytes(method_name.as_bytes()).unwrap();
            let url = make_url(path);

            assert!(
                guard.check(&method, &url).is_ok(),
                "{method_name} {path} should be allowed"
            );

            assert_denied(&guard, "PUT", path);
            assert_denied(&guard, "DELETE", path);
            assert_denied(&guard, "PATCH", path);
        }
    }

    #[test]
    fn test_post_endpoint_requires_exact_path() {
        let guard = ReadOnlyGuard::new();

        let allowed = make_url("/api/method/frappe.desk.reportview.get_count?limit_page_length=20");
        assert!(guard.check(&Method::POST, &allowed).is_ok());

        assert_denied(
            &guard,
            "POST",
            "/api/method/frappe.desk.reportview.get_count.evil",
        );
        assert_denied(
            &guard,
            "POST",
            "/api/method/frappe.desk.reportview.get_count/extra",
        );
        assert_denied(
            &guard,
            "POST",
            "/api/method/frappe.desk.reportview.get_count/",
        );
    }

    #[test]
    fn test_unknown_post_endpoint_is_denied() {
        let guard = ReadOnlyGuard::new();

        assert_denied(&guard, "POST", "/api/method/custom.application.write_data");
    }

    #[test]
    fn test_mutation_methods_are_denied() {
        let guard = ReadOnlyGuard::new();

        let path = "/api/method/frappe.desk.reportview.get_count";

        assert_denied(&guard, "PUT", path);
        assert_denied(&guard, "DELETE", path);
        assert_denied(&guard, "PATCH", path);
    }

    #[test]
    fn test_mutation_endpoints_are_not_whitelisted() {
        let guard = ReadOnlyGuard::new();

        assert_denied(
            &guard,
            "POST",
            "/api/method/frappe.model.workflow.apply_workflow",
        );

        assert_denied(
            &guard,
            "POST",
            "/api/method/frappe.model.utils.user_settings.save",
        );

        assert_denied(&guard, "POST", "/api/method/upload_file");
    }

    #[test]
    fn test_unverified_read_only_candidates_remain_blocked() {
        let guard = ReadOnlyGuard::new();

        assert_denied(&guard, "POST", "/api/method/frappe.desk.query_report.run");

        assert_denied(
            &guard,
            "POST",
            "/api/method/juragan.ops.doctype.master_data_nasabah.master_data_nasabah.get_lazy_child_rows",
        );
    }

    #[test]
    fn test_get_only_endpoints_are_not_post_whitelisted() {
        let guard = ReadOnlyGuard::new();

        assert_denied(
            &guard,
            "POST",
            "/api/method/frappe.desk.reportview.get_list",
        );
        assert_denied(
            &guard,
            "POST",
            "/api/method/frappe.desk.form.load.getdoctype",
        );
        assert_denied(
            &guard,
            "POST",
            "/api/method/frappe.desk.desktop.get_desktop_page",
        );
        assert_denied(
            &guard,
            "POST",
            "/api/method/frappe.desk.doctype.notification_log.notification_log.get_notification_logs",
        );
        assert_denied(
            &guard,
            "POST",
            "/api/method/frappe.desk.doctype.event.event.get_events",
        );
    }

    #[tokio::test]
    async fn test_mutation_requests_are_rejected_before_network_io() {
        let client = make_test_client();

        let result = client
            .authenticated_post("/api/method/custom.application.write_data", "{}")
            .await;
        assert!(
            matches!(result, Err(JssError::Validation(_))),
            "authenticated_post must reject before sending"
        );

        let form = [("name", "test")];
        let result = client
            .post_form("/api/method/custom.application.write_data", &form)
            .await;
        assert!(
            matches!(result, Err(JssError::Validation(_))),
            "post_form must reject before sending"
        );

        let result = client
            .authenticated_put("/api/resource/Customer/TEST", "{}")
            .await;
        assert!(
            matches!(result, Err(JssError::Validation(_))),
            "authenticated_put must reject before sending"
        );

        let result = client
            .authenticated_delete("/api/resource/Customer/TEST")
            .await;
        assert!(
            matches!(result, Err(JssError::Validation(_))),
            "authenticated_delete must reject before sending"
        );

        let result = client
            .upload_file("test.pdf", vec![1, 2, 3], "File", "TEST", "file_url")
            .await;
        assert!(
            matches!(result, Err(JssError::Validation(_))),
            "upload_file must reject before sending"
        );
    }

    #[tokio::test]
    async fn test_report_run_rejected_before_network_io() {
        let client = make_test_client();

        let result = client
            .run_report("Test Report", serde_json::json!({}))
            .await;

        assert!(
            matches!(result, Err(JssError::Validation(_))),
            "run_report must reject before sending while unverified"
        );
    }

    #[tokio::test]
    async fn test_get_lazy_child_rows_rejected_before_network_io() {
        let client = make_test_client();

        let result = client.get_lazy_child_rows("TEST-001", "tab_1").await;

        assert!(
            matches!(result, Err(JssError::Validation(_))),
            "get_lazy_child_rows must reject before sending while unverified"
        );
    }
}
