use librjss::handler::types::*;
use serde_json::json;

#[test]
fn test_login_api_response_with_full_name() {
    let data = json!({
        "message": {
            "sid": "abc123",
            "full_name": "John Doe"
        }
    });
    let resp: LoginApiResponse = serde_json::from_value(data).unwrap();
    assert_eq!(resp.message.sid, "abc123");
    assert_eq!(resp.message.full_name, Some("John Doe".into()));
}

#[test]
fn test_login_api_response_without_full_name() {
    let data = json!({
        "message": {
            "sid": "abc123"
        }
    });
    let resp: LoginApiResponse = serde_json::from_value(data).unwrap();
    assert_eq!(resp.message.full_name, None);
}

#[test]
fn test_login_api_response_invalid() {
    let data = json!({"message": "not_an_object"});
    let result = serde_json::from_value::<LoginApiResponse>(data);
    assert!(result.is_err());
    let err = result.unwrap_err();
    assert!(
        err.to_string().contains("invalid type"),
        "Unexpected error message: {}",
        err
    );
}

#[test]
fn test_user_info() {
    let data = json!({
        "message": {
            "name": "admin",
            "email": "admin@example.com",
            "roles": ["System Manager", "Employee"]
        }
    });
    let info: UserInfo = serde_json::from_value(data).unwrap();
    assert_eq!(info.message.name, "admin");
    assert_eq!(info.message.email, Some("admin@example.com".into()));
    assert_eq!(info.message.roles.len(), 2);
}

#[test]
fn test_user_info_missing_email() {
    let data = json!({
        "message": {
            "name": "admin",
            "roles": []
        }
    });
    let info: UserInfo = serde_json::from_value(data).unwrap();
    assert_eq!(info.message.email, None);
}

#[test]
fn test_frappe_boot_default() {
    let data = json!({});
    let boot: FrappeBoot = serde_json::from_value(data).unwrap();
    assert_eq!(boot.sitename, "");
    assert!(boot.csrf_token.is_empty());
    assert!(boot.user.name.is_empty());
}

#[test]
fn test_frappe_boot_with_permissions() {
    let data = json!({
        "user": {
            "name": "testuser",
            "full_name": "Test User",
            "roles": ["System Manager"],
            "can_read": ["ToDo", "Customer"],
            "can_write": ["ToDo"]
        },
        "sitename": "testsite",
        "csrf_token": "test_csrf",
        "can_read": ["ToDo", "Customer"],
        "all_reports": {
            "Test Report": {
                "title": "Test Report",
                "ref_doctype": "ToDo",
                "report_type": "Script Report"
            }
        },
        "dashboards": [{"name": "My Dashboard"}],
        "single_types": ["System Settings"],
        "calendars": ["Event"],
        "treeviews": []
    });
    let boot: FrappeBoot = serde_json::from_value(data).unwrap();
    assert_eq!(boot.sitename, "testsite");
    assert_eq!(boot.csrf_token.expose(), "test_csrf");
    assert_eq!(boot.user.can_read.len(), 2);
    assert_eq!(boot.all_reports.len(), 1);
    assert_eq!(boot.dashboards.len(), 1);
    assert_eq!(boot.single_types.len(), 1);
    assert_eq!(boot.calendars.len(), 1);
}

#[test]
fn test_frappe_boot_with_new_fields() {
    let data = json!({
        "user": {
            "name": "test",
            "full_name": "Test User",
            "roles": ["Admin"]
        },
        "sitename": "test",
        "csrf_token": "token",
        "user_info": {
            "test@test.com": {
                "fullname": "Test User",
                "email": "test@test.com",
                "image": null,
                "name": "test",
                "time_zone": "Asia/Jakarta"
            }
        },
        "sidebar_pages": {
            "pages": [],
            "has_access": true,
            "has_create_access": false
        },
        "navbar_settings": {
            "settings_dropdown": [],
            "help_dropdown": []
        },
        "versions": {
            "frappe": "16.0.0"
        },
        "lang_dict": {
            "en": "English"
        },
        "lang": "en",
        "timezone_info": {},
        "page_info": {
            "desktop": {
                "title": "Desktop"
            }
        },
        "frequently_visited_links": [
            {"route": "/app", "count": 5}
        ],
        "developer_mode": 1,
        "read_only": false,
        "socketio_port": 9000,
        "desk_settings": {},
        "desk_theme": "Light"
    });

    let boot: FrappeBoot = serde_json::from_value(data).unwrap();
    assert_eq!(boot.user_info.len(), 1);
    assert!(boot.sidebar_pages.has_access);
    assert_eq!(boot.versions.get("frappe").unwrap(), "16.0.0");
    assert_eq!(boot.frequently_visited_links.len(), 1);
    assert_eq!(boot.developer_mode, 1);
    assert!(!boot.read_only);
    assert_eq!(boot.desk_theme.unwrap(), "Light");
}

#[test]
fn test_csrf_token_redacted_in_debug() {
    let data = json!({
        "sitename": "test",
        "csrf_token": "super-secret-token-xyz",
    });
    let boot: FrappeBoot = serde_json::from_value(data).unwrap();

    let debug = format!("{:?}", boot);
    assert!(
        !debug.contains("super-secret-token-xyz"),
        "CSRF leaked: {debug}"
    );
    assert!(debug.contains("[REDACTED]"));
}

#[test]
fn test_user_pii_redacted_in_debug() {
    let data = json!({
        "user": {
            "name": "johndoe@example.com",
            "email": "johndoe@example.com",
            "full_name": "John Doe",
            "roles": ["Admin"]
        }
    });
    let boot: FrappeBoot = serde_json::from_value(data).unwrap();

    let debug = format!("{:?}", boot);
    assert!(!debug.contains("johndoe@example.com"));
    assert!(!debug.contains("John Doe"));
}

#[test]
fn test_user_info_map_keys_redacted_in_debug() {
    let data = json!({
        "user_info": {
            "admin@example.com": {
                "email": "admin@example.com",
                "fullname": "Admin",
                "name": "admin@example.com"
            }
        }
    });
    let boot: FrappeBoot = serde_json::from_value(data).unwrap();

    let debug = format!("{:?}", boot);
    assert!(!debug.contains("admin@example.com"));
    assert!(debug.contains("user_info_count"));
}
