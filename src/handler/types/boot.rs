use crate::handler::types::secret::RedactedString;
use serde::Deserialize;
use std::collections::HashMap;
use std::fmt;

#[derive(Clone, Deserialize)]
pub struct FrappeBoot {
    #[serde(default)]
    pub user: BootUser,
    #[serde(default)]
    pub sitename: String,
    #[serde(default)]
    pub csrf_token: RedactedString,
    #[serde(default)]
    pub sysdefaults: SysDefaults,
    #[serde(default)]
    pub app_logo_url: Option<String>,
    #[serde(default)]
    pub home_page: Option<String>,

    #[serde(default)]
    pub allow_modules: Vec<String>,
    #[serde(default)]
    pub can_select: Vec<String>,
    #[serde(default)]
    pub can_create: Vec<String>,
    #[serde(default)]
    pub can_write: Vec<String>,
    #[serde(default)]
    pub can_read: Vec<String>,
    #[serde(default)]
    pub can_submit: Vec<String>,
    #[serde(default)]
    pub can_cancel: Vec<String>,
    #[serde(default)]
    pub can_delete: Vec<String>,
    #[serde(default)]
    pub can_get_report: Vec<String>,
    #[serde(default)]
    pub all_reports: HashMap<String, ReportMeta>,
    #[serde(default)]
    pub module_wise_workspaces: HashMap<String, Vec<String>>,
    #[serde(default)]
    pub dashboards: Vec<DashboardMeta>,
    #[serde(default)]
    pub single_types: Vec<String>,
    #[serde(default)]
    pub calendars: Vec<String>,
    #[serde(default)]
    pub treeviews: Vec<String>,
    #[serde(default)]
    pub module_app: HashMap<String, String>,
    #[serde(default)]
    pub app_data: Vec<AppData>,

    #[serde(default)]
    pub user_info: HashMap<String, BootUserInfo>,
    #[serde(default)]
    pub sidebar_pages: SidebarPages,
    #[serde(default)]
    pub navbar_settings: Option<NavbarSettings>,
    #[serde(default)]
    pub versions: HashMap<String, String>,
    #[serde(default)]
    pub lang_dict: HashMap<String, String>,
    #[serde(default)]
    pub lang: Option<String>,
    #[serde(default)]
    pub timezone_info: Option<serde_json::Value>,
    #[serde(default)]
    pub page_info: HashMap<String, PageInfo>,
    #[serde(default)]
    pub frequently_visited_links: Vec<FrequentLink>,
    #[serde(default)]
    pub developer_mode: i32,
    #[serde(default)]
    pub read_only: bool,
    #[serde(default)]
    pub socketio_port: Option<u16>,
    #[serde(default)]
    pub desk_settings: HashMap<String, serde_json::Value>,
    #[serde(default)]
    pub desk_theme: Option<String>,
}

impl fmt::Debug for FrappeBoot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FrappeBoot")
            .field("user", &self.user)
            .field("sitename", &self.sitename)
            .field("csrf_token", &self.csrf_token)
            .field("user_info_count", &self.user_info.len())
            .field("app_data_count", &self.app_data.len())
            .field("developer_mode", &self.developer_mode)
            .field("read_only", &self.read_only)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Deserialize, Default)]
pub struct BootUser {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub full_name: String,
    #[serde(default)]
    pub roles: Vec<String>,
    #[serde(default)]
    pub allow_modules: Vec<String>,
    #[serde(default)]
    pub user_type: String,
    #[serde(default)]
    pub permissions: HashMap<String, Vec<String>>,
    #[serde(default)]
    pub can_select: Vec<String>,
    #[serde(default)]
    pub can_create: Vec<String>,
    #[serde(default)]
    pub can_write: Vec<String>,
    #[serde(default)]
    pub can_read: Vec<String>,
    #[serde(default)]
    pub can_submit: Vec<String>,
    #[serde(default)]
    pub can_cancel: Vec<String>,
    #[serde(default)]
    pub can_delete: Vec<String>,
    #[serde(default)]
    pub can_get_report: Vec<String>,
    #[serde(default)]
    pub all_reports: HashMap<String, ReportMeta>,
}

impl fmt::Debug for BootUser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BootUser")
            .field("name", &"[REDACTED]")
            .field("email", &"[REDACTED]")
            .field("full_name", &"[REDACTED]")
            .field("user_type", &self.user_type)
            .field("roles", &self.roles)
            .field("permissions_count", &self.permissions.len())
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for BootUserInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BootUserInfo")
            .field("fullname", &"[REDACTED]")
            .field("name", &"[REDACTED]")
            .field("email", &"[REDACTED]")
            .field("image", &self.image.as_ref().map(|_| "[REDACTED]"))
            .field("time_zone", &self.time_zone)
            .finish()
    }
}
#[derive(Debug, Clone, Deserialize, Default)]
pub struct SysDefaults {
    #[serde(default)]
    pub default_app: Option<String>,
    #[serde(default)]
    pub time_zone: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ReportMeta {
    #[serde(default)]
    pub modified: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub ref_doctype: String,
    #[serde(default)]
    pub report_type: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DashboardMeta {
    pub name: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AppData {
    pub app_name: String,
    pub app_title: String,
    pub app_route: String,
    #[serde(default)]
    pub app_logo_url: serde_json::Value,
    #[serde(default)]
    pub modules: Vec<String>,
    #[serde(default)]
    pub workspaces: Vec<String>,
}

#[derive(Clone, Deserialize, Default)]
pub struct BootUserInfo {
    #[serde(default)]
    pub fullname: String,
    #[serde(default)]
    pub image: Option<String>,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub time_zone: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct SidebarPages {
    #[serde(default)]
    pub workspace_setup_completed: Option<i32>,
    #[serde(default)]
    pub pages: Vec<SidebarPage>,
    #[serde(default)]
    pub has_access: bool,
    #[serde(default)]
    pub has_create_access: bool,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct SidebarPage {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub for_user: Option<String>,
    #[serde(default)]
    pub parent_page: Option<String>,
    #[serde(default)]
    pub content: Option<String>,
    #[serde(default)]
    pub public: Option<i32>,
    #[serde(default)]
    pub module: Option<String>,
    #[serde(default)]
    pub icon: Option<String>,
    #[serde(default)]
    pub indicator_color: Option<String>,
    #[serde(default)]
    pub is_hidden: Option<i32>,
    #[serde(default)]
    pub app: Option<String>,
    #[serde(default)]
    pub r#type: Option<String>,
    #[serde(default)]
    pub link_type: Option<String>,
    #[serde(default)]
    pub link_to: Option<String>,
    #[serde(default)]
    pub external_link: Option<String>,
    #[serde(default)]
    pub label: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct NavbarSettings {
    #[serde(default)]
    pub settings_dropdown: Vec<NavbarItem>,
    #[serde(default)]
    pub help_dropdown: Vec<NavbarItem>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct NavbarItem {
    #[serde(default)]
    pub item_label: String,
    #[serde(default)]
    pub item_type: String,
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default)]
    pub route: Option<String>,
    #[serde(default)]
    pub hidden: Option<i32>,
    #[serde(default)]
    pub is_standard: Option<i32>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct PageInfo {
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub modified: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct FrequentLink {
    pub route: String,
    pub count: i32,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_csrf_token_not_in_debug() {
        let json = r#"{"csrf_token":"secret-csrf-token-xyz","sitename":"test"}"#;
        let boot: FrappeBoot = serde_json::from_str(json).unwrap();
        let debug = format!("{:?}", boot);
        assert!(!debug.contains("secret-csrf-token-xyz"));
        assert!(debug.contains("[REDACTED]"));
    }

    #[test]
    fn test_user_pii_not_in_debug() {
        let json = r#"{
            "user": {
                "name": "john.doe@example.com",
                "email": "john.doe@example.com",
                "full_name": "John Doe",
                "roles": ["System Manager"]
            }
        }"#;
        let boot: FrappeBoot = serde_json::from_str(json).unwrap();
        let debug = format!("{:?}", boot);
        assert!(!debug.contains("john.doe@example.com"));
        assert!(!debug.contains("John Doe"));
    }

    #[test]
    fn test_user_info_keys_not_in_debug() {
        let json = r#"{
            "user_info": {
                "admin@example.com": {"email": "admin@example.com", "fullname": "Admin"}
            }
        }"#;
        let boot: FrappeBoot = serde_json::from_str(json).unwrap();
        let debug = format!("{:?}", boot);
        assert!(!debug.contains("admin@example.com"));
    }
}
