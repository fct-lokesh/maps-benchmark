use std::{
    collections::HashMap,
    fmt,
    net::AddrParseError,
    num::{ParseFloatError, ParseIntError},
    str::FromStr,
};

use chrono::{DateTime, Utc};
use serde::{ser, Deserialize, Serialize};

use crate::collections::{
    ip_networks::{AsBytes, IpNetwork, IpNetworkBytesErr, IpNetworkErr},
    linearmaps::v2::{LinearMapError, LinearMapV2},
};

// -----------------------------
// Part 1 - NormalizedEvent
// -----------------------------
#[derive(Debug, Clone, Deserialize)]
pub struct NormalizedEvent {
    pub timestamp: DateTime<Utc>,
    pub vendor: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event_type: Option<String>,
    pub severity: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,

    // --------------------------------------------------------------------
    // FCT Unified Field Layer (EXTENSION)
    // NOTE: Existing fields are preserved; these are additive and optional.
    // Missing fields must remain null/undefined and MUST NOT hard-fail.
    // --------------------------------------------------------------------
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_time: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subcategory: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dataset: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ingest_time: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub syslog_timestamp: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_subtype: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_component: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_occurrence: Option<String>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_domain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_group: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_result: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_provider: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_agent: Option<String>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub src_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub src_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub src_mac: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub src_country: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub src_user: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_hostname: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_country_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_city: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_latitude: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_longitude: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_asn: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_org: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_zone: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_zone_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_interface: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_interface_display: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_vlan: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nat_src_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nat_src_port: Option<u16>,

    // FCT canonical destination naming: dst_*
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_mac: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_hostname: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_country: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_country_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_city: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_latitude: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_longitude: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_asn: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_org: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_user: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_zone: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_interface: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_vlan: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nat_dst_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nat_dst_port: Option<u16>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub direction: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes_in: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes_out: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub packets_in: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub packets_out: Option<u64>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_flags: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application_category: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application_risk: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application_tech: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_resolution_method: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_cloud: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_id: Option<String>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub process: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process_id: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_exec: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_cmd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_hash_md5: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_hash_sha1: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_hash_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_start: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process_end: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_process: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_process_id: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_exec: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_cmd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_hash_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_hash: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_ext: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_owner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_hash_md5: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_hash_sha1: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_hash_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_created: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_modified: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_accessed: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_inode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub registry_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub registry_value: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registry_data: Option<String>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_agent: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub referrer: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url_domain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url_query: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_method: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_user_agent: Option<String>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns_query: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns_response: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ns_query: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_answer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_answer_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_ttl: Option<String>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth_method: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth_protocol: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub login_type: Option<String>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub cloud_provider: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cloud_service: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cloud_region: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cloud_account_id: Option<String>,

    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloud_project_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloud_resource: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloud_action: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloud_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloud_user: Option<String>,

    // Firewall / Policy
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_category: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_section: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_action: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fw_rule_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nat_rule_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nat_rule_name: Option<String>,

    // Host / Device
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_mac: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_os: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_os_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_serial: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_cpu: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_ram_gb: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_last_shutdown: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asset_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asset_group: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_vendor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_product: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_manufacturer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_cluster_role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_cluster_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub heartbeat_status: Option<String>,

    // Endpoint security
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_actor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub malware_family: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub malware_category: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub malware_classification: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mitre_tactic: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mitre_technique: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mitre_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quarantine_action: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quarantine_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_suspicious: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_malicious: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence_score: Option<f64>,

    // System logs
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sys_event_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sys_event_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub syslog_level: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub winlog_channel: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub winlog_eventdata: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_state: Option<String>,

    // Application logs
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_component: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_env: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub span_id: Option<String>,

    // Server health
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage_gb: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_gb: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ingest_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ingest_last_seen: Option<DateTime<Utc>>,

    // Email security
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email_from: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email_to: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email_subject: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email_sender_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email_reply_to: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email_score: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email_action: Option<String>,

    // VPN / Auth gateway
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vpn_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vpn_group: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vpn_user: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vpn_protocol: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vpn_session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vpn_duration: Option<u64>,

    // Extra / vendor fallback (MANDATORY)
    // NOTE: These are dedicated “first 4 unknowns” slots. We never overwrite a populated ext*.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ext1: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ext1_label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ext2: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ext2_label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ext3: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ext3_label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ext4: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ext4_label: Option<String>,

    #[serde(flatten)]
    pub extracted_fields: HashMap<String, String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub raw_message: String,
}

use std::net::IpAddr;

// =====================================================================
// 2. CUSTOM SERDE ERROR IMPLEMENTATION
// =====================================================================

#[derive(Debug)]
pub enum Error {
    Message(String),
    LinearMap(LinearMapError),
    Unsupported(&'static str),
}

impl ser::Error for Error {
    fn custom<T: fmt::Display>(msg: T) -> Self {
        Error::Message(msg.to_string())
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Message(msg) => write!(f, "{}", msg),
            Error::LinearMap(e) => write!(f, "LinearMap Error: {:?}", e),
            Error::Unsupported(msg) => write!(f, "Unsupported type: {}", msg),
        }
    }
}

impl std::error::Error for Error {}

// =====================================================================
// 3. MAIN ENTRY FUNCTION
// =====================================================================

/// Serializes any valid struct into a flat `LinearMapV2`
pub fn to_linear_map<T>(value: &T) -> Result<LinearMapV2, Error>
where
    T: Serialize,
{
    let mut map = LinearMapV2::new();
    let serializer = StructToLinearMapSerializer { map: &mut map };
    value.serialize(serializer)?;
    Ok(map)
}

// =====================================================================
// 4. ROOT SERIALIZER (Rejects everything except Structs)
// =====================================================================

pub struct StructToLinearMapSerializer<'a> {
    map: &'a mut LinearMapV2,
}

impl<'a> ser::Serializer for StructToLinearMapSerializer<'a> {
    type Ok = ();
    type Error = Error;

    type SerializeSeq = ser::Impossible<(), Error>;
    type SerializeTuple = ser::Impossible<(), Error>;
    type SerializeTupleStruct = ser::Impossible<(), Error>;
    type SerializeTupleVariant = ser::Impossible<(), Error>;
    type SerializeMap = ser::Impossible<(), Error>;
    type SerializeStruct = StructWalker<'a>;
    type SerializeStructVariant = ser::Impossible<(), Error>;

    fn serialize_struct(
        self,
        _name: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeStruct, Self::Error> {
        Ok(StructWalker { map: self.map })
    }

    // Reject primitives at the root level (we expect a Struct)
    fn serialize_bool(self, _: bool) -> Result<(), Error> {
        Err(Error::Unsupported("Root must be struct"))
    }
    fn serialize_i8(self, _: i8) -> Result<(), Error> {
        Err(Error::Unsupported("Root must be struct"))
    }
    fn serialize_i16(self, _: i16) -> Result<(), Error> {
        Err(Error::Unsupported("Root must be struct"))
    }
    fn serialize_i32(self, _: i32) -> Result<(), Error> {
        Err(Error::Unsupported("Root must be struct"))
    }
    fn serialize_i64(self, _: i64) -> Result<(), Error> {
        Err(Error::Unsupported("Root must be struct"))
    }
    fn serialize_u8(self, _: u8) -> Result<(), Error> {
        Err(Error::Unsupported("Root must be struct"))
    }
    fn serialize_u16(self, _: u16) -> Result<(), Error> {
        Err(Error::Unsupported("Root must be struct"))
    }
    fn serialize_u32(self, _: u32) -> Result<(), Error> {
        Err(Error::Unsupported("Root must be struct"))
    }
    fn serialize_u64(self, _: u64) -> Result<(), Error> {
        Err(Error::Unsupported("Root must be struct"))
    }
    fn serialize_f32(self, _: f32) -> Result<(), Error> {
        Err(Error::Unsupported("Root must be struct"))
    }
    fn serialize_f64(self, _: f64) -> Result<(), Error> {
        Err(Error::Unsupported("Root must be struct"))
    }
    fn serialize_char(self, _: char) -> Result<(), Error> {
        Err(Error::Unsupported("Root must be struct"))
    }
    fn serialize_str(self, _: &str) -> Result<(), Error> {
        Err(Error::Unsupported("Root must be struct"))
    }
    fn serialize_bytes(self, _: &[u8]) -> Result<(), Error> {
        Err(Error::Unsupported("Root must be struct"))
    }
    fn serialize_none(self) -> Result<(), Error> {
        Err(Error::Unsupported("Root must be struct"))
    }
    fn serialize_some<T: ?Sized + Serialize>(self, _: &T) -> Result<(), Error> {
        Err(Error::Unsupported("Root must be struct"))
    }
    fn serialize_unit(self) -> Result<(), Error> {
        Err(Error::Unsupported("Root must be struct"))
    }
    fn serialize_unit_struct(self, _: &'static str) -> Result<(), Error> {
        Err(Error::Unsupported("Root must be struct"))
    }
    fn serialize_unit_variant(self, _: &'static str, _: u32, _: &'static str) -> Result<(), Error> {
        Err(Error::Unsupported("Root must be struct"))
    }
    fn serialize_newtype_struct<T: ?Sized + Serialize>(
        self,
        _: &'static str,
        value: &T,
    ) -> Result<(), Error> {
        value.serialize(self)
    }
    fn serialize_newtype_variant<T: ?Sized + Serialize>(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: &T,
    ) -> Result<(), Error> {
        Err(Error::Unsupported("Root must be struct"))
    }
    fn serialize_seq(self, _: Option<usize>) -> Result<Self::SerializeSeq, Error> {
        Err(Error::Unsupported("Root must be struct"))
    }
    fn serialize_tuple(self, _: usize) -> Result<Self::SerializeTuple, Error> {
        Err(Error::Unsupported("Root must be struct"))
    }
    fn serialize_tuple_struct(
        self,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeTupleStruct, Error> {
        Err(Error::Unsupported("Root must be struct"))
    }
    fn serialize_tuple_variant(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeTupleVariant, Error> {
        Err(Error::Unsupported("Root must be struct"))
    }
    fn serialize_map(self, _: Option<usize>) -> Result<Self::SerializeMap, Error> {
        Err(Error::Unsupported("Root must be struct"))
    }
    fn serialize_struct_variant(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeStructVariant, Error> {
        Err(Error::Unsupported("Root must be struct"))
    }
}

// =====================================================================
// 5. STRUCT WALKER (Iterates fields, extracts keys)
// =====================================================================

pub struct StructWalker<'a> {
    map: &'a mut LinearMapV2,
}

impl<'a> ser::SerializeStruct for StructWalker<'a> {
    type Ok = ();
    type Error = Error;

    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), Self::Error> {
        // Evaluate the field's binary representation using ValueSerializer
        if let Some(binary_value) = value.serialize(ValueSerializer)? {
            // Append to linear map. Key is directly cast to bytes.
            self.map.append(key.as_bytes(), &binary_value).map_err(Error::LinearMap)?;
        }
        Ok(())
    }

    fn end(self) -> Result<Self::Ok, Self::Error> {
        Ok(())
    }
}

// =====================================================================
// 6. VALUE SERIALIZER (Turns Primitives into Vec<u8>)
// =====================================================================
// Returns Option<Vec<u8>>. `None` indicates the field was `Option::None`
// and should be completely skipped.

#[derive(Clone, Copy)]
pub struct ValueSerializer;

impl ser::Serializer for ValueSerializer {
    type Ok = Option<Vec<u8>>;
    type Error = Error;

    type SerializeSeq = ser::Impossible<Self::Ok, Error>;
    type SerializeTuple = ser::Impossible<Self::Ok, Error>;
    type SerializeTupleStruct = ser::Impossible<Self::Ok, Error>;
    type SerializeTupleVariant = ser::Impossible<Self::Ok, Error>;
    type SerializeMap = ser::Impossible<Self::Ok, Error>;
    type SerializeStruct = ser::Impossible<Self::Ok, Error>;
    type SerializeStructVariant = ser::Impossible<Self::Ok, Error>;

    fn serialize_bool(self, v: bool) -> Result<Self::Ok, Self::Error> {
        Ok(Some(vec![if v { 1 } else { 0 }]))
    }

    fn serialize_i8(self, v: i8) -> Result<Self::Ok, Self::Error> {
        Ok(Some(v.to_le_bytes().to_vec()))
    }
    fn serialize_i16(self, v: i16) -> Result<Self::Ok, Self::Error> {
        Ok(Some(v.to_le_bytes().to_vec()))
    }
    fn serialize_i32(self, v: i32) -> Result<Self::Ok, Self::Error> {
        Ok(Some(v.to_le_bytes().to_vec()))
    }
    fn serialize_i64(self, v: i64) -> Result<Self::Ok, Self::Error> {
        Ok(Some(v.to_le_bytes().to_vec()))
    }
    fn serialize_i128(self, v: i128) -> Result<Self::Ok, Self::Error> {
        Ok(Some(v.to_le_bytes().to_vec()))
    }
    fn serialize_u8(self, v: u8) -> Result<Self::Ok, Self::Error> {
        Ok(Some(vec![v]))
    }
    fn serialize_u16(self, v: u16) -> Result<Self::Ok, Self::Error> {
        Ok(Some(v.to_le_bytes().to_vec()))
    }
    fn serialize_u32(self, v: u32) -> Result<Self::Ok, Self::Error> {
        Ok(Some(v.to_le_bytes().to_vec()))
    }
    fn serialize_u64(self, v: u64) -> Result<Self::Ok, Self::Error> {
        Ok(Some(v.to_le_bytes().to_vec()))
    }
    fn serialize_u128(self, v: u128) -> Result<Self::Ok, Self::Error> {
        Ok(Some(v.to_le_bytes().to_vec()))
    }
    fn serialize_f32(self, v: f32) -> Result<Self::Ok, Self::Error> {
        Ok(Some(v.to_le_bytes().to_vec()))
    }
    fn serialize_f64(self, v: f64) -> Result<Self::Ok, Self::Error> {
        Ok(Some(v.to_le_bytes().to_vec()))
    }

    fn serialize_char(self, v: char) -> Result<Self::Ok, Self::Error> {
        let mut b = [0; 4];
        Ok(Some(v.encode_utf8(&mut b).as_bytes().to_vec()))
    }

    fn serialize_str(self, v: &str) -> Result<Self::Ok, Self::Error> {
        // HACK/MAGIC: Since IpAddr and DateTime stringify themselves via Serde natively,
        // intercept those exact string representations here, parse them, and dump binary.

        // Check 1: Is it an IP Address?
        if let Ok(ip) = v.parse::<IpAddr>() {
            match ip {
                IpAddr::V4(ipv4) => return Ok(Some(ipv4.octets().to_vec())),
                IpAddr::V6(ipv6) => return Ok(Some(ipv6.octets().to_vec())),
            }
        }

        // Check 2: Is it a DateTime? (Chrono serializes to RFC3339 string by default)
        if let Ok(dt) = v.parse::<DateTime<Utc>>() {
            return Ok(Some(dt.timestamp_millis().to_le_bytes().to_vec()));
        }

        // Fallback: It's just a regular string. UTF-8 bytes.
        Ok(Some(v.as_bytes().to_vec()))
    }

    fn serialize_bytes(self, v: &[u8]) -> Result<Self::Ok, Self::Error> {
        Ok(Some(v.to_vec()))
    }

    fn serialize_none(self) -> Result<Self::Ok, Self::Error> {
        // Key Requirement: Skip None automatically
        Ok(None)
    }

    fn serialize_some<T: ?Sized + Serialize>(self, value: &T) -> Result<Self::Ok, Self::Error> {
        // Forward the actual value back through the serializer
        value.serialize(self)
    }

    fn serialize_unit(self) -> Result<Self::Ok, Self::Error> {
        // Skip units/empty values
        Ok(None)
    }

    fn serialize_unit_struct(self, _name: &'static str) -> Result<Self::Ok, Self::Error> {
        Ok(None)
    }

    fn serialize_unit_variant(
        self,
        _name: &'static str,
        _variant_index: u32,
        variant: &'static str,
    ) -> Result<Self::Ok, Self::Error> {
        // Standard enums fallback to string representations
        Ok(Some(variant.as_bytes().to_vec()))
    }

    fn serialize_newtype_struct<T: ?Sized + Serialize>(
        self,
        _name: &'static str,
        value: &T,
    ) -> Result<Self::Ok, Self::Error> {
        value.serialize(self)
    }

    // Nested structures or sequences are forbidden in flat LinearMap mapping
    fn serialize_newtype_variant<T: ?Sized + Serialize>(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: &T,
    ) -> Result<Self::Ok, Self::Error> {
        Err(Error::Unsupported("Nested types"))
    }
    fn serialize_seq(self, _: Option<usize>) -> Result<Self::SerializeSeq, Self::Error> {
        Err(Error::Unsupported("Sequences"))
    }
    fn serialize_tuple(self, _: usize) -> Result<Self::SerializeTuple, Self::Error> {
        Err(Error::Unsupported("Tuples"))
    }
    fn serialize_tuple_struct(
        self,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeTupleStruct, Self::Error> {
        Err(Error::Unsupported("Tuple Structs"))
    }
    fn serialize_tuple_variant(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeTupleVariant, Self::Error> {
        Err(Error::Unsupported("Tuple Variants"))
    }
    fn serialize_map(self, _: Option<usize>) -> Result<Self::SerializeMap, Self::Error> {
        Err(Error::Unsupported("Maps"))
    }
    fn serialize_struct(
        self,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeStruct, Self::Error> {
        Err(Error::Unsupported("Nested Structs"))
    }
    fn serialize_struct_variant(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeStructVariant, Self::Error> {
        Err(Error::Unsupported("Struct Variants"))
    }
}

impl Default for NormalizedEvent {
    fn default() -> Self {
        Self {
            timestamp: Utc::now(),
            vendor: String::new(),
            product: None,
            event_type: None,
            severity: "info".to_string(),
            event_code: None,
            action: None,
            status: None,

            event_time: None,
            event_id: None,
            category: None,
            subcategory: None,
            outcome: None,
            reason: None,
            module: None,
            dataset: None,
            source_type: None,
            ingest_time: None,
            syslog_timestamp: None,
            gateway: None,
            tenant: None,
            log_type: None,
            log_subtype: None,
            log_component: None,
            event_occurrence: None,

            user: None,
            user_id: None,
            domain: None,
            group: None,
            user_name: None,
            user_email: None,
            user_role: None,
            user_domain: None,
            user_group: None,
            auth_type: None,
            auth_result: None,
            auth_provider: None,
            auth_agent: None,

            src_ip: None,
            src_port: None,
            src_mac: None,
            src_country: None,
            src_user: None,
            src_hostname: None,
            src_country_code: None,
            src_city: None,
            src_latitude: None,
            src_longitude: None,
            src_asn: None,
            src_org: None,
            src_zone: None,
            src_zone_type: None,
            src_interface: None,
            src_interface_display: None,
            src_vlan: None,
            nat_src_ip: None,
            nat_src_port: None,

            dst_ip: None,
            dst_port: None,
            dst_mac: None,
            dst_hostname: None,
            dst_country: None,
            dst_country_code: None,
            dst_city: None,
            dst_latitude: None,
            dst_longitude: None,
            dst_asn: None,
            dst_org: None,
            dst_user: None,
            dst_zone: None,
            dst_interface: None,
            dst_vlan: None,
            nat_dst_ip: None,
            nat_dst_port: None,

            protocol: None,
            protocol_version: None,
            direction: None,
            interface: None,
            bytes_in: None,
            bytes_out: None,
            packets_in: None,
            packets_out: None,
            session_id: None,
            duration: None,
            tcp_flags: None,
            connection_status: None,
            application: None,
            application_category: None,
            application_risk: None,
            application_tech: None,
            app_resolution_method: None,
            app_cloud: None,

            process: None,
            process_id: None,
            process_name: None,
            process_path: None,
            process_exec: None,
            process_cmd: None,
            process_hash_md5: None,
            process_hash_sha1: None,
            process_hash_sha256: None,
            process_start: None,
            process_end: None,

            parent_process: None,
            parent_process_id: None,
            parent_id: None,
            parent_name: None,
            parent_path: None,
            parent_exec: None,
            parent_cmd: None,
            parent_hash_sha256: None,

            command: None,
            file_path: None,
            file_hash: None,
            file_name: None,
            file_ext: None,
            file_size: None,
            file_owner: None,
            file_hash_md5: None,
            file_hash_sha1: None,
            file_hash_sha256: None,
            file_created: None,
            file_modified: None,
            file_accessed: None,
            file_inode: None,

            registry_key: None,
            registry_value: None,
            registry_data: None,

            url: None,
            method: None,
            user_agent: None,
            referrer: None,
            url_domain: None,
            url_path: None,
            url_query: None,
            http_method: None,
            http_status: None,
            http_user_agent: None,

            dns_query: None,
            dns_type: None,
            dns_response: None,
            ns_query: None,
            dns_answer: None,
            dns_answer_ip: None,
            dns_ttl: None,

            auth_method: None,
            auth_protocol: None,
            login_type: None,

            cloud_provider: None,
            cloud_service: None,
            cloud_region: None,
            cloud_account_id: None,
            cloud_project_id: None,
            cloud_resource: None,
            cloud_action: None,
            cloud_status: None,
            cloud_user: None,

            rule_id: None,
            rule_name: None,
            rule_category: None,
            rule_type: None,
            rule_section: None,
            rule_version: None,
            rule_action: None,
            policy_id: None,
            policy_name: None,
            fw_rule_path: None,
            nat_rule_id: None,
            nat_rule_name: None,

            host_id: None,
            hostname: None,
            host_ip: None,
            host_mac: None,
            host_os: None,
            host_os_version: None,
            host_type: None,
            host_model: None,
            host_serial: None,
            host_cpu: None,
            host_ram_gb: None,
            host_last_shutdown: None,
            agent_id: None,
            agent_version: None,
            agent_type: None,
            asset_id: None,
            asset_group: None,
            device_vendor: None,
            device_product: None,
            device_version: None,
            device_manufacturer: None,
            host_cluster_role: None,
            host_cluster_name: None,
            heartbeat_status: None,

            event_source: None,
            event_actor: None,
            event_target: None,
            malware_family: None,
            malware_category: None,
            malware_classification: None,
            mitre_tactic: None,
            mitre_technique: None,
            mitre_id: None,
            quarantine_action: None,
            quarantine_path: None,
            is_suspicious: None,
            is_malicious: None,
            confidence_score: None,

            sys_event_id: None,
            sys_event_name: None,
            syslog_level: None,
            winlog_channel: None,
            winlog_eventdata: None,
            service_name: None,
            service_path: None,
            service_state: None,

            app_name: None,
            app_version: None,
            app_component: None,
            app_message: None,
            app_env: None,
            app_id: None,
            trace_id: None,
            span_id: None,

            usage_gb: None,
            total_gb: None,
            ingest_status: None,
            ingest_last_seen: None,

            email_from: None,
            email_to: None,
            email_subject: None,
            email_sender_ip: None,
            email_reply_to: None,
            email_score: None,
            email_action: None,

            vpn_ip: None,
            vpn_group: None,
            vpn_user: None,
            vpn_protocol: None,
            vpn_session_id: None,
            vpn_duration: None,

            ext1: None,
            ext1_label: None,
            ext2: None,
            ext2_label: None,
            ext3: None,
            ext3_label: None,
            ext4: None,
            ext4_label: None,

            extracted_fields: HashMap::new(),
            raw_message: String::new(),
        }
    }
}

#[derive(Debug)]
pub enum LMV2SerError {
    Overflow,

    StrParseErr,

    IntParseErr(ParseIntError),

    FloatParseErr(ParseFloatError),

    IpParseErr(AddrParseError),

    CidrInvalidToken,

    InvalidLength,

    InvalidIpVersion,

    InvalidSubnet,
}

impl fmt::Display for LMV2SerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LMV2SerError::Overflow => write!(f, "overflow occurred"),

            LMV2SerError::StrParseErr => write!(f, "string parse error"),

            LMV2SerError::IntParseErr(err) => {
                write!(f, "integer parse error: {:?}", err)
            },

            LMV2SerError::FloatParseErr(err) => {
                write!(f, "float parse error: {:?}", err)
            },

            LMV2SerError::IpParseErr(err) => {
                write!(f, "ip parse error: {:?}", err)
            },

            LMV2SerError::CidrInvalidToken => {
                write!(f, "invalid CIDR token")
            },

            LMV2SerError::InvalidLength => {
                write!(f, "invalid length")
            },

            LMV2SerError::InvalidIpVersion => {
                write!(f, "invalid IP version")
            },

            LMV2SerError::InvalidSubnet => {
                write!(f, "invalid subnet")
            },
        }
    }
}

impl std::error::Error for LMV2SerError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            LMV2SerError::IntParseErr(err) => Some(err),
            LMV2SerError::FloatParseErr(err) => Some(err),
            LMV2SerError::IpParseErr(err) => Some(err),
            _ => None,
        }
    }
}

// ------------------------------------------------
// FROM IMPLS
// ------------------------------------------------

impl From<ParseIntError> for LMV2SerError {
    #[inline(always)]
    fn from(value: ParseIntError) -> Self {
        Self::IntParseErr(value)
    }
}

impl From<ParseFloatError> for LMV2SerError {
    #[inline(always)]
    fn from(value: ParseFloatError) -> Self {
        Self::FloatParseErr(value)
    }
}

impl From<AddrParseError> for LMV2SerError {
    #[inline(always)]
    fn from(value: AddrParseError) -> Self {
        Self::IpParseErr(value)
    }
}

impl From<IpNetworkErr> for LMV2SerError {
    #[inline(always)]
    fn from(value: IpNetworkErr) -> Self {
        match value {
            IpNetworkErr::IntParseError(e) => Self::IntParseErr(e),

            IpNetworkErr::AddrParseError(e) => Self::IpParseErr(e),

            IpNetworkErr::CidrInvalidToken => Self::CidrInvalidToken,
        }
    }
}

impl From<IpNetworkBytesErr> for LMV2SerError {
    #[inline(always)]
    fn from(value: IpNetworkBytesErr) -> Self {
        match value {
            IpNetworkBytesErr::InvalidLength => Self::InvalidLength,

            IpNetworkBytesErr::InvalidIpVersion => Self::InvalidIpVersion,

            IpNetworkBytesErr::InvalidSubnet => Self::InvalidSubnet,
        }
    }
}

impl From<LinearMapError> for LMV2SerError {
    fn from(_: LinearMapError) -> Self {
        Self::Overflow
    }
}

impl NormalizedEvent {
    pub fn to_lm(&self) -> Result<LinearMapV2, LMV2SerError> {
        let mut map = LinearMapV2::new();
        // ----------------- Section 1---------------------

        // ------------------------------------------------
        // REQUIRED
        // ------------------------------------------------

        Self::map_option_ts(&mut map, b"timestamp", &Some(self.timestamp))?;

        map.append(b"vendor", self.vendor.as_bytes())?;

        map.append(b"severity", self.severity.as_bytes())?;

        // ------------------------------------------------
        // OPTIONAL
        // ------------------------------------------------

        Self::map_option_str(&mut map, b"product", &self.product)?;

        Self::map_option_str(&mut map, b"event_type", &self.event_type)?;

        Self::map_option_str(&mut map, b"event_code", &self.event_code)?;

        Self::map_option_str(&mut map, b"action", &self.action)?;

        Self::map_option_str(&mut map, b"status", &self.status)?;

        // ------------------------------------------------
        // ------------------ Section 2 -------------------

        // ------------------------------------------------
        // FCT Unified Field Layer
        // ------------------------------------------------

        Self::map_option_ts(&mut map, b"event_time", &self.event_time)?;

        Self::map_option_su64(&mut map, b"event_id", &self.event_id)?;

        Self::map_option_str(&mut map, b"category", &self.category)?;

        Self::map_option_str(&mut map, b"subcategory", &self.subcategory)?;

        Self::map_option_str(&mut map, b"outcome", &self.outcome)?;

        Self::map_option_str(&mut map, b"reason", &self.reason)?;

        Self::map_option_str(&mut map, b"module", &self.module)?;

        Self::map_option_str(&mut map, b"dataset", &self.dataset)?;

        Self::map_option_str(&mut map, b"source_type", &self.source_type)?;

        Self::map_option_ts(&mut map, b"ingest_time", &self.ingest_time)?;

        Self::map_option_str(&mut map, b"syslog_timestamp", &self.syslog_timestamp)?;

        Self::map_option_str(&mut map, b"gateway", &self.gateway)?;

        Self::map_option_str(&mut map, b"tenant", &self.tenant)?;

        Self::map_option_str(&mut map, b"log_type", &self.log_type)?;

        Self::map_option_str(&mut map, b"log_subtype", &self.log_subtype)?;

        Self::map_option_str(&mut map, b"log_component", &self.log_component)?;

        Self::map_option_su64(&mut map, b"event_occurrence", &self.event_occurrence)?;

        // ------------------------------------------------
        // USER
        // ------------------------------------------------

        Self::map_option_str(&mut map, b"user", &self.user)?;

        Self::map_option_str(&mut map, b"user_id", &self.user_id)?;

        Self::map_option_str(&mut map, b"domain", &self.domain)?;

        Self::map_option_str(&mut map, b"group", &self.group)?;

        // ------------------------------------------------
        // USER DETAILS
        // ------------------------------------------------

        Self::map_option_str(&mut map, b"user_name", &self.user_name)?;

        Self::map_option_str(&mut map, b"user_email", &self.user_email)?;

        Self::map_option_str(&mut map, b"user_role", &self.user_role)?;

        Self::map_option_str(&mut map, b"user_domain", &self.user_domain)?;

        Self::map_option_str(&mut map, b"user_group", &self.user_group)?;

        // ------------------------------------------------
        // AUTH
        // ------------------------------------------------

        Self::map_option_str(&mut map, b"auth_type", &self.auth_type)?;

        Self::map_option_str(&mut map, b"auth_result", &self.auth_result)?;

        Self::map_option_str(&mut map, b"auth_provider", &self.auth_provider)?;

        Self::map_option_str(&mut map, b"auth_agent", &self.auth_agent)?;

        // ------------------------------------------------
        // SOURCE
        // ------------------------------------------------

        Self::map_option_ip(&mut map, b"src_ip", &self.src_ip)?;

        Self::map_option_u16(&mut map, b"src_port", &self.src_port)?;

        Self::map_option_str(&mut map, b"src_mac", &self.src_mac)?;

        Self::map_option_str(&mut map, b"src_country", &self.src_country)?;

        Self::map_option_str(&mut map, b"src_user", &self.src_user)?;

        // ------------------------------------------------
        // SOURCE GEO / NETWORK
        // ------------------------------------------------

        Self::map_option_str(&mut map, b"src_hostname", &self.src_hostname)?;

        Self::map_option_str(&mut map, b"src_country_code", &self.src_country_code)?;

        Self::map_option_str(&mut map, b"src_city", &self.src_city)?;

        Self::map_option_f64(&mut map, b"src_latitude", &self.src_latitude)?;

        Self::map_option_f64(&mut map, b"src_longitude", &self.src_longitude)?;

        Self::map_option_u64(&mut map, b"src_asn", &self.src_asn)?;

        Self::map_option_str(&mut map, b"src_org", &self.src_org)?;

        Self::map_option_str(&mut map, b"src_zone", &self.src_zone)?;

        Self::map_option_str(&mut map, b"src_zone_type", &self.src_zone_type)?;

        Self::map_option_str(&mut map, b"src_interface", &self.src_interface)?;

        Self::map_option_str(&mut map, b"src_interface_display", &self.src_interface_display)?;

        Self::map_option_str(&mut map, b"src_vlan", &self.src_vlan)?;

        Self::map_option_ip(&mut map, b"nat_src_ip", &self.nat_src_ip)?;

        Self::map_option_u16(&mut map, b"nat_src_port", &self.nat_src_port)?;

        // ------------------------------------------------
        // DESTINATION
        // ------------------------------------------------

        Self::map_option_ip(&mut map, b"dst_ip", &self.dst_ip)?;

        Self::map_option_u16(&mut map, b"dst_port", &self.dst_port)?;

        Self::map_option_str(&mut map, b"dst_mac", &self.dst_mac)?;

        Self::map_option_str(&mut map, b"dst_hostname", &self.dst_hostname)?;

        Self::map_option_str(&mut map, b"dst_country", &self.dst_country)?;

        Self::map_option_str(&mut map, b"dst_country_code", &self.dst_country_code)?;

        Self::map_option_str(&mut map, b"dst_city", &self.dst_city)?;

        Self::map_option_f64(&mut map, b"dst_latitude", &self.dst_latitude)?;

        Self::map_option_f64(&mut map, b"dst_longitude", &self.dst_longitude)?;

        Self::map_option_u64(&mut map, b"dst_asn", &self.dst_asn)?;

        Self::map_option_str(&mut map, b"dst_org", &self.dst_org)?;

        Self::map_option_str(&mut map, b"dst_user", &self.dst_user)?;

        Self::map_option_str(&mut map, b"dst_zone", &self.dst_zone)?;

        Self::map_option_str(&mut map, b"dst_interface", &self.dst_interface)?;

        Self::map_option_str(&mut map, b"dst_vlan", &self.dst_vlan)?;

        Self::map_option_ip(&mut map, b"nat_dst_ip", &self.nat_dst_ip)?;

        Self::map_option_u16(&mut map, b"nat_dst_port", &self.nat_dst_port)?;

        // ------------------------------------------------
        // NETWORK / TRANSPORT
        // ------------------------------------------------

        Self::map_option_str(&mut map, b"protocol", &self.protocol)?;

        Self::map_option_str(&mut map, b"protocol_version", &self.protocol_version)?;

        Self::map_option_str(&mut map, b"direction", &self.direction)?;

        Self::map_option_str(&mut map, b"interface", &self.interface)?;

        Self::map_option_u64(&mut map, b"bytes_in", &self.bytes_in)?;

        Self::map_option_u64(&mut map, b"bytes_out", &self.bytes_out)?;

        Self::map_option_u64(&mut map, b"packets_in", &self.packets_in)?;

        Self::map_option_u64(&mut map, b"packets_out", &self.packets_out)?;

        // ------------------------------------------------
        // SESSION
        // ------------------------------------------------

        Self::map_option_str(&mut map, b"session_id", &self.session_id)?;

        Self::map_option_u64(&mut map, b"duration", &self.duration)?;

        Self::map_option_str(&mut map, b"tcp_flags", &self.tcp_flags)?;

        Self::map_option_str(&mut map, b"connection_status", &self.connection_status)?;

        // ------------------------------------------------
        // APPLICATION
        // ------------------------------------------------

        Self::map_option_str(&mut map, b"application", &self.application)?;

        Self::map_option_str(&mut map, b"application_category", &self.application_category)?;

        Self::map_option_str(&mut map, b"application_risk", &self.application_risk)?;

        Self::map_option_str(&mut map, b"application_tech", &self.application_tech)?;

        Self::map_option_str(&mut map, b"app_resolution_method", &self.app_resolution_method)?;

        Self::map_option_str(&mut map, b"app_cloud", &self.app_cloud)?;

        Self::map_option_str(&mut map, b"app_id", &self.app_id)?;

        // ------------------------------------------------
        // PROCESS
        // ------------------------------------------------

        Self::map_option_str(&mut map, b"process", &self.process)?;

        Self::map_option_u32(&mut map, b"process_id", &self.process_id)?;

        Self::map_option_str(&mut map, b"process_name", &self.process_name)?;

        Self::map_option_str(&mut map, b"process_path", &self.process_path)?;

        Self::map_option_str(&mut map, b"process_exec", &self.process_exec)?;

        Self::map_option_str(&mut map, b"process_cmd", &self.process_cmd)?;

        Self::map_option_str(&mut map, b"process_hash_md5", &self.process_hash_md5)?;

        Self::map_option_str(&mut map, b"process_hash_sha1", &self.process_hash_sha1)?;

        Self::map_option_str(&mut map, b"process_hash_sha256", &self.process_hash_sha256)?;

        Self::map_option_ts(&mut map, b"process_start", &self.process_start)?;

        Self::map_option_ts(&mut map, b"process_end", &self.process_end)?;

        // ------------------------------------------------
        // PARENT PROCESS
        // ------------------------------------------------

        Self::map_option_str(&mut map, b"parent_process", &self.parent_process)?;

        Self::map_option_u32(&mut map, b"parent_process_id", &self.parent_process_id)?;

        Self::map_option_str(&mut map, b"parent_id", &self.parent_id)?;

        Self::map_option_str(&mut map, b"parent_name", &self.parent_name)?;

        Self::map_option_str(&mut map, b"parent_path", &self.parent_path)?;

        Self::map_option_str(&mut map, b"parent_exec", &self.parent_exec)?;

        Self::map_option_str(&mut map, b"parent_cmd", &self.parent_cmd)?;

        Self::map_option_str(&mut map, b"parent_hash_sha256", &self.parent_hash_sha256)?;

        // ------------------------------------------------
        // COMMAND / FILE
        // ------------------------------------------------

        Self::map_option_str(&mut map, b"command", &self.command)?;

        Self::map_option_str(&mut map, b"file_path", &self.file_path)?;

        Self::map_option_str(&mut map, b"file_hash", &self.file_hash)?;

        Self::map_option_str(&mut map, b"file_name", &self.file_name)?;

        Self::map_option_str(&mut map, b"file_ext", &self.file_ext)?;

        Self::map_option_u64(&mut map, b"file_size", &self.file_size)?;

        Self::map_option_str(&mut map, b"file_owner", &self.file_owner)?;

        Self::map_option_str(&mut map, b"file_hash_md5", &self.file_hash_md5)?;

        Self::map_option_str(&mut map, b"file_hash_sha1", &self.file_hash_sha1)?;

        Self::map_option_str(&mut map, b"file_hash_sha256", &self.file_hash_sha256)?;

        Self::map_option_ts(&mut map, b"file_created", &self.file_created)?;

        Self::map_option_ts(&mut map, b"file_modified", &self.file_modified)?;

        Self::map_option_ts(&mut map, b"file_accessed", &self.file_accessed)?;

        Self::map_option_str(&mut map, b"file_inode", &self.file_inode)?;

        // ------------------------------------------------
        // REGISTRY
        // ------------------------------------------------

        Self::map_option_str(&mut map, b"registry_key", &self.registry_key)?;

        Self::map_option_str(&mut map, b"registry_value", &self.registry_value)?;

        Self::map_option_str(&mut map, b"registry_data", &self.registry_data)?;

        // ------------------------------------------------
        // URL / HTTP
        // ------------------------------------------------

        Self::map_option_str(&mut map, b"url", &self.url)?;

        Self::map_option_str(&mut map, b"method", &self.method)?;

        Self::map_option_str(&mut map, b"user_agent", &self.user_agent)?;

        Self::map_option_str(&mut map, b"referrer", &self.referrer)?;

        Self::map_option_str(&mut map, b"url_domain", &self.url_domain)?;

        Self::map_option_str(&mut map, b"url_path", &self.url_path)?;

        Self::map_option_str(&mut map, b"url_query", &self.url_query)?;

        Self::map_option_str(&mut map, b"http_method", &self.http_method)?;

        Self::map_option_str(&mut map, b"http_status", &self.http_status)?;

        Self::map_option_str(&mut map, b"http_user_agent", &self.http_user_agent)?;

        // ------------------------------------------------
        // DNS
        // ------------------------------------------------

        Self::map_option_str(&mut map, b"dns_query", &self.dns_query)?;

        Self::map_option_str(&mut map, b"dns_type", &self.dns_type)?;

        Self::map_option_str(&mut map, b"dns_response", &self.dns_response)?;

        Self::map_option_str(&mut map, b"ns_query", &self.ns_query)?;

        Self::map_option_str(&mut map, b"dns_answer", &self.dns_answer)?;

        Self::map_option_ip(&mut map, b"dns_answer_ip", &self.dns_answer_ip)?;

        Self::map_option_str(&mut map, b"dns_ttl", &self.dns_ttl)?;

        // ------------------------------------------------
        // AUTH
        // ------------------------------------------------

        Self::map_option_str(&mut map, b"auth_method", &self.auth_method)?;

        Self::map_option_str(&mut map, b"auth_protocol", &self.auth_protocol)?;

        Self::map_option_str(&mut map, b"login_type", &self.login_type)?;

        // ------------------------------------------------
        // CLOUD
        // ------------------------------------------------

        Self::map_option_str(&mut map, b"cloud_provider", &self.cloud_provider)?;

        Self::map_option_str(&mut map, b"cloud_service", &self.cloud_service)?;

        Self::map_option_str(&mut map, b"cloud_region", &self.cloud_region)?;

        Self::map_option_str(&mut map, b"cloud_account_id", &self.cloud_account_id)?;

        Self::map_option_str(&mut map, b"cloud_project_id", &self.cloud_project_id)?;

        Self::map_option_str(&mut map, b"cloud_resource", &self.cloud_resource)?;

        Self::map_option_str(&mut map, b"cloud_action", &self.cloud_action)?;

        Self::map_option_str(&mut map, b"cloud_status", &self.cloud_status)?;

        Self::map_option_str(&mut map, b"cloud_user", &self.cloud_user)?;

        // FIREWALL / POLICY
        // ------------------------------------------------
        // ------------------------------------------------

        Self::map_option_str(&mut map, b"rule_id", &self.rule_id)?;

        Self::map_option_str(&mut map, b"rule_name", &self.rule_name)?;

        Self::map_option_str(&mut map, b"rule_category", &self.rule_category)?;

        Self::map_option_str(&mut map, b"rule_type", &self.rule_type)?;

        Self::map_option_str(&mut map, b"rule_section", &self.rule_section)?;

        Self::map_option_str(&mut map, b"rule_version", &self.rule_version)?;

        Self::map_option_str(&mut map, b"rule_action", &self.rule_action)?;

        Self::map_option_str(&mut map, b"policy_id", &self.policy_id)?;

        Self::map_option_str(&mut map, b"policy_name", &self.policy_name)?;

        Self::map_option_str(&mut map, b"fw_rule_path", &self.fw_rule_path)?;

        Self::map_option_str(&mut map, b"nat_rule_id", &self.nat_rule_id)?;

        Self::map_option_str(&mut map, b"nat_rule_name", &self.nat_rule_name)?;

        // ------------------------------------------------
        // HOST / DEVICE
        // ------------------------------------------------

        Self::map_option_str(&mut map, b"host_id", &self.host_id)?;

        Self::map_option_str(&mut map, b"hostname", &self.hostname)?;

        Self::map_option_ip(&mut map, b"host_ip", &self.host_ip)?;

        Self::map_option_str(&mut map, b"host_mac", &self.host_mac)?;

        Self::map_option_str(&mut map, b"host_os", &self.host_os)?;

        Self::map_option_str(&mut map, b"host_os_version", &self.host_os_version)?;

        Self::map_option_str(&mut map, b"host_type", &self.host_type)?;

        Self::map_option_str(&mut map, b"host_model", &self.host_model)?;

        Self::map_option_str(&mut map, b"host_serial", &self.host_serial)?;

        Self::map_option_str(&mut map, b"host_cpu", &self.host_cpu)?;

        Self::map_option_f64(&mut map, b"host_ram_gb", &self.host_ram_gb)?;

        Self::map_option_ts(&mut map, b"host_last_shutdown", &self.host_last_shutdown)?;

        Self::map_option_str(&mut map, b"agent_id", &self.agent_id)?;

        Self::map_option_str(&mut map, b"agent_version", &self.agent_version)?;

        Self::map_option_str(&mut map, b"agent_type", &self.agent_type)?;

        Self::map_option_str(&mut map, b"asset_id", &self.asset_id)?;

        Self::map_option_str(&mut map, b"asset_group", &self.asset_group)?;

        Self::map_option_str(&mut map, b"device_vendor", &self.device_vendor)?;

        Self::map_option_str(&mut map, b"device_product", &self.device_product)?;

        Self::map_option_str(&mut map, b"device_version", &self.device_version)?;

        Self::map_option_str(&mut map, b"device_manufacturer", &self.device_manufacturer)?;

        Self::map_option_str(&mut map, b"host_cluster_role", &self.host_cluster_role)?;

        Self::map_option_str(&mut map, b"host_cluster_name", &self.host_cluster_name)?;

        Self::map_option_str(&mut map, b"heartbeat_status", &self.heartbeat_status)?;

        // ------------------------------------------------
        // ENDPOINT SECURITY
        // ------------------------------------------------

        Self::map_option_str(&mut map, b"event_source", &self.event_source)?;

        Self::map_option_str(&mut map, b"event_actor", &self.event_actor)?;

        Self::map_option_str(&mut map, b"event_target", &self.event_target)?;

        Self::map_option_str(&mut map, b"malware_family", &self.malware_family)?;

        Self::map_option_str(&mut map, b"malware_category", &self.malware_category)?;

        Self::map_option_str(&mut map, b"malware_classification", &self.malware_classification)?;

        Self::map_option_str(&mut map, b"mitre_tactic", &self.mitre_tactic)?;

        Self::map_option_str(&mut map, b"mitre_technique", &self.mitre_technique)?;

        Self::map_option_str(&mut map, b"mitre_id", &self.mitre_id)?;

        Self::map_option_str(&mut map, b"quarantine_action", &self.quarantine_action)?;

        Self::map_option_str(&mut map, b"quarantine_path", &self.quarantine_path)?;

        Self::map_option_bool(&mut map, b"is_suspicious", &self.is_suspicious)?;

        Self::map_option_bool(&mut map, b"is_malicious", &self.is_malicious)?;

        Self::map_option_f64(&mut map, b"confidence_score", &self.confidence_score)?;

        // ------------------------------------------------
        // SYSTEM LOGS
        // ------------------------------------------------

        Self::map_option_str(&mut map, b"sys_event_id", &self.sys_event_id)?;

        Self::map_option_str(&mut map, b"sys_event_name", &self.sys_event_name)?;

        Self::map_option_str(&mut map, b"syslog_level", &self.syslog_level)?;

        Self::map_option_str(&mut map, b"winlog_channel", &self.winlog_channel)?;

        Self::map_option_str(&mut map, b"winlog_eventdata", &self.winlog_eventdata)?;

        Self::map_option_str(&mut map, b"service_name", &self.service_name)?;

        Self::map_option_str(&mut map, b"service_path", &self.service_path)?;

        Self::map_option_str(&mut map, b"service_state", &self.service_state)?;

        // ------------------------------------------------
        // APPLICATION LOGS
        // ------------------------------------------------

        Self::map_option_str(&mut map, b"app_name", &self.app_name)?;

        Self::map_option_str(&mut map, b"app_version", &self.app_version)?;

        Self::map_option_str(&mut map, b"app_component", &self.app_component)?;

        Self::map_option_str(&mut map, b"app_message", &self.app_message)?;

        Self::map_option_str(&mut map, b"app_env", &self.app_env)?;

        Self::map_option_str(&mut map, b"trace_id", &self.trace_id)?;

        Self::map_option_str(&mut map, b"span_id", &self.span_id)?;

        // ------------------------------------------------
        // SERVER HEALTH
        // ------------------------------------------------

        Self::map_option_f64(&mut map, b"usage_gb", &self.usage_gb)?;

        Self::map_option_f64(&mut map, b"total_gb", &self.total_gb)?;

        Self::map_option_str(&mut map, b"ingest_status", &self.ingest_status)?;

        Self::map_option_ts(&mut map, b"ingest_last_seen", &self.ingest_last_seen)?;

        // ------------------------------------------------
        // EMAIL SECURITY
        // ------------------------------------------------

        Self::map_option_str(&mut map, b"email_from", &self.email_from)?;

        Self::map_option_str(&mut map, b"email_to", &self.email_to)?;

        Self::map_option_str(&mut map, b"email_subject", &self.email_subject)?;

        Self::map_option_ip(&mut map, b"email_sender_ip", &self.email_sender_ip)?;

        Self::map_option_str(&mut map, b"email_reply_to", &self.email_reply_to)?;

        Self::map_option_str(&mut map, b"email_score", &self.email_score)?;

        Self::map_option_str(&mut map, b"email_action", &self.email_action)?;

        // ------------------------------------------------
        // VPN
        // ------------------------------------------------

        Self::map_option_ip(&mut map, b"vpn_ip", &self.vpn_ip)?;

        Self::map_option_str(&mut map, b"vpn_group", &self.vpn_group)?;

        Self::map_option_str(&mut map, b"vpn_user", &self.vpn_user)?;

        Self::map_option_str(&mut map, b"vpn_protocol", &self.vpn_protocol)?;

        Self::map_option_str(&mut map, b"vpn_session_id", &self.vpn_session_id)?;

        Self::map_option_u64(&mut map, b"vpn_duration", &self.vpn_duration)?;

        // ------------------------------------------------
        // EXTENSIONS
        // ------------------------------------------------

        Self::map_option_str(&mut map, b"ext1", &self.ext1)?;

        Self::map_option_str(&mut map, b"ext1_label", &self.ext1_label)?;

        Self::map_option_str(&mut map, b"ext2", &self.ext2)?;

        Self::map_option_str(&mut map, b"ext2_label", &self.ext2_label)?;

        Self::map_option_str(&mut map, b"ext3", &self.ext3)?;

        Self::map_option_str(&mut map, b"ext3_label", &self.ext3_label)?;

        Self::map_option_str(&mut map, b"ext4", &self.ext4)?;

        Self::map_option_str(&mut map, b"ext4_label", &self.ext4_label)?;

        // ------------------------------------------------
        // FLATTENED EXTRA FIELDS
        // ------------------------------------------------

        for (key, value) in &self.extracted_fields {
            map.append(key.as_bytes(), value.as_bytes())?;
        }

        // ------------------------------------------------
        // RAW MESSAGE
        // ------------------------------------------------

        if !self.raw_message.is_empty() {
            map.append(b"soc-raw_message", self.raw_message.as_bytes())?;
        }

        Ok(map)
    }

    #[inline(always)]
    fn map_option_ip(
        map: &mut LinearMapV2,
        key: &[u8],
        val: &Option<String>,
    ) -> Result<(), LMV2SerError> {
        if let Some(ip_str) = val {
            let ip = IpNetwork::from_str(ip_str)?;
            let b_ip = ip.as_bytes();
            map.append(key, &b_ip)?;
        }
        Ok(())
    }

    #[inline(always)]
    fn map_option_str(
        map: &mut LinearMapV2,
        key: &[u8],
        val: &Option<String>,
    ) -> Result<(), LinearMapError> {
        if let Some(value) = val {
            map.append(key, value.as_bytes())?;
        }

        Ok(())
    }

    #[inline(always)]
    fn map_option_u16(
        map: &mut LinearMapV2,
        key: &[u8],
        val: &Option<u16>,
    ) -> Result<(), LinearMapError> {
        if let Some(value) = val {
            map.append(key, &value.to_le_bytes())?;
        }

        Ok(())
    }

    #[inline(always)]
    fn map_option_u32(
        map: &mut LinearMapV2,
        key: &[u8],
        val: &Option<u32>,
    ) -> Result<(), LinearMapError> {
        if let Some(value) = val {
            map.append(key, &value.to_le_bytes())?;
        }

        Ok(())
    }

    #[inline(always)]
    fn map_option_su64(
        map: &mut LinearMapV2,
        key: &[u8],
        val: &Option<String>,
    ) -> Result<(), LMV2SerError> {
        if let Some(int) = val {
            let val = int.parse::<u64>()?;
            map.append(key, &val.to_be_bytes())?;
        }
        Ok(())
    }

    // #[inline(always)]
    // fn map_option_su32(
    //     map: &mut LinearMapV2,
    //     key: &[u8],
    //     val: &Option<String>,
    // ) -> Result<(), LMV2SerError> {
    //     if let Some(int) = val {
    //         let val = int.parse::<u32>()?;
    //         map.append(key, &val.to_be_bytes())?;
    //     }
    //     Ok(())
    // }

    #[inline(always)]
    fn map_option_u64(
        map: &mut LinearMapV2,
        key: &[u8],
        val: &Option<u64>,
    ) -> Result<(), LinearMapError> {
        if let Some(value) = val {
            map.append(key, &value.to_be_bytes())?;
        }

        Ok(())
    }

    #[inline(always)]
    fn map_option_f64(
        map: &mut LinearMapV2,
        key: &[u8],
        val: &Option<f64>,
    ) -> Result<(), LinearMapError> {
        if let Some(value) = val {
            map.append(key, &value.to_be_bytes())?;
        }

        Ok(())
    }

    #[inline(always)]
    fn map_option_bool(
        map: &mut LinearMapV2,
        key: &[u8],
        val: &Option<bool>,
    ) -> Result<(), LinearMapError> {
        if let Some(value) = val {
            map.append(key, &[*value as u8])?;
        }

        Ok(())
    }

    #[inline(always)]
    fn map_option_ts(
        map: &mut LinearMapV2,
        key: &[u8],
        val: &Option<DateTime<Utc>>,
    ) -> Result<(), LinearMapError> {
        if let Some(value) = val {
            map.append(key, &value.timestamp_micros().to_be_bytes())?;
        }

        Ok(())
    }
}
