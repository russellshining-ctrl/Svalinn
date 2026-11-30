#![forbid(unsafe_code)]
mod manifest;
pub use manifest::*;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
pub enum TelemetryEvent {
    FileCreated {
        path: PathBuf,
        sha256: String,
    },
    FileModified {
        path: PathBuf,
        sha256: String,
    },
    ProcessStarted {
        pid: u32,
        ppid: Option<u32>,
        name: String,
        exe_path: Option<PathBuf>,
        #[serde(default, skip_serializing)]
        cmdline: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InstalledPackage {
    pub target_os: String,
    pub ecosystem: Option<String>,
    pub package_name: String,
    pub vendor: Option<String>,
    pub product: Option<String>,
    pub version: String,
    pub version_scheme: String,
    pub source_path: PathBuf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Category {
    YaraMatch,
    IocHit,
    Vulnerability,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Severity {
    Unknown,
    Info,
    Low,
    Medium,
    High,
    Critical,
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Alert {
    pub alert_id: uuid::Uuid,
    pub timestamp: chrono::DateTime<chrono::Utc>,
    pub category: Category,
    pub severity: Severity,
    pub title: String,
    pub details_json: serde_json::Value,
    pub references: Vec<String>,
}

#[async_trait::async_trait]
pub trait TelemetrySensor: Send + Sync {
    async fn start(&self, tx: tokio::sync::mpsc::Sender<TelemetryEvent>) -> anyhow::Result<()>;
}
pub trait InventoryCollector: Send + Sync {
    fn collect(&self) -> anyhow::Result<Vec<InstalledPackage>>;
}
