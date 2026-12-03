use serde::Deserialize;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OperatingSystem {
    Windows,
    Linux,
    MacOs,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BehaviorEvent {
    ProcessSpawn {
        pid: u32,
        ppid: u32,
        parent_name: String,
        child_name: String,
        exe_path: String,
    },
    SensitivePathAccess {
        pid: u32,
        process_name: String,
        path: String,
        category: String,
    },
    PersistenceChange {
        os: OperatingSystem,
        target: String,
        detail: String,
    },
    FileWritten {
        pid: u32,
        process_name: String,
        path: String,
    },
    DnsQuery {
        pid: u32,
        process_name: String,
        query_name: String,
    },
    ImageLoad {
        pid: u32,
        process_name: String,
        image_loaded: String,
    },
    NetworkConnect {
        pid: u32,
        process_name: String,
        dest_ip: String,
        dest_port: u16,
    },
}

#[derive(Debug, Copy, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Kind {
    ProcessSpawn,
    SensitivePathAccess,
    PersistenceChange,
    FileWritten,
    DnsQuery,
    ImageLoad,
    NetworkConnect,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Field {
    Pid,
    Ppid,
    ParentName,
    ChildName,
    ExePath,
    ProcessName,
    Path,
    Category,
    Os,
    Target,
    Detail,
    QueryName,
    ImageLoaded,
    DestIp,
    DestPort,
}

impl Kind {
    pub(crate) fn fields(self) -> &'static [Field] {
        use Field::*;
        match self {
            Self::ProcessSpawn => &[Pid, Ppid, ParentName, ChildName, ExePath],
            Self::SensitivePathAccess => &[Pid, ProcessName, Path, Category],
            Self::PersistenceChange => &[Os, Target, Detail],
            Self::FileWritten => &[Pid, ProcessName, Path],
            Self::DnsQuery => &[Pid, ProcessName, QueryName],
            Self::ImageLoad => &[Pid, ProcessName, ImageLoaded],
            Self::NetworkConnect => &[Pid, ProcessName, DestIp, DestPort],
        }
    }
}

impl Field {
    pub(crate) fn normalize(self, raw: &str) -> String {
        let mut s = match self {
            Self::Path | Self::ExePath | Self::Target | Self::ImageLoaded => raw.replace('\\', "/"),
            _ => raw.to_owned(),
        };
        s.make_ascii_lowercase();
        s
    }
}

pub(crate) struct Record {
    pub kind: Kind,
    fields: Vec<(Field, String)>,
}

impl Record {
    pub fn get(&self, field: Field) -> Option<&str> {
        self.fields
            .iter()
            .find(|(f, _)| *f == field)
            .map(|(_, v)| v.as_str())
    }
}

pub(crate) struct SigmaRecord {
    pub category: &'static str,
    pub product: Option<&'static str>,
    pub fields: Vec<(&'static str, String)>,
}

impl SigmaRecord {
    pub fn get(&self, name: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

fn norm_path(raw: &str) -> String {
    let mut s = raw.replace('\\', "/");
    s.make_ascii_lowercase();
    s
}

fn norm_text(raw: &str) -> String {
    raw.to_ascii_lowercase()
}

impl BehaviorEvent {
    pub(crate) fn sigma_record(&self) -> SigmaRecord {
        match self {
            Self::ProcessSpawn {
                pid,
                ppid,
                parent_name,
                child_name,
                exe_path,
            } => SigmaRecord {
                category: "process_creation",
                product: None,
                fields: vec![
                    ("ProcessId", pid.to_string()),
                    ("ParentProcessId", ppid.to_string()),
                    ("ParentImage", norm_path(parent_name)),
                    ("OriginalFileName", norm_text(child_name)),
                    ("Image", norm_path(exe_path)),
                ],
            },
            Self::SensitivePathAccess {
                pid,
                process_name,
                path,
                category,
            } => SigmaRecord {
                category: "file_access",
                product: None,
                fields: vec![
                    ("ProcessId", pid.to_string()),
                    ("Image", norm_path(process_name)),
                    ("TargetFilename", norm_path(path)),
                    ("Category", norm_text(category)),
                ],
            },
            Self::PersistenceChange { os, target, detail } => SigmaRecord {
                category: "registry_event",
                product: Some(match os {
                    OperatingSystem::Windows => "windows",
                    OperatingSystem::Linux => "linux",
                    OperatingSystem::MacOs => "macos",
                }),
                fields: vec![
                    ("TargetObject", norm_path(target)),
                    ("EventType", norm_text(detail)),
                ],
            },
            Self::FileWritten {
                pid,
                process_name,
                path,
            } => SigmaRecord {
                category: "file_event",
                product: None,
                fields: vec![
                    ("ProcessId", pid.to_string()),
                    ("Image", norm_path(process_name)),
                    ("TargetFilename", norm_path(path)),
                ],
            },
            Self::DnsQuery {
                pid,
                process_name,
                query_name,
            } => SigmaRecord {
                category: "dns_query",
                product: None,
                fields: vec![
                    ("ProcessId", pid.to_string()),
                    ("Image", norm_path(process_name)),
                    ("QueryName", norm_text(query_name)),
                ],
            },
            Self::ImageLoad {
                pid,
                process_name,
                image_loaded,
            } => SigmaRecord {
                category: "image_load",
                product: None,
                fields: vec![
                    ("ProcessId", pid.to_string()),
                    ("Image", norm_path(process_name)),
                    ("ImageLoaded", norm_path(image_loaded)),
                ],
            },
            Self::NetworkConnect {
                pid,
                process_name,
                dest_ip,
                dest_port,
            } => SigmaRecord {
                category: "network_connection",
                product: None,
                fields: vec![
                    ("ProcessId", pid.to_string()),
                    ("Image", norm_path(process_name)),
                    ("DestinationIp", norm_text(dest_ip)),
                    ("DestinationPort", dest_port.to_string()),
                ],
            },
        }
    }

    pub(crate) fn record(&self) -> Record {
        use Field::*;
        let (kind, fields) = match self {
            Self::ProcessSpawn {
                pid,
                ppid,
                parent_name,
                child_name,
                exe_path,
            } => (
                Kind::ProcessSpawn,
                vec![
                    (Pid, pid.to_string()),
                    (Ppid, ppid.to_string()),
                    (ParentName, ParentName.normalize(parent_name)),
                    (ChildName, ChildName.normalize(child_name)),
                    (ExePath, ExePath.normalize(exe_path)),
                ],
            ),
            Self::SensitivePathAccess {
                pid,
                process_name,
                path,
                category,
            } => (
                Kind::SensitivePathAccess,
                vec![
                    (Pid, pid.to_string()),
                    (ProcessName, ProcessName.normalize(process_name)),
                    (Path, Path.normalize(path)),
                    (Category, Category.normalize(category)),
                ],
            ),
            Self::PersistenceChange { os, target, detail } => (
                Kind::PersistenceChange,
                vec![
                    (
                        Os,
                        match os {
                            OperatingSystem::Windows => "windows",
                            OperatingSystem::Linux => "linux",
                            OperatingSystem::MacOs => "macos",
                        }
                        .into(),
                    ),
                    (Target, Target.normalize(target)),
                    (Detail, Detail.normalize(detail)),
                ],
            ),
            Self::FileWritten {
                pid,
                process_name,
                path,
            } => (
                Kind::FileWritten,
                vec![
                    (Pid, pid.to_string()),
                    (ProcessName, ProcessName.normalize(process_name)),
                    (Path, Path.normalize(path)),
                ],
            ),
            Self::DnsQuery {
                pid,
                process_name,
                query_name,
            } => (
                Kind::DnsQuery,
                vec![
                    (Pid, pid.to_string()),
                    (ProcessName, ProcessName.normalize(process_name)),
                    (QueryName, QueryName.normalize(query_name)),
                ],
            ),
            Self::ImageLoad {
                pid,
                process_name,
                image_loaded,
            } => (
                Kind::ImageLoad,
                vec![
                    (Pid, pid.to_string()),
                    (ProcessName, ProcessName.normalize(process_name)),
                    (ImageLoaded, ImageLoaded.normalize(image_loaded)),
                ],
            ),
            Self::NetworkConnect {
                pid,
                process_name,
                dest_ip,
                dest_port,
            } => (
                Kind::NetworkConnect,
                vec![
                    (Pid, pid.to_string()),
                    (ProcessName, ProcessName.normalize(process_name)),
                    (DestIp, DestIp.normalize(dest_ip)),
                    (DestPort, dest_port.to_string()),
                ],
            ),
        };
        Record { kind, fields }
    }
}
