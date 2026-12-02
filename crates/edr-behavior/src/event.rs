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
}

#[derive(Debug, Copy, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Kind {
    ProcessSpawn,
    SensitivePathAccess,
    PersistenceChange,
    FileWritten,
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
}

impl Kind {
    pub(crate) fn fields(self) -> &'static [Field] {
        use Field::*;
        match self {
            Self::ProcessSpawn => &[Pid, Ppid, ParentName, ChildName, ExePath],
            Self::SensitivePathAccess => &[Pid, ProcessName, Path, Category],
            Self::PersistenceChange => &[Os, Target, Detail],
            Self::FileWritten => &[Pid, ProcessName, Path],
        }
    }
}

impl Field {
    pub(crate) fn normalize(self, raw: &str) -> String {
        let mut s = match self {
            Self::Path | Self::ExePath | Self::Target => raw.replace('\\', "/"),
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

impl BehaviorEvent {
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
        };
        Record { kind, fields }
    }
}
