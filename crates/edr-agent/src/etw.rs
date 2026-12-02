//! Read-only manifest providers; never request or log registry value data.
use super::{Log, behavior_pid};
use anyhow::Result;
use edr_behavior::{BehaviorEvent, OperatingSystem, RuleSet};
use edr_sensor_generic::ProcessSnapshot;
use ferrisetw::{
    EventRecord, parser::Parser, provider::Provider, schema_locator::SchemaLocator, trace::*,
};
use serde_json::json;
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
    mpsc::{Receiver, SyncSender, sync_channel},
};

fn trace_error(e: TraceError) -> String {
    use ferrisetw::native::EvntraceNativeError::IoError;
    if let TraceError::EtwNativeError(IoError(ref io)) = e {
        return io
            .raw_os_error()
            .map(|code| format!("ETW OS error 0x{code:08X}"))
            .unwrap_or_else(|| format!("ETW I/O error: {:?}", io.kind()));
    }
    format!("ETW trace error: {e:?}")
}
fn run_key(raw: &str) -> Option<String> {
    let p = raw
        .trim_end_matches('\0')
        .replace('\\', "/")
        .to_ascii_lowercase();
    let (hive, sub) = if let Some(sub) = p.strip_prefix("/registry/machine/") {
        ("hklm".to_string(), sub)
    } else {
        let (sid, sub) = p.strip_prefix("/registry/user/")?.split_once('/')?;
        if !sid.starts_with("s-1-") || !sid[2..].bytes().all(|v| v == b'-' || v.is_ascii_digit()) {
            return None;
        }
        (format!("hku/{sid}"), sub)
    };
    let software = sub.strip_prefix("software/")?;
    let key = software.strip_prefix("wow6432node/").unwrap_or(software);
    let leaf = key.strip_prefix("microsoft/windows/currentversion/")?;
    if !matches!(leaf, "run" | "runonce") {
        return None;
    }
    Some(format!("{hive}/{sub}"))
}
enum Event {
    Process(u32, u32, String),
    Registry(String, u16, u32),
    Network(u32, String),
    Script(u32),
}
#[derive(Clone)]
struct Sink(SyncSender<Event>, Arc<AtomicU64>);
impl Sink {
    fn gap(&self) {
        self.1.fetch_add(1, Ordering::Relaxed);
    }
    fn send(&self, e: Event) {
        if self.0.try_send(e).is_err() {
            self.gap()
        }
    }
}
pub struct Sensor {
    _trace: UserTrace,
    rx: Receiver<Event>,
    gaps: Arc<AtomicU64>,
    ended: Receiver<String>,
    reported_end: bool,
}
impl Sensor {
    pub fn start() -> Result<Self> {
        let (tx, rx) = sync_channel(256);
        let gaps = Arc::new(AtomicU64::new(0));
        let sink = Sink(tx, gaps.clone());
        let proc = sink.clone();
        let process = Provider::by_guid("22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716")
            .any(0x10)
            .add_callback(move |r: &EventRecord, l: &SchemaLocator| {
                if r.event_id() != 1 {
                    return;
                }
                let Ok(s) = l.event_schema(r) else {
                    return proc.gap();
                };
                let p = Parser::create(r, &s);
                match (
                    p.try_parse("ProcessID"),
                    p.try_parse("ParentProcessID"),
                    p.try_parse("ImageName"),
                ) {
                    (Ok(id), Ok(parent), Ok(path)) => proc.send(Event::Process(id, parent, path)),
                    _ => proc.gap(),
                }
            })
            .build();
        let ns = sink.clone();
        let ps = sink.clone();
        let network = Provider::by_guid("7dd42a49-5329-4832-8dfd-43d979153a88")
            .add_callback(move |r: &EventRecord, l: &SchemaLocator| {
                if !matches!(r.event_id(), 12 | 28) {
                    return;
                }
                let Ok(s) = l.event_schema(r) else {
                    return ns.gap();
                };
                let p = Parser::create(r, &s);
                if let (Ok(pid), Ok(ip), Ok(port)) = (
                    p.try_parse::<u32>("PID"),
                    p.try_parse::<std::net::IpAddr>("daddr"),
                    p.try_parse::<u16>("dport"),
                ) {
                    ns.send(Event::Network(
                        pid,
                        std::net::SocketAddr::new(ip, u16::from_be(port)).to_string(),
                    ))
                } else {
                    ns.gap()
                }
            })
            .build();
        let script = Provider::by_guid("a0c1853b-5c40-4b15-8766-3cf1c58f985a")
            .add_callback(move |r: &EventRecord, _: &SchemaLocator| {
                if r.event_id() == 4104 {
                    ps.send(Event::Script(r.process_id()))
                }
            })
            .build();
        let registry = Provider::by_guid("70eb4f03-c1de-4f73-a051-33d13d5413bd")
            .any(0x300)
            .add_callback(move |r: &EventRecord, l: &SchemaLocator| {
                if !matches!(r.event_id(), 5 | 6) {
                    return;
                }
                let Ok(s) = l.event_schema(r) else {
                    return sink.gap();
                };
                let p = Parser::create(r, &s);
                match (
                    p.try_parse::<u32>("Status"),
                    p.try_parse::<String>("KeyName"),
                ) {
                    (Ok(0), Ok(k)) if k.is_empty() => sink.gap(),
                    (Ok(0), Ok(k)) => {
                        if let Some(key) = run_key(&k) {
                            sink.send(Event::Registry(key, r.event_id(), r.process_id()));
                        }
                    }
                    (Ok(_), Ok(_)) => (),
                    _ => sink.gap(),
                }
            })
            .build();
        let name = format!("Svalinn-{}", uuid::Uuid::new_v4());
        let (trace, handle) = UserTrace::new()
            .named(name.clone())
            .enable(process)
            .enable(registry)
            .enable(network)
            .enable(script)
            .start()
            .inspect_err(|_| {
                let _ = stop_trace_by_name(&name);
            })
            .map_err(|e| anyhow::anyhow!("{}", trace_error(e)))?;
        let (tx, ended) = sync_channel(1);
        std::thread::spawn(move || {
            let result = UserTrace::process_from_handle(handle);
            let _ = tx.send(
                result
                    .map(|_| "ETW session ended".to_owned())
                    .unwrap_or_else(trace_error),
            );
        });
        Ok(Self {
            _trace: trace,
            rx,
            gaps,
            ended,
            reported_end: false,
        })
    }
    pub fn drain(
        &mut self,
        rules: &RuleSet,
        processes: &ProcessSnapshot,
        log: &mut Log,
        service: Option<&super::service::Service>,
    ) -> Result<()> {
        if !self.reported_end
            && let Ok(reason) = self.ended.try_recv()
        {
            self.reported_end = true;
            log.emit(json!({"event":"sensor_degraded","source":"etw","reason":reason,"code":"ETW_SESSION_ENDED","registry_coverage":false,"fallback":"process_poll_and_file_notifications"}))?
        }
        let n = self.gaps.swap(0, Ordering::Relaxed);
        if n != 0 {
            log.emit(json!({"event":"coverage_gap","source":"etw","code":"ETW_COVERAGE_GAP","dropped_or_unparsed":n}))?
        }
        for e in self.rx.try_iter().take(128) {
            let mut actor = 0;
            let event = match e {
                Event::Network(..) | Event::Script(..) => {
                    use edr_behavior::chain::{Kind, Observation};
                    let (k, pid, context, technique) = match e {
                        Event::Network(pid, peer) => (Kind::Network, pid, peer, ""),
                        Event::Script(pid) => (
                            Kind::Script,
                            pid,
                            "PowerShell script block observed".into(),
                            "T1059.001",
                        ),
                        _ => unreachable!(),
                    };
                    if let Some(s) = service {
                        s.observe(Observation {
                            at: chrono::Utc::now().timestamp(),
                            kind: k,
                            pid,
                            ppid: 0,
                            image: String::new(),
                            parent: String::new(),
                            context,
                            source: "etw".into(),
                            rule: String::new(),
                            technique: technique.into(),
                            weight: 0,
                        })
                    }
                    continue;
                }
                Event::Process(pid, ppid, path) => {
                    let child_name = path.rsplit(['\\', '/']).next().unwrap_or("").to_owned();
                    log.emit(json!({"event":"process_start","source":"etw","pid":pid,"ppid":ppid,"name":child_name}))?;
                    BehaviorEvent::ProcessSpawn {
                        pid,
                        ppid,
                        child_name,
                        parent_name: processes
                            .range((ppid, 0)..=(ppid, u64::MAX))
                            .next()
                            .map(|(_, (_, n))| n.clone())
                            .unwrap_or_default(),
                        exe_path: path,
                    }
                }
                Event::Registry(target, id, pid) => {
                    actor = pid;
                    let op = if id == 5 { "set_value" } else { "delete_value" };
                    log.emit(json!({"event":"registry_observed","source":"etw","target":target,"operation":op,"action":"observation_only"}))?;
                    BehaviorEvent::PersistenceChange {
                        os: OperatingSystem::Windows,
                        target,
                        detail: op.into(),
                    }
                }
            };
            behavior_pid(rules, &event, "etw", log, service, actor)?;
        }
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn run_paths_are_exact() {
        assert!(
            run_key(r"\REGISTRY\MACHINE\Software\Microsoft\Windows\CurrentVersion\Run").is_some()
        );
        assert!(
            run_key(
                r"\Registry\User\S-1-5-21-123\Software\Microsoft\Windows\CurrentVersion\RunOnce"
            )
            .is_some()
        );
        assert!(
            run_key(r"\Registry\Machine\Software\Microsoft\Windows\CurrentVersion\Runner")
                .is_none()
        );
        assert!(
            run_key(r"\Registry\User\unknown\Software\Microsoft\Windows\CurrentVersion\Run")
                .is_none()
        );
    }
}
