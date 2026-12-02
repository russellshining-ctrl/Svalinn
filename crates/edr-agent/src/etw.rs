//! Read-only manifest providers; never request or log registry value data.
use super::{Actor, Log, behavior_pid};
const WINDOWS_EPOCH: u64 = 116444736000000000;
fn unix_secs(ticks: u64) -> Option<i64> {
    Some((ticks.checked_sub(WINDOWS_EPOCH)? / 10_000_000) as i64)
}
// Read name and birth time through one live handle. A successor born after
// the kernel event is never evidence about its predecessor.
fn identity(pid: u32, at: u64) -> Option<(u64, String)> {
    use winsafe::{HPROCESS, co};
    let p = HPROCESS::OpenProcess(co::PROCESS::QUERY_LIMITED_INFORMATION, false, pid).ok()?;
    let birth = u64::from(p.GetProcessTimes().ok()?.0);
    if birth == 0 || birth > at {
        return None;
    }
    let path = p
        .QueryFullProcessImageName(co::PROCESS_NAME::default())
        .ok()?;
    Some((
        birth,
        std::path::Path::new(&path)
            .file_name()?
            .to_str()?
            .to_owned(),
    ))
}
pub(super) fn poll_actor(pid: u32, parent: Option<u32>, start: u64, name: &str) -> Actor {
    let live = identity(pid, u64::MAX).filter(|(b, n)| {
        unix_secs(*b) == i64::try_from(start).ok() && n.eq_ignore_ascii_case(name)
    });
    let birth = live.map(|(b, _)| b);
    Actor {
        birth,
        parent_birth: birth.and_then(|b| identity(parent?, b)).map(|(b, _)| b),
        ..Actor::default()
    }
}
use anyhow::Result;
use edr_behavior::{BehaviorEvent, OperatingSystem, RuleSet};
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
struct Sink(
    SyncSender<(u64, Event)>,
    Arc<AtomicU64>,
    Option<Arc<AtomicU64>>,
);
impl Sink {
    fn gap(&self) {
        if let Some(t) = &self.2 {
            t.fetch_add(1, Ordering::Relaxed);
        }
        self.1.fetch_add(1, Ordering::Relaxed);
    }
    fn send(&self, r: &EventRecord, e: Event) {
        let Ok(ticks) = u64::try_from(r.raw_timestamp()) else {
            return self.gap();
        };
        if unix_secs(ticks).is_none() || self.0.try_send((ticks, e)).is_err() {
            self.gap()
        }
    }
}
pub struct Sensor {
    _trace: UserTrace,
    rx: Receiver<(u64, Event)>,
    gaps: Arc<AtomicU64>,
    ended: Receiver<String>,
    reported_end: bool,
}
impl Sensor {
    pub fn start(counter: Option<Arc<AtomicU64>>) -> Result<Self> {
        let (tx, rx) = sync_channel(256);
        let gaps = Arc::new(AtomicU64::new(0));
        let sink = Sink(tx, gaps.clone(), counter);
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
                    (Ok(id), Ok(parent), Ok(path)) => {
                        proc.send(r, Event::Process(id, parent, path))
                    }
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
                    ns.send(
                        r,
                        Event::Network(
                            pid,
                            std::net::SocketAddr::new(ip, u16::from_be(port)).to_string(),
                        ),
                    )
                } else {
                    ns.gap()
                }
            })
            .build();
        let script = Provider::by_guid("a0c1853b-5c40-4b15-8766-3cf1c58f985a")
            .add_callback(move |r: &EventRecord, _: &SchemaLocator| {
                if r.event_id() == 4104 {
                    ps.send(r, Event::Script(r.process_id()))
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
                            sink.send(r, Event::Registry(key, r.event_id(), r.process_id()));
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
        log: &mut Log,
        service: Option<&super::service::Service>,
    ) -> Result<()> {
        if !self.reported_end
            && let Ok(reason) = self.ended.try_recv()
        {
            self.reported_end = true;
            if let Some(s) = service {
                s.set_etw_active(false);
                s.source_gap(1);
            }
            log.emit(json!({"event":"sensor_degraded","source":"etw","reason":reason,"code":"ETW_SESSION_ENDED","registry_coverage":false,"fallback":"process_poll_and_file_notifications"}))?
        }
        let n = self.gaps.swap(0, Ordering::Relaxed);
        if n != 0 {
            log.emit(json!({"event":"coverage_gap","source":"etw","code":"ETW_COVERAGE_GAP","dropped_or_unparsed":n}))?
        }
        for (ticks, e) in self.rx.try_iter().take(128) {
            let (pid, ppid) = match &e {
                Event::Process(p, pp, _) => (*p, *pp),
                Event::Network(p, _) | Event::Script(p) | Event::Registry(_, _, p) => (*p, 0),
            };
            let Some(at) = unix_secs(ticks) else { continue };
            let live = identity(pid, ticks);
            let parent = live
                .as_ref()
                .and_then(|(birth, _)| (ppid != 0).then(|| identity(ppid, *birth)).flatten());
            let mut actor = Actor {
                pid,
                birth: live.as_ref().map(|x| x.0),
                parent_birth: parent.as_ref().map(|x| x.0),
                image: live.map(|x| x.1).unwrap_or_default(),
                at: Some(at),
            };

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
                            at,
                            instance: actor.birth,
                            parent_instance: None,
                            kind: k,
                            pid,
                            ppid: 0,
                            image: actor.image,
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
                    if !actor.image.eq_ignore_ascii_case(&child_name) {
                        actor.birth = None;
                        actor.parent_birth = None;
                    }
                    log.emit(json!({"event":"process_start","source":"etw","pid":pid,"ppid":ppid,"name":child_name}))?;
                    BehaviorEvent::ProcessSpawn {
                        pid,
                        ppid,
                        child_name,
                        parent_name: parent
                            .filter(|_| actor.parent_birth.is_some())
                            .map(|(_, name)| name)
                            .unwrap_or_default(),
                        exe_path: path,
                    }
                }
                Event::Registry(target, id, _) => {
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
/// A signalled handle proves an OS termination, unlike disappearance between polls.
#[derive(Default)]
pub(super) struct Exits(
    Vec<(
        winsafe::guard::CloseHandleGuard<winsafe::HPROCESS>,
        u32,
        u64,
        String,
    )>,
);
impl Exits {
    pub(super) fn track(
        &mut self,
        pid: u32,
        birth: Option<u64>,
        name: &str,
        s: &super::service::Service,
    ) {
        use winsafe::{HPROCESS, co};
        let Some(birth) = birth else { return };
        if self.0.len() >= 256 {
            s.source_gap(1);
            return;
        }
        if let Ok(h) = HPROCESS::OpenProcess(
            co::PROCESS::QUERY_LIMITED_INFORMATION | co::PROCESS::SYNCHRONIZE,
            false,
            pid,
        ) && h
            .GetProcessTimes()
            .ok()
            .is_some_and(|v| u64::from(v.0) == birth)
        {
            self.0.push((h, pid, birth, name.to_owned()));
        }
    }
    pub(super) fn drain(&mut self, s: &super::service::Service) {
        use edr_behavior::chain::{Kind, Observation};
        self.0.retain(
            |(h, pid, birth, name)| match h.WaitForSingleObject(Some(0)) {
                Ok(winsafe::co::WAIT::TIMEOUT) => true,
                Ok(winsafe::co::WAIT::OBJECT_0) => {
                    if let Some(at) = h.GetProcessTimes().ok().and_then(|v| unix_secs(v.1.into())) {
                        s.observe(Observation {
                            at,
                            kind: Kind::ProcessExit,
                            pid: *pid,
                            ppid: 0,
                            instance: Some(*birth),
                            parent_instance: None,
                            image: name.clone(),
                            parent: String::new(),
                            source: "win32_process_exit".into(),
                            context: String::new(),
                            rule: String::new(),
                            technique: String::new(),
                            weight: 0,
                        });
                    } else {
                        s.source_gap(1);
                    }
                    false
                }
                _ => {
                    s.source_gap(1);
                    false
                }
            },
        )
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn live_process_cannot_own_an_event_before_its_birth() {
        let pid = std::process::id();
        let (birth, image) = identity(pid, u64::MAX).unwrap();
        assert!(identity(pid, birth - 1).is_none());
        assert_eq!(identity(pid, birth), Some((birth, image)));
    }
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
