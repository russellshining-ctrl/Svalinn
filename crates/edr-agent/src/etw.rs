//! Read-only manifest providers; never request or log registry value data.
use super::{Actor, Log, behavior_pid};
const WINDOWS_EPOCH: u64 = 116444736000000000;
// Windows QPC-converted ETW timestamps and KeQuerySystemTime (GetProcessTimes)
// can differ by up to one system timer tick (~15.6 ms).
const ETW_PROCESS_SKEW_TICKS: u64 = 200_000;
const MAX_EXITS: usize = 1024;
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
fn resolve_process_actor(
    pid: u32,
    ppid: u32,
    child_name: &str,
    ticks: u64,
    at: i64,
    create_time: Option<u64>,
    mut lookup: impl FnMut(u32, u64) -> Option<(u64, String)>,
) -> (Actor, String) {
    let live = lookup(pid, ticks.saturating_add(ETW_PROCESS_SKEW_TICKS))
        .filter(|(_, img)| img.eq_ignore_ascii_case(child_name));
    let birth = live
        .as_ref()
        .map(|(b, _)| *b)
        .or_else(|| create_time.filter(|b| *b > 0));
    let parent_cutoff = birth.unwrap_or(ticks);
    let parent = (ppid != 0).then(|| lookup(ppid, parent_cutoff)).flatten();
    let actor = Actor {
        pid,
        birth,
        parent_birth: parent.as_ref().map(|(b, _)| *b),
        image: live.map(|(_, img)| img).unwrap_or_default(),
        at: Some(at),
    };
    let parent_name = parent.map(|(_, name)| name).unwrap_or_default();
    (actor, parent_name)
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
fn sanitize_dns(raw: &str) -> Option<String> {
    let q = raw
        .trim_end_matches('\0')
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if q.is_empty() || q.len() > 120 || q.chars().any(char::is_control) {
        return None;
    }
    Some(q)
}
fn interesting_image_load(raw: &str) -> Option<String> {
    let p = raw
        .trim_end_matches('\0')
        .replace('\\', "/")
        .to_ascii_lowercase();
    if p.is_empty() || p.len() > 240 || p.chars().any(char::is_control) {
        return None;
    }
    let leaf = p.rsplit('/').next().unwrap_or("");
    let hot_dll = matches!(
        leaf,
        "clr.dll"
            | "mscoree.dll"
            | "system.management.automation.dll"
            | "system.management.automation.ni.dll"
            | "amsi.dll"
            | "vbscript.dll"
            | "jscript.dll"
            | "dbghelp.dll"
            | "samlib.dll"
            | "vaultcli.dll"
    );
    let user_staged = p.ends_with(".dll")
        && (p.contains("/temp/")
            || p.contains("/downloads/")
            || p.contains("/appdata/local/temp/"));
    (hot_dll || user_staged).then_some(p)
}
fn task_target(raw: &str) -> Option<String> {
    let t = raw
        .trim_end_matches('\0')
        .trim()
        .replace('\\', "/")
        .trim_start_matches('/')
        .to_ascii_lowercase();
    if t.is_empty() || t.len() > 110 || t.chars().any(char::is_control) {
        return None;
    }
    Some(format!("taskscheduler/{t}"))
}
enum Event {
    Process(u32, u32, String, Option<u64>),
    ImageLoad(u32, String),
    Registry(String, u16, u32),
    Task(u32, String, &'static str),
    Network(u32, String, u16),
    Dns(u32, String),
    Script(u32),
}
#[derive(Default)]
struct GapCounts {
    process: AtomicU64,
    network: AtomicU64,
    registry: AtomicU64,
    unnamed_registry: AtomicU64,
    dns: AtomicU64,
    task: AtomicU64,
    timestamp: AtomicU64,
    queue: AtomicU64,
}
#[derive(Clone)]
struct Sink(
    SyncSender<(u64, Event)>,
    Arc<GapCounts>,
    Option<Arc<AtomicU64>>,
    Option<Arc<AtomicU64>>,
);
impl Sink {
    fn gap(&self, reason: &AtomicU64) {
        if let Some(t) = &self.2 {
            t.fetch_add(1, Ordering::Relaxed);
        }
        reason.fetch_add(1, Ordering::Relaxed);
    }
    fn send(&self, r: &EventRecord, e: Event) {
        let Ok(ticks) = u64::try_from(r.raw_timestamp()) else {
            return self.gap(&self.1.timestamp);
        };
        if unix_secs(ticks).is_none() {
            self.gap(&self.1.timestamp)
        } else if self.0.try_send((ticks, e)).is_err() {
            self.gap(&self.1.queue)
        }
    }
}
pub struct Sensor {
    _trace: UserTrace,
    rx: Receiver<(u64, Event)>,
    gaps: Arc<GapCounts>,
    ended: Receiver<String>,
    reported_end: bool,
}
impl Sensor {
    pub fn start(
        counter: Option<Arc<AtomicU64>>,
        unnamed_registry: Option<Arc<AtomicU64>>,
    ) -> Result<Self> {
        let (tx, rx) = sync_channel(256);
        let gaps = Arc::new(GapCounts::default());
        let sink = Sink(tx, gaps.clone(), counter, unnamed_registry);
        let proc = sink.clone();
        let process = Provider::by_guid("22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716")
            .any(0x10 | 0x40)
            .add_callback(move |r: &EventRecord, l: &SchemaLocator| {
                let eid = r.event_id();
                if eid != 1 && eid != 5 {
                    return;
                }
                let Ok(s) = l.event_schema(r) else {
                    return proc.gap(&proc.1.process);
                };
                let p = Parser::create(r, &s);
                if eid == 5 {
                    if let (Ok(id), Ok(img)) = (
                        p.try_parse::<u32>("ProcessID"),
                        p.try_parse::<String>("ImageName"),
                    ) && let Some(norm) = interesting_image_load(&img)
                    {
                        proc.send(r, Event::ImageLoad(id, norm));
                    }
                    return;
                }
                match (
                    p.try_parse("ProcessID"),
                    p.try_parse("ParentProcessID"),
                    p.try_parse("ImageName"),
                ) {
                    (Ok(id), Ok(parent), Ok(path)) => {
                        let create_time = p.try_parse::<u64>("CreateTime").ok().filter(|b| *b > 0);
                        proc.send(r, Event::Process(id, parent, path, create_time))
                    }
                    _ => proc.gap(&proc.1.process),
                }
            })
            .build();
        let ns = sink.clone();
        let ps = sink.clone();
        let ds = sink.clone();
        let ts = sink.clone();
        let network = Provider::by_guid("7dd42a49-5329-4832-8dfd-43d979153a88")
            .add_callback(move |r: &EventRecord, l: &SchemaLocator| {
                if !matches!(r.event_id(), 12 | 28) {
                    return;
                }
                let Ok(s) = l.event_schema(r) else {
                    return ns.gap(&ns.1.network);
                };
                let p = Parser::create(r, &s);
                if let (Ok(pid), Ok(ip), Ok(port)) = (
                    p.try_parse::<u32>("PID"),
                    p.try_parse::<std::net::IpAddr>("daddr"),
                    p.try_parse::<u16>("dport"),
                ) {
                    ns.send(r, Event::Network(pid, ip.to_string(), u16::from_be(port)))
                } else {
                    ns.gap(&ns.1.network)
                }
            })
            .build();
        let dns = Provider::by_guid("1c95126e-7eea-49a9-a3fe-a378b03ddb4d")
            .add_callback(move |r: &EventRecord, l: &SchemaLocator| {
                if !matches!(r.event_id(), 3006 | 3008) {
                    return;
                }
                let Ok(s) = l.event_schema(r) else {
                    return ds.gap(&ds.1.dns);
                };
                let p = Parser::create(r, &s);
                if let Ok(name) = p.try_parse::<String>("QueryName")
                    && let Some(q) = sanitize_dns(&name)
                {
                    ds.send(r, Event::Dns(r.process_id(), q));
                }
            })
            .build();
        let task = Provider::by_guid("de7b24ea-73c8-4a09-985d-5bdadcfa9017")
            .add_callback(move |r: &EventRecord, l: &SchemaLocator| {
                let op = match r.event_id() {
                    106 => "task_registered",
                    140 => "task_updated",
                    _ => return,
                };
                let Ok(s) = l.event_schema(r) else {
                    return ts.gap(&ts.1.task);
                };
                let p = Parser::create(r, &s);
                if let Ok(name) = p.try_parse::<String>("TaskName")
                    && let Some(target) = task_target(&name)
                {
                    ts.send(r, Event::Task(r.process_id(), target, op));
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
                    return sink.gap(&sink.1.registry);
                };
                let p = Parser::create(r, &s);
                match (
                    p.try_parse::<u32>("Status"),
                    p.try_parse::<String>("KeyName"),
                ) {
                    (Ok(0), Ok(k)) if k.is_empty() => {
                        // The provider delivered a registry write but omitted its key
                        // name. Registry coverage is incomplete, not process coverage.
                        sink.1.unnamed_registry.fetch_add(1, Ordering::Relaxed);
                        if let Some(counter) = &sink.3 {
                            counter.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    (Ok(0), Ok(k)) => {
                        if let Some(key) = run_key(&k) {
                            sink.send(r, Event::Registry(key, r.event_id(), r.process_id()));
                        }
                    }
                    (Ok(_), Ok(_)) => (),
                    _ => sink.gap(&sink.1.registry),
                }
            })
            .build();
        let name = format!("Svalinn-{}", uuid::Uuid::new_v4());
        let (trace, handle) = UserTrace::new()
            .named(name.clone())
            .enable(process)
            .enable(registry)
            .enable(network)
            .enable(dns)
            .enable(task)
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
        let take = |c: &AtomicU64| c.swap(0, Ordering::Relaxed);
        let g = &self.gaps;
        let counts = [
            take(&g.process),
            take(&g.network),
            take(&g.registry),
            take(&g.unnamed_registry),
            take(&g.dns),
            take(&g.task),
            take(&g.timestamp),
            take(&g.queue),
        ];
        let n: u64 = counts.iter().sum();
        if n != 0 {
            let [
                process,
                network,
                registry,
                unnamed_registry,
                dns,
                task,
                timestamp,
                queue,
            ] = counts;
            log.emit(
                json!({"event":"coverage_gap","source":"etw","code":"ETW_COVERAGE_GAP",
                "dropped_or_unparsed":n,"process":process,"network":network,"registry":registry,
                "unnamed_registry":unnamed_registry,"dns":dns,"task":task,"timestamp":timestamp,"queue":queue}),
            )?
        }
        for (ticks, e) in self.rx.try_iter().take(128) {
            let Some(at) = unix_secs(ticks) else { continue };
            let (actor, event) = match e {
                Event::Script(pid) => {
                    use edr_behavior::chain::{Kind, Observation};
                    let live = identity(pid, ticks);
                    if let Some(s) = service {
                        s.observe(Observation {
                            at,
                            instance: live.as_ref().map(|x| x.0),
                            parent_instance: None,
                            kind: Kind::Script,
                            pid,
                            ppid: 0,
                            image: live.map(|x| x.1).unwrap_or_default(),
                            parent: String::new(),
                            context: "PowerShell script block observed".into(),
                            source: "etw".into(),
                            rule: String::new(),
                            technique: "T1059.001".into(),
                            weight: 0,
                        })
                    }
                    continue;
                }
                Event::Network(pid, dest_ip, dest_port) => {
                    let live = identity(pid, ticks);
                    let process_name = live.as_ref().map(|x| x.1.clone()).unwrap_or_default();
                    let actor = Actor {
                        pid,
                        birth: live.as_ref().map(|x| x.0),
                        parent_birth: None,
                        image: process_name.clone(),
                        at: Some(at),
                    };
                    (
                        actor,
                        BehaviorEvent::NetworkConnect {
                            pid,
                            process_name,
                            dest_ip,
                            dest_port,
                        },
                    )
                }
                Event::Dns(pid, query_name) => {
                    let live = identity(pid, ticks);
                    let process_name = live.as_ref().map(|x| x.1.clone()).unwrap_or_default();
                    let actor = Actor {
                        pid,
                        birth: live.as_ref().map(|x| x.0),
                        parent_birth: None,
                        image: process_name.clone(),
                        at: Some(at),
                    };
                    (
                        actor,
                        BehaviorEvent::DnsQuery {
                            pid,
                            process_name,
                            query_name,
                        },
                    )
                }
                Event::ImageLoad(pid, image_loaded) => {
                    let live = identity(pid, ticks);
                    let process_name = live.as_ref().map(|x| x.1.clone()).unwrap_or_default();
                    let actor = Actor {
                        pid,
                        birth: live.as_ref().map(|x| x.0),
                        parent_birth: None,
                        image: process_name.clone(),
                        at: Some(at),
                    };
                    (
                        actor,
                        BehaviorEvent::ImageLoad {
                            pid,
                            process_name,
                            image_loaded,
                        },
                    )
                }
                Event::Task(pid, target, op) => {
                    let live = identity(pid, ticks);
                    let actor = Actor {
                        pid,
                        birth: live.as_ref().map(|x| x.0),
                        parent_birth: None,
                        image: live.map(|x| x.1).unwrap_or_default(),
                        at: Some(at),
                    };
                    log.emit(json!({"event":"task_observed","source":"etw","target":target,"operation":op,"action":"observation_only"}))?;
                    (
                        actor,
                        BehaviorEvent::PersistenceChange {
                            os: OperatingSystem::Windows,
                            target,
                            detail: op.into(),
                        },
                    )
                }
                Event::Process(pid, ppid, path, create_time) => {
                    let child_name = path.rsplit(['\\', '/']).next().unwrap_or("").to_owned();
                    let (actor, parent_name) = resolve_process_actor(
                        pid,
                        ppid,
                        &child_name,
                        ticks,
                        at,
                        create_time,
                        identity,
                    );
                    log.emit(json!({"event":"process_start","source":"etw","pid":pid,"ppid":ppid,"name":child_name}))?;
                    (
                        actor,
                        BehaviorEvent::ProcessSpawn {
                            pid,
                            ppid,
                            child_name,
                            parent_name,
                            exe_path: path,
                        },
                    )
                }
                Event::Registry(target, id, pid) => {
                    let live = identity(pid, ticks);
                    let actor = Actor {
                        pid,
                        birth: live.as_ref().map(|x| x.0),
                        parent_birth: None,
                        image: live.map(|x| x.1).unwrap_or_default(),
                        at: Some(at),
                    };
                    let op = if id == 5 { "set_value" } else { "delete_value" };
                    log.emit(json!({"event":"registry_observed","source":"etw","target":target,"operation":op,"action":"observation_only"}))?;
                    (
                        actor,
                        BehaviorEvent::PersistenceChange {
                            os: OperatingSystem::Windows,
                            target,
                            detail: op.into(),
                        },
                    )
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
    std::collections::VecDeque<(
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
        self.track_with_cap(pid, birth, name, s, MAX_EXITS);
    }
    fn track_with_cap(
        &mut self,
        pid: u32,
        birth: Option<u64>,
        name: &str,
        s: &super::service::Service,
        cap: usize,
    ) {
        use winsafe::{HPROCESS, co};
        let Some(birth) = birth else { return };
        if self.0.iter().any(|(_, p, b, _)| *p == pid && *b == birth) {
            return;
        }
        if self.0.len() >= cap {
            self.drain(s);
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
            while self.0.len() >= cap {
                self.0.pop_front();
                s.source_gap(1);
            }
            self.0.push_back((h, pid, birth, name.to_owned()));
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
    fn short_lived_child_and_skew_preserve_parent_identity() {
        let ticks = WINDOWS_EPOCH + 10_000_000 * 1_700_000_000;
        let at = unix_secs(ticks).unwrap();
        let parent_birth = ticks - 50_000_000;
        // Child exited before drain(): live lookup returns None, ETW CreateTime is present.
        let (actor, parent) = resolve_process_actor(
            200,
            100,
            "powershell.exe",
            ticks,
            at,
            Some(ticks - 10_000),
            |pid, cutoff| {
                if pid == 100 && parent_birth <= cutoff {
                    Some((parent_birth, "winword.exe".into()))
                } else {
                    None
                }
            },
        );
        assert_eq!(actor.birth, Some(ticks - 10_000));
        assert_eq!(actor.parent_birth, Some(parent_birth));
        assert_eq!(parent, "winword.exe");

        // Child exited and ETW CreateTime unavailable: parent name/birth still resolved via ticks.
        let (actor, parent) = resolve_process_actor(
            200,
            100,
            "powershell.exe",
            ticks,
            at,
            None,
            |pid, cutoff| {
                if pid == 100 && parent_birth <= cutoff {
                    Some((parent_birth, "winword.exe".into()))
                } else {
                    None
                }
            },
        );
        assert_eq!(actor.birth, None);
        assert_eq!(actor.parent_birth, Some(parent_birth));
        assert_eq!(parent, "winword.exe");

        // Reused PID with different image must be rejected without losing parent lookup.
        let (actor, parent) = resolve_process_actor(
            200,
            100,
            "powershell.exe",
            ticks,
            at,
            Some(ticks - 5_000),
            |pid, cutoff| match pid {
                200 => Some((ticks - 1_000, "notepad.exe".into())),
                100 if parent_birth <= cutoff => Some((parent_birth, "winword.exe".into())),
                _ => None,
            },
        );
        assert_eq!(actor.birth, Some(ticks - 5_000));
        assert_eq!(actor.parent_birth, Some(parent_birth));
        assert_eq!(parent, "winword.exe");

        // Sub-tick QPC vs SystemTime skew (birth slightly after ticks) still attributes live child.
        let skewed_birth = ticks + 100_000;
        let (actor, parent) = resolve_process_actor(
            200,
            100,
            "powershell.exe",
            ticks,
            at,
            None,
            |pid, cutoff| match pid {
                200 if skewed_birth <= cutoff => Some((skewed_birth, "powershell.exe".into())),
                100 if parent_birth <= cutoff => Some((parent_birth, "winword.exe".into())),
                _ => None,
            },
        );
        assert_eq!(actor.birth, Some(skewed_birth));
        assert_eq!(actor.parent_birth, Some(parent_birth));
        assert_eq!(parent, "winword.exe");
    }
    #[test]
    fn exits_reclaims_finished_and_evicts_oldest_when_full() -> Result<()> {
        use std::process::{Command, Stdio};
        let tmp = tempfile::tempdir()?;
        let base = tmp.path().canonicalize()?;
        for name in ["store", "root", "vault"] {
            std::fs::create_dir(base.join(name))?;
        }
        let svc = crate::service::Service::start(
            &base.join("store"),
            &base.join("root"),
            Some(&base.join("vault")),
            300,
            true,
        )?;
        let spawn_gated = || -> Result<std::process::Child> {
            Ok(Command::new("cmd.exe")
                .args(["/C", "set /p _="])
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()?)
        };
        let pid = std::process::id();
        let (birth, image) = identity(pid, u64::MAX).unwrap();
        let mut child = spawn_gated()?;
        let child_pid = child.id();
        let (child_birth, child_img) = identity(child_pid, u64::MAX).unwrap();
        let mut exits = Exits::default();
        exits.track_with_cap(child_pid, Some(child_birth), &child_img, &svc, 1);
        // Duplicate registration is a no-op.
        exits.track_with_cap(child_pid, Some(child_birth), &child_img, &svc, 1);
        assert_eq!(exits.0.len(), 1);
        drop(child.stdin.take());
        let _ = child.wait()?;
        // Tracking a new live process when cap=1 drains the exited child first (no eviction gap).
        let before = svc
            .sensor_counter()
            .unwrap()
            .load(std::sync::atomic::Ordering::Relaxed);
        exits.track_with_cap(pid, Some(birth), &image, &svc, 1);
        assert_eq!(exits.0.len(), 1);
        assert_eq!(exits.0[0].1, pid);
        assert_eq!(
            svc.sensor_counter()
                .unwrap()
                .load(std::sync::atomic::Ordering::Relaxed),
            before
        );
        // When a live process fills cap=1, tracking another live process evicts the oldest
        // (recording one gap) instead of permanently refusing new processes.
        let mut live_child = spawn_gated()?;
        let live_pid = live_child.id();
        let (live_birth, live_img) = identity(live_pid, u64::MAX).unwrap();
        exits.track_with_cap(live_pid, Some(live_birth), &live_img, &svc, 1);
        assert_eq!(exits.0.len(), 1);
        assert_eq!(exits.0[0].1, live_pid);
        assert_eq!(
            svc.sensor_counter()
                .unwrap()
                .load(std::sync::atomic::Ordering::Relaxed),
            before + 1
        );
        drop(live_child.stdin.take());
        let _ = live_child.wait()?;
        Ok(())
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
    #[test]
    fn dns_imageload_and_taskscheduler_filters() {
        assert_eq!(
            sanitize_dns("Payload.TryCloudflare.COM.\0"),
            Some("payload.trycloudflare.com".into())
        );
        assert!(sanitize_dns("bad\nname").is_none());
        assert!(
            interesting_image_load(r"\Device\HarddiskVolume3\Windows\System32\clr.dll").is_some()
        );
        assert!(interesting_image_load(r"C:\Users\alice\Downloads\payload.dll").is_some());
        assert!(interesting_image_load(r"C:\Windows\System32\kernel32.dll").is_none());
        assert_eq!(
            task_target("\\Updater\\CheckNow\0"),
            Some("taskscheduler/updater/checknow".into())
        );
        assert!(task_target("bad\x07task").is_none());
    }
}
