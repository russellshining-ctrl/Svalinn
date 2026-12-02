#![forbid(unsafe_code)]
use anyhow::{Context, Result, ensure};
use chrono::{DateTime, Datelike, Days, Utc};
use edr_ipc::{MissedRun, ScanProgressEvent, ScanState, Schedule, ScheduleInfo};
use std::{
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
};
use uuid::Uuid;

pub struct Scheduler {
    path: PathBuf,
    pub rows: Vec<ScheduleInfo>,
}
fn next(s: &Schedule, now: i64) -> Result<i64> {
    let today = DateTime::<Utc>::from_timestamp(now, 0)
        .context("clock")?
        .date_naive();
    for offset in 0..=7 {
        let d = today.checked_add_days(Days::new(offset)).context("clock")?;
        if s.weekday
            .is_none_or(|w| u32::from(w) == d.weekday().number_from_monday())
        {
            let stamp = d
                .and_hms_opt(s.hour.into(), s.minute.into(), 0)
                .context("time")?
                .and_utc()
                .timestamp();
            if stamp > now {
                return Ok(stamp);
            }
        }
    }
    anyhow::bail!("invalid schedule")
}
pub fn should_run(s: &ScheduleInfo, now: i64) -> bool {
    s.schedule.enabled
        && now >= s.next_due
        && (s.schedule.missed_run == MissedRun::DelayedRun || now - s.next_due < 60)
}
impl Scheduler {
    pub fn open(root: &Path) -> Result<Self> {
        let path = root.join("scan-schedules-v1.json");
        let rows: Vec<ScheduleInfo> = match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => vec![],
            Ok(_) => {
                ensure!(
                    super::vault::plain(&path)?.is_file(),
                    "unsafe schedule file"
                );
                let mut b = Vec::new();
                fs::File::open(&path)?.take(524289).read_to_end(&mut b)?;
                ensure!(b.len() <= 524288, "schedule limit");
                serde_json::from_slice(&b)?
            }
            Err(e) => return Err(e.into()),
        };
        let mut ids = std::collections::BTreeSet::new();
        ensure!(
            rows.len() <= 8
                && rows.iter().all(|r| r.schedule.valid()
                    && ids.insert(r.schedule.schedule_id)
                    && r.next_due >= 0
                    && r.last_summary.as_ref().is_none_or(ScanProgressEvent::valid)),
            "invalid persisted schedules"
        );
        Ok(Self { path, rows })
    }
    pub fn recover(&mut self) -> Result<()> {
        let mut recovered = self.rows.clone();
        let mut changed = false;
        for e in recovered.iter_mut().filter_map(|r| r.last_summary.as_mut()) {
            if e.state == ScanState::Running {
                e.state = ScanState::Failed;
                changed = true
            }
        }
        if changed {
            self.commit(recovered)?
        }
        Ok(())
    }
    pub fn commit(&mut self, rows: Vec<ScheduleInfo>) -> Result<()> {
        let mut f =
            tempfile::NamedTempFile::new_in(self.path.parent().context("config directory")?)?;
        f.write_all(&serde_json::to_vec(&rows)?)?;
        f.as_file().sync_all()?;
        f.persist(&self.path)?;
        #[cfg(unix)]
        fs::File::open(self.path.parent().context("config directory")?)?.sync_all()?;
        self.rows = rows;
        Ok(())
    }
    pub fn upsert(&mut self, s: Schedule, now: i64) -> Result<()> {
        ensure!(s.valid(), "invalid schedule");
        let due = next(&s, now)?;
        let mut rows = self.rows.clone();
        if let Some(r) = rows
            .iter_mut()
            .find(|r| r.schedule.schedule_id == s.schedule_id)
        {
            r.schedule = s;
            r.next_due = due;
        } else {
            ensure!(rows.len() < 8, "schedule limit");
            rows.push(ScheduleInfo {
                schedule: s,
                next_due: due,
                last_run: None,
                last_summary: None,
            });
        }
        self.commit(rows)
    }
    pub fn delete(&mut self, id: Uuid) -> Result<()> {
        let mut rows = self.rows.clone();
        rows.retain(|r| r.schedule.schedule_id != id);
        ensure!(rows.len() != self.rows.len(), "unknown schedule");
        self.commit(rows)
    }
    pub fn advance(&mut self, i: usize, now: i64, event: Option<ScanProgressEvent>) -> Result<()> {
        let mut rows = self.rows.clone();
        let r = &mut rows[i];
        r.next_due = next(&r.schedule, now)?;
        if let Some(e) = event {
            r.last_summary = Some(e);
            r.last_run = Some(now);
        }
        self.commit(rows)
    }
    pub fn finish(&mut self, e: &ScanProgressEvent) -> Result<()> {
        let mut rows = self.rows.clone();
        if let Some(r) = rows.iter_mut().find(|r| {
            r.last_summary
                .as_ref()
                .is_some_and(|p| p.scan_id == e.scan_id)
        }) {
            r.last_summary = Some(e.clone());
            self.commit(rows)?
        }
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use edr_ipc::Scope;
    #[test]
    fn restart_missed_policy_and_weekly_boundary() {
        let d = tempfile::tempdir().unwrap();
        let mut db = Scheduler::open(d.path()).unwrap();
        let mut s = Schedule {
            scope: Scope::Quick,
            target_paths: vec![],
            schedule_id: Uuid::new_v4(),
            enabled: true,
            weekday: Some(4),
            hour: 0,
            minute: 0,
            missed_run: MissedRun::Skip,
        };
        db.upsert(s.clone(), 0).unwrap();
        let mut db = Scheduler::open(d.path()).unwrap();
        assert_eq!(db.rows[0].next_due, 604800);
        assert!(should_run(&db.rows[0], 604859));
        assert!(!should_run(&db.rows[0], 604860));
        s.missed_run = MissedRun::DelayedRun;
        db.upsert(s, 0).unwrap();
        assert!(should_run(&db.rows[0], 604900));
        db.advance(0, 604900, None).unwrap();
        assert!(!should_run(&db.rows[0], 604900));
    }
}
