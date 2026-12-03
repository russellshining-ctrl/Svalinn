#![forbid(unsafe_code)]
use anyhow::{Result, ensure};
use edr_behavior::chain::{AllowContext, Correlator, Observation};
use rusqlite::{Connection, OptionalExtension, params};
use std::path::Path;
use uuid::Uuid;
pub const DEFAULT_DAYS: u16 = 90;
pub const DEFAULT_BYTES: u64 = 256 * 1024 * 1024;
/// Invalid cursor, limit, or incident target (not a storage/transport failure).
#[derive(Debug)]
pub struct InvalidQuery;
impl std::fmt::Display for InvalidQuery {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("invalid telemetry query or incident target")
    }
}
impl std::error::Error for InvalidQuery {}
pub struct Store {
    db: Connection,
    days: u16,
    graph: Correlator,
    allow: Vec<AllowContext>,
}
/// Drain only already queued observations; never wait to fill a transaction.
pub const WRITE_BATCH: usize = 32;

struct Row<'a> {
    event: &'a Observation,
    id: Uuid,
    weight: u8,
    body: String,
}
impl Row<'_> {
    fn insert(&self, db: &Connection) -> rusqlite::Result<usize> {
        db.execute(
            "INSERT INTO events(at,incident,rule,weight,body) VALUES(?,?,?,?,?)",
            params![
                self.event.at,
                self.id.to_string(),
                self.event.rule,
                self.weight,
                self.body
            ],
        )
    }
}
impl Store {
    pub fn open(path: &Path, days: u16, bytes: u64, allow: Vec<AllowContext>) -> Result<Self> {
        ensure!(
            (1..=365).contains(&days)
                && (262144..=4294967296).contains(&bytes)
                && allow.len() <= 128
                && allow.iter().all(AllowContext::valid),
            "invalid telemetry limits"
        );
        let db = Connection::open(path)?;
        db.busy_timeout(std::time::Duration::from_millis(100))?;
        db.execute_batch("PRAGMA journal_mode=DELETE;PRAGMA synchronous=FULL;PRAGMA temp_store=MEMORY;PRAGMA trusted_schema=OFF;PRAGMA page_size=4096;")?;
        let page: u32 = db.query_row("PRAGMA page_size", [], |r| r.get(0))?;
        // Reserve more space for a worst-case rollback journal than the entire database.
        let cap = bytes / (3 * u64::from(page));
        let actual: u32 =
            db.query_row(&format!("PRAGMA max_page_count={cap}"), [], |r| r.get(0))?;
        ensure!(u64::from(actual) <= cap, "existing database exceeds quota");
        db.execute_batch("CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY AUTOINCREMENT,at INTEGER NOT NULL,incident TEXT NOT NULL,rule TEXT NOT NULL,weight INTEGER NOT NULL,body TEXT NOT NULL);
 CREATE INDEX IF NOT EXISTS ix_inc ON events(incident,seq);CREATE INDEX IF NOT EXISTS ix_age ON events(at);CREATE INDEX IF NOT EXISTS ix_rule ON events(rule,incident);
 CREATE TABLE IF NOT EXISTS feedback(incident TEXT PRIMARY KEY,fp INTEGER NOT NULL);")?;
        Ok(Self {
            db,
            days,
            graph: Correlator::default(),
            allow,
        })
    }
    pub fn clean(&mut self, now: i64) -> Result<usize> {
        let tx = self.db.transaction()?;
        let n = tx.execute(
            "DELETE FROM events WHERE at < ?1",
            [now.saturating_sub(i64::from(self.days) * 86400)],
        )?;
        tx.execute("DELETE FROM feedback WHERE NOT EXISTS(SELECT 1 FROM events WHERE events.incident=feedback.incident)",[])?;
        tx.commit()?;
        Ok(n)
    }
    fn prepare<'a>(&mut self, e: &'a Observation, now: i64) -> Result<Row<'a>> {
        ensure!(
            e.valid() && e.at <= now && e.at >= now.saturating_sub(i64::from(self.days) * 86400),
            "invalid or expired observation"
        );
        let id = self.graph.observe(e);
        let w = if self.allow.iter().any(|a| a.matches(e)) {
            0
        } else {
            e.weight
        };
        let body = serde_json::to_string(e)?;
        Ok(Row {
            event: e,
            body,
            id,
            weight: w,
        })
    }
    fn store_one(&mut self, row: &Row<'_>) -> Result<()> {
        if let Err(err) = row.insert(&self.db) {
            if err.sqlite_error_code() != Some(rusqlite::ErrorCode::DiskFull) {
                return Err(err.into());
            }
            let used: u32 = self.db.query_row("PRAGMA page_count", [], |r| r.get(0))?;
            let cap: u32 = self
                .db
                .query_row("PRAGMA max_page_count", [], |r| r.get(0))?;
            ensure!(
                used.saturating_add(8) >= cap,
                "disk full below configured quota; preserve existing evidence"
            );
            let tx = self.db.transaction()?;
            tx.execute(
                "DELETE FROM events WHERE seq IN (SELECT seq FROM events ORDER BY seq LIMIT 128)",
                [],
            )?;
            row.insert(&tx)?;
            tx.commit()?;
        }
        Ok(())
    }
    pub fn append(&mut self, e: &Observation, now: i64) -> Result<(Uuid, bool)> {
        let row = self.prepare(e, now)?;
        self.store_one(&row)?;
        Ok((row.id, row.weight > 0))
    }
    pub fn append_batch(&mut self, events: &[Observation], now: i64) -> Vec<Result<(Uuid, bool)>> {
        let mut results = Vec::with_capacity(events.len());
        for chunk in events.chunks(WRITE_BATCH) {
            let rows: Vec<_> = chunk.iter().map(|e| self.prepare(e, now)).collect();
            let committed = (|| -> rusqlite::Result<()> {
                let tx = self.db.transaction()?;
                for row in rows.iter().flatten() {
                    row.insert(&tx)?;
                }
                tx.commit()
            })()
            .is_ok();
            // A failed transaction rolls back before individual retries. Reuse its
            // assigned incident IDs; never feed the lineage graph the same input twice.
            for item in rows {
                results.push(item.and_then(|row| {
                    if !committed {
                        self.store_one(&row)?;
                    }
                    Ok((row.id, row.weight > 0))
                }));
            }
        }
        results
    }
    pub fn update_allow(
        &mut self,
        ctx: AllowContext,
        persist: impl FnOnce(&[AllowContext]) -> Result<()>,
    ) -> Result<()> {
        ensure!(ctx.valid(), InvalidQuery);
        if self.allow.contains(&ctx) {
            return Ok(());
        }
        ensure!(self.allow.len() < 128, "allowlist capacity reached");
        let mut next = self.allow.clone();
        next.push(ctx);
        persist(&next)?;
        self.allow = next;
        Ok(())
    }
    pub fn allow_entries(&self) -> &[AllowContext] {
        &self.allow
    }
    pub fn query(
        &self,
        id: Option<Uuid>,
        before: i64,
        limit: u16,
    ) -> Result<Vec<(i64, Uuid, Observation)>> {
        self.query_filtered(id, before, limit, None, None, None, None)
    }
    #[allow(clippy::too_many_arguments)]
    pub fn query_filtered(
        &self,
        id: Option<Uuid>,
        before: i64,
        limit: u16,
        from_ts: Option<i64>,
        to_ts: Option<i64>,
        pid: Option<u32>,
        keyword: Option<&str>,
    ) -> Result<Vec<(i64, Uuid, Observation)>> {
        ensure!((1..=100).contains(&limit) && before > 0, InvalidQuery);
        if let (Some(f), Some(t)) = (from_ts, to_ts) {
            ensure!(f <= t, InvalidQuery);
        }
        let kw = match keyword.map(str::trim).filter(|s| !s.is_empty()) {
            Some(s) => {
                ensure!(
                    s.len() <= 128 && !s.chars().any(char::is_control),
                    InvalidQuery
                );
                Some(s.to_ascii_lowercase())
            }
            None => None,
        };
        let needs_scan = pid.is_some() || kw.is_some();
        let sql_limit: i64 = if needs_scan { 2000 } else { i64::from(limit) };
        let sql = if id.is_some() {
            "SELECT seq,incident,body FROM events
             WHERE seq<?1 AND incident=?3
               AND (?4 IS NULL OR at>=?4)
               AND (?5 IS NULL OR at<=?5)
             ORDER BY seq DESC LIMIT ?2"
        } else {
            "SELECT seq,incident,body FROM events
             WHERE seq<?1 AND ?3 IS NULL
               AND (?4 IS NULL OR at>=?4)
               AND (?5 IS NULL OR at<=?5)
             ORDER BY seq DESC LIMIT ?2"
        };
        let mut q = self.db.prepare(sql)?;
        let mut rows = q.query(params![
            before,
            sql_limit,
            id.map(|x| x.to_string()),
            from_ts,
            to_ts
        ])?;
        let mut out = vec![];
        while let Some(r) = rows.next()? {
            let seq: i64 = r.get(0)?;
            let inc = Uuid::parse_str(&r.get::<_, String>(1)?)?;
            let obs: Observation = serde_json::from_str(&r.get::<_, String>(2)?)?;
            if let Some(p) = pid
                && obs.pid != p
                && obs.ppid != p
            {
                continue;
            }
            if let Some(ref k) = kw {
                let hit = [
                    &obs.image,
                    &obs.parent,
                    &obs.context,
                    &obs.rule,
                    &obs.technique,
                ]
                .iter()
                .any(|f| f.to_ascii_lowercase().contains(k));
                if !hit {
                    continue;
                }
            }
            out.push((seq, inc, obs));
            if out.len() >= usize::from(limit) {
                break;
            }
        }
        Ok(out)
    }
    pub fn summary(&self, id: Uuid) -> Result<(i64, i64, u64, u8)> {
        Ok(self.db.query_row("SELECT min(at),max(at),count(*),min(100,max(weight)+CASE WHEN count(DISTINCT CASE WHEN weight>0 THEN rule END)>1 THEN 20 ELSE 0 END) FROM events WHERE incident=? HAVING count(*)>0",[id.to_string()],|r|Ok((r.get(0)?,r.get(1)?,u64::from(r.get::<_,u32>(2)?),r.get(3)?))).optional()?.ok_or(InvalidQuery)?)
    }
    pub fn dwell(&self, id: Uuid) -> Result<i64> {
        Ok(self.db.query_row("SELECT coalesce(min(CASE WHEN weight>0 THEN at END)-min(at),0) FROM events WHERE incident=?",[id.to_string()],|r|r.get(0))?)
    }
    pub fn incidents(&self, limit: u16) -> Result<Vec<Uuid>> {
        ensure!((1..=100).contains(&limit), InvalidQuery);
        let mut q=self.db.prepare("SELECT incident FROM events WHERE weight>0 GROUP BY incident ORDER BY max(seq) DESC LIMIT ?")?;
        q.query_map([limit], |r| r.get::<_, String>(0))?
            .map(|s| Ok(Uuid::parse_str(&s?)?))
            .collect()
    }
    pub fn feedback(&mut self, id: Uuid, fp: bool) -> Result<()> {
        ensure!(self.summary(id)?.3 > 0, InvalidQuery);
        self.db.execute(
            "INSERT INTO feedback VALUES(?,?) ON CONFLICT(incident) DO UPDATE SET fp=excluded.fp",
            params![id.to_string(), fp],
        )?;
        Ok(())
    }
    pub fn stats(&self) -> Result<Vec<(String, u64, u64)>> {
        let mut q=self.db.prepare("SELECT rule,count(fp),coalesce(sum(fp),0) FROM (SELECT DISTINCT rule,incident FROM events WHERE weight>0) LEFT JOIN feedback USING(incident) GROUP BY rule ORDER BY rule LIMIT 100")?;
        Ok(q.query_map([], |r| {
            Ok((
                r.get(0)?,
                u64::from(r.get::<_, u32>(1)?),
                u64::from(r.get::<_, u32>(2)?),
            ))
        })?
        .collect::<rusqlite::Result<_>>()?)
    }
}

#[cfg(test)]
mod batch_tests {
    use super::*;
    use edr_behavior::chain::Kind;

    #[test]
    fn aborted_batch_retries_good_rows_once_in_order() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let path = tmp.path().join("events.sqlite");
        let mut db = Store::open(&path, DEFAULT_DAYS, DEFAULT_BYTES, vec![])?;
        db.db.execute_batch("CREATE TRIGGER reject_sample BEFORE INSERT ON events WHEN NEW.rule='REJECT' BEGIN SELECT RAISE(ABORT, 'fixture'); END;")?;
        let e = Observation {
            at: 100,
            pid: 1,
            ppid: 0,
            instance: Some(123),
            parent_instance: None,
            kind: Kind::Process,
            image: "fixture".into(),
            parent: String::new(),
            source: "test".into(),
            context: String::new(),
            rule: "FIRST".into(),
            technique: String::new(),
            weight: 50,
        };
        let events = [
            e.clone(),
            Observation {
                rule: "REJECT".into(),
                ..e.clone()
            },
            Observation {
                at: 101,
                ..e.clone()
            },
            Observation {
                rule: "LAST".into(),
                ..e
            },
        ];
        let results = db.append_batch(&events, 100);
        assert_eq!(results.len(), 4);
        assert!(results[1].is_err() && results[2].is_err());
        let (id, scored) = *results[0].as_ref().unwrap();
        assert!(scored);
        assert_eq!(results[3].as_ref().unwrap(), &(id, true));
        drop(db);
        let db = Store::open(&path, DEFAULT_DAYS, DEFAULT_BYTES, vec![])?;
        assert_eq!(db.summary(id)?.2, 2);
        let rows = db.query(Some(id), i64::MAX, 10)?;
        assert_eq!(
            (rows[0].2.rule.as_str(), rows[1].2.rule.as_str()),
            ("LAST", "FIRST")
        );
        Ok(())
    }
}
