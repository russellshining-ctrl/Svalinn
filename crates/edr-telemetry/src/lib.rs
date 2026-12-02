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
impl Store {
    pub fn open(path: &Path, days: u16, bytes: u64, allow: Vec<AllowContext>) -> Result<Self> {
        ensure!(
            (1..=365).contains(&days)
                && (262144..=4294967296).contains(&bytes)
                && allow.len() <= 128,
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
    pub fn append(&mut self, e: &Observation, now: i64) -> Result<(Uuid, bool)> {
        ensure!(
            e.valid() && e.at <= now && e.at >= now.saturating_sub(i64::from(self.days) * 86400),
            "invalid or expired observation"
        );
        let id = self.graph.observe(e);
        let key = id.to_string();
        let w = if self.allow.iter().any(|a| a.matches(e)) {
            0
        } else {
            e.weight
        };
        let body = serde_json::to_string(e)?;
        let insert = |db: &Connection| {
            db.execute(
                "INSERT INTO events(at,incident,rule,weight,body) VALUES(?,?,?,?,?)",
                params![e.at, key, e.rule, w, body],
            )
        };
        if let Err(err) = insert(&self.db) {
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
            insert(&tx)?;
            tx.commit()?;
        }
        Ok((id, w > 0))
    }
    pub fn query(
        &self,
        id: Option<Uuid>,
        before: i64,
        limit: u16,
    ) -> Result<Vec<(i64, Uuid, Observation)>> {
        ensure!((1..=100).contains(&limit) && before > 0, InvalidQuery);
        let sql = if id.is_some() {
            "SELECT seq,incident,body FROM events WHERE seq<?1 AND incident=?3 ORDER BY seq DESC LIMIT ?2"
        } else {
            "SELECT seq,incident,body FROM events WHERE seq<?1 AND ?3 IS NULL ORDER BY seq DESC LIMIT ?2"
        };
        let mut q = self.db.prepare(sql)?;
        let mut rows = q.query(params![before, limit, id.map(|x| x.to_string())])?;
        let mut out = vec![];
        while let Some(r) = rows.next()? {
            out.push((
                r.get(0)?,
                Uuid::parse_str(&r.get::<_, String>(1)?)?,
                serde_json::from_str(&r.get::<_, String>(2)?)?,
            ))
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
