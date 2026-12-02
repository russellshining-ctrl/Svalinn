//! Two lazy, isolated worker slots. Each slot processes one frame at a time.
use anyhow::{Context, Result, bail, ensure};
use edr_core::Alert;
use std::{
    io::{Read, Write},
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    process::{Child, Command},
    runtime::Runtime,
};
const RESPONSE: usize = 4 * 1024 * 1024;
const REQUEST: usize = 128 * 1024;
type Scan = Result<Vec<Alert>>;
type Wire = Result<Vec<Alert>, String>;

pub(super) fn serve() -> Result<()> {
    let store = PathBuf::from(std::env::args_os().nth(2).context("missing store")?);
    let seconds = std::env::args()
        .nth(3)
        .context("missing deadline")?
        .parse()?;
    let mut input = std::io::stdin().lock();
    let mut out = std::io::stdout().lock();
    loop {
        let mut hdr = [0; 4];
        if input.read(&mut hdr[..1])? == 0 {
            return Ok(());
        }
        input.read_exact(&mut hdr[1..])?;
        let n = u32::from_be_bytes(hdr) as usize;
        ensure!(n <= REQUEST, "LIMIT: path");
        let mut frame = vec![0; n];
        input.read_exact(&mut frame)?;
        let path: PathBuf = serde_json::from_slice(&frame)?;
        let res = super::engine::scan(&store, &path, seconds).map_err(|e| format!("{e:#}"));
        let data = serde_json::to_vec(&res)?;
        ensure!(data.len() <= RESPONSE, "LIMIT: response");
        out.write_all(&(data.len() as u32).to_be_bytes())?;
        out.write_all(&data)?;
        out.flush()?;
    }
}
struct Slot {
    child: Option<Child>,
    spawn_gate: std::sync::Arc<tokio::sync::Semaphore>,
}
pub struct Pool {
    rt: Runtime,
    worker: PathBuf,
    store: PathBuf,
    timeout: Duration,
    slots: [Slot; 2],
}
impl Pool {
    pub fn new(worker: PathBuf, store: PathBuf, timeout: Duration) -> Result<Self> {
        ensure!(
            worker.is_absolute() && !timeout.is_zero() && timeout <= Duration::from_secs(60),
            "CONFIG: invalid worker or deadline"
        );
        Ok(Self {
            rt: tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?,
            worker,
            store,
            timeout,
            slots: std::array::from_fn(|_| Slot {
                child: None,
                spawn_gate: std::sync::Arc::new(tokio::sync::Semaphore::new(1)),
            }),
        })
    }
    /// On cancellation retire this slot so a late reply cannot be read as the next result.
    pub fn scan_interruptible(
        &mut self,
        path: &Path,
        cancel: impl std::future::Future<Output = ()>,
    ) -> Option<Scan> {
        let slot = &mut self.slots[0];
        self.rt.block_on(async {
            tokio::select! {
                biased;
                ()=cancel=>{if let Some(mut child)=slot.child.take(){let _=child.kill().await;} None},
                result=one(slot,&self.worker,&self.store,self.timeout,path)=>Some(result)
            }
        })
    }
    /// Preserve input order; only the affected worker is retired on failure.
    pub fn scan_pair(&mut self, paths: &[PathBuf]) -> Vec<Scan> {
        let [left, right] = &mut self.slots;
        self.rt.block_on(async {
            match paths {
                [p] => vec![one(left, &self.worker, &self.store, self.timeout, p).await],
                [p, q] => {
                    let (a, b) = tokio::join!(
                        one(left, &self.worker, &self.store, self.timeout, p),
                        one(right, &self.worker, &self.store, self.timeout, q)
                    );
                    vec![a, b]
                }
                _ => vec![Err(anyhow::anyhow!("CONFIG: expected one or two paths"))],
            }
        })
    }
}
impl Drop for Pool {
    fn drop(&mut self) {
        for c in self.slots.iter_mut().filter_map(|s| s.child.as_mut()) {
            let _ = self.rt.block_on(c.kill());
        }
    }
}
async fn one(slot: &mut Slot, worker: &Path, store: &Path, budget: Duration, file: &Path) -> Scan {
    let exchange = async {
        let data = serde_json::to_vec(file)?;
        ensure!(data.len() <= REQUEST, "LIMIT: path");
        if slot.child.is_none() {
            let mut c = Command::new(worker);
            c.env_clear();
            #[cfg(windows)]
            c.env(
                "SystemRoot",
                std::env::var_os("SystemRoot").context("missing SystemRoot")?,
            );
            c.arg("--serve")
                .arg(store)
                .arg(budget.as_secs().max(1).to_string())
                .kill_on_drop(true)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null());
            // CreateProcess can itself block (for instance during OS inspection).
            // A late child sees no request and is killed on drop. Never accumulate
            // more than one outstanding creation per slot.
            let permit = slot
                .spawn_gate
                .clone()
                .try_acquire_owned()
                .context("WORKER: previous spawn still pending")?;
            slot.child = Some(
                tokio::task::spawn_blocking(move || {
                    let _permit = permit;
                    c.spawn()
                })
                .await??,
            );
        }
        let child = slot.child.as_mut().context("missing worker")?;
        let tx = child.stdin.as_mut().context("missing stdin")?;
        tx.write_u32(data.len() as u32).await?;
        tx.write_all(&data).await?;
        tx.flush().await?;
        let rx = child.stdout.as_mut().context("missing stdout")?;
        let n = rx.read_u32().await? as usize;
        ensure!(n <= RESPONSE, "LIMIT: response");
        let mut frame = vec![0; n];
        rx.read_exact(&mut frame).await?;
        Ok::<Wire, anyhow::Error>(serde_json::from_slice(&frame)?)
    };
    let result = tokio::time::timeout(budget, exchange)
        .await
        .context("TIMEOUT: file scan")
        .and_then(|r| r);
    match result {
        Ok(Ok(a)) => Ok(a),
        Ok(Err(e)) => bail!("{e}"),
        Err(e) => {
            if let Some(mut c) = slot.child.take() {
                let _ = c.kill().await;
            }
            Err(e)
        }
    }
}
