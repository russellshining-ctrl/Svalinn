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
    starting: Option<tokio::task::JoinHandle<std::io::Result<Child>>>,
    admission: std::sync::Arc<tokio::sync::Semaphore>,
}
pub struct Pool {
    rt: Option<Runtime>,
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
        let admission = std::sync::Arc::new(tokio::sync::Semaphore::new(1));
        Ok(Self {
            rt: Some(
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?,
            ),
            worker,
            store,
            timeout,
            slots: std::array::from_fn(|_| Slot {
                child: None,
                starting: None,
                admission: admission.clone(),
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
        self.rt
            .as_ref()
            .expect("pool runtime active")
            .block_on(async {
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
        self.rt
            .as_ref()
            .expect("pool runtime active")
            .block_on(async {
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
        if let Some(rt) = self.rt.take() {
            for mut c in self.slots.iter_mut().filter_map(|s| s.child.take()) {
                let _ = rt.block_on(c.kill());
            }
            for s in &mut self.slots {
                if let Some(h) = s.starting.take() {
                    h.abort();
                }
            }
            rt.shutdown_timeout(Duration::from_secs(2));
        }
    }
}
async fn one(slot: &mut Slot, worker: &Path, store: &Path, budget: Duration, file: &Path) -> Scan {
    let data = serde_json::to_vec(file)?;
    ensure!(data.len() <= REQUEST, "LIMIT: path");
    let deadline = tokio::time::Instant::now() + budget;
    if slot.child.is_none() && slot.starting.is_none() {
        // Dispatch cold starts one at a time. Two concurrent CreateProcess calls on
        // Windows can both stall before either worker reads its first byte. Only
        // launch is serialized: hot workers and actual scans remain independent.
        let permit = tokio::time::timeout_at(deadline, slot.admission.clone().acquire_owned())
            .await
            .context("TIMEOUT: worker admission")??;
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
        slot.starting = Some(tokio::task::spawn_blocking(move || {
            let _permit = permit;
            c.spawn()
        }));
    }
    if let Some(starting) = slot.starting.as_mut() {
        // A timeout/cancellation here has NOT submitted a request. Keep the one
        // in-flight launch for the next call instead of discarding a healthy worker
        // and repeating the same cold start forever. A dropped pool kills late children.
        let child = tokio::time::timeout_at(deadline, starting)
            .await
            .context("TIMEOUT: worker startup")?;
        slot.starting.take();
        slot.child = Some(child??);
    }
    let exchange = async {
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
    let result = tokio::time::timeout_at(deadline, exchange)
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

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn a_startup_timeout_keeps_the_pending_launch_without_submitting_a_file() {
        let (release, gate) = tokio::sync::oneshot::channel::<()>();
        let pending = tokio::spawn(async move {
            gate.await.unwrap();
            Err(std::io::Error::other("result from original launch"))
        });
        let mut slot = Slot {
            child: None,
            starting: Some(pending),
            admission: std::sync::Arc::new(tokio::sync::Semaphore::new(1)),
        };
        let p = Path::new("never-opened");
        let e = one(&mut slot, p, p, Duration::from_millis(10), p)
            .await
            .unwrap_err();
        assert_eq!(e.to_string(), "TIMEOUT: worker startup");
        assert!(slot.child.is_none() && slot.starting.is_some());
        release.send(()).unwrap();
        let e = one(&mut slot, p, p, Duration::from_secs(1), p)
            .await
            .unwrap_err();
        assert_eq!(e.to_string(), "result from original launch");
        assert!(slot.child.is_none() && slot.starting.is_none());
    }
    #[tokio::test]
    async fn admission_wait_respects_single_call_budget() {
        let admission = std::sync::Arc::new(tokio::sync::Semaphore::new(1));
        let _held = admission.clone().acquire_owned().await.unwrap();
        let mut slot = Slot {
            child: None,
            starting: None,
            admission,
        };
        let p = Path::new("never-opened");
        let start = tokio::time::Instant::now();
        let e = one(&mut slot, p, p, Duration::from_millis(50), p)
            .await
            .unwrap_err();
        assert_eq!(e.to_string(), "TIMEOUT: worker admission");
        assert!(start.elapsed() < Duration::from_secs(1));
    }
}
