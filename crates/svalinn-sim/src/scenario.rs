use anyhow::{Result, ensure};
use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

#[derive(Debug, Copy, Clone, Eq, PartialEq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Scenario {
    RansomwareBurst,
    FilelessLolbin,
    AiStagedScript,
    InfostealerExfil,
    TamperAudit,
    AlertStorm,
}
impl Scenario {
    pub fn tags(self) -> &'static [&'static str] {
        match self {
            Self::RansomwareBurst => &["T1486", "T1490"],
            Self::FilelessLolbin => &["T1059.001", "T1027"],
            Self::AiStagedScript => &["T1059", "T1105"],
            Self::InfostealerExfil => &["T1555", "T1041"],
            Self::TamperAudit => &["T1562", "T1070"],
            Self::AlertStorm => &[],
        }
    }
    pub fn burst(self) -> bool {
        matches!(self, Self::RansomwareBurst | Self::AlertStorm)
    }
    pub fn http(self) -> Option<bool> {
        match self {
            Self::FilelessLolbin | Self::AiStagedScript => Some(false),
            Self::InfostealerExfil => Some(true),
            _ => None,
        }
    }
    /// Everything comes from constants and loop indices; never ingest host data.
    pub fn fixtures(self) -> BTreeMap<String, Vec<u8>> {
        let mut m = BTreeMap::new();
        match self {
            Self::RansomwareBurst => {
                for i in 0..50 {
                    let ext = ["docx", "xlsx", "pdf"][i % 3];
                    m.insert(
                        format!("office-{i:02}.{ext}"),
                        format!("Synthetic document {i}\n").into_bytes(),
                    );
                }
                let mut preview = Vec::new();
                for n in 0u32..128 {
                    preview.extend(Sha256::digest(n.to_le_bytes()));
                }
                m.insert("preview.svalinn_locked".into(), preview);
                m.insert("README_SVALINN_TEST.txt".into(),b"Telemetry fixture. No documents were encrypted or renamed; no recovery settings changed.\n".to_vec());
            }
            Self::FilelessLolbin => {
                m.insert("interpreter-event.txt".into(),b"Synthetic observation: encoded interpreter activity. No command or payload.\n".to_vec());
            }
            Self::AiStagedScript => {
                for n in 1..=2 {
                    m.insert(
                        format!("stage-{n}.txt"),
                        format!("Inert stage {n} of 2; not a script.\n").into_bytes(),
                    );
                }
            }
            Self::InfostealerExfil => {
                m.insert(
                    "dummy-profile-inventory.txt".into(),
                    b"Invented labels only: dummy_browser_profile, dummy.env, dummy_id_rsa.\n"
                        .to_vec(),
                );
            }
            Self::TamperAudit => {
                m.insert("audit-drill.txt".into(),b"Signed in-memory ledger: intact accepted, byte change and valid-prefix truncation rejected.\n".to_vec());
            }
            Self::AlertStorm => {
                for n in 0..500 {
                    m.insert(
                        format!("noise-{n:03}.txt"),
                        b"Repeated low-risk synthetic file creation.\n".to_vec(),
                    );
                }
            }
        }
        m
    }
}

pub fn checked_peer(addr: std::net::SocketAddr) -> Result<std::net::SocketAddr> {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    ensure!(
        addr.port() != 0
            && matches!(
                addr.ip(),
                IpAddr::V4(Ipv4Addr::LOCALHOST) | IpAddr::V6(Ipv6Addr::LOCALHOST)
            )
            && !matches!(addr, SocketAddr::V6(a) if a.scope_id()!=0),
        "LoopbackOnly"
    );
    Ok(addr)
}
pub fn heartbeat(post: bool, peer: Option<std::net::SocketAddr>) -> Result<()> {
    use std::{
        io::{Read, Write},
        net::{TcpListener, TcpStream},
        time::Duration,
    };
    let timeout = Duration::from_secs(2);
    let listener = if peer.is_none() {
        Some(TcpListener::bind(("127.0.0.1", 0))?)
    } else {
        None
    };
    let addr = match (&listener, peer) {
        (Some(l), _) => l.local_addr()?,
        (_, Some(p)) => p,
        _ => unreachable!(),
    };
    let mut tx = TcpStream::connect_timeout(&checked_peer(addr)?, timeout)?;
    tx.set_write_timeout(Some(timeout))?;
    let request: &[u8] = if post {
        b"POST /sim HTTP/1.0\r\nContent-Length: 6\r\n\r\nCANARY"
    } else {
        b"GET /sim HTTP/1.0\r\n\r\n"
    };
    tx.write_all(request)?;
    if let Some(l) = listener {
        let (mut rx, peer) = l.accept()?;
        ensure!(peer == tx.local_addr()?, "unexpected sinkhole peer");
        rx.set_read_timeout(Some(timeout))?;
        rx.set_write_timeout(Some(timeout))?;
        let mut buf = vec![0; request.len()];
        rx.read_exact(&mut buf)?;
        ensure!(buf == request, "unexpected fixture");
        rx.write_all(b"HTTP/1.0 204 No Content\r\n\r\n")?;
    }
    // Never follow redirects or read a payload; require the fixed acknowledgement.
    tx.set_read_timeout(Some(timeout))?;
    let mut ack = [0; 27];
    tx.read_exact(&mut ack)?;
    ensure!(
        &ack == b"HTTP/1.0 204 No Content\r\n\r\n",
        "sinkhole did not acknowledge"
    );
    Ok(())
}
