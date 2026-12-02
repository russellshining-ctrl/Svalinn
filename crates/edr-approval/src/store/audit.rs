//! Each stream is bound to its name, namespace and an independently stored signed head.
use super::{check_file, private_options};
use crate::{Error, MAX_RECORD_BYTES, Result};
use ed25519_dalek::{Signature, Signer, SigningKey};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs::{self, File},
    io::{Read, Write},
    path::{Path, PathBuf},
};
use tempfile::NamedTempFile;
use uuid::Uuid;

const BAD: Error = Error::AuditTamperDetected;
const DENIED_LIMIT: usize = 8 * 1024 * 1024;
const ZERO: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Serialize, Deserialize)]
struct Line {
    seq: u64,
    prev_hash: String,
    entry_hash: String,
    signature: String,
    #[serde(flatten)]
    payload: Map<String, Value>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Checkpoint {
    seq: u64,
    head_hash: String,
    signature: String,
}

pub(super) struct Verified {
    pub rows: Vec<Map<String, Value>>,
    seq: u64,
    head: String,
    size: usize,
}
impl Default for Verified {
    fn default() -> Self {
        Self {
            rows: vec![],
            seq: 0,
            head: ZERO.into(),
            size: 0,
        }
    }
}

pub(super) struct Audit {
    root: PathBuf,
    trust: PathBuf,
    namespace: String,
    key: SigningKey,
}

fn encoded(value: &impl Serialize) -> Result<Vec<u8>> {
    serde_json::to_vec(value).map_err(|_| BAD)
}

fn limited(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(BAD);
    }
    Ok(bytes)
}
fn sync_dir(path: &Path) -> Result<()> {
    #[cfg(unix)]
    File::open(path)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}
fn limit(stream: &str) -> usize {
    if stream == "denied" {
        DENIED_LIMIT
    } else {
        MAX_RECORD_BYTES
    }
}

impl Audit {
    // Caller holds the store lock; no automatic enrolment of existing histories.
    pub(super) fn open(
        root: PathBuf,
        trust: PathBuf,
        injected: Option<SigningKey>,
    ) -> Result<Self> {
        let keyfile = trust.join("signing.seed");
        let key = if let Some(key) = injected {
            key
        } else if check_file(&keyfile)? {
            let seed: [u8; 32] = limited(&keyfile, 32)?.try_into().map_err(|_| BAD)?;
            SigningKey::from_bytes(&seed)
        } else {
            if !Self::names(&root, &trust)?.is_empty() {
                return Err(BAD);
            }
            let mut seed = [0; 32];
            getrandom::fill(&mut seed).map_err(|_| Error::Io)?;
            let mut f = private_options()
                .create_new(true)
                .write(true)
                .open(keyfile)?;
            f.write_all(&seed)?;
            f.sync_all()?;
            sync_dir(&trust)?;
            SigningKey::from_bytes(&seed)
        };
        let namespace = hex::encode(Sha256::digest(root.as_os_str().as_encoded_bytes()));
        Ok(Self {
            root,
            trust,
            namespace,
            key,
        })
    }

    fn names(root: &Path, trust: &Path) -> Result<BTreeSet<String>> {
        let mut names = BTreeSet::new();
        for (dir, ext) in [(root, "jsonl"), (trust, "head")] {
            for entry in fs::read_dir(dir)? {
                let path = entry?.path();
                if path.extension().is_some_and(|e| e == ext) {
                    let s = path.file_stem().and_then(|s| s.to_str()).ok_or(BAD)?;
                    if s != "denied" && !Uuid::parse_str(s).is_ok_and(|id| id.to_string() == s) {
                        return Err(BAD);
                    }
                    names.insert(s.to_owned());
                }
            }
        }
        Ok(names)
    }
    pub(super) fn verify_except(&self, skip: Option<&str>) -> Result<()> {
        for name in Self::names(&self.root, &self.trust)? {
            if Some(name.as_str()) != skip {
                self.read(&name)?;
            }
        }
        Ok(())
    }
    fn entry_digest(
        &self,
        stream: &str,
        seq: u64,
        prev: &str,
        payload: &Map<String, Value>,
    ) -> Result<[u8; 32]> {
        Ok(Sha256::digest(encoded(&(
            "svalinn.audit.entry.v1",
            &self.namespace,
            stream,
            seq,
            prev,
            payload,
        ))?)
        .into())
    }
    fn checkpoint_message(&self, stream: &str, seq: u64, hash: &str) -> Result<Vec<u8>> {
        encoded(&(
            "svalinn.audit.checkpoint.v1",
            &self.namespace,
            stream,
            seq,
            hash,
        ))
    }
    fn verify(&self, message: &[u8], signature: &str) -> Result<()> {
        let mut bytes = [0; 64];
        hex::decode_to_slice(signature, &mut bytes).map_err(|_| BAD)?;
        if hex::encode(bytes) != signature {
            return Err(BAD);
        }
        self.key
            .verifying_key()
            .verify_strict(message, &Signature::from_bytes(&bytes))
            .map_err(|_| BAD)
    }

    pub(super) fn read(&self, stream: &str) -> Result<Verified> {
        let path = self.root.join(format!("{stream}.jsonl"));
        let anchor = self.trust.join(format!("{stream}.head"));
        match (check_file(&path)?, check_file(&anchor)?) {
            (false, false) => return Ok(Verified::default()),
            (true, true) => (),
            _ => return Err(BAD),
        }
        let cp: Checkpoint = serde_json::from_slice(&limited(&anchor, 1024)?).map_err(|_| BAD)?;
        let bytes = limited(&path, limit(stream))?;
        self.verify_bytes(stream, &cp, &bytes)
    }

    fn verify_bytes(&self, stream: &str, cp: &Checkpoint, bytes: &[u8]) -> Result<Verified> {
        self.verify(
            &self.checkpoint_message(stream, cp.seq, &cp.head_hash)?,
            &cp.signature,
        )?;
        let data = bytes.strip_suffix(b"\n").ok_or(BAD)?;
        let mut verified = Verified {
            size: bytes.len(),
            ..Default::default()
        };
        for raw in data.split(|b| *b == b'\n') {
            let row: Line = serde_json::from_slice(raw).map_err(|_| BAD)?;
            if row.seq != verified.seq + 1
                || row.prev_hash != verified.head
                || encoded(&row)? != raw
            {
                return Err(BAD);
            }
            let digest = self.entry_digest(stream, row.seq, &row.prev_hash, &row.payload)?;
            if hex::encode(digest) != row.entry_hash {
                return Err(BAD);
            }
            self.verify(&digest, &row.signature)?;
            verified.seq = row.seq;
            verified.head = row.entry_hash;
            verified.rows.push(row.payload);
        }
        if (verified.seq, &verified.head) != (cp.seq, &cp.head_hash) {
            return Err(BAD);
        }
        Ok(verified)
    }

    // Called under the same exclusive lock as verification. Only checkpoints are replaced.
    pub(super) fn append(
        &self,
        stream: &str,
        history: Verified,
        payload: impl Serialize,
    ) -> Result<()> {
        let Value::Object(payload) =
            serde_json::to_value(payload).map_err(|_| Error::InvalidProposal)?
        else {
            return Err(Error::InvalidProposal);
        };
        let seq = history.seq.checked_add(1).ok_or(BAD)?;
        let digest = self.entry_digest(stream, seq, &history.head, &payload)?;
        let head_hash = hex::encode(digest);
        let row = Line {
            seq,
            prev_hash: history.head,
            entry_hash: head_hash.clone(),
            signature: hex::encode(self.key.sign(&digest).to_bytes()),
            payload,
        };
        let mut bytes = encoded(&row)?;
        bytes.push(b'\n');
        if history.size + bytes.len() > limit(stream) {
            return Err(Error::RecordTooLarge);
        }
        let checkpoint = Checkpoint {
            seq,
            signature: hex::encode(
                self.key
                    .sign(&self.checkpoint_message(stream, seq, &head_hash)?)
                    .to_bytes(),
            ),
            head_hash,
        };
        let mut tmp = NamedTempFile::new_in(&self.trust)?;
        tmp.write_all(&encoded(&checkpoint)?)?;
        tmp.as_file().sync_all()?;
        let path = self.root.join(format!("{stream}.jsonl"));
        let mut opts = private_options();
        opts.create(true).append(true);
        if seq == 1 {
            opts.create_new(true);
        }
        let mut f = opts.open(path)?;
        f.write_all(&bytes)?;
        f.sync_data()?;
        if seq == 1 {
            sync_dir(&self.root)?;
        }
        tmp.persist(self.trust.join(format!("{stream}.head")))
            .map_err(|_| Error::Io)?;
        sync_dir(&self.trust)
    }
}

#[cfg(test)]
mod tests;

#[cfg(feature = "simulation-fixture")]
pub mod audit_fixture;
