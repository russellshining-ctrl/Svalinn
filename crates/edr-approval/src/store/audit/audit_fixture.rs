//! Development-only, memory-only integrity drill. No live paths or key inputs.
use super::*;
pub fn run() -> Result<()> {
    let audit = Audit {
        root: PathBuf::new(),
        trust: PathBuf::new(),
        namespace: "sim-fixture-only".into(),
        key: SigningKey::from_bytes(&[0x53; 32]),
    };
    let stream = "synthetic";
    let mut bytes = Vec::new();
    let mut prev = ZERO.to_string();
    let mut first = 0;
    for seq in 1..=2 {
        let payload = Map::from_iter([("note".into(), Value::String("canary".into()))]);
        let digest = audit.entry_digest(stream, seq, &prev, &payload)?;
        let entry_hash = hex::encode(digest);
        bytes.extend(encoded(&Line {
            seq,
            prev_hash: prev,
            entry_hash: entry_hash.clone(),
            signature: hex::encode(audit.key.sign(&digest).to_bytes()),
            payload,
        })?);
        bytes.push(b'\n');
        if seq == 1 {
            first = bytes.len();
        }
        prev = entry_hash;
    }
    let cp = Checkpoint {
        seq: 2,
        signature: hex::encode(
            audit
                .key
                .sign(&audit.checkpoint_message(stream, 2, &prev)?)
                .to_bytes(),
        ),
        head_hash: prev,
    };
    audit.verify_bytes(stream, &cp, &bytes)?;
    if !matches!(
        audit.verify_bytes(stream, &cp, &bytes[..first]),
        Err(Error::AuditTamperDetected)
    ) {
        return Err(Error::Io);
    }
    let i = bytes
        .windows(6)
        .position(|s| s == b"canary")
        .ok_or(Error::Io)?;
    bytes[i] ^= 1;
    if !matches!(
        audit.verify_bytes(stream, &cp, &bytes),
        Err(Error::AuditTamperDetected)
    ) {
        return Err(Error::Io);
    }
    Ok(())
}
