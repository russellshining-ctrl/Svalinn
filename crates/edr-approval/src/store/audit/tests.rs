use super::*;
use crate::{ActionProposal, ActionType, ApprovalStore, ProposalStatus};
use std::io::{Read, Seek};
use tempfile::{TempDir, tempdir};

struct Fixture {
    _dir: TempDir,
    store: ApprovalStore,
    id: Uuid,
    file: PathBuf,
    anchor: PathBuf,
    first: Vec<u8>,
}
impl Fixture {
    fn new() -> Self {
        let d = tempdir().unwrap();
        let root = d.path().join("ledger");
        let trust = d.path().join("trusted");
        let store =
            ApprovalStore::open_with_key(&root, &trust, SigningKey::from_bytes(&[37; 32])).unwrap();
        let p = ActionProposal::new(
            ActionType::QuarantineFile,
            "harmless.txt".into(),
            "a".repeat(64),
            "FIXTURE".into(),
            "Review the sample.".into(),
            true,
        )
        .unwrap();
        let id = p.proposal_id;
        let file = root.join(format!("{id}.jsonl"));
        let anchor = trust.join(format!("{id}.head"));
        store.create(p).unwrap();
        let first = fs::read(&file).unwrap();
        // An open handle must observe the addition: replacing the inode would fail this test.
        let mut reader = File::open(&file).unwrap();
        store.reject(id, "Operator rejected.").unwrap();
        reader.rewind().unwrap();
        let mut appended = vec![];
        reader.read_to_end(&mut appended).unwrap();
        assert!(appended.starts_with(&first) && appended.len() > first.len());
        assert_eq!(appended, fs::read(&file).unwrap());
        store.verify_ledger().unwrap();
        assert_eq!(store.get(id).unwrap().status, ProposalStatus::Rejected);
        Self {
            _dir: d,
            store,
            id,
            file,
            anchor,
            first,
        }
    }
    fn assert_blocked(&self) {
        let before = fs::read(&self.file).ok();
        assert_eq!(self.store.verify_ledger(), Err(BAD));
        assert_eq!(self.store.get(self.id), Err(BAD));
        assert_eq!(self.store.reject(self.id, "Again."), Err(BAD));
        assert_eq!(self.store.get_many([self.id]), Err(BAD));
        assert!(self.store.get_many([]).unwrap().is_empty());
        assert!(matches!(
            ApprovalStore::open_with_key(
                &self.store.root,
                &self.store.audit.trust,
                SigningKey::from_bytes(&[37; 32])
            ),
            Err(Error::AuditTamperDetected)
        ));
        assert_eq!(before, fs::read(&self.file).ok());
    }
}

#[test]
fn one_byte_change_in_valid_json_is_detected() {
    let f = Fixture::new();
    let mut bytes = fs::read(&f.file).unwrap();
    let i = bytes.windows(8).position(|b| b == b"Operator").unwrap();
    bytes[i] ^= 1;
    fs::write(&f.file, bytes).unwrap();
    f.assert_blocked();
}

#[test]
fn signed_prefix_cannot_replace_latest_checkpoint() {
    let f = Fixture::new();
    fs::write(&f.file, &f.first).unwrap();
    f.assert_blocked();
    fs::remove_file(&f.file).unwrap();
    f.assert_blocked();
}

#[test]
fn full_rehash_with_an_attackers_key_is_not_a_valid_history() {
    let f = Fixture::new();
    let name = f.id.to_string();
    let attacker = SigningKey::from_bytes(&[73; 32]);
    let mut prev = ZERO.to_string();
    let mut forged = vec![];
    for raw in fs::read_to_string(&f.file).unwrap().lines() {
        let mut row: Line = serde_json::from_str(raw).unwrap();
        if row.seq == 1 {
            row.payload["event"]["proposal"]["summary_en"] = "Different history.".into();
        }
        row.prev_hash = prev;
        let digest = f
            .store
            .audit
            .entry_digest(&name, row.seq, &row.prev_hash, &row.payload)
            .unwrap();
        row.entry_hash = hex::encode(digest);
        row.signature = hex::encode(attacker.sign(&digest).to_bytes());
        prev = row.entry_hash.clone();
        forged.extend(encoded(&row).unwrap());
        forged.push(b'\n');
    }
    fs::write(&f.file, forged).unwrap();
    f.assert_blocked();
    // Even a matching head signed by the counterfeit key is not an anchor.
    let signature = hex::encode(
        attacker
            .sign(&f.store.audit.checkpoint_message(&name, 2, &prev).unwrap())
            .to_bytes(),
    );
    fs::write(
        &f.anchor,
        encoded(&Checkpoint {
            seq: 2,
            head_hash: prev,
            signature,
        })
        .unwrap(),
    )
    .unwrap();
    f.assert_blocked();
}

#[test]
fn missing_anchor_and_uncheckpointed_tail_are_not_repaired() {
    let f = Fixture::new();
    let cp = fs::read(&f.anchor).unwrap();
    fs::remove_file(&f.anchor).unwrap();
    f.assert_blocked();
    fs::write(&f.anchor, cp).unwrap();
    std::fs::OpenOptions::new()
        .append(true)
        .open(&f.file)
        .unwrap()
        .write_all(b"{")
        .unwrap();
    f.assert_blocked();
}

#[test]
fn denied_corruption_blocks_denial_and_full_sweeps_not_unrelated_reads() {
    let f = Fixture::new();
    assert_eq!(f.store.reject(f.id, "Again."), Err(Error::InvalidState));
    let denied = f.store.root.join("denied.jsonl");
    let contents = fs::read_to_string(&denied).unwrap();
    assert!(contents.contains("INVALID_PROPOSAL_STATE"));
    fs::write(
        denied,
        contents.replace("INVALID_PROPOSAL_STATE", "INVALID_PROPOSAL_STATA"),
    )
    .unwrap();
    // A denial touches both streams; ordinary queries verify only the requested proposal.
    assert_eq!(f.store.get(f.id).unwrap().status, ProposalStatus::Rejected);
    assert_eq!(f.store.reject(f.id, "Again."), Err(BAD));
    assert_eq!(f.store.verify_ledger(), Err(BAD));
    assert!(matches!(
        ApprovalStore::open_with_key(
            &f.store.root,
            &f.store.audit.trust,
            SigningKey::from_bytes(&[37; 32])
        ),
        Err(Error::AuditTamperDetected)
    ));
}

#[test]
fn unsigned_history_is_not_auto_enrolled_or_resigned() {
    let d = tempdir().unwrap();
    let root = d.path().join("legacy");
    let trust = d.path().join("anchor");
    crate::private::ensure(&root).unwrap();
    let old = root.join(format!("{}.jsonl", Uuid::new_v4()));
    let bytes = b"{\"event\":{\"code\":\"PROPOSAL_APPROVED\"}}\n";
    fs::write(&old, bytes).unwrap();
    assert!(matches!(
        ApprovalStore::open_with_trust(&root, &trust),
        Err(Error::AuditTamperDetected)
    ));
    assert_eq!(fs::read(old).unwrap(), bytes);
    assert_eq!(fs::read_dir(trust).unwrap().count(), 0);
}
