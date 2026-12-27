"""Explicit, durable peer approval, encryption-key rotation and revocation."""
import hashlib
import json
from contextlib import closing

from .secure_mail import canonical, verify_descriptor


def fingerprint(desc):
    return hashlib.sha256(canonical(desc)).hexdigest()


def registry_enabled(db):
    return db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='latch_trust_peers'").fetchone() is not None


def require_active(db, peer, desc=None):
    if not registry_enabled(db):
        return
    row = db.execute("SELECT fingerprint,state FROM latch_trust_peers WHERE peer=?", (peer,)).fetchone()
    if row is None or row["state"] != "active" or (desc is not None and row["fingerprint"] != fingerprint(desc)):
        raise PermissionError("peer is not active")


class TrustStore:
    """Use the same database as TaskStore. Administrative methods require local authorization."""

    def __init__(self, task_store):
        self.store = task_store
        with closing(task_store.connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            if not registry_enabled(db):
                db.execute("CREATE TABLE latch_trust_peers (peer TEXT PRIMARY KEY, descriptor TEXT NOT NULL,"
                           " fingerprint TEXT NOT NULL, state TEXT NOT NULL, revision INTEGER NOT NULL)")
                db.execute("CREATE TABLE latch_trust_history (peer TEXT, fingerprint TEXT,"
                           " PRIMARY KEY(peer,fingerprint))")
                # Existing queued ciphertext has no recorded descriptor binding.
                db.execute("UPDATE latch_task_wire SET state='blocked',lease=NULL,lease_until=0"
                           " WHERE state IN ('pending','exhausted')")
                db.execute("UPDATE latch_task_jobs SET state='blocked' WHERE state='pending'")
            db.commit()

    @staticmethod
    def _block(db, peer):
        db.execute("UPDATE latch_task_wire SET state='blocked',lease=NULL,lease_until=0"
                   " WHERE peer=? AND state IN ('pending','exhausted')", (peer,))
        db.execute("UPDATE latch_task_jobs SET state='blocked' WHERE peer=? AND state='pending'", (peer,))

    def approve(self, desc, expected_peer_id):
        verify_descriptor(desc, expected_peer_id)
        fp = fingerprint(desc)
        with closing(self.store.connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT fingerprint,state FROM latch_trust_peers WHERE peer=?",
                             (expected_peer_id,)).fetchone()
            if row:
                if row["state"] == "active" and row["fingerprint"] == fp:
                    db.commit()
                    return fp
                raise ValueError("peer already registered")
            db.execute("INSERT INTO latch_trust_peers VALUES (?,?,?,'active',1)",
                       (expected_peer_id, canonical(desc).decode("ascii"), fp))
            db.execute("INSERT INTO latch_trust_history VALUES (?,?)", (expected_peer_id, fp))
            db.commit()
        return fp

    def rotate(self, peer, desc, *, expected_fingerprint):
        verify_descriptor(desc, peer)
        fp = fingerprint(desc)
        with closing(self.store.connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT * FROM latch_trust_peers WHERE peer=?", (peer,)).fetchone()
            if not row or row["state"] != "active" or row["fingerprint"] != expected_fingerprint:
                raise ValueError("peer state changed")
            if db.execute("SELECT 1 FROM latch_trust_history WHERE peer=? AND fingerprint=?", (peer, fp)).fetchone():
                raise ValueError("descriptor already used")
            old = json.loads(row["descriptor"])
            if old["encryption_key"] == desc["encryption_key"]:
                raise ValueError("encryption key did not change")
            db.execute("UPDATE latch_trust_peers SET descriptor=?,fingerprint=?,revision=revision+1 WHERE peer=?",
                       (canonical(desc).decode("ascii"), fp, peer))
            db.execute("INSERT INTO latch_trust_history VALUES (?,?)", (peer, fp))
            self._block(db, peer)
            db.commit()
        return fp

    def revoke(self, peer, *, expected_fingerprint):
        with closing(self.store.connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT fingerprint,state FROM latch_trust_peers WHERE peer=?", (peer,)).fetchone()
            if not row or row["state"] != "active" or row["fingerprint"] != expected_fingerprint:
                raise ValueError("peer state changed")
            db.execute("UPDATE latch_trust_peers SET state='revoked',revision=revision+1 WHERE peer=?", (peer,))
            self._block(db, peer)
            db.commit()

    def snapshot(self):
        with closing(self.store.connect()) as db:
            return {row["peer"]: json.loads(row["descriptor"]) for row in db.execute(
                "SELECT peer,descriptor FROM latch_trust_peers WHERE state='active'")}
