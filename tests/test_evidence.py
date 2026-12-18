"""Evidence store and hash-chained audit log."""

from __future__ import annotations

from garimoto.evidence.store import EvidenceStore
from garimoto.evidence.audit import AuditLog


def test_evidence_id_is_content_hash():
    store = EvidenceStore()
    item = store.add("note", b"\x22\xf1\x90", b"\x62\xf1\x90VIN", worker="t")
    assert len(item.id) == 64
    assert item.id == item.compute_id()
    assert store.verify()


def test_evidence_tamper_detected():
    store = EvidenceStore()
    item = store.add("note", b"\x01", b"\x02")
    item.response = "deadbeef"  # tamper after the fact
    assert not store.verify()


def test_audit_chain_links():
    log = AuditLog()
    log.append("note", "start")
    log.append("decision", "run worker x")
    log.append("finding", "something")
    ok, bad = log.verify()
    assert ok
    assert bad == -1


def test_audit_tamper_breaks_chain():
    log = AuditLog()
    log.append("note", "start")
    log.append("decision", "run worker x")
    log.entries[0].message = "changed"
    ok, bad = log.verify()
    assert not ok
    assert bad == 0
