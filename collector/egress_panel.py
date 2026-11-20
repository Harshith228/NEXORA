"""Local-only Flask panel proving what the collector sent across its boundary."""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from flask import Flask, jsonify, render_template_string

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

import config
from egress_log import verify_chain
from queue_store import QueueStore

_PAGE = r"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Collector Egress Proof</title>
  <style>
    :root { --bg:#0b1220; --panel:#131e30; --line:#26364d; --text:#e6eef9; --muted:#9db0c9; --green:#3ddc97; --red:#ff657a; --amber:#ffd166; --blue:#8ab4ff; }
    * { box-sizing:border-box } body { margin:0; padding:24px; background:var(--bg); color:var(--text); font:14px/1.45 system-ui,Segoe UI,sans-serif }
    h1,h2 { margin:0 0 14px } h1 { font-size:24px } h2 { margin-top:26px; font-size:18px }
    .sub { color:var(--muted); margin-bottom:20px } .cards { display:grid; grid-template-columns:repeat(auto-fit,minmax(125px,1fr)); gap:10px }
    .card,.entry,.proof { background:var(--panel); border:1px solid var(--line); border-radius:10px; padding:13px }
    .label { color:var(--muted); font-size:12px } .value { font-size:22px; font-weight:700; margin-top:5px }
    .badge { display:inline-block; border-radius:999px; padding:2px 8px; margin:2px 3px 2px 0; background:#223653; color:var(--blue); font-size:12px }
    .ok { color:var(--green) } .bad { color:var(--red) } .warn { color:var(--amber) }
    #payloads,#proofs { display:grid; gap:10px } .entry-head { display:flex; flex-wrap:wrap; align-items:center; gap:10px; color:var(--muted) }
    .entry pre,.proof pre { white-space:pre-wrap; overflow-wrap:anywhere; max-height:360px; overflow:auto; color:#d6e2f2; background:#0d1727; border-radius:7px; padding:12px }
    .proof-grid { display:grid; grid-template-columns:1fr 1fr; gap:12px } .raw-label { color:var(--red); font-weight:800; letter-spacing:.04em }
    .chain { font-weight:800; border:1px solid var(--line); padding:5px 10px; border-radius:999px }
    @media(max-width:700px){body{padding:14px}.proof-grid{grid-template-columns:1fr}}
  </style>
</head>
<body>
  <h1>Collector egress proof</h1>
  <div class="sub">Local collector view · refreshes every 2 seconds · raw lines stay in the local-only proof section</div>
  <div class="cards" id="counters"></div>
  <h2>Hash chain <span id="chain" class="chain">Checking…</span></h2>
  <h2>NEXORA SaaS delivery <span id="saasmode" class="badge"></span></h2>
  <div class="cards" id="saas"></div>
  <div id="verify" class="sub"></div>
  <h2>Latest payloads</h2><div id="payloads"></div>
  <h2>Redaction proof</h2><div id="proofs"></div>
<script>
const esc = (s) => String(s ?? '');
const node = (tag, cls, value) => { const n=document.createElement(tag); if(cls)n.className=cls; if(value!==undefined)n.textContent=value; return n; };
async function load() {
  const [c,p,f,h] = await Promise.all(['/api/counters','/api/payloads','/api/proof','/api/chain'].map(x=>fetch(x).then(r=>r.json())));
  const counters=document.getElementById('counters'); counters.replaceChildren();
  for (const [label,key] of [['Queued','queued'],['Sent','sent'],['Acked','acked'],['Retried','retried'],['Blocked','blocked'],['Rejected','rejected'],['Duplicates','duplicates'],['Queue depth','queue_depth'],['Connection','online_state']]) {
    const card=node('div','card'); card.append(node('div','label',label)); card.append(node('div','value',c[key])); counters.append(card);
  }
  const chain=document.getElementById('chain'); chain.textContent=h.valid?'VALID':'BROKEN'; chain.className='chain '+(h.valid?'ok':'bad');
  try {
    const [s,v]=await Promise.all(['/api/saas/summary','/api/saas/verify-latest?n=8'].map(x=>fetch(x).then(r=>r.json())));
    document.getElementById('saasmode').textContent = s.enrolled ? ('enrolled · '+esc(s.collector_id)) : 'not enrolled';
    const saas=document.getElementById('saas'); saas.replaceChildren();
    for (const [label,val] of [['Delivered',s.delivered],['Duplicates',s.duplicate],['Rejected by SaaS',s.rejected],['Blocked locally',s.blocked],['Reconcile: missing',s.reconcile?s.reconcile.missing:'—']]) {
      const card=node('div','card'); card.append(node('div','label',label)); card.append(node('div','value',val)); saas.append(card);
    }
    const ver=document.getElementById('verify');
    ver.textContent = v.available ? ('SaaS received-hash check (latest '+v.checked+'): '+v.matched+' match, '+v.mismatched+' mismatch, '+v.not_found+' not found') : ('SaaS check unavailable: '+esc(v.reason));
    ver.className = 'sub ' + (v.available && v.mismatched===0 && v.not_found===0 ? 'ok' : 'warn');
  } catch (e) { /* SaaS section is optional */ }
  const payloads=document.getElementById('payloads'); payloads.replaceChildren();
  for(const item of p.payloads||[]) {
    const card=node('article','entry'), head=node('div','entry-head');
    head.append(node('b','',item.status),node('span','',item.ts_utc||''),node('span','',item.payload?.payload_id||''));
    card.append(head);
    if(item.affected_services?.length){const badges=node('div',''); for(const svc of item.affected_services)badges.append(node('span','badge',svc)); card.append(badges);}
    const audit=node('div','label',`Dropped fields: ${JSON.stringify(item.dropped_fields||[])} · Redactions: ${(item.redactions||[]).join(', ')}`); card.append(audit);
    const pre=node('pre',''); pre.textContent=JSON.stringify(item.payload,null,2); card.append(pre); payloads.append(card);
  }
  const proofs=document.getElementById('proofs'); proofs.replaceChildren();
  for(const item of f.proofs||[]) {
    const card=node('article','proof'), grid=node('div','proof-grid'), left=node('div',''), right=node('div','');
    left.append(node('div','raw-label',item.raw_line_label||'LOCAL ONLY, NEVER SENT'),node('pre','',item.raw_line||''));
    left.append(node('div','label','Redacted result'),node('pre','',item.redacted_line||''));
    right.append(node('div','label','Payload sent'),node('pre','',JSON.stringify(item.sent_payload,null,2)));
    grid.append(left,right); card.append(grid); proofs.append(card);
  }
}
load(); setInterval(load,2000);
</script>
</body></html>"""


_ONBOARDING_PAGE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Collector onboarding</title>
<style>body{margin:0;padding:24px;background:#0b1220;color:#e6eef9;font:14px/1.45 system-ui,Segoe UI,sans-serif}
table{border-collapse:collapse;width:100%;max-width:1000px}td,th{border-bottom:1px solid #26364d;padding:8px;text-align:left;vertical-align:top}
.PASS{color:#3ddc97}.FAIL{color:#ff657a}.WARN{color:#ffd166}.SIMULATED{color:#8ab4ff}.muted{color:#9db0c9}</style></head>
<body><h1>Collector onboarding</h1><div id="head" class="muted">Loading…</div><table id="t"></table>
<p class="muted">Read-only. Run <code>python -m onboarding.onboard</code> to refresh. The report never contains secrets, raw data or hostnames.</p>
<script>
fetch('/api/onboarding').then(r=>r.json()).then(r=>{
  const head=document.getElementById('head'), t=document.getElementById('t');
  if(!r.available){head.textContent='No onboarding report yet.';return;}
  head.textContent=`${r.collector_id} · ${r.tenant_id} · ${r.generated_at} · ${r.ok?'READY':'NOT READY'}`;
  t.innerHTML='<tr><th>Step</th><th>Status</th><th>Detail</th><th>Fix</th></tr>';
  for(const s of r.steps){const tr=document.createElement('tr');
    for(const [v,c] of [[s.step,''],[s.status,s.status],[s.detail,''],[s.status==='PASS'?'':s.hint,'muted']]){const td=document.createElement('td');td.textContent=v;if(c)td.className=c;tr.append(td);}
    t.append(tr);}
});
</script></body></html>"""


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    """Load valid JSON objects from a JSONL file, ignoring malformed lines."""
    if not path.exists():
        return []
    entries: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as stream:
        for line in stream:
            try:
                value = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(value, dict):
                entries.append(value)
    return entries


def _duplicate_count(received: list[dict[str, Any]]) -> int:
    """Count repeated payload IDs in the local received payload log."""
    seen: set[str] = set()
    duplicates = 0
    for entry in received:
        payload_id = entry.get("payload_id")
        if isinstance(payload_id, str):
            if payload_id in seen:
                duplicates += 1
            seen.add(payload_id)
    return duplicates


def create_app(data_dir: str | Path | None = None) -> Flask:
    """Create the local proof panel, with an injectable data directory for tests."""
    root = Path(data_dir) if data_dir is not None else ROOT / "data"
    egress_path = root / "egress.jsonl"
    audit_path = root / "redaction_audit.jsonl"
    received_path = root / "received.jsonl"
    queue_path = root / "queue.db"
    offline_flag = Path(config.FORCE_OFFLINE_FLAG)
    if not offline_flag.is_absolute() and data_dir is not None:
        offline_flag = root / offline_flag.name

    app = Flask(__name__)
    store = QueueStore(queue_path)

    @app.get("/")
    def index() -> str:
        """Render the client-side live egress view."""
        return render_template_string(_PAGE)

    @app.get("/api/counters")
    def counters() -> Any:
        """Return egress status counts, queue depth, and current online state."""
        entries = _read_jsonl(egress_path)
        counts = {status: sum(1 for entry in entries if entry.get("status") == status) for status in ("queued", "sent", "acked", "retried", "blocked", "rejected")}
        received = _read_jsonl(received_path)
        last_acked = next((entry.get("ts_utc") for entry in reversed(entries) if entry.get("status") == "acked"), None)
        is_online = False
        if not offline_flag.exists() and isinstance(last_acked, str):
            try:
                ack_time = datetime.fromisoformat(last_acked.replace("Z", "+00:00"))
                if ack_time.tzinfo is None:
                    ack_time = ack_time.replace(tzinfo=timezone.utc)
                is_online = (datetime.now(timezone.utc) - ack_time.astimezone(timezone.utc)).total_seconds() <= 30
            except ValueError:
                is_online = False
        return jsonify(
            {
                **counts,
                "duplicates": _duplicate_count(received),
                "queue_depth": store.pending_count(),
                "online": is_online,
                "online_state": "online" if is_online else "offline",
            }
        )

    @app.get("/api/payloads")
    def payloads() -> Any:
        """Return the newest 20 egress entries without local raw-line audit data."""
        entries = _read_jsonl(egress_path)[-20:][::-1]
        return jsonify(
            {
                "payloads": [
                    {
                        "seq": entry.get("seq"),
                        "ts_utc": entry.get("ts_utc"),
                        "status": entry.get("status"),
                        "payload": entry.get("payload", {}),
                        "dropped_fields": entry.get("dropped_fields", []),
                        "redactions": entry.get("redactions", []),
                        "affected_services": entry.get("payload", {}).get("affected_services", []),
                    }
                    for entry in entries
                ]
            }
        )

    @app.get("/api/proof")
    def proof() -> Any:
        """Pair local-only raw audit lines with the matching sent payload."""
        egress_entries = _read_jsonl(egress_path)
        sent_by_id: dict[str, dict[str, Any]] = {}
        for entry in egress_entries:
            if entry.get("status") not in {"sent", "acked"}:
                continue
            payload = entry.get("payload")
            if isinstance(payload, dict) and isinstance(payload.get("payload_id"), str):
                sent_by_id[payload["payload_id"]] = payload
        proofs: list[dict[str, Any]] = []
        for audit in reversed(_read_jsonl(audit_path)):
            payload_id = audit.get("payload_id")
            if not isinstance(payload_id, str):
                continue
            proofs.append(
                {
                    "payload_id": payload_id,
                    "raw_line_label": "LOCAL ONLY, NEVER SENT",
                    "raw_line": audit.get("raw_line", ""),
                    "redacted_line": audit.get("redacted_line", ""),
                    "sent_payload": sent_by_id.get(payload_id),
                }
            )
        return jsonify({"proofs": proofs})

    @app.get("/api/saas/summary")
    def saas_summary() -> Any:
        """Delivery breakdown as acknowledged by the SaaS (counts only) + last reconcile result."""
        import credentials
        entries = _read_jsonl(egress_path)
        counts = {k: sum(1 for e in entries if e.get("status") == k) for k in ("acked", "duplicate", "rejected", "blocked")}
        reconcile_file = root / "reconcile.json"
        reconcile = json.loads(reconcile_file.read_text(encoding="utf-8")) if reconcile_file.exists() else None
        return jsonify({**credentials.describe(root / "credential.json"), "delivered": counts["acked"],
                        "duplicate": counts["duplicate"], "rejected": counts["rejected"], "blocked": counts["blocked"],
                        "reconcile": reconcile})

    @app.get("/api/saas/verify/<event_id>")
    def saas_verify(event_id: str) -> Any:
        """Compare the local wire SHA-256 with what the SaaS reports it stored for this event."""
        return jsonify(_verify([event_id]))

    @app.get("/api/saas/verify-latest")
    def saas_verify_latest() -> Any:
        from flask import request
        n = max(1, min(int(request.args.get("n", 10)), 50))
        ids = [e["wire"]["event_id"] for e in reversed(_read_jsonl(egress_path))
               if e.get("status") in ("acked", "duplicate") and isinstance(e.get("wire"), dict)]
        return jsonify(_verify(list(dict.fromkeys(ids))[:n]))

    def _verify(event_ids: list[str]) -> dict[str, Any]:
        local = {e["wire"]["event_id"]: e.get("wire_sha256") for e in _read_jsonl(egress_path)
                 if isinstance(e.get("wire"), dict)}
        try:
            from saas_transport import SaasClient
            client = SaasClient(credential_path=root / "credential.json")
        except Exception as exc:  # noqa: BLE001 - shown in the panel, never a token
            return {"available": False, "reason": type(exc).__name__, "checked": 0, "results": []}
        results = []
        try:
            for eid in event_ids:
                try:
                    remote = client.received(eid)
                except Exception as exc:  # noqa: BLE001
                    return {"available": False, "reason": type(exc).__name__, "checked": 0, "results": []}
                status = "not_found" if not remote else ("match" if remote.get("payload_sha256") == local.get(eid) else "mismatch")
                results.append({"event_id": eid, "local_sha256": local.get(eid),
                                "saas_sha256": remote.get("payload_sha256") if remote else None, "result": status})
        finally:
            client.close()
        return {"available": True, "checked": len(results), "matched": sum(r["result"] == "match" for r in results),
                "mismatched": sum(r["result"] == "mismatch" for r in results),
                "not_found": sum(r["result"] == "not_found" for r in results), "results": results}

    @app.get("/api/onboarding")
    def onboarding_report() -> Any:
        """Latest onboarding checklist (python -m onboarding.onboard). Contains no secrets, raw data or hostnames."""
        path = root / "onboarding_report.json"
        if not path.exists():
            return jsonify({"available": False})
        return jsonify({"available": True, **json.loads(path.read_text(encoding="utf-8"))})

    @app.get("/onboarding")
    def onboarding_page() -> str:
        """Read-only rendering of the latest onboarding report."""
        return render_template_string(_ONBOARDING_PAGE)

    @app.get("/api/chain")
    def chain() -> Any:
        """Return the hash-chain verification result."""
        return jsonify({"valid": verify_chain(egress_path)})

    return app


app = create_app()


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
