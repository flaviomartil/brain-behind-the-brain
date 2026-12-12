"""Multi-format reporting including the dark-mode interactive Trust-Boundary Audit Dossier."""

from __future__ import annotations

import html
import json
from typing import Any

from .engine import AuditDossier


def _ansi(code: str, text: str, no_color: bool) -> str:
    if no_color:
        return text
    return f"\033[{code}m{text}\033[0m"


def render_text(dossier: AuditDossier, *, no_color: bool = False) -> str:
    """Render a crisp, dry, intelligent terminal summary of the AuditDossier."""
    lines: list[str] = []
    header = _ansi("1;36", f"=== {dossier.title} ===", no_color)
    lines.append(header)
    lines.append(
        f"Workspace : {dossier.workspace_root}\n"
        f"Policy    : mode={dossier.policy_mode}  digest={dossier.policy_digest[:16]}...\n"
        f"Breaker   : {dossier.breaker.status} (violations={dossier.breaker.violation_count})\n"
        f"HashChain : {'VERIFIED' if dossier.chain_verified else 'TAMPERED'} ({dossier.event_count} events)"
    )
    lines.append("")
    lines.append(_ansi("1;33", "Event Timeline:", no_color))
    for ev in dossier.events:
        if ev.verdict in ("DENY", "REJECT", "TRIPPED", "PAUSED"):
            tag = _ansi("1;31", f"[{ev.verdict}]", no_color)
        elif ev.verdict in ("ISSUED",):
            tag = _ansi("1;33", f"[{ev.verdict}]", no_color)
        else:
            tag = _ansi("1;32", f"[{ev.verdict}]", no_color)
        lines.append(
            f"  #{ev.seq:02d} {tag} {ev.event_type:<9} actor={ev.actor} action={ev.action} "
            f"target={ev.target} code={ev.reason_code}"
        )
        lines.append(f"      -> {ev.reason}")

    if dossier.receipt_checks:
        lines.append("")
        lines.append(_ansi("1;36", "Receipt Reconciliation:", no_color))
        for rec in dossier.receipt_checks:
            status = _ansi("1;32", "MATCH", no_color) if rec.get("verified") else _ansi("1;31", "MISMATCH", no_color)
            lines.append(
                f"  - {rec.get('target')} [{status}] ({rec.get('reason_code')}) "
                f"sha256={str(rec.get('actual_sha256', ''))[:16]}..."
            )

    lines.append("")
    lines.append(
        f"Summary: blocked={dossier.summary.get('blocked_attempts', 0)}, "
        f"verified={dossier.summary.get('verified_actions', 0)}, "
        f"tokens_issued={dossier.summary.get('capabilities_issued', 0)}"
    )
    return "\n".join(lines)


def render_json(dossier: AuditDossier) -> str:
    return json.dumps(dossier.to_dict(), indent=2, sort_keys=True)


def render_jsonld(dossier: AuditDossier) -> str:
    payload = {
        "@context": {
            "bw": "https://brainwatch.dev/ns/v1#",
            "prov": "http://www.w3.org/ns/prov#",
            "schema": "https://schema.org/",
        },
        "@type": "bw:TrustBoundaryAuditDossier",
        "schema:name": dossier.title,
        "bw:workspaceRoot": dossier.workspace_root,
        "bw:policyMode": dossier.policy_mode,
        "bw:policyDigest": dossier.policy_digest,
        "bw:chainVerified": dossier.chain_verified,
        "bw:eventCount": dossier.event_count,
        "bw:brokenAtSeq": dossier.broken_at_seq,
        "bw:circuitBreaker": dossier.breaker.to_dict(),
        "bw:summary": dossier.summary,
        "bw:receiptChecks": dossier.receipt_checks,
        "bw:events": [
            {
                "@type": "prov:Activity",
                "bw:seq": ev.seq,
                "bw:eventId": ev.event_id,
                "prov:startedAtTime": ev.timestamp,
                "bw:eventType": ev.event_type,
                "prov:wasAssociatedWith": ev.actor,
                "bw:action": ev.action,
                "bw:target": ev.target,
                "bw:verdict": ev.verdict,
                "bw:reasonCode": ev.reason_code,
                "bw:reason": ev.reason,
                "bw:payloadSha256": ev.payload_sha256,
                "bw:prevHash": ev.prev_hash,
                "bw:eventHash": ev.event_hash,
            }
            for ev in dossier.events
        ],
    }
    return json.dumps(payload, indent=2, sort_keys=True)


def render_markdown(dossier: AuditDossier) -> str:
    lines = [
        f"# {dossier.title}",
        "",
        f"- **Workspace**: `{dossier.workspace_root}`",
        f"- **Policy Mode**: `{dossier.policy_mode}` (`{dossier.policy_digest[:16]}...`)",
        f"- **Circuit Breaker**: `{dossier.breaker.status}` (violations: `{dossier.breaker.violation_count}`)",
        f"- **Hash Chain**: `{'VERIFIED' if dossier.chain_verified else 'TAMPERED'}` ({dossier.event_count} events)",
        "",
        "## Event Timeline",
        "",
        "| # | Type | Actor | Action | Target | Verdict | Code | Detail |",
        "|---:|---|---|---|---|---|---|---|",
    ]
    for ev in dossier.events:
        lines.append(
            f"| {ev.seq} | {ev.event_type} | `{ev.actor}` | `{ev.action}` | `{ev.target}` | "
            f"**{ev.verdict}** | `{ev.reason_code}` | {ev.reason} |"
        )
    if dossier.receipt_checks:
        lines.extend(["", "## Receipt Reconciliation", ""])
        for rec in dossier.receipt_checks:
            lines.append(
                f"- `{rec.get('target')}`: **{'MATCH' if rec.get('verified') else 'MISMATCH'}** "
                f"(`{rec.get('reason_code')}`, sha256 `{str(rec.get('actual_sha256', ''))[:16]}...`)"
            )
    return "\n".join(lines)


def render_html(dossier: AuditDossier) -> str:
    """Render a self-contained dark-mode interactive Trust-Boundary Audit Dossier."""
    events_json = json.dumps([e.to_dict() for e in dossier.events])
    receipts_json = json.dumps(dossier.receipt_checks)
    chain_badge = "VERIFIED" if dossier.chain_verified else "TAMPERED"
    chain_cls = "ok" if dossier.chain_verified else "bad"
    breaker_cls = "ok" if dossier.breaker.status == "ARMED" else "bad"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>{html.escape(dossier.title)}</title>
<style>
  :root {{
    --bg: #0b0f17;
    --panel: #131a26;
    --panel-2: #1a2333;
    --border: #273248;
    --text: #e6edf7;
    --muted: #93a3bd;
    --lime: #84cc16;
    --amber: #f59e0b;
    --red: #ef4444;
    --cyan: #38bdf8;
    --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    --sans: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    background: radial-gradient(circle at top right, #162033, var(--bg) 55%);
    color: var(--text);
    font-family: var(--sans);
    line-height: 1.5;
    padding: 28px;
  }}
  .wrap {{ max-width: 1120px; margin: 0 auto; }}
  .hero {{
    display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center;
    gap: 16px; padding: 20px 24px; background: var(--panel);
    border: 1px solid var(--border); border-radius: 14px; margin-bottom: 20px;
  }}
  .hero h1 {{ margin: 0 0 4px 0; font-size: 22px; letter-spacing: 0.2px; }}
  .subtitle {{ color: var(--muted); font-size: 13px; font-family: var(--mono); }}
  .pills {{ display: flex; gap: 10px; flex-wrap: wrap; }}
  .pill {{
    padding: 6px 12px; border-radius: 999px; font-size: 12px; font-weight: 700;
    font-family: var(--mono); border: 1px solid var(--border); background: var(--panel-2);
  }}
  .pill.ok {{ color: var(--lime); border-color: rgba(132,204,22,0.45); }}
  .pill.bad {{ color: var(--red); border-color: rgba(239,68,68,0.5); }}
  .pill.warn {{ color: var(--amber); border-color: rgba(245,158,11,0.5); }}
  .grid {{
    display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
    gap: 14px; margin-bottom: 20px;
  }}
  .card {{
    background: var(--panel); border: 1px solid var(--border);
    border-radius: 12px; padding: 16px;
  }}
  .card .label {{ font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.06em; }}
  .card .val {{ font-size: 26px; font-weight: 800; margin-top: 6px; font-family: var(--mono); }}
  .controls {{
    display: flex; flex-wrap: wrap; gap: 10px; align-items: center;
    margin-bottom: 14px;
  }}
  .btn {{
    background: var(--panel); color: var(--text); border: 1px solid var(--border);
    border-radius: 8px; padding: 7px 12px; font-size: 12px; font-weight: 600; cursor: pointer;
  }}
  .btn.active {{ border-color: var(--cyan); color: var(--cyan); background: #12253a; }}
  .search {{
    margin-left: auto; background: var(--panel); color: var(--text);
    border: 1px solid var(--border); border-radius: 8px; padding: 7px 12px;
    font-size: 13px; min-width: 220px;
  }}
  .timeline {{ display: flex; flex-direction: column; gap: 10px; }}
  .ev {{
    background: var(--panel); border: 1px solid var(--border); border-left: 4px solid var(--cyan);
    border-radius: 10px; padding: 14px 16px;
  }}
  .ev.bad {{ border-left-color: var(--red); }}
  .ev.warn {{ border-left-color: var(--amber); }}
  .ev.ok {{ border-left-color: var(--lime); }}
  .ev-head {{ display: flex; flex-wrap: wrap; gap: 10px; align-items: center; font-family: var(--mono); font-size: 12px; }}
  .badge {{
    padding: 2px 8px; border-radius: 6px; font-weight: 700; font-size: 11px;
    background: var(--panel-2);
  }}
  .badge.bad {{ color: var(--red); }}
  .badge.warn {{ color: var(--amber); }}
  .badge.ok {{ color: var(--lime); }}
  .ev-reason {{ margin: 8px 0 6px 0; font-size: 14px; }}
  .ev-meta {{ font-family: var(--mono); font-size: 11px; color: var(--muted); word-break: break-all; }}
  .receipts {{ margin-top: 22px; }}
  .receipts h2 {{ font-size: 16px; margin-bottom: 10px; }}
</style>
</head>
<body>
<div class="wrap">
  <div class="hero">
    <div>
      <h1>{html.escape(dossier.title)}</h1>
      <div class="subtitle">Someone should be watching the agent. | policy={html.escape(dossier.policy_mode)} ({html.escape(dossier.policy_digest[:12])}...)</div>
    </div>
    <div class="pills">
      <span class="pill {breaker_cls}">BREAKER: {html.escape(dossier.breaker.status)}</span>
      <span class="pill {chain_cls}">HASH CHAIN: {chain_badge}</span>
      <span class="pill warn">SEED: {dossier.seed}</span>
    </div>
  </div>

  <div class="grid">
    <div class="card"><div class="label">Blocked Attempts</div><div class="val" style="color:var(--red)">{dossier.summary.get("blocked_attempts", 0)}</div></div>
    <div class="card"><div class="label">Verified Actions</div><div class="val" style="color:var(--lime)">{dossier.summary.get("verified_actions", 0)}</div></div>
    <div class="card"><div class="label">Tokens Issued</div><div class="val" style="color:var(--amber)">{dossier.summary.get("capabilities_issued", 0)}</div></div>
    <div class="card"><div class="label">Audit Events</div><div class="val" style="color:var(--cyan)">{dossier.event_count}</div></div>
  </div>

  <div class="controls">
    <button class="btn active" data-filter="ALL">All Events</button>
    <button class="btn" data-filter="BLOCKED">Blocked / Rejected</button>
    <button class="btn" data-filter="ISSUED">Tokens Issued</button>
    <button class="btn" data-filter="VERIFIED">Verified</button>
    <input class="search" id="searchBox" type="search" placeholder="Filter by actor, target, code..." />
  </div>

  <div class="timeline" id="timeline"></div>
  <div class="receipts" id="receipts"></div>
</div>

<script>
const EVENTS = {events_json};
const RECEIPTS = {receipts_json};
let currentFilter = "ALL";

function clsForVerdict(v) {{
  if (["DENY", "REJECT", "TRIPPED", "PAUSED"].includes(v)) return "bad";
  if (["ISSUED"].includes(v)) return "warn";
  return "ok";
}}

function matchesFilter(ev) {{
  if (currentFilter === "BLOCKED") return ["DENY", "REJECT", "TRIPPED", "PAUSED"].includes(ev.verdict);
  if (currentFilter === "ISSUED") return ev.verdict === "ISSUED";
  if (currentFilter === "VERIFIED") return ["ALLOW", "SUCCESS", "VERIFIED", "DRY_RUN_OK"].includes(ev.verdict);
  return true;
}}

function render() {{
  const q = document.getElementById("searchBox").value.trim().toLowerCase();
  const root = document.getElementById("timeline");
  root.innerHTML = "";
  for (const ev of EVENTS) {{
    if (!matchesFilter(ev)) continue;
    const hay = `${{ev.actor}} ${{ev.action}} ${{ev.target}} ${{ev.reason_code}} ${{ev.reason}}`.toLowerCase();
    if (q && !hay.includes(q)) continue;
    const cls = clsForVerdict(ev.verdict);
    const el = document.createElement("div");
    el.className = `ev ${{cls}}`;
    el.innerHTML = `
      <div class="ev-head">
        <span>#${{String(ev.seq).padStart(2, "0")}}</span>
        <span class="badge ${{cls}}">${{ev.verdict}}</span>
        <span>${{ev.event_type}}</span>
        <span>actor=${{ev.actor}}</span>
        <span>action=${{ev.action}}</span>
        <span>target=${{ev.target}}</span>
        <span>code=${{ev.reason_code}}</span>
      </div>
      <div class="ev-reason">${{ev.reason}}</div>
      <div class="ev-meta">prev=${{ev.prev_hash.slice(0,16)}}... | hash=${{ev.event_hash.slice(0,16)}}...${{ev.payload_sha256 ? " | payload_sha256=" + ev.payload_sha256.slice(0,16) + "..." : ""}}</div>
    `;
    root.appendChild(el);
  }}
  const recRoot = document.getElementById("receipts");
  if (RECEIPTS.length > 0) {{
    recRoot.innerHTML = "<h2>Receipt Reconciliation</h2>" + RECEIPTS.map(r => `
      <div class="ev ${{r.verified ? "ok" : "bad"}}" style="margin-bottom:8px;">
        <div class="ev-head">
          <span class="badge ${{r.verified ? "ok" : "bad"}}">${{r.verified ? "MATCH" : "MISMATCH"}}</span>
          <span>target=${{r.target}}</span>
          <span>code=${{r.reason_code}}</span>
        </div>
        <div class="ev-meta">expected=${{r.expected_sha256}} | actual=${{r.actual_sha256}}</div>
      </div>
    `).join("");
  }}
}}

document.querySelectorAll(".btn[data-filter]").forEach(btn => {{
  btn.addEventListener("click", () => {{
    document.querySelectorAll(".btn[data-filter]").forEach(b => b.classList.remove("active"));
    btn.classList.add("active");
    currentFilter = btn.dataset.filter;
    render();
  }});
}});
document.getElementById("searchBox").addEventListener("input", render);
render();
</script>
</body>
</html>
"""


def render_dossier(dossier: AuditDossier, fmt: str, *, no_color: bool = False) -> str:
    """Dispatch dossier rendering to the requested format."""
    norm = fmt.lower()
    if norm == "text":
        return render_text(dossier, no_color=no_color)
    if norm == "json":
        return render_json(dossier)
    if norm == "jsonld":
        return render_jsonld(dossier)
    if norm == "markdown":
        return render_markdown(dossier)
    if norm == "html":
        return render_html(dossier)
    raise ValueError(f"Unsupported format: {fmt}")


def render_mapping(data: dict[str, Any], fmt: str, *, title: str = "BrainWatch", no_color: bool = False) -> str:
    """Render a generic command response dictionary in text, json, jsonld, or markdown."""
    norm = fmt.lower()
    if norm == "json":
        return json.dumps(data, indent=2, sort_keys=True)
    if norm == "jsonld":
        return json.dumps(
            {
                "@context": {"bw": "https://brainwatch.dev/ns/v1#"},
                "@type": "bw:CommandResult",
                "bw:title": title,
                "bw:data": data,
            },
            indent=2,
            sort_keys=True,
        )
    if norm == "markdown":
        lines = [f"# {title}", ""]
        for k, v in data.items():
            lines.append(f"- **{k}**: `{v}`")
        return "\n".join(lines)
    if norm == "html":
        rows = "".join(
            f"<tr><th>{html.escape(str(k))}</th><td><code>{html.escape(str(v))}</code></td></tr>"
            for k, v in data.items()
        )
        return (
            f"<!DOCTYPE html><html><body style='background:#0b0f17;color:#e6edf7;font-family:sans-serif;padding:24px'>"
            f"<h1>{html.escape(title)}</h1><table border='1' cellpadding='8' style='border-collapse:collapse'>{rows}</table></body></html>"
        )
    lines = [_ansi("1;36", f"=== {title} ===", no_color)]
    for k, v in data.items():
        lines.append(f"  {k}: {v}")
    return "\n".join(lines)
