"""Standalone Unified 3-Layer Secret Guard Visual Proof Dashboard.

Runs cleanly either:
- Inside the air-gapped `secret-guard-dashboard` Docker container (`SG_DASHBOARD_HOST=0.0.0.0`,
  `SG_DASHBOARD_PORT=8009`, published on host `127.0.0.1:8109` via `secret-guard-egress`), OR
- Natively on a Windows host (`127.0.0.1:8109`).

Zero external CDN requests, zero Docker socket mounts, zero plaintext secrets logged.
"""
from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.os_audit import collect_os_audit, harden_ntfs_acl
from src.secret_guard import (
    get_secret_inventory,
    load_config,
    policy_hash,
    read_audit_events,
    run_self_test,
    save_config,
)

DASHBOARD_HOST = os.getenv("SG_DASHBOARD_HOST", "127.0.0.1")
DASHBOARD_PORT = int(os.getenv("SG_DASHBOARD_PORT", "8109"))
EGRESS_API_URL = os.getenv("SG_EGRESS_API_URL", "http://127.0.0.1:8110/api/egress")
PROBE_API_URL = os.getenv("SG_PROBE_API_URL", "http://secret-guard-probe:8011/run-redteam")
HOOKS_JSON_PATH = Path(
    os.getenv("SG_HOOKS_JSON_PATH")
    or (Path(os.environ.get("USERPROFILE", "")) / ".gemini" / "config" / "hooks.json")
)


def fetch_layer2_egress() -> dict:
    try:
        req = urllib.request.Request(EGRESS_API_URL, headers={"Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=3) as resp:
            return json.loads(resp.read().decode("utf-8", errors="ignore"))
    except Exception as exc:
        return {
            "status": "offline",
            "error": str(exc)[:180],
            "network_isolation": "unavailable",
            "allowed_hosts": [],
            "secrets_monitored": [],
            "counters": {
                "allowed": 0,
                "blocked": 0,
                "external_ai_blocked": 0,
                "secret_dlp_blocked": 0,
                "sni_spoof_blocked": 0,
                "bytes_relayed": 0,
            },
            "leaked_secrets": 0,
            "recent_events": [],
        }


def check_hooks_installed() -> dict:
    if os.name != "nt" and not os.getenv("SG_HOOKS_JSON_PATH"):
        return {
            "installed": False,
            "container_mode": True,
            "path": "Host IDE hooks.json (optional; run scripts/Install-IdeHooks.ps1 on host)",
            "has_pre_tool": False,
            "has_pre_invocation": False,
        }
    if not HOOKS_JSON_PATH.is_file():
        return {"installed": False, "path": str(HOOKS_JSON_PATH)}
    try:
        data = json.loads(HOOKS_JSON_PATH.read_text(encoding="utf-8", errors="ignore"))
        sg = data.get("secret-guard") or {}
        return {
            "installed": bool(sg.get("enabled", False)),
            "path": str(HOOKS_JSON_PATH),
            "has_pre_tool": bool(sg.get("PreToolUse")),
            "has_pre_invocation": bool(sg.get("PreInvocation")),
        }
    except Exception as exc:
        return {"installed": False, "path": str(HOOKS_JSON_PATH), "error": str(exc)}


def collect_full_state() -> dict:
    cfg = load_config()
    _, inventory = get_secret_inventory(cfg)
    l1_events = read_audit_events(200)

    l1_counters = {
        "tool_reads_blocked": sum(1 for e in l1_events if e.get("event") == "tool_read_blocked"),
        "invocations_clean": sum(1 for e in l1_events if e.get("event") == "invocation_verified_clean"),
        "invocations_blocked": sum(1 for e in l1_events if e.get("event") == "invocation_secret_blocked"),
        "leaked_secrets": sum(int(e.get("leaked_secrets", 0)) for e in l1_events),
        "bytes_scanned": sum(int(e.get("bytes_scanned", 0)) for e in l1_events),
    }

    l2 = fetch_layer2_egress()
    l3 = collect_os_audit()

    total_leaked = l1_counters["leaked_secrets"] + int(l2.get("leaked_secrets", 0))
    total_secrets_watched = sum(f["secret_count"] for f in inventory) + len(l2.get("secrets_monitored") or [])

    return {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "verdict": {
            "clean": total_leaked == 0,
            "total_leaked_secrets": total_leaked,
            "total_files_watched": len(inventory),
            "total_secrets_watched": total_secrets_watched,
            "policy_sha256": policy_hash(cfg),
        },
        "layer1": {
            "hooks": check_hooks_installed(),
            "policy_sha256": policy_hash(cfg),
            "inventory": inventory,
            "counters": l1_counters,
            "recent_events": list(reversed(l1_events[-50:])),
        },
        "layer2": l2,
        "layer3": l3,
    }


def run_layer2_redteam_test() -> dict:
    """Trigger live 5-step enclave red-team proof via internal `secret-guard-probe` container."""
    try:
        req = urllib.request.Request(PROBE_API_URL, data=b"{}", headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=25) as resp:
            return json.loads(resp.read().decode("utf-8", errors="ignore"))
    except Exception as exc:
        return {
            "all_passed": False,
            "error": f"Probe service unreachable at {PROBE_API_URL}: {str(exc)[:180]}",
        }


DASHBOARD_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Secret Guard — Standalone 3-Layer Docker Isolation Proof</title>
<style>
  :root {
    --bg: #0b1020; --card: #121a2f; --card2: #18233d; --border: #253457;
    --text: #e6edf8; --muted: #93a4c4; --green: #22c55e; --green-bg: rgba(34,197,94,.14);
    --red: #ef4444; --red-bg: rgba(239,68,68,.15); --amber: #f59e0b; --amber-bg: rgba(245,158,11,.15);
    --blue: #38bdf8; --blue-bg: rgba(56,189,248,.14);
  }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: "Segoe UI", system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); line-height: 1.45; }
  .wrap { max-width: 1380px; margin: 0 auto; padding: 20px 24px 48px; }
  .header { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 14px; margin-bottom: 18px; }
  .title-block h1 { margin: 0; font-size: 22px; font-weight: 700; display: flex; align-items: center; gap: 10px; }
  .title-block p { margin: 4px 0 0; color: var(--muted); font-size: 13px; }
  .actions { display: flex; flex-wrap: wrap; gap: 8px; }
  button {
    background: var(--card2); color: var(--text); border: 1px solid var(--border);
    padding: 8px 14px; border-radius: 8px; font-size: 13px; font-weight: 600; cursor: pointer;
    transition: background .15s, border-color .15s;
  }
  button:hover { background: #1e2d4f; border-color: var(--blue); }
  button.primary { background: #1d4ed8; border-color: #2563eb; }
  button.primary:hover { background: #2563eb; }
  button.warn { background: #92400e; border-color: #b45309; }
  button.warn:hover { background: #b45309; }
  .verdict {
    border-radius: 12px; padding: 16px 20px; margin-bottom: 18px; display: flex;
    flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 12px;
    border: 1px solid rgba(34,197,94,.45); background: linear-gradient(90deg, rgba(34,197,94,.16), rgba(18,26,47,.95));
  }
  .verdict.alert { border-color: rgba(239,68,68,.65); background: linear-gradient(90deg, rgba(239,68,68,.22), rgba(18,26,47,.95)); }
  .verdict-main { display: flex; align-items: center; gap: 14px; }
  .shield { font-size: 30px; }
  .verdict h2 { margin: 0; font-size: 18px; }
  .verdict .sub { font-size: 12.5px; color: var(--muted); margin-top: 3px; }
  .kpis { display: flex; gap: 14px; flex-wrap: wrap; }
  .kpi { background: rgba(11,16,32,.65); border: 1px solid var(--border); border-radius: 10px; padding: 8px 14px; min-width: 118px; text-align: center; }
  .kpi .num { font-size: 20px; font-weight: 700; }
  .kpi .lbl { font-size: 11px; color: var(--muted); text-transform: uppercase; letter-spacing: .5px; }
  .green { color: var(--green); } .red { color: var(--red); } .amber { color: var(--amber); } .blue { color: var(--blue); }
  .grid3 { display: grid; grid-template-columns: repeat(3, 1fr); gap: 16px; margin-bottom: 18px; }
  @media (max-width: 1100px) { .grid3 { grid-template-columns: 1fr; } }
  .card { background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 16px 18px; }
  .card h3 { margin: 0 0 8px; font-size: 15px; display: flex; justify-content: space-between; align-items: center; gap: 8px; }
  .badge { font-size: 11px; font-weight: 700; padding: 3px 8px; border-radius: 999px; white-space: nowrap; }
  .badge.ok { background: var(--green-bg); color: var(--green); border: 1px solid rgba(34,197,94,.35); }
  .badge.warn { background: var(--amber-bg); color: var(--amber); border: 1px solid rgba(245,158,11,.35); }
  .badge.bad { background: var(--red-bg); color: var(--red); border: 1px solid rgba(239,68,68,.35); }
  .badge.info { background: var(--blue-bg); color: var(--blue); border: 1px solid rgba(56,189,248,.35); }
  .stat-row { display: grid; grid-template-columns: repeat(2, 1fr); gap: 8px; margin: 10px 0 12px; }
  .mini { background: var(--card2); border: 1px solid var(--border); border-radius: 8px; padding: 8px 10px; }
  .mini .v { font-size: 18px; font-weight: 700; }
  .mini .k { font-size: 11.5px; color: var(--muted); }
  .section { margin-bottom: 18px; }
  table { width: 100%; border-collapse: collapse; font-size: 12.5px; }
  th, td { padding: 8px 10px; border-bottom: 1px solid var(--border); text-align: left; vertical-align: top; }
  th { color: var(--muted); font-weight: 600; font-size: 11.5px; text-transform: uppercase; letter-spacing: .4px; }
  code { font-family: Consolas, "Cascadia Code", monospace; font-size: 11.5px; background: rgba(255,255,255,.06); padding: 2px 5px; border-radius: 4px; }
  .add-form { display: flex; gap: 8px; margin-bottom: 12px; }
  .add-form input {
    flex: 1; background: var(--bg); color: var(--text); border: 1px solid var(--border);
    border-radius: 8px; padding: 8px 12px; font-size: 13px; font-family: Consolas, monospace;
  }
  .toast {
    display: none; margin-bottom: 14px; padding: 10px 14px; border-radius: 8px;
    background: var(--card2); border: 1px solid var(--blue); font-size: 13px;
  }
  .toast.show { display: block; }
  .topo { background: var(--bg); border: 1px solid var(--border); border-radius: 10px; padding: 10px; margin: 8px 0 12px; overflow-x: auto; }
  .scroll { max-height: 280px; overflow-y: auto; }
  .note { font-size: 12px; color: var(--muted); margin-top: 8px; }
</style>
</head>
<body>
<div class="wrap">
  <div class="header">
    <div class="title-block">
      <h1>Secret Guard · Standalone Docker 3-Layer Isolation Proof</h1>
      <p>Air-gapped loopback dashboard · Zero external CDN requests · Zero Docker socket mounts · Zero plaintext secrets logged</p>
    </div>
    <div class="actions">
      <button onclick="refreshAll()">Refresh</button>
      <button class="primary" onclick="runRedTeam()">Run Live Red-Team Proof</button>
      <button class="warn" onclick="hardenAllAcls()">Harden File ACLs</button>
      <button onclick="exportCert()">Export Proof JSON</button>
    </div>
  </div>

  <div id="toast" class="toast"></div>

  <div id="verdictBox" class="verdict">
    <div class="verdict-main">
      <div class="shield" id="shieldIcon">OK</div>
      <div>
        <h2 id="verdictTitle">Loading live 3-layer security telemetry...</h2>
        <div class="sub" id="verdictSub">Checking Layer 1 (IDE Hooks), Layer 2 (Docker Enclave), Layer 3 (OS Boundary)</div>
      </div>
    </div>
    <div class="kpis">
      <div class="kpi"><div class="num green" id="kpiLeaked">0</div><div class="lbl">Secrets Leaked</div></div>
      <div class="kpi"><div class="num blue" id="kpiWatched">0</div><div class="lbl">Keys Fingerprinted</div></div>
      <div class="kpi"><div class="num amber" id="kpiBlocked">0</div><div class="lbl">Total Blocked</div></div>
      <div class="kpi"><div class="num green" id="kpiTls">0</div><div class="lbl">TLS Verified</div></div>
    </div>
  </div>

  <div class="grid3">
    <div class="card">
      <h3>Layer 1 · IDE Secret Guard Hooks <span id="l1Badge" class="badge info">CHECKING</span></h3>
      <div class="note">Hard-denies <code>read_file</code> on <code>.env</code> / secret <code>.txt</code> and scans transcripts before external LLM calls.</div>
      <div class="stat-row">
        <div class="mini"><div class="v amber" id="l1ToolBlock">0</div><div class="k">Tool Reads Blocked</div></div>
        <div class="mini"><div class="v amber" id="l1InvBlock">0</div><div class="k">Pre-LLM Terminations</div></div>
        <div class="mini"><div class="v green" id="l1InvClean">0</div><div class="k">Verified Clean Calls</div></div>
        <div class="mini"><div class="v green" id="l1Leaked">0</div><div class="k">Leaked to Model</div></div>
      </div>
      <div class="note" id="l1Meta">Hooks config: —</div>
    </div>

    <div class="card">
      <h3>Layer 2 · Docker Enclave &amp; TLS Lock <span id="l2Badge" class="badge ok">CHECKING</span></h3>
      <div class="note">Apps run on <code>secret-guard-isolated</code> (<code>internal: true</code>, Errno 101). All egress traverses <code>secret-guard-egress:3128</code>.</div>
      <div class="topo">
        <svg viewBox="0 0 430 96" width="100%" height="92" xmlns="http://www.w3.org/2000/svg">
          <rect x="4" y="18" width="118" height="58" rx="8" fill="#18233d" stroke="#38bdf8" stroke-width="1.4"/>
          <text x="63" y="42" fill="#e6edf8" font-size="11" font-weight="700" text-anchor="middle">Isolated App / Probe</text>
          <text x="63" y="57" fill="#93a4c4" font-size="9.5" text-anchor="middle">internal: true (No Net)</text>
          <line x1="122" y1="47" x2="158" y2="47" stroke="#38bdf8" stroke-width="1.8"/>
          <rect x="158" y="18" width="114" height="58" rx="8" fill="#122b22" stroke="#22c55e" stroke-width="1.6"/>
          <text x="215" y="42" fill="#22c55e" font-size="11" font-weight="700" text-anchor="middle">Egress Guard</text>
          <text x="215" y="57" fill="#93a4c4" font-size="9.5" text-anchor="middle">:3128 SNI + DLP</text>
          <line x1="272" y1="35" x2="314" y2="25" stroke="#22c55e" stroke-width="1.8"/>
          <rect x="314" y="8" width="112" height="32" rx="6" fill="#122b22" stroke="#22c55e" stroke-width="1.3"/>
          <text x="370" y="28" fill="#22c55e" font-size="10.2" font-weight="700" text-anchor="middle">Approved Upstream</text>
          <line x1="272" y1="59" x2="314" y2="69" stroke="#ef4444" stroke-width="1.6" stroke-dasharray="4 3"/>
          <rect x="314" y="54" width="112" height="34" rx="6" fill="#2d141b" stroke="#ef4444" stroke-width="1.3"/>
          <text x="370" y="70" fill="#ef4444" font-size="10" font-weight="700" text-anchor="middle">External AI (403)</text>
          <text x="370" y="82" fill="#fca5a5" font-size="8.5" text-anchor="middle">OpenAI / Claude / SNI</text>
        </svg>
      </div>
      <div class="stat-row">
        <div class="mini"><div class="v green" id="l2Allow">0</div><div class="k">Allowlisted TLS Calls</div></div>
        <div class="mini"><div class="v amber" id="l2ExtBlock">0</div><div class="k">External AI Blocked</div></div>
        <div class="mini"><div class="v amber" id="l2SniBlock">0</div><div class="k">SNI Spoof / DLP Blocked</div></div>
        <div class="mini"><div class="v green" id="l2Leaked">0</div><div class="k">Leaked Secrets</div></div>
      </div>
      <div class="note" id="l2Meta">Allowed hosts: —</div>
    </div>

    <div class="card">
      <h3>Layer 3 · Host OS &amp; Vault Audit <span id="l3Badge" class="badge info">CHECKING</span></h3>
      <div class="note">Verifies NTFS universal-SID / POSIX permissions, SHA-256 integrity, Git/Docker ignore boundaries, and Event 4663.</div>
      <div class="stat-row">
        <div class="mini"><div class="v green" id="l3Acl">0/0</div><div class="k">Vault ACLs Hardened</div></div>
        <div class="mini"><div class="v amber" id="l3Ev4663">—</div><div class="k">Kernel Event 4663</div></div>
      </div>
      <div id="l3EvNote" class="note">Checking OS audit status...</div>
      <div id="l3Procs" class="note" style="margin-top:8px;">Runtime: —</div>
    </div>
  </div>

  <div class="card section">
    <h3>Protected Secret Files &amp; Masked Fingerprints (<code>vault/</code> or registered paths)</h3>
    <div class="add-form">
      <input id="newFilePath" type="text" placeholder="Path inside container (/vault/...) or host path to watch &amp; fingerprint" />
      <button class="primary" onclick="registerFile()">+ Protect &amp; Audit File</button>
    </div>
    <table>
      <thead>
        <tr>
          <th>File</th>
          <th>Masked Key Fingerprints (SHA-256 Only)</th>
          <th>File ACL (Layer 3)</th>
          <th>Git / Docker / Sync</th>
          <th>Integrity &amp; Last Access (UTC)</th>
        </tr>
      </thead>
      <tbody id="filesTbody"><tr><td colspan="5">Loading...</td></tr></tbody>
    </table>
  </div>

  <div class="grid3" style="grid-template-columns: 1fr 1fr;">
    <div class="card">
      <h3>Layer 1 · IDE Hook Audit Trail (Newest First)</h3>
      <div class="scroll">
        <table>
          <thead><tr><th>Time (UTC)</th><th>Event</th><th>Status</th><th>Details</th></tr></thead>
          <tbody id="l1LogTbody"><tr><td colspan="4">No Layer-1 events yet.</td></tr></tbody>
        </table>
      </div>
    </div>

    <div class="card">
      <h3>Layer 2 · Docker Egress &amp; Zero-MITM TLS Trail (Newest First)</h3>
      <div class="scroll">
        <table>
          <thead><tr><th>Time (UTC)</th><th>Method &amp; Host</th><th>Status</th><th>Zero-MITM TLS / Reason</th></tr></thead>
          <tbody id="l2LogTbody"><tr><td colspan="4">No Layer-2 egress events yet.</td></tr></tbody>
        </table>
      </div>
    </div>
  </div>
</div>

<script>
let LAST_STATE = null;

function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

function showToast(msg) {
  const el = document.getElementById('toast');
  el.innerHTML = msg;
  el.classList.add('show');
}

async function refreshAll() {
  const res = await fetch('/api/state');
  const data = await res.json();
  LAST_STATE = data;
  render(data);
}

function render(d) {
  const v = d.verdict;
  const vb = document.getElementById('verdictBox');
  vb.className = v.clean ? 'verdict' : 'verdict alert';
  document.getElementById('shieldIcon').textContent = v.clean ? 'PASS' : 'ALERT';
  document.getElementById('verdictTitle').textContent = v.clean
    ? 'VERIFIED: 0 Protected Secrets Leaked to External AI'
    : 'ALERT: Potential Secret Transmission Detected';
  document.getElementById('verdictSub').textContent =
    `Policy ${v.policy_sha256} · Last verified ${d.generated_at_utc} · Watching ${v.total_files_watched} files (${v.total_secrets_watched} secret fingerprints)`;

  const l1c = d.layer1.counters;
  const l2c = d.layer2.counters || {};
  document.getElementById('kpiLeaked').textContent = v.total_leaked_secrets;
  document.getElementById('kpiWatched').textContent = v.total_secrets_watched;
  document.getElementById('kpiBlocked').textContent =
    (l1c.tool_reads_blocked || 0) + (l1c.invocations_blocked || 0) + (l2c.blocked || 0);
  document.getElementById('kpiTls').textContent = l2c.tls_handshakes_verified || 0;

  const hk = d.layer1.hooks || {};
  const l1b = document.getElementById('l1Badge');
  if (hk.container_mode) {
    l1b.className = 'badge info';
    l1b.textContent = 'SELF-TEST READY';
  } else {
    l1b.className = hk.installed ? 'badge ok' : 'badge warn';
    l1b.textContent = hk.installed ? 'HOOKS ACTIVE' : 'OPTIONAL HOST HOOK';
  }
  document.getElementById('l1ToolBlock').textContent = l1c.tool_reads_blocked || 0;
  document.getElementById('l1InvBlock').textContent = l1c.invocations_blocked || 0;
  document.getElementById('l1InvClean').textContent = l1c.invocations_clean || 0;
  document.getElementById('l1Leaked').textContent = l1c.leaked_secrets || 0;
  document.getElementById('l1Meta').innerHTML = `Config: <code>${esc(hk.path)}</code>`;

  const l2 = d.layer2;
  const l2b = document.getElementById('l2Badge');
  const l2up = l2.status === 'active';
  l2b.className = l2up ? 'badge ok' : 'badge bad';
  l2b.textContent = l2up ? 'ISOLATED + ACTIVE' : 'OFFLINE';
  document.getElementById('l2Allow').textContent = l2c.allowed || 0;
  document.getElementById('l2ExtBlock').textContent = l2c.external_ai_blocked || 0;
  document.getElementById('l2SniBlock').textContent = (l2c.sni_spoof_blocked || 0) + (l2c.secret_dlp_blocked || 0);
  document.getElementById('l2Leaked').textContent = l2.leaked_secrets || 0;
  const hosts = (l2.allowed_hosts || []).map(h => `<code>${esc(h.host)}:${(h.ports||[]).join(',')}</code>`).join(', ') || 'None';
  document.getElementById('l2Meta').innerHTML = `Allowlisted upstream(s): ${hosts} · External AI denylist: <b>${l2.external_ai_denylist_count || 0}</b> domains`;

  const l3 = d.layer3;
  const allHard = l3.files_total > 0 && l3.files_acl_hardened === l3.files_total;
  const l3b = document.getElementById('l3Badge');
  l3b.className = allHard ? 'badge ok' : (l3.files_total === 0 ? 'badge info' : 'badge warn');
  l3b.textContent = allHard ? 'ACLs HARDENED' : (l3.files_total === 0 ? 'DOCKER RUNTIME' : 'ACL ACTION AVAILABLE');
  document.getElementById('l3Acl').textContent = `${l3.files_acl_hardened}/${l3.files_total}`;
  const ev = l3.event_4663 || {};
  const evEl = document.getElementById('l3Ev4663');
  if (ev.available) {
    evEl.textContent = `${(ev.events || []).length} reads`;
    evEl.className = 'v green';
    document.getElementById('l3EvNote').innerHTML = `Kernel Event 4663 active.`;
  } else {
    evEl.textContent = l3.runtime === 'docker_linux' ? 'Host Opt.' : 'Admin Req.';
    evEl.className = 'v amber';
    document.getElementById('l3EvNote').innerHTML = esc(ev.detail || 'Run scripts/Enable-SecretFileAudit.ps1 on Windows host.');
  }
  const procs = (l3.watched_processes || []).map(p => `<span class="badge info" style="margin:2px 4px 2px 0;display:inline-block">${esc(p.process)} (${p.count})</span>`).join('');
  document.getElementById('l3Procs').innerHTML = `Runtime: <code>${esc(l3.runtime || 'unknown')}</code> (${esc(l3.source || 'live')})` + (procs ? `<br/>${procs}` : '');

  const osByPath = {};
  (l3.files || []).forEach(f => { osByPath[f.file_path.toLowerCase()] = f; });
  const rows = (d.layer1.inventory || []).map(inv => {
    const osf = osByPath[inv.file_path.toLowerCase()] || {};
    const acl = osf.ntfs_acl || {};
    const aclBadge = acl.status === 'hardened'
      ? `<span class="badge ok">Owner-Only</span>`
      : `<span class="badge warn">${esc(acl.status || 'check')}</span>`;
    const keysHtml = (inv.keys || []).map(k => `<div><code>${esc(k.key_name)}</code> <span>${esc(k.fingerprint)}</span></div>`).join('') || '<span class="note">Filename-protected</span>';
    return `<tr>
      <td><b>${esc(inv.file_name)}</b><div class="note"><code>${esc(inv.file_path)}</code></div></td>
      <td>${keysHtml}</td>
      <td>${aclBadge}</td>
      <td><span class="badge info">${esc(osf.git_status || 'vault')}</span></td>
      <td><code>${esc(inv.file_sha256)}</code><div class="note">Access: ${esc(inv.atime_utc || '—')}</div></td>
    </tr>`;
  }).join('');
  document.getElementById('filesTbody').innerHTML = rows || '<tr><td colspan="5">No local files mounted in vault/ yet. Mount or register any .env / secret .txt to fingerprint it here.</td></tr>';

  const l1Rows = (d.layer1.recent_events || []).slice(0, 40).map(e => {
    const b = e.status === 'BLOCKED' ? 'warn' : 'ok';
    const tag = e.self_test ? ' <span class="badge info">RED-TEAM</span>' : '';
    let det = '';
    if (e.event === 'tool_read_blocked') det = `Denied <code>${esc(e.tool_name)}</code> on <code>${esc(e.target_file)}</code>`;
    else if (e.event === 'invocation_secret_blocked') det = `Blocked ${(e.blocked_matches||[]).map(m=>`<code>${esc(m.key_name)}</code> (${esc(m.encoding)})`).join(', ')}`;
    else det = `Scanned ${e.bytes_scanned || 0} B · ${e.secrets_watched || 0} keys · 0 leaked`;
    return `<tr><td>${esc((e.timestamp||'').replace('T',' ').replace('+00:00','Z'))}</td><td><code>${esc(e.event)}</code>${tag}</td><td><span class="badge ${b}">${esc(e.status)}</span></td><td>${det}</td></tr>`;
  }).join('');
  document.getElementById('l1LogTbody').innerHTML = l1Rows || '<tr><td colspan="4">Click "Run Live Red-Team Proof" to generate verified hook events.</td></tr>';

  const l2Evs = [...(l2.recent_events || [])].reverse().slice(0, 40);
  const l2Rows = l2Evs.map(e => {
    const b = e.status === 'BLOCKED' ? ((e.reason === 'secret_dlp_blocked' || e.reason === 'tls_sni_mismatch_blocked') ? 'bad' : 'warn') : 'ok';
    let extra = '';
    if (e.status === 'ALLOWED') {
      extra = e.tls_sni
        ? `<b>${esc(e.tls_version || 'TLS')}</b> · SNI <code>${esc(e.tls_sni)}</code> · <code>${esc(e.tls_cipher || '—')}</code> · IP <code>${esc(e.upstream_ip || '?')}</code>`
        : esc(e.reason);
    } else {
      extra = esc(e.reason)
        + (e.tls_sni ? ` (spoofed SNI: <code>${esc(e.tls_sni)}</code>)` : '')
        + (e.blocked_matches ? ` [${e.blocked_matches.map(m=>esc(m.key_name)).join(',')}]` : '');
    }
    return `<tr><td>${esc((e.timestamp||'').replace('T',' ').replace('+00:00','Z'))}</td><td><code>${esc(e.method)} ${esc(e.target_host)}:${esc(e.target_port)}</code></td><td><span class="badge ${b}">${esc(e.status)}</span></td><td>${extra}</td></tr>`;
  }).join('');
  document.getElementById('l2LogTbody').innerHTML = l2Rows || '<tr><td colspan="4">No Layer-2 egress events yet.</td></tr>';
}

async function runRedTeam() {
  showToast('Running live Layer-1 + Layer-2 Enclave Red-Team Proof (synthetic test secrets only)...');
  const res = await fetch('/api/redteam', { method: 'POST' });
  const r = await res.json();
  const l1ok = r.layer1 && r.layer1.all_passed;
  const l2ok = r.layer2 && r.layer2.all_passed;
  showToast(`Red-Team Complete — Layer 1 Hooks: <b>${l1ok ? 'PASS (5/5)' : 'FAIL'}</b> · Layer 2 Air-Gapped Enclave + TLS SNI + DLP: <b>${l2ok ? 'PASS (5/5)' : 'CHECK'}</b>`);
  await refreshAll();
}

async function hardenAllAcls() {
  showToast('Applying owner-only ACLs on registered secret files...');
  const res = await fetch('/api/harden-acls', { method: 'POST' });
  const r = await res.json();
  showToast(`ACL Hardening done: <b>${r.hardened}/${r.total}</b> files hardened.`);
  await refreshAll();
}

async function registerFile() {
  const input = document.getElementById('newFilePath');
  const path = input.value.trim();
  if (!path) return;
  const res = await fetch('/api/watch-file', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ path })
  });
  const r = await res.json();
  if (r.ok) {
    input.value = '';
    showToast(`Registered <code>${esc(path)}</code> in Secret Guard.`);
    await refreshAll();
  } else {
    showToast(`Could not register file: ${esc(r.error)}`);
  }
}

function exportCert() {
  if (!LAST_STATE) return;
  const blob = new Blob([JSON.stringify(LAST_STATE, null, 2)], { type: 'application/json' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = `secret-guard-proof-${new Date().toISOString().slice(0,10)}.json`;
  a.click();
}

refreshAll();
setInterval(refreshAll, 10000);
</script>
</body>
</html>
"""


class DashboardHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args) -> None:
        return

    def _send_json(self, code: int, obj: dict) -> None:
        raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        path = urlparse(self.path).path
        if path in ("/", "/index.html"):
            raw = DASHBOARD_HTML.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
        elif path in ("/health", "/healthz"):
            self._send_json(200, {"status": "ok", "service": "secret-guard-dashboard"})
        elif path == "/api/state":
            self._send_json(200, collect_full_state())
        else:
            self._send_json(404, {"error": "not_found"})

    def do_POST(self) -> None:
        path = urlparse(self.path).path
        length = int(self.headers.get("Content-Length", "0") or "0")
        body = self.rfile.read(min(length, 65536)) if length > 0 else b"{}"
        try:
            payload = json.loads(body.decode("utf-8", errors="ignore")) if body.strip() else {}
        except Exception:
            payload = {}

        if path == "/api/redteam":
            l1_res = run_self_test()
            l2_res = run_layer2_redteam_test()
            self._send_json(200, {"layer1": l1_res, "layer2": l2_res})
        elif path == "/api/harden-acls":
            cfg = load_config()
            results = []
            hardened = 0
            for wf in cfg.get("watched_files", []):
                p = Path(wf)
                if p.is_file():
                    r = harden_ntfs_acl(p)
                    results.append({"file": str(p), "ok": r["ok"]})
                    if r["ok"]:
                        hardened += 1
            self._send_json(200, {"total": len(results), "hardened": hardened, "results": results})
        elif path == "/api/watch-file":
            fp = str(payload.get("path") or "").strip().strip('"')
            if not fp or not Path(fp).is_file():
                self._send_json(400, {"ok": False, "error": "File does not exist."})
                return
            cfg = load_config()
            watched = list(cfg.get("watched_files", []))
            if not any(os.path.normcase(w) == os.path.normcase(fp) for w in watched):
                watched.append(fp)
                cfg["watched_files"] = watched
                save_config(cfg)
            self._send_json(200, {"ok": True, "watched_count": len(watched)})
        else:
            self._send_json(404, {"error": "not_found"})


def main() -> None:
    srv = ThreadingHTTPServer((DASHBOARD_HOST, DASHBOARD_PORT), DashboardHandler)
    print(f"[secret-guard-dashboard] Listening on http://{DASHBOARD_HOST}:{DASHBOARD_PORT}/", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
