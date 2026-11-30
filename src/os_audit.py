"""Standalone Layer-3 Host OS File-Access, NTFS/POSIX ACL & Event-4663 Audit Engine.

Dual-runtime design:
- On Windows hosts: inspects locale-independent NTFS DACLs via universal SIDs
  (S-1-5-18 SYSTEM, S-1-5-32-544 Administrators, current owner SID), probes Security
  Event ID 4663 transparently, checks `.gitignore`/`.dockerignore`, and lists watched
  local AI/tunnel processes. Supports `--write-snapshot` to publish a zero-secret host
  snapshot into `data/os_audit_snapshot.json` for containerized dashboards.
- Inside Linux Docker containers: reads any fresh host snapshot if present, or audits
  mounted secret files via POSIX permission modes (`0600`/`0400`) without requiring host
  privileges.
"""
from __future__ import annotations

import ctypes
import hashlib
import json
import os
import stat
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from src.secret_guard import PROJECT_ROOT, STATE_DIR, discover_secret_files, load_config

SNAPSHOT_PATH = STATE_DIR / "os_audit_snapshot.json"

AI_PROCESS_WATCH = {
    "antigravity.exe": ("External AI IDE", "warn_watch"),
    "code.exe": ("IDE (VS Code)", "info"),
    "cursor.exe": ("External AI IDE", "warn_watch"),
    "windsurf.exe": ("External AI IDE", "warn_watch"),
    "claude.exe": ("External AI Desktop", "warn_watch"),
    "chatgpt.exe": ("External AI Desktop", "warn_watch"),
    "ollama.exe": ("Local Offline LLM", "local_ok"),
    "chrome.exe": ("Browser", "info"),
    "msedge.exe": ("Corporate Browser", "info"),
    "ngrok.exe": ("Tunnel / Bypass", "alert"),
}

# Locale-independent Windows well-known SIDs: LocalSystem and Builtin Administrators.
SAFE_ACL_SIDS = {
    "S-1-5-18",
    "S-1-5-32-544",
}


def is_windows_admin() -> bool:
    if os.name != "nt":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def current_windows_user() -> str:
    dom = os.environ.get("USERDOMAIN", "")
    usr = os.environ.get("USERNAME", "")
    return f"{dom}\\{usr}" if dom else usr


def inspect_posix_acl(path: Path) -> dict:
    if not path.exists():
        return {"status": "unavailable", "principals": [], "excessive": []}
    try:
        mode = stat.S_IMODE(path.stat().st_mode)
        oct_mode = oct(mode)
        excessive = []
        if mode & 0o077:
            excessive.append({"principal": "group/other", "sid": oct_mode, "perms": oct_mode})
        return {
            "status": "hardened" if not excessive else "permissive",
            "owner_user": f"uid:{path.stat().st_uid}",
            "principals": [{"principal": f"mode:{oct_mode}", "sid": oct_mode, "perms": oct_mode}],
            "excessive": excessive,
        }
    except OSError:
        return {"status": "error", "principals": [], "excessive": []}


def inspect_ntfs_acl(path: Path) -> dict:
    """Inspect NTFS DACLs using locale-independent Windows Security Identifiers (SIDs)."""
    if os.name != "nt":
        return inspect_posix_acl(path)
    if not path.exists():
        return {"status": "unavailable", "principals": [], "excessive": []}
    ps_acl = r"""
$meSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$acl = Get-Acl -LiteralPath $env:SG_ACL_TARGET
$entries = foreach ($rule in $acl.Access) {
    $sid = ''
    try { $sid = $rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } catch { $sid = $rule.IdentityReference.Value }
    [PSCustomObject]@{
        principal = $rule.IdentityReference.Value
        sid = $sid
        perms = $rule.FileSystemRights.ToString()
    }
}
[PSCustomObject]@{ me_sid = $meSid; entries = @($entries) } | ConvertTo-Json -Depth 4 -Compress
"""
    env = dict(os.environ)
    env["SG_ACL_TARGET"] = str(path)
    res = subprocess.run(
        ["powershell.exe", "-NoProfile", "-Command", ps_acl],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="ignore",
        env=env,
        timeout=10,
    )
    principals = []
    excessive = []
    try:
        parsed = json.loads(res.stdout.strip() or "{}")
        me_sid = str(parsed.get("me_sid") or "")
        entries = parsed.get("entries") or []
        if isinstance(entries, dict):
            entries = [entries]
        for ent in entries:
            p_clean = str(ent.get("principal") or "")
            sid = str(ent.get("sid") or "")
            perms = str(ent.get("perms") or "")
            principals.append({"principal": p_clean, "sid": sid, "perms": perms})
            if sid != me_sid and sid not in SAFE_ACL_SIDS:
                excessive.append({"principal": p_clean, "sid": sid, "perms": perms})
    except Exception:
        return {"status": "error", "owner_user": current_windows_user(), "principals": [], "excessive": []}

    status = "hardened" if (principals and not excessive) else "permissive"
    return {
        "status": status,
        "owner_user": current_windows_user(),
        "principals": principals,
        "excessive": excessive,
    }


def harden_ntfs_acl(path: Path) -> dict:
    """Restrict file permissions to owner-only (Windows NTFS universal SIDs or POSIX 0600)."""
    if not path.is_file():
        return {"ok": False, "error": "File not found"}
    if os.name != "nt":
        try:
            os.chmod(path, 0o600)
            after = inspect_posix_acl(path)
            return {"ok": after["status"] == "hardened", "returncode": 0, "acl": after, "message": "chmod 0600 applied"}
        except OSError as exc:
            return {"ok": False, "error": str(exc)}

    me = current_windows_user()
    cmd = [
        "icacls",
        str(path),
        "/inheritance:r",
        "/grant:r",
        f"{me}:(F)",
        "*S-1-5-18:(F)",
        "*S-1-5-32-544:(F)",
    ]
    res = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="ignore", timeout=10)
    after = inspect_ntfs_acl(path)
    return {
        "ok": res.returncode == 0 and after["status"] == "hardened",
        "returncode": res.returncode,
        "acl": after,
        "message": (res.stdout + " " + res.stderr).strip()[:300],
    }


def check_git_ignored(path: Path) -> str:
    try:
        rel = path.resolve().relative_to(PROJECT_ROOT.resolve())
    except ValueError:
        return "outside_repo"
    try:
        res = subprocess.run(
            ["git", "-C", str(PROJECT_ROOT), "check-ignore", "-q", str(rel)],
            capture_output=True,
            timeout=5,
        )
        return "ignored" if res.returncode == 0 else "NOT_IGNORED_RISK"
    except Exception:
        return "unknown"


def check_docker_ignored(path: Path) -> str:
    di = PROJECT_ROOT / ".dockerignore"
    try:
        rel = path.resolve().relative_to(PROJECT_ROOT.resolve()).as_posix()
    except ValueError:
        return "outside_repo"
    if not di.is_file():
        return "no_dockerignore"
    lines = [
        ln.strip()
        for ln in di.read_text(encoding="utf-8", errors="ignore").splitlines()
        if ln.strip() and not ln.startswith("#")
    ]
    for pat in lines:
        if (
            rel == pat
            or rel.startswith(pat.rstrip("/") + "/")
            or (pat == ".env" and rel == ".env")
            or (pat == ".env.*" and rel.startswith(".env."))
        ):
            return "ignored"
    return "check_dockerignore"


def probe_windows_event_4663(watched_paths: list[Path]) -> dict:
    """Attempt read-only query of Windows Security Event ID 4663 (Object Access File Audit)."""
    if os.name != "nt":
        return {
            "available": False,
            "admin": False,
            "reason": "docker_linux_container",
            "detail": "Running inside air-gapped Linux container. Run scripts/Enable-SecretFileAudit.ps1 on Windows host for NTFS SID + Event 4663 telemetry.",
            "setup_script": "scripts/Enable-SecretFileAudit.ps1",
            "events": [],
            "by_process": {},
        }

    ps_script = r"""
try {
    $evts = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4663} -MaxEvents 100 -ErrorAction Stop
    $out = foreach ($e in $evts) {
        $xml = [xml]$e.ToXml()
        $d = @{}
        foreach ($node in $xml.Event.EventData.Data) { $d[$node.Name] = $node.'#text' }
        [PSCustomObject]@{
            time = $e.TimeCreated.ToUniversalTime().ToString('o')
            object_name = $d['ObjectName']
            process_name = $d['ProcessName']
            access_mask = $d['AccessMask']
        }
    }
    $out | ConvertTo-Json -Compress
} catch {
    Write-Output ('{"_denied":true,"error_id":' + ($_.FullyQualifiedErrorId | ConvertTo-Json) + ',"error":' + ($_.Exception.Message | ConvertTo-Json) + '}')
}
"""
    try:
        res = subprocess.run(
            ["powershell.exe", "-NoProfile", "-Command", ps_script],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="ignore",
            timeout=10,
        )
        raw = res.stdout.strip()
        if not raw:
            return {
                "available": True,
                "admin": is_windows_admin(),
                "reason": "readable_no_4663_events_yet",
                "events": [],
                "by_process": {},
            }
        parsed = json.loads(raw)
        if isinstance(parsed, dict) and parsed.get("_denied"):
            err_id = str(parsed.get("error_id", ""))
            err_msg = str(parsed.get("error", ""))
            no_events = "NoMatchingEventsFound" in err_id or "no events were found" in err_msg.lower()
            if no_events and not is_windows_admin():
                return {
                    "available": False,
                    "admin": False,
                    "reason": "sacl_not_enabled_admin_required",
                    "detail": "No Event ID 4663 records found; enabling Windows File System SACL audit requires Administrator privileges.",
                    "setup_script": "scripts/Enable-SecretFileAudit.ps1",
                    "events": [],
                    "by_process": {},
                }
            return {
                "available": False,
                "admin": is_windows_admin(),
                "reason": "admin_privilege_required_managed_pc",
                "detail": err_msg or "Access denied to Windows Security Event Log",
                "setup_script": "scripts/Enable-SecretFileAudit.ps1",
                "events": [],
                "by_process": {},
            }
        items = parsed if isinstance(parsed, list) else [parsed]
        norm_targets = {os.path.normcase(os.path.normpath(str(p))) for p in watched_paths}
        matched = []
        by_proc: dict[str, int] = {}
        for it in items:
            obj = str(it.get("object_name") or "")
            if os.path.normcase(os.path.normpath(obj)) in norm_targets:
                matched.append(it)
                pn = Path(str(it.get("process_name") or "unknown")).name
                by_proc[pn] = by_proc.get(pn, 0) + 1
        return {
            "available": True,
            "admin": is_windows_admin(),
            "reason": "active",
            "events": matched[:50],
            "by_process": by_proc,
        }
    except Exception as exc:
        return {
            "available": False,
            "admin": is_windows_admin(),
            "reason": "probe_error",
            "detail": str(exc)[:200],
            "setup_script": "scripts/Enable-SecretFileAudit.ps1",
            "events": [],
            "by_process": {},
        }


def list_watched_running_processes() -> list[dict]:
    if os.name != "nt":
        return []
    try:
        res = subprocess.run(
            ["tasklist", "/FO", "CSV", "/NH"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="ignore",
            timeout=4,
        )
    except Exception:
        return []
    counts: dict[str, int] = {}
    for ln in res.stdout.splitlines():
        if not ln.startswith('"'):
            continue
        pname = ln.split('"', 2)[1].lower()
        if pname in AI_PROCESS_WATCH:
            counts[pname] = counts.get(pname, 0) + 1
    out = []
    for pname, cnt in sorted(counts.items()):
        label, level = AI_PROCESS_WATCH[pname]
        out.append({"process": pname, "count": cnt, "category": label, "level": level})
    return out


def collect_os_audit() -> dict:
    # In Linux Docker container mode, prefer a fresh host-published snapshot when available
    if os.name != "nt" and SNAPSHOT_PATH.is_file():
        try:
            snap = json.loads(SNAPSHOT_PATH.read_text(encoding="utf-8", errors="ignore"))
            if isinstance(snap, dict) and snap.get("runtime"):
                snap["source"] = "host_snapshot"
                return snap
        except Exception:
            pass

    cfg = load_config()
    files = discover_secret_files(cfg)
    file_audits = []
    hardened_count = 0
    for f in files:
        acl = inspect_ntfs_acl(f)
        if acl["status"] == "hardened":
            hardened_count += 1
        try:
            st = f.stat()
            sha = "sha256:" + hashlib.sha256(f.read_bytes()).hexdigest()[:12]
            mtime = datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat(timespec="seconds")
            atime = datetime.fromtimestamp(st.st_atime, tz=timezone.utc).isoformat(timespec="seconds")
            sz = st.st_size
        except OSError:
            sha, mtime, atime, sz = "unreadable", "", "", 0
        in_onedrive = "onedrive" in str(f).lower()
        file_audits.append(
            {
                "file_path": str(f),
                "file_name": f.name,
                "file_sha256": sha,
                "size_bytes": sz,
                "mtime_utc": mtime,
                "atime_utc": atime,
                "ntfs_acl": acl,
                "git_status": check_git_ignored(f),
                "docker_status": check_docker_ignored(f),
                "in_onedrive": in_onedrive,
            }
        )

    ev4663 = probe_windows_event_4663(files)
    procs = list_watched_running_processes()

    return {
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "runtime": "windows_host" if os.name == "nt" else "docker_linux",
        "source": "live",
        "windows_user": current_windows_user() if os.name == "nt" else f"uid:{os.getuid()}",
        "is_admin": is_windows_admin(),
        "files_total": len(file_audits),
        "files_acl_hardened": hardened_count,
        "files": file_audits,
        "event_4663": ev4663,
        "watched_processes": procs,
    }


def main() -> int:
    data = collect_os_audit()
    if "--write-snapshot" in sys.argv:
        STATE_DIR.mkdir(parents=True, exist_ok=True)
        SNAPSHOT_PATH.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(data, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
