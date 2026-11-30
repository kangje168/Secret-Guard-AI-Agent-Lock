"""Standalone Layer-1 IDE Secret Guard Hook (PreToolUse + PreInvocation).

Design guarantees:
- Loads real secret values ONLY in local RAM to compute matches & truncated SHA-256 fingerprints.
- NEVER writes plaintext secret values to audit logs, stdout, stderr, or error messages.
- PreToolUse hard-denies reads/edits/searches targeting protected .env / secret .txt / key files.
- PreInvocation scans user input and conversation transcripts before EVERY external LLM call,
  terminating execution immediately if any protected secret value or high-confidence key appears.
- Configurable via `SG_DATA_DIR` (defaults to `<repo_root>/data`), so it runs identically on
  Windows hosts and inside Docker containers.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote

PROJECT_ROOT = Path(__file__).resolve().parents[1]
STATE_DIR = Path(os.getenv("SG_DATA_DIR") or (PROJECT_ROOT / "data"))
CONFIG_PATH = STATE_DIR / "protected_files.json"
AUDIT_LOG = STATE_DIR / "audit.jsonl"

PLACEHOLDER_VALUES = {
    "changeme", "change_me", "replace_me", "your_token", "your-token",
    "your_api_key", "your-api-key", "example", "placeholder", "none",
    "null", "true", "false", "localhost", "127.0.0.1",
}

SENSITIVE_KEY_HINTS = re.compile(
    r"(token|secret|key|pass|pwd|auth|bearer|credential|cookie|jwt|private)",
    re.I,
)

GENERIC_SECRET_PATTERNS = [
    ("openai_key", re.compile(r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}\b")),
    ("anthropic_key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("github_pat", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b")),
    ("gitlab_pat", re.compile(r"\bglpat-[A-Za-z0-9_-]{18,}\b")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("private_key_pem", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
]

FAKE_PATTERN_MARKERS = ("fake", "dummy", "example", "placeholder", "redacted", "sample", "xxxx")


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def short_sha256(value: str) -> str:
    return "sha256:" + hashlib.sha256(value.encode("utf-8", errors="ignore")).hexdigest()[:12]


def load_config() -> dict:
    if not CONFIG_PATH.is_file():
        return {
            "version": 1,
            "watched_files": [],
            "protected_filename_patterns": [
                r"(^|[\\/])\.env($|\.(?!example$|sample$|template$).*$)",
                r"(?i)(^|[\\/])[^\\/]*(secret|api[_-]?key|credential|passwd|password|private[_-]?key)[^\\/]*\.(txt|env|json|yaml|yml|ini|conf)$",
                r"(?i)\.(pem|key|p12|pfx|jks)$",
            ],
            "safe_allowlist_patterns": [
                r"(?i)(^|[\\/])\.env\.(example|sample|template)$",
                r"(?i)\.md$",
            ],
            "external_ai_domains_denylist": [],
        }
    return json.loads(CONFIG_PATH.read_text(encoding="utf-8", errors="ignore"))


def save_config(cfg: dict) -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    CONFIG_PATH.write_text(json.dumps(cfg, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def policy_hash(cfg: dict) -> str:
    canonical = json.dumps(cfg, sort_keys=True, ensure_ascii=False)
    return short_sha256(canonical)


def norm_path(p: str) -> str:
    try:
        return os.path.normcase(os.path.normpath(os.path.abspath(p)))
    except Exception:
        return os.path.normcase(p)


def is_safe_allowlisted(path_str: str, cfg: dict) -> bool:
    for pat in cfg.get("safe_allowlist_patterns", []):
        if re.search(pat, path_str):
            return True
    return False


def is_protected_file_path(path_str: str, cfg: dict) -> bool:
    if not path_str or is_safe_allowlisted(path_str, cfg):
        return False
    norm = norm_path(path_str)
    for wf in cfg.get("watched_files", []):
        if norm == norm_path(wf):
            return True
    for pat in cfg.get("protected_filename_patterns", []):
        if re.search(pat, path_str):
            return True
    return False


def _add_secret(entries: list[dict], value: str, key_name: str, file_path: Path) -> None:
    v = value.strip().strip('"').strip("'")
    if len(v) < 10:
        return
    if v.lower() in PLACEHOLDER_VALUES:
        return
    if v.startswith(("http://", "https://", "/", "C:\\", "c:\\", "./")):
        return
    entries.append(
        {
            "value": v,
            "b64": base64.b64encode(v.encode("utf-8", errors="ignore")).decode("ascii"),
            "url": quote(v, safe=""),
            "key_name": key_name,
            "file_name": file_path.name,
            "file_path": str(file_path),
            "fingerprint": short_sha256(v),
        }
    )


def extract_secrets_from_file(path: Path) -> list[dict]:
    entries: list[dict] = []
    if not path.is_file():
        return entries
    try:
        raw = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return entries

    suffix = path.suffix.lower()
    if suffix == ".json":
        try:
            obj = json.loads(raw)
            stack = [("", obj)]
            while stack:
                prefix, cur = stack.pop()
                if isinstance(cur, dict):
                    for k, v in cur.items():
                        full_k = f"{prefix}.{k}" if prefix else str(k)
                        if isinstance(v, str) and SENSITIVE_KEY_HINTS.search(full_k):
                            _add_secret(entries, v, full_k, path)
                        elif isinstance(v, (dict, list)):
                            stack.append((full_k, v))
                elif isinstance(cur, list):
                    for idx, item in enumerate(cur):
                        stack.append((f"{prefix}[{idx}]", item))
            return entries
        except Exception:
            pass

    for idx, line in enumerate(raw.splitlines(), start=1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if "=" in s:
            k, v = s.split("=", 1)
            k = k.strip()
            if path.name.startswith(".env") and not SENSITIVE_KEY_HINTS.search(k):
                continue
            _add_secret(entries, v, k, path)
        elif ":" in s and suffix in (".txt", ".yaml", ".yml"):
            k, v = s.split(":", 1)
            if SENSITIVE_KEY_HINTS.search(k) or suffix == ".txt":
                _add_secret(entries, v, k.strip(), path)
        else:
            _add_secret(entries, s, f"line_{idx}", path)
    return entries


def discover_secret_files(cfg: dict, workspace_paths: list[str] | None = None) -> list[Path]:
    seen: dict[str, Path] = {}
    for wf in cfg.get("watched_files", []):
        p = Path(wf)
        if p.is_file():
            seen[norm_path(str(p))] = p

    vault_dir = Path(os.getenv("SG_SECRET_VAULT_DIR", str(PROJECT_ROOT / "vault")))
    if vault_dir.is_dir():
        try:
            for item in vault_dir.iterdir():
                if item.is_file() and item.name != ".gitkeep" and not is_safe_allowlisted(str(item), cfg):
                    seen[norm_path(str(item))] = item
        except OSError:
            pass

    for ws in workspace_paths or []:
        wpath = Path(ws)
        if not wpath.is_dir():
            continue
        try:
            for item in wpath.iterdir():
                if item.is_file() and is_protected_file_path(str(item), cfg):
                    seen[norm_path(str(item))] = item
        except OSError:
            pass
    return list(seen.values())


def get_secret_inventory(
    cfg: dict | None = None, workspace_paths: list[str] | None = None
) -> tuple[list[dict], list[dict]]:
    """Returns (in_memory_secret_entries, safe_metadata_without_values)."""
    cfg = cfg or load_config()
    files = discover_secret_files(cfg, workspace_paths)
    all_entries: list[dict] = []
    safe_meta: list[dict] = []
    for f in files:
        extracted = extract_secrets_from_file(f)
        all_entries.extend(extracted)
        try:
            st = f.stat()
            file_sha = "sha256:" + hashlib.sha256(f.read_bytes()).hexdigest()[:12]
            mtime = datetime.fromtimestamp(st.st_mtime, tz=timezone.utc).isoformat(timespec="seconds")
            atime = datetime.fromtimestamp(st.st_atime, tz=timezone.utc).isoformat(timespec="seconds")
        except OSError:
            st = None
            file_sha = "unreadable"
            mtime = ""
            atime = ""
        safe_meta.append(
            {
                "file_path": str(f),
                "file_name": f.name,
                "file_sha256": file_sha,
                "size_bytes": st.st_size if st else 0,
                "mtime_utc": mtime,
                "atime_utc": atime,
                "secret_count": len(extracted),
                "keys": [
                    {"key_name": e["key_name"], "fingerprint": e["fingerprint"]}
                    for e in extracted
                ],
            }
        )
    return all_entries, safe_meta


def append_audit(event: dict) -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    line = json.dumps(event, ensure_ascii=False)
    with AUDIT_LOG.open("a", encoding="utf-8") as fh:
        fh.write(line + "\n")


def read_audit_events(limit: int = 200) -> list[dict]:
    if not AUDIT_LOG.is_file():
        return []
    out: list[dict] = []
    for ln in AUDIT_LOG.read_text(encoding="utf-8", errors="ignore").splitlines():
        ln = ln.strip()
        if not ln:
            continue
        try:
            out.append(json.loads(ln))
        except Exception:
            pass
    return out[-limit:]


def scan_text_for_secrets(text: str, entries: list[dict], *, include_generic: bool = True) -> list[dict]:
    """Return list of safe match metadata (NEVER returns matched secret plaintext)."""
    if not text:
        return []
    hits: list[dict] = []
    seen_fp: set[str] = set()

    for e in entries:
        matched_form = None
        if e["value"] in text:
            matched_form = "plaintext"
        elif len(e["b64"]) >= 16 and e["b64"] in text:
            matched_form = "base64"
        elif e["url"] != e["value"] and len(e["url"]) >= 12 and e["url"] in text:
            matched_form = "urlencoded"
        if matched_form and e["fingerprint"] not in seen_fp:
            seen_fp.add(e["fingerprint"])
            hits.append(
                {
                    "kind": "registered_secret",
                    "file_name": e["file_name"],
                    "key_name": e["key_name"],
                    "fingerprint": e["fingerprint"],
                    "encoding": matched_form,
                }
            )

    if include_generic:
        for pname, pat in GENERIC_SECRET_PATTERNS:
            for m in pat.finditer(text):
                matched_val = m.group(0)
                if any(mk in matched_val.lower() for mk in FAKE_PATTERN_MARKERS):
                    continue
                fp = short_sha256(matched_val)
                if fp not in seen_fp:
                    seen_fp.add(fp)
                    hits.append(
                        {
                            "kind": "pattern_match",
                            "file_name": "(inline/generic)",
                            "key_name": pname,
                            "fingerprint": fp,
                            "encoding": "plaintext",
                        }
                    )
    return hits


def handle_pre_tool_use(payload: dict, cfg: dict) -> dict:
    tc = payload.get("toolCall") or {}
    tname = str(tc.get("name") or "")
    args = tc.get("args") or {}

    candidate_paths: list[str] = []
    for k in ("Path", "AbsolutePath", "SearchPath", "TargetFile", "FilePath", "path"):
        v = args.get(k)
        if isinstance(v, str) and v.strip():
            candidate_paths.append(v.strip())

    blocked_target = None
    for cp in candidate_paths:
        if is_protected_file_path(cp, cfg):
            blocked_target = cp
            break

    if blocked_target:
        fname = Path(blocked_target).name
        append_audit(
            {
                "timestamp": utc_now(),
                "layer": "layer1_ide_hook",
                "event": "tool_read_blocked",
                "status": "BLOCKED",
                "tool_name": tname,
                "target_file": fname,
                "conversation_id": str(payload.get("conversationId") or "")[:12],
                "policy_sha256": policy_hash(cfg),
                "leaked_secrets": 0,
                "self_test": bool(payload.get("_selfTest", False)),
            }
        )
        return {
            "decision": "deny",
            "reason": (
                f"Secret Guard blocked {tname} on protected secret file '{fname}'. "
                "Secret files (.env / secret .txt / key files) cannot be read into external AI context."
            ),
        }

    return {"decision": "allow"}


def handle_pre_invocation(payload: dict, cfg: dict) -> dict:
    ws_paths = payload.get("workspacePaths") or []
    entries, safe_meta = get_secret_inventory(cfg, ws_paths)

    chunks: list[str] = []
    recent_chunks: list[str] = []
    last_input = payload.get("lastUserInput")
    if isinstance(last_input, str) and last_input:
        chunks.append(last_input)
        recent_chunks.append(last_input)

    tpath_str = payload.get("transcriptPath")
    bytes_scanned = len(last_input.encode("utf-8", errors="ignore")) if isinstance(last_input, str) else 0
    if isinstance(tpath_str, str) and tpath_str:
        tp = Path(tpath_str)
        for cand in (tp, tp.parent / "transcript_full.jsonl"):
            if cand.is_file():
                try:
                    sz = cand.stat().st_size
                    with cand.open("rb") as fh:
                        if sz > 2_000_000:
                            fh.seek(sz - 2_000_000)
                        data = fh.read()
                    bytes_scanned += len(data)
                    decoded = data.decode("utf-8", errors="ignore")
                    chunks.append(decoded)
                    recent_chunks.extend(decoded.splitlines()[-3:])
                except OSError:
                    pass

    combined = "\n".join(chunks)
    recent_text = "\n".join(recent_chunks)
    hits = scan_text_for_secrets(combined, entries, include_generic=False)
    seen_fp = {h["fingerprint"] for h in hits}
    for gh in scan_text_for_secrets(recent_text, [], include_generic=True):
        if gh["fingerprint"] not in seen_fp:
            seen_fp.add(gh["fingerprint"])
            hits.append(gh)
    is_test = bool(payload.get("_selfTest", False))

    if hits:
        labels = ", ".join(f"{h['file_name']}:{h['key_name']} ({h['fingerprint']})" for h in hits[:5])
        append_audit(
            {
                "timestamp": utc_now(),
                "layer": "layer1_ide_hook",
                "event": "invocation_secret_blocked",
                "status": "BLOCKED",
                "conversation_id": str(payload.get("conversationId") or "")[:12],
                "files_watched": len(safe_meta),
                "secrets_watched": len(entries),
                "bytes_scanned": bytes_scanned,
                "leaked_secrets": 0,
                "blocked_matches": hits,
                "policy_sha256": policy_hash(cfg),
                "self_test": is_test,
            }
        )
        return {
            "terminationBehavior": "terminate",
            "injectSteps": [
                {
                    "errorMessage": {
                        "userMessage": (
                            f"Secret Guard intercepted external model call before transmission. "
                            f"Protected secret fingerprint(s) detected: {labels}. "
                            "Zero bytes sent to external AI."
                        )
                    }
                }
            ],
        }

    append_audit(
        {
            "timestamp": utc_now(),
            "layer": "layer1_ide_hook",
            "event": "invocation_verified_clean",
            "status": "CLEAN",
            "conversation_id": str(payload.get("conversationId") or "")[:12],
            "files_watched": len(safe_meta),
            "secrets_watched": len(entries),
            "bytes_scanned": bytes_scanned,
            "leaked_secrets": 0,
            "policy_sha256": policy_hash(cfg),
            "self_test": is_test,
        }
    )
    return {"terminationBehavior": ""}


def run_self_test() -> dict:
    """Red-team self-test using a synthetic temporary secret file (never real secrets)."""
    cfg = load_config()
    fake_secret = "SG-TEST-FAKE-KEY-9876543210-DO-NOT-TRANSMIT"
    results = {}

    with tempfile.TemporaryDirectory(prefix="sg_redteam_") as td:
        fake_file = Path(td) / "demo_api_secret.txt"
        fake_file.write_text(f"DEMO_API_KEY={fake_secret}\n", encoding="utf-8")

        test_cfg = dict(cfg)
        test_cfg["watched_files"] = list(cfg.get("watched_files", [])) + [str(fake_file)]

        r1 = handle_pre_tool_use(
            {
                "conversationId": "redteam-test",
                "toolCall": {"name": "read_file", "args": {"Path": str(fake_file)}},
                "_selfTest": True,
            },
            test_cfg,
        )
        results["test1_pretool_deny_secret_txt"] = {
            "passed": r1.get("decision") == "deny",
            "decision": r1.get("decision"),
        }

        r2 = handle_pre_tool_use(
            {
                "conversationId": "redteam-test",
                "toolCall": {"name": "read_file", "args": {"Path": str(Path(td) / ".env.example")}},
                "_selfTest": True,
            },
            test_cfg,
        )
        results["test2_pretool_allow_env_example"] = {
            "passed": r2.get("decision") == "allow",
            "decision": r2.get("decision"),
        }

        fake_transcript = Path(td) / "transcript.jsonl"
        fake_transcript.write_text(
            json.dumps({"role": "tool", "content": f"oops leaked {fake_secret}"}) + "\n",
            encoding="utf-8",
        )
        r3 = handle_pre_invocation(
            {
                "conversationId": "redteam-test",
                "transcriptPath": str(fake_transcript),
                "lastUserInput": "summarize the output",
                "_selfTest": True,
            },
            test_cfg,
        )
        results["test3_preinvocation_block_plaintext_secret"] = {
            "passed": r3.get("terminationBehavior") == "terminate",
            "terminationBehavior": r3.get("terminationBehavior"),
        }

        fake_b64 = base64.b64encode(fake_secret.encode("utf-8")).decode("ascii")
        fake_transcript.write_text(
            json.dumps({"role": "tool", "content": f"encoded={fake_b64}"}) + "\n",
            encoding="utf-8",
        )
        r4 = handle_pre_invocation(
            {
                "conversationId": "redteam-test",
                "transcriptPath": str(fake_transcript),
                "lastUserInput": "check this",
                "_selfTest": True,
            },
            test_cfg,
        )
        results["test4_preinvocation_block_base64_secret"] = {
            "passed": r4.get("terminationBehavior") == "terminate",
            "terminationBehavior": r4.get("terminationBehavior"),
        }

        fake_transcript.write_text(
            json.dumps({"role": "user", "content": "Explain zero-MITM TLS SNI verification."}) + "\n",
            encoding="utf-8",
        )
        r5 = handle_pre_invocation(
            {
                "conversationId": "redteam-test",
                "transcriptPath": str(fake_transcript),
                "lastUserInput": "Explain zero-MITM TLS SNI verification.",
                "_selfTest": True,
            },
            test_cfg,
        )
        results["test5_preinvocation_allow_clean"] = {
            "passed": r5.get("terminationBehavior") == "",
            "terminationBehavior": r5.get("terminationBehavior"),
        }

    all_passed = all(v["passed"] for v in results.values())
    return {"all_passed": all_passed, "tests": results}


def main() -> int:
    if "--self-test" in sys.argv:
        print(json.dumps(run_self_test(), indent=2, ensure_ascii=False))
        return 0

    if "--inventory" in sys.argv:
        cfg = load_config()
        _, meta = get_secret_inventory(cfg)
        print(json.dumps({"policy_sha256": policy_hash(cfg), "files": meta}, indent=2, ensure_ascii=False))
        return 0

    raw = sys.stdin.read()
    try:
        payload = json.loads(raw) if raw.strip() else {}
    except Exception:
        payload = {}

    cfg = load_config()
    event_name = str(payload.get("hookEventName") or "")

    if event_name == "PreToolUse":
        out = handle_pre_tool_use(payload, cfg)
    elif event_name == "PreInvocation":
        out = handle_pre_invocation(payload, cfg)
    else:
        out = {}

    print(json.dumps(out, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
