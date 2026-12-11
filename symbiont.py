#!/usr/bin/env python3
"""
Linux Symbiont — Defensive HIDS & Self-Healing Watchdog
A transparent, owner-controlled host immune system for Linux (systemd).

Features:
  1. Self-Healing Watchdog: restarts failed critical services (with anti-loop cooldown).
  2. File Integrity Monitoring (FIM): tracks SHA-256 hashes of critical system files.
  3. Network Port Sentinel: detects unexpected non-loopback TCP listening sockets.
  4. Thermal Reflex: monitors CPU thermal zones and alerts on overheating.
"""

import argparse
import hashlib
import json
import os
import re
import subprocess
import time
import urllib.parse
import urllib.request
from datetime import datetime
from pathlib import Path

DEFAULT_CONFIG_PATH = Path("/etc/linux-symbiont/config.json")
DEFAULT_STATE_DIR = Path("/var/lib/linux-symbiont")
PAUSE_FLAG = Path("/run/linux-symbiont.paused")

DEFAULT_CONFIG = {
    "critical_services": ["sshd.service", "firewalld.service"],
    "fim_paths": ["/etc/passwd", "/etc/group", "/etc/sudoers"],
    "max_heals_per_hour": 3,
    "alert_cooldown_sec": 1800,
    "thermal_threshold_c": 80.0,
}


def _now_iso() -> str:
    return datetime.now().isoformat(timespec="seconds")


def _sha256(path: Path) -> str | None:
    if not path.exists() or not path.is_file():
        return None
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _cmd(args: list[str], timeout: int = 8) -> tuple[int, str]:
    try:
        r = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        return r.returncode, (r.stdout or "").strip()
    except Exception as exc:
        return 1, str(exc)


def _get_non_loopback_tcp_ports() -> list[str]:
    rc, out = _cmd(["ss", "-tlnH"])
    if rc != 0:
        return []
    ports = set()
    for ln in out.splitlines():
        cols = ln.split()
        if len(cols) < 4:
            continue
        local = cols[3]
        if local.startswith("127.0.0.") or local.startswith("[::1]:") or local.startswith("::1:"):
            continue
        if re.search(r":(\d+)$", local):
            ports.add(local)
    return sorted(ports)


def _read_max_temp_c() -> float | None:
    temps = []
    for tz in Path("/sys/class/thermal").glob("thermal_zone*/temp"):
        try:
            raw = int(tz.read_text(encoding="utf-8").strip())
            temps.append(raw / 1000.0 if raw > 200 else float(raw))
        except Exception:
            pass
    return round(max(temps), 1) if temps else None


def _load_json(path: Path, default: dict) -> dict:
    if not path.exists():
        return dict(default)
    try:
        d = json.loads(path.read_text(encoding="utf-8"))
        return d if isinstance(d, dict) else dict(default)
    except Exception:
        return dict(default)


def _save_json(path: Path, data: dict):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def _audit(audit_file: Path, event: str, detail: dict):
    try:
        audit_file.parent.mkdir(parents=True, exist_ok=True)
        with audit_file.open("a", encoding="utf-8") as f:
            f.write(json.dumps({"ts": _now_iso(), "event": event, **detail}, ensure_ascii=False) + "\n")
        os.chmod(audit_file, 0o600)
    except Exception:
        pass


def _send_alert(text: str) -> bool:
    token = os.environ.get("SYMBIONT_TELEGRAM_TOKEN", "").strip()
    chat_id = os.environ.get("SYMBIONT_TELEGRAM_CHAT_ID", "").strip()
    if not token or not chat_id:
        return False
    try:
        data = urllib.parse.urlencode({"chat_id": chat_id, "text": text[:3800]}).encode("utf-8")
        req = urllib.request.Request(f"https://api.telegram.org/bot{token}/sendMessage", data=data, method="POST")
        with urllib.request.urlopen(req, timeout=10) as r:
            return bool(json.loads(r.read().decode()).get("ok"))
    except Exception:
        return False


def _alert_once(state: dict, cooldown: int, key: str, message: str, alerts_sent: list[str]):
    now = time.time()
    last_alerts = state.setdefault("last_alerts", {})
    if now - float(last_alerts.get(key, 0)) >= cooldown:
        _send_alert(message)
        last_alerts[key] = now
        alerts_sent.append(key)


def cmd_init(cfg: dict, state_dir: Path) -> dict:
    hashes = {}
    for p in cfg.get("fim_paths", []):
        h = _sha256(Path(p))
        if h:
            hashes[p] = h
    ports = _get_non_loopback_tcp_ports()
    baseline = {
        "created_at": _now_iso(),
        "fim_hashes": hashes,
        "listening_ports": ports,
    }
    baseline_file = state_dir / "fim_baseline.json"
    _save_json(baseline_file, baseline)
    _audit(state_dir / "audit.jsonl", "baseline_init", {"fim_files": len(hashes), "ports": len(ports)})
    return {"ok": True, "fim_files": len(hashes), "ports": len(ports), "baseline_file": str(baseline_file)}


def cmd_check(cfg: dict, state_dir: Path, quiet: bool = False) -> dict:
    if PAUSE_FLAG.exists():
        return {"ok": True, "paused": True, "note": f"Paused via {PAUSE_FLAG}"}

    baseline_file = state_dir / "fim_baseline.json"
    state_file = state_dir / "state.json"
    audit_file = state_dir / "audit.jsonl"

    if not baseline_file.exists():
        cmd_init(cfg, state_dir)

    baseline = _load_json(baseline_file, {"fim_hashes": {}, "listening_ports": []})
    state = _load_json(state_file, {"heals": {}, "last_alerts": {}})
    now = time.time()

    max_heals = int(cfg.get("max_heals_per_hour", 3))
    cooldown = int(cfg.get("alert_cooldown_sec", 1800))
    temp_limit = float(cfg.get("thermal_threshold_c", 80.0))

    healed, failed_heals, fim_changed, new_ports, alerts_sent = [], [], [], [], []
    thermal_warn = None

    # 1. Self-Healing Watchdog
    heals_map = state.setdefault("heals", {})
    for svc in cfg.get("critical_services", []):
        _, st = _cmd(["systemctl", "is-active", svc])
        if st != "active":
            recent = [t for t in heals_map.get(svc, []) if now - t < 3600]
            if len(recent) < max_heals:
                rc, _ = _cmd(["systemctl", "start", svc], timeout=15)
                recent.append(now)
                heals_map[svc] = recent
                if rc == 0:
                    healed.append(svc)
                    _audit(audit_file, "self_heal_ok", {"service": svc})
                    _alert_once(state, cooldown, f"heal:{svc}", f"[Symbiont] Service '{svc}' was down and has been restarted.", alerts_sent)
                else:
                    failed_heals.append(svc)
                    _audit(audit_file, "self_heal_fail", {"service": svc})
                    _alert_once(state, cooldown, f"healfail:{svc}", f"[Symbiont ALERT] Service '{svc}' failed to restart!", alerts_sent)
            else:
                failed_heals.append(svc)
                _alert_once(state, cooldown, f"heallimit:{svc}", f"[Symbiont LIMIT] Service '{svc}' failed >{max_heals}x/hour.", alerts_sent)

    # 2. File Integrity Monitoring (SHA-256)
    base_hashes = baseline.get("fim_hashes", {})
    for path_str, expected in base_hashes.items():
        current = _sha256(Path(path_str))
        if current != expected:
            fim_changed.append({"path": path_str, "status": "missing" if current is None else "modified"})
    if fim_changed:
        names = ", ".join(x["path"] for x in fim_changed[:5])
        _audit(audit_file, "fim_drift", {"changed": fim_changed})
        _alert_once(
            state, cooldown,
            "fim:" + "|".join(sorted(x["path"] for x in fim_changed)),
            f"[Symbiont FIM] Integrity drift detected in {len(fim_changed)} file(s): {names}",
            alerts_sent,
        )

    # 3. Network Port Sentinel
    base_ports = set(baseline.get("listening_ports", []))
    cur_ports = set(_get_non_loopback_tcp_ports())
    diff_ports = sorted(cur_ports - base_ports)
    if diff_ports:
        new_ports = diff_ports
        _audit(audit_file, "new_ports", {"ports": diff_ports})
        _alert_once(
            state, cooldown,
            "ports:" + "|".join(diff_ports),
            f"[Symbiont Net] New non-loopback TCP socket(s) detected: {', '.join(diff_ports)}",
            alerts_sent,
        )

    # 4. Thermal Reflex
    max_temp = _read_max_temp_c()
    if max_temp is not None and max_temp >= temp_limit:
        thermal_warn = {"temp_c": max_temp, "threshold_c": temp_limit}
        _audit(audit_file, "thermal_reflex", thermal_warn)
        _alert_once(
            state, cooldown, "thermal_warn",
            f"[Symbiont Thermal] Host temperature reached {max_temp}°C (limit {temp_limit}°C).",
            alerts_sent,
        )

    state["last_pulse"] = _now_iso()
    state["last_summary"] = {
        "healed": healed,
        "failed_heals": failed_heals,
        "fim_changed": len(fim_changed),
        "new_ports": new_ports,
        "thermal_warn": thermal_warn,
    }
    _save_json(state_file, state)

    res = {
        "ok": True,
        "pulse": state["last_pulse"],
        "services_monitored": len(cfg.get("critical_services", [])),
        "fim_files": len(base_hashes),
        "healed": healed,
        "failed_heals": failed_heals,
        "fim_changed": fim_changed,
        "new_ports": new_ports,
        "thermal_warn": thermal_warn,
        "alerts_sent": alerts_sent,
    }
    if not quiet:
        print(json.dumps(res, ensure_ascii=False, indent=2))
    return res


def cmd_status(state_dir: Path) -> dict:
    baseline = _load_json(state_dir / "fim_baseline.json", {})
    state = _load_json(state_dir / "state.json", {})
    return {
        "ok": True,
        "paused": PAUSE_FLAG.exists(),
        "baseline_created": baseline.get("created_at"),
        "fim_files": len(baseline.get("fim_hashes", {})),
        "baseline_ports": len(baseline.get("listening_ports", [])),
        "last_pulse": state.get("last_pulse"),
        "last_summary": state.get("last_summary"),
    }


def main():
    parser = argparse.ArgumentParser(description="Linux Symbiont — Defensive HIDS & Self-Healing Watchdog")
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG_PATH, help="Path to config.json")
    parser.add_argument("--state-dir", type=Path, default=DEFAULT_STATE_DIR, help="Path to state directory")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--init", action="store_true", help="Initialize FIM & network port baseline")
    group.add_argument("--rebaseline", action="store_true", help="Rebuild baseline after authorized maintenance")
    group.add_argument("--check", action="store_true", help="Run a full Symbiont pulse")
    group.add_argument("--status", action="store_true", help="Print host immune status")
    parser.add_argument("--quiet", action="store_true", help="Suppress stdout on --check")
    args = parser.parse_args()

    cfg = _load_json(args.config, DEFAULT_CONFIG)
    if args.init or args.rebaseline:
        print(json.dumps(cmd_init(cfg, args.state_dir), ensure_ascii=False, indent=2))
    elif args.check:
        cmd_check(cfg, args.state_dir, quiet=args.quiet)
    elif args.status:
        print(json.dumps(cmd_status(args.state_dir), ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
