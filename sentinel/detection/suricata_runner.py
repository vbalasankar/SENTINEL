from __future__ import annotations

import json
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List


@dataclass
class SuricataRunResult:
    pcap_path: Path
    log_dir: Path
    eve_json_path: Path
    return_code: int
    stdout: str
    stderr: str
    alerts: List[Dict[str, Any]]


def check_suricata_installed() -> str:
    bin_p = shutil.which("suricata")
    if not bin_p:
        raise FileNotFoundError("Suricata binary not found in PATH.")
    proc = subprocess.run([bin_p, "-V"], capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"Failed to query Suricata version: {proc.stderr.strip()}")
    return (proc.stdout or proc.stderr).strip()


def validate_suricata_rules(
    rules_file: Path,
    suricata_config: Path = Path("/etc/suricata/suricata.yaml"),
) -> subprocess.CompletedProcess[str]:
    r_p = Path(rules_file).resolve()
    c_p = Path(suricata_config).resolve()
    if not r_p.is_file():
        raise FileNotFoundError(f"Rules file not found: {r_p}")
    if not c_p.is_file():
        raise FileNotFoundError(f"Suricata config not found: {c_p}")

    cmd = ["suricata", "-T", "-c", str(c_p), "-S", str(r_p)]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"Suricata rule validation failed (exit {proc.returncode}):\n{proc.stdout}\n{proc.stderr}")
    return proc


def parse_eve_alerts(eve_json_path: Path) -> List[Dict[str, Any]]:
    p = Path(eve_json_path)
    if not p.is_file():
        raise FileNotFoundError(f"EVE JSON file not found: {p}")

    als: List[Dict[str, Any]] = []
    with p.open("r", encoding="utf-8") as f:
        for num, raw in enumerate(f, start=1):
            ln = raw.strip()
            if not ln:
                continue
            try:
                rec = json.loads(ln)
            except json.JSONDecodeError:
                continue
            if rec.get("event_type") == "alert":
                al = rec.get("alert", {})
                als.append({
                    "line": num,
                    "timestamp": rec.get("timestamp"),
                    "src_ip": rec.get("src_ip"),
                    "src_port": rec.get("src_port"),
                    "dest_ip": rec.get("dest_ip"),
                    "dest_port": rec.get("dest_port"),
                    "proto": rec.get("proto"),
                    "signature": al.get("signature"),
                    "signature_id": al.get("signature_id"),
                    "category": al.get("category"),
                    "severity": al.get("severity"),
                })
    return als


def run_suricata_on_pcap(
    pcap_path: Path,
    rules_file: Path,
    output_dir: Path,
    suricata_config: Path = Path("/etc/suricata/suricata.yaml"),
    clean_output_dir: bool = True,
) -> SuricataRunResult:
    p_p = Path(pcap_path).resolve()
    r_p = Path(rules_file).resolve()
    c_p = Path(suricata_config).resolve()
    out = Path(output_dir).resolve()

    if not p_p.is_file():
        raise FileNotFoundError(f"PCAP file not found: {p_p}")
    if not r_p.is_file():
        raise FileNotFoundError(f"Rules file not found: {r_p}")
    if not c_p.is_file():
        raise FileNotFoundError(f"Suricata config not found: {c_p}")

    if clean_output_dir and out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True, exist_ok=True)

    # -k none avoids synthetic checksum drops
    cmd = ["suricata", "-k", "none", "-c", str(c_p), "-S", str(r_p), "-r", str(p_p), "-l", str(out)]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"Suricata failed for {p_p.name} (exit {proc.returncode}):\n{proc.stdout}\n{proc.stderr}")

    eve = out / "eve.json"
    als = parse_eve_alerts(eve) if eve.is_file() else []
    return SuricataRunResult(
        pcap_path=p_p,
        log_dir=out,
        eve_json_path=eve,
        return_code=proc.returncode,
        stdout=proc.stdout,
        stderr=proc.stderr,
        alerts=als,
    )
