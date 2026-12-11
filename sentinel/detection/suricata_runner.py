"""Reusable Suricata offline PCAP execution and rule validation helpers."""

from __future__ import annotations

import json
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional


@dataclass
class SuricataRunResult:
    """Structured result from executing Suricata against a PCAP file."""

    pcap_path: Path
    log_dir: Path
    eve_json_path: Path
    return_code: int
    stdout: str
    stderr: str
    alerts: List[Dict[str, Any]]


def check_suricata_installed() -> str:
    """Verify that the `suricata` binary is available and return its version string."""
    binary = shutil.which("suricata")
    if not binary:
        raise FileNotFoundError(
            "Suricata binary not found in PATH. Install it via `apt-get install -y suricata`."
        )
    proc = subprocess.run(
        [binary, "-V"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Failed to query Suricata version: {proc.stderr.strip()}")
    return (proc.stdout or proc.stderr).strip()


def validate_suricata_rules(
    rules_file: Path,
    suricata_config: Path = Path("/etc/suricata/suricata.yaml"),
) -> subprocess.CompletedProcess[str]:
    """Validate Suricata configuration and custom rule file using `suricata -T`."""
    rules_abs = Path(rules_file).resolve()
    config_abs = Path(suricata_config).resolve()

    if not rules_abs.is_file():
        raise FileNotFoundError(f"Rules file not found: {rules_abs}")
    if not config_abs.is_file():
        raise FileNotFoundError(f"Suricata config not found: {config_abs}")

    cmd = [
        "suricata",
        "-T",
        "-c",
        str(config_abs),
        "-S",
        str(rules_abs),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(
            f"Suricata rule validation failed (exit {proc.returncode}):\n"
            f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return proc


def run_suricata_on_pcap(
    pcap_path: Path,
    rules_file: Path,
    output_dir: Path,
    suricata_config: Path = Path("/etc/suricata/suricata.yaml"),
    clean_output_dir: bool = True,
) -> SuricataRunResult:
    """Execute Suricata in offline PCAP mode (`-r`) and collect alert records from `eve.json`."""
    pcap_abs = Path(pcap_path).resolve()
    rules_abs = Path(rules_file).resolve()
    config_abs = Path(suricata_config).resolve()
    log_dir = Path(output_dir).resolve()

    if not pcap_abs.is_file():
        raise FileNotFoundError(f"PCAP file not found: {pcap_abs}")
    if not rules_abs.is_file():
        raise FileNotFoundError(f"Rules file not found: {rules_abs}")
    if not config_abs.is_file():
        raise FileNotFoundError(f"Suricata config not found: {config_abs}")

    if clean_output_dir and log_dir.exists():
        shutil.rmtree(log_dir)
    log_dir.mkdir(parents=True, exist_ok=True)

    cmd = [
        "suricata",
        "-k",
        "none",
        "-c",
        str(config_abs),
        "-S",
        str(rules_abs),
        "-r",
        str(pcap_abs),
        "-l",
        str(log_dir),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(
            f"Suricata PCAP execution failed for {pcap_abs.name} (exit {proc.returncode}):\n"
            f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )

    eve_path = log_dir / "eve.json"
    alerts: List[Dict[str, Any]] = []
    if eve_path.is_file():
        alerts = parse_eve_alerts(eve_path)

    return SuricataRunResult(
        pcap_path=pcap_abs,
        log_dir=log_dir,
        eve_json_path=eve_path,
        return_code=proc.returncode,
        stdout=proc.stdout,
        stderr=proc.stderr,
        alerts=alerts,
    )


def parse_eve_alerts(eve_json_path: Path) -> List[Dict[str, Any]]:
    """Read an `eve.json` file line by line and extract `event_type == 'alert'` records."""
    eve_path = Path(eve_json_path)
    if not eve_path.is_file():
        raise FileNotFoundError(f"EVE JSON file not found: {eve_path}")

    alerts: List[Dict[str, Any]] = []
    with eve_path.open("r", encoding="utf-8") as handle:
        for line_num, raw_line in enumerate(handle, start=1):
            line = raw_line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue
            if record.get("event_type") == "alert":
                alert_block = record.get("alert", {})
                alerts.append(
                    {
                        "line": line_num,
                        "timestamp": record.get("timestamp"),
                        "src_ip": record.get("src_ip"),
                        "src_port": record.get("src_port"),
                        "dest_ip": record.get("dest_ip"),
                        "dest_port": record.get("dest_port"),
                        "proto": record.get("proto"),
                        "signature": alert_block.get("signature"),
                        "signature_id": alert_block.get("signature_id"),
                        "category": alert_block.get("category"),
                        "severity": alert_block.get("severity"),
                    }
                )
    return alerts
