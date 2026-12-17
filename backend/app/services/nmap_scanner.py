import asyncio
import ipaddress
import re
import shutil
import socket
import subprocess
import time
import xml.etree.ElementTree as ET
from typing import Any, Dict, List, Tuple
from app.core.config import get_settings

HOSTNAME_REGEX = re.compile(r"^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$")

PROFILE_PORTS: Dict[str, List[Tuple[int, str]]] = {
    "quick_ports": [(22, "ssh"), (80, "http"), (443, "https"), (8080, "http-proxy")],
    "service_version": [(21, "ftp"), (22, "ssh"), (80, "http"), (443, "https"), (3306, "mysql"), (5432, "postgresql"), (8080, "http-proxy")],
    "tls_audit": [(443, "https"), (8443, "https-alt")],
    "full_authorized": [(21, "ftp"), (22, "ssh"), (23, "telnet"), (80, "http"), (443, "https"), (445, "microsoft-ds"), (3306, "mysql"), (3389, "ms-wbt-server"), (5432, "postgresql"), (6379, "redis"), (8080, "http-proxy"), (27017, "mongodb")],
}


def validate_scan_target(target: str, allow_private_networks: bool = False) -> str:
    cleaned = (target or "").strip().lower()
    if not cleaned or len(cleaned) > 253:
        raise ValueError("Invalid scan target length.")
    if any(ch in cleaned for ch in [";", "&", "|", "`", "$", " ", "\n", "\r", "/", "\\"]):
        raise ValueError("Target contains prohibited characters.")

    # Validate IP address constraints
    try:
        ip_obj = ipaddress.ip_address(cleaned)
        # Unconditionally block cloud metadata, unspecified, and multicast ranges
        if ip_obj.is_link_local or ip_obj.is_unspecified or ip_obj.is_multicast:
            raise ValueError("Scanning link-local, metadata, or multicast addresses is prohibited.")
        if not allow_private_networks and (ip_obj.is_loopback or ip_obj.is_private):
            raise ValueError("Private/loopback IP scanning is disabled by server security policy.")
        return str(ip_obj)
    except ValueError as ip_err:
        if "prohibited" in str(ip_err) or "disabled" in str(ip_err):
            raise

    if not HOSTNAME_REGEX.match(cleaned):
        raise ValueError("Target is neither a valid IPv4/IPv6 address nor a valid RFC-1123 hostname.")

    if not allow_private_networks and cleaned in {"localhost", "localhost.localdomain", "metadata.google.internal"}:
        raise ValueError("Scanning localhost or internal metadata hostnames is disabled by policy.")

    return cleaned


def parse_nmap_xml(xml_output: str) -> List[Dict[str, Any]]:
    ports: List[Dict[str, Any]] = []
    if not xml_output.strip():
        return ports
    root = ET.fromstring(xml_output)
    for host in root.findall("host"):
        for port_el in host.findall("./ports/port"):
            state_el = port_el.find("state")
            if state_el is None or state_el.attrib.get("state") != "open":
                continue
            service_el = port_el.find("service")
            service_name = service_el.attrib.get("name", "unknown") if service_el is not None else "unknown"
            product = service_el.attrib.get("product", "") if service_el is not None else ""
            version = service_el.attrib.get("version", "") if service_el is not None else ""
            ports.append(
                {
                    "port": int(port_el.attrib.get("portid", 0)),
                    "protocol": port_el.attrib.get("protocol", "tcp"),
                    "state": "open",
                    "service": service_name,
                    "version": f"{product} {version}".strip(),
                }
            )
    return ports


def _tcp_probe(target: str, port: int, default_service: str, timeout: float = 1.5) -> Dict[str, Any] | None:
    try:
        with socket.create_connection((target, port), timeout=timeout) as sock:
            sock.settimeout(1.0)
            banner = ""
            try:
                if port in {80, 8080}:
                    sock.sendall(b"HEAD / HTTP/1.0\r\nHost: " + target.encode("ascii", errors="ignore") + b"\r\n\r\n")
                data = sock.recv(128)
                banner = data.decode("utf-8", errors="ignore").splitlines()[0][:64] if data else ""
            except Exception:
                banner = ""
            return {
                "port": port,
                "protocol": "tcp",
                "state": "open",
                "service": default_service,
                "version": banner or "tcp-open",
            }
    except Exception:
        return None


async def execute_authorized_scan(target: str, scan_profile: str) -> Dict[str, Any]:
    settings = get_settings()
    validated_target = validate_scan_target(target, allow_private_networks=settings.ENABLE_PRIVATE_NETWORK_SCANS)
    started = time.monotonic()

    nmap_bin = shutil.which(settings.NMAP_PATH)
    ports_spec = ",".join(str(p[0]) for p in PROFILE_PORTS.get(scan_profile, PROFILE_PORTS["service_version"]))

    if nmap_bin:
        cmd = [
            nmap_bin,
            "-Pn",
            "-sT",
            "-sV" if scan_profile != "quick_ports" else "-sT",
            "-p",
            ports_spec,
            "--host-timeout",
            f"{settings.SCAN_TIMEOUT_SECONDS}s",
            "-oX",
            "-",
            validated_target,
        ]
        # Deduplicate -sT flag if quick_ports
        cmd = list(dict.fromkeys(cmd))
        try:
            proc = await asyncio.to_thread(
                subprocess.run,
                cmd,
                shell=False,
                capture_output=True,
                text=True,
                timeout=settings.SCAN_TIMEOUT_SECONDS + 5,
            )
            duration_ms = int((time.monotonic() - started) * 1000)
            if proc.returncode != 0 and not proc.stdout.strip():
                raise RuntimeError(proc.stderr.strip() or f"Nmap exited with code {proc.returncode}")
            open_ports = parse_nmap_xml(proc.stdout)
            return {
                "status": "completed",
                "scanner_engine": "nmap",
                "open_ports": open_ports,
                "duration_ms": duration_ms,
                "raw_summary": f"Nmap scan completed across {len(ports_spec.split(','))} target ports in {duration_ms} ms; {len(open_ports)} open port(s) discovered.",
            }
        except subprocess.TimeoutExpired as exc:
            duration_ms = int((time.monotonic() - started) * 1000)
            raise TimeoutError(f"Nmap scan exceeded timeout of {settings.SCAN_TIMEOUT_SECONDS}s.") from exc

    # Fallback: Safe async TCP connect inspector if nmap binary is not installed in PATH
    port_list = PROFILE_PORTS.get(scan_profile, PROFILE_PORTS["service_version"])
    tasks = [asyncio.to_thread(_tcp_probe, validated_target, p, svc, 1.5) for p, svc in port_list]
    results = await asyncio.gather(*tasks)
    open_ports = [r for r in results if r is not None]
    duration_ms = int((time.monotonic() - started) * 1000)
    return {
        "status": "completed",
        "scanner_engine": "tcp_inspector",
        "open_ports": open_ports,
        "duration_ms": duration_ms,
        "raw_summary": f"TCP inspector completed across {len(port_list)} ports in {duration_ms} ms; {len(open_ports)} open port(s) discovered (install Nmap for deep OS/service fingerprinting).",
    }
