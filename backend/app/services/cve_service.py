from typing import Any, Dict, List
import httpx


PORT_VULNERABILITY_CATALOG: Dict[int, List[Dict[str, Any]]] = {
    21: [
        {
            "cve_id": "CVE-2011-2523",
            "title": "Unencrypted FTP Service & Potential Legacy Daemon Exposure",
            "description": "Port 21 (FTP) transmits credentials and data in cleartext and is frequently associated with vulnerable legacy FTP daemons.",
            "severity": "high",
            "cvss_score": 7.5,
            "exploitability_score": 8.4,
            "remediation": "Disable plain FTP and migrate file transfers to SFTP (SSH) or FTPS with TLS 1.2+ enforced.",
        }
    ],
    22: [
        {
            "cve_id": "CVE-2023-38408",
            "title": "OpenSSH Service Exposure & Agent Forwarding Hardening",
            "description": "Exposed SSH endpoint detected. Older OpenSSH versions (< 9.3p2) are susceptible to PKCS#11 agent forwarding and key-exchange weaknesses.",
            "severity": "medium",
            "cvss_score": 6.8,
            "exploitability_score": 6.2,
            "remediation": "Upgrade OpenSSH to 9.6+, disable password authentication, and restrict SSH access via VPN or allowlisted IPs.",
        }
    ],
    23: [
        {
            "cve_id": "CVE-1999-0619",
            "title": "Cleartext Telnet Administration Service Enabled",
            "description": "Telnet transmits authentication credentials and administrative sessions without encryption, enabling passive interception.",
            "severity": "critical",
            "cvss_score": 9.1,
            "exploitability_score": 9.0,
            "remediation": "Immediately disable Telnet daemon and replace remote management with hardened SSH.",
        }
    ],
    80: [
        {
            "cve_id": "CWE-319-HTTP",
            "title": "Unencrypted HTTP Service Serving Cleartext Traffic",
            "description": "Port 80 is accepting unencrypted HTTP connections without automatic HSTS/HTTPS redirection, risking session hijacking.",
            "severity": "medium",
            "cvss_score": 5.9,
            "exploitability_score": 6.5,
            "remediation": "Enforce HTTP-to-HTTPS 301 redirects and deploy Strict-Transport-Security (HSTS) headers.",
        }
    ],
    443: [
        {
            "cve_id": "CVE-2023-44487",
            "title": "TLS/HTTPS Endpoint HTTP/2 Rapid Reset & Cipher Audit Finding",
            "description": "Exposed HTTPS service requires verification against HTTP/2 Rapid Reset DoS (CVE-2023-44487) and deprecated TLS 1.0/1.1 cipher suites.",
            "severity": "high",
            "cvss_score": 7.5,
            "exploitability_score": 7.9,
            "remediation": "Patch reverse proxy/web server to mitigated releases, enforce TLS 1.2/1.3, and rate-limit HTTP/2 stream resets.",
        }
    ],
    445: [
        {
            "cve_id": "CVE-2020-0796",
            "title": "Exposed SMBv3 File Sharing Service (SMB Exposure)",
            "description": "Port 445 (SMB) is reachable across the network. Exposed SMB services increase risk of wormable lateral movement and credential relay.",
            "severity": "critical",
            "cvss_score": 9.8,
            "exploitability_score": 9.2,
            "remediation": "Block TCP 445 at perimeter firewalls, apply latest SMB security patches, and enforce SMB signing.",
        }
    ],
    3306: [
        {
            "cve_id": "CVE-2023-22084",
            "title": "Network-Reachable MySQL Database Listener",
            "description": "MySQL service port 3306 is exposed beyond loopback, increasing exposure to brute-force and unpatched server CVEs.",
            "severity": "high",
            "cvss_score": 8.1,
            "exploitability_score": 7.4,
            "remediation": "Bind MySQL to 127.0.0.1 or private management VLAN, enforce TLS client connections, and apply latest Oracle CPU updates.",
        }
    ],
    3389: [
        {
            "cve_id": "CVE-2019-0708",
            "title": "Exposed Remote Desktop Protocol (RDP) Surface",
            "description": "Port 3389 (RDP) is reachable, presenting high risk for credential stuffing and remote desktop protocol exploits.",
            "severity": "critical",
            "cvss_score": 9.0,
            "exploitability_score": 8.8,
            "remediation": "Place RDP behind a zero-trust VPN or RD Gateway, enforce Network Level Authentication (NLA) and MFA.",
        }
    ],
    5432: [
        {
            "cve_id": "CVE-2024-0985",
            "title": "Exposed PostgreSQL Database Port",
            "description": "PostgreSQL port 5432 is listening on network interface, exposing database authentication surface.",
            "severity": "high",
            "cvss_score": 7.8,
            "exploitability_score": 7.0,
            "remediation": "Restrict pg_hba.conf host rules to trusted application subnets and require scram-sha-256 with TLS.",
        }
    ],
    6379: [
        {
            "cve_id": "CVE-2022-24834",
            "title": "Exposed Redis In-Memory Store Listener",
            "description": "Redis port 6379 detected open. Unauthenticated or weakly protected Redis instances risk arbitrary data extraction or RCE.",
            "severity": "critical",
            "cvss_score": 9.3,
            "exploitability_score": 9.1,
            "remediation": "Bind Redis to private loopback, enable ACL authentication with strong passwords, and disable dangerous commands.",
        }
    ],
    8080: [
        {
            "cve_id": "CVE-2023-46604",
            "title": "Alternate HTTP Application Port & Admin Console Exposure",
            "description": "Service detected on port 8080, commonly hosting unhardened application servers, proxies, or management consoles.",
            "severity": "medium",
            "cvss_score": 6.4,
            "exploitability_score": 6.8,
            "remediation": "Move application traffic behind a TLS-terminating reverse proxy and restrict administrative endpoints.",
        }
    ],
    27017: [
        {
            "cve_id": "CVE-2021-20329",
            "title": "Network-Exposed MongoDB Database Port",
            "description": "MongoDB listener detected on TCP 27017. Network-reachable NoSQL listeners risk unauthorized collection access if auth is misconfigured.",
            "severity": "critical",
            "cvss_score": 8.9,
            "exploitability_score": 8.2,
            "remediation": "Enable MongoDB SCRAM authentication, restrict bindIp to internal VPC interfaces, and enforce TLS.",
        }
    ],
}


async def lookup_nvd_cves_for_service(product: str, version: str) -> List[Dict[str, Any]]:
    """Query NVD API v2 asynchronously if product/version banner is detected, with safe timeout."""
    if not product or product.lower() in {"unknown", "tcpwrapped"}:
        return []

    query = f"{product} {version}".strip()
    url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    try:
        async with httpx.AsyncClient(timeout=4.0) as client:
            resp = await client.get(url, params={"keywordSearch": query, "resultsPerPage": 2})
            if resp.status_code != 200:
                return []
            data = resp.json()
            findings: List[Dict[str, Any]] = []
            for item in data.get("vulnerabilities", [])[:2]:
                cve = item.get("cve", {})
                cve_id = cve.get("id")
                descriptions = cve.get("descriptions", [])
                desc_text = next((d.get("value") for d in descriptions if d.get("lang") == "en"), "CVE advisory identified via NVD feed.")
                metrics = cve.get("metrics", {})
                cvss_score = 6.5
                severity = "medium"
                exploit_score = 6.0
                for key in ("cvssMetricV31", "cvssMetricV30"):
                    if key in metrics and metrics[key]:
                        m = metrics[key][0]
                        cvss_data = m.get("cvssData", {})
                        cvss_score = float(cvss_data.get("baseScore", 6.5))
                        severity = str(cvss_data.get("baseSeverity", "MEDIUM")).lower()
                        exploit_score = float(m.get("exploitabilityScore", 6.0))
                        break
                if cve_id:
                    findings.append(
                        {
                            "cve_id": cve_id,
                            "title": f"{product} {version} — {cve_id}".strip(),
                            "description": desc_text[:450],
                            "severity": severity if severity in {"critical", "high", "medium", "low"} else "medium",
                            "cvss_score": cvss_score,
                            "exploitability_score": min(10.0, exploit_score * 2.2 if exploit_score <= 4.0 else exploit_score),
                            "remediation": f"Upgrade {product} to the latest vendor-patched release and verify configuration hardening.",
                        }
                    )
            return findings
    except Exception:
        return []


async def map_ports_to_findings(open_ports: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    findings: List[Dict[str, Any]] = []
    seen_keys = set()

    for port_info in open_ports:
        port_num = int(port_info.get("port", 0))
        service_name = port_info.get("service", "unknown")
        version = port_info.get("version", "")
        protocol = port_info.get("protocol", "tcp")

        # Optional live NVD enrichment when banner product/version is known
        if version and service_name not in {"unknown", "tcp"}:
            nvd_hits = await lookup_nvd_cves_for_service(service_name, version)
            for hit in nvd_hits:
                dedup = (port_num, hit["cve_id"])
                if dedup not in seen_keys:
                    seen_keys.add(dedup)
                    findings.append({**hit, "port": port_num, "protocol": protocol, "service_name": service_name, "detected_version": version})

        catalog_hits = PORT_VULNERABILITY_CATALOG.get(port_num, [])
        for item in catalog_hits:
            dedup = (port_num, item["cve_id"])
            if dedup not in seen_keys:
                seen_keys.add(dedup)
                findings.append(
                    {
                        **item,
                        "port": port_num,
                        "protocol": protocol,
                        "service_name": service_name,
                        "detected_version": version or "detected-open",
                    }
                )

    return findings
