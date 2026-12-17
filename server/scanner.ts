import { execFile } from 'child_process';
import net from 'net';
import { promisify } from 'util';
import type { OpenPortInfo } from './db.ts';

const execFileAsync = promisify(execFile);

const HOSTNAME_REGEX =
  /^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$/;

const PROFILE_PORTS: Record<string, Array<{ port: number; service: string }>> = {
  quick_ports: [
    { port: 22, service: 'ssh' },
    { port: 80, service: 'http' },
    { port: 443, service: 'https' },
    { port: 8080, service: 'http-proxy' },
  ],
  service_version: [
    { port: 21, service: 'ftp' },
    { port: 22, service: 'ssh' },
    { port: 80, service: 'http' },
    { port: 443, service: 'https' },
    { port: 3306, service: 'mysql' },
    { port: 5432, service: 'postgresql' },
    { port: 8080, service: 'http-proxy' },
  ],
  tls_audit: [
    { port: 443, service: 'https' },
    { port: 8443, service: 'https-alt' },
  ],
  full_authorized: [
    { port: 21, service: 'ftp' },
    { port: 22, service: 'ssh' },
    { port: 23, service: 'telnet' },
    { port: 80, service: 'http' },
    { port: 443, service: 'https' },
    { port: 445, service: 'microsoft-ds' },
    { port: 3306, service: 'mysql' },
    { port: 3389, service: 'ms-wbt-server' },
    { port: 5432, service: 'postgresql' },
    { port: 6379, service: 'redis' },
    { port: 8080, service: 'http-proxy' },
    { port: 27017, service: 'mongodb' },
  ],
};

function isPrivateOrRestrictedIpv4(ip: string): { restricted: boolean; reason?: string } {
  const octets = ip.split('.').map(Number);
  if (octets.length !== 4 || octets.some((o) => Number.isNaN(o) || o < 0 || o > 255)) {
    return { restricted: true, reason: 'Invalid IPv4 address.' };
  }
  const [a, b] = octets;
  if (a === 169 && b === 254) {
    return { restricted: true, reason: 'Scanning link-local or cloud metadata addresses (169.254.0.0/16) is prohibited.' };
  }
  if (a === 0 || a >= 224) {
    return { restricted: true, reason: 'Scanning unspecified or multicast IP addresses is prohibited.' };
  }
  const allowPrivate = process.env.ENABLE_PRIVATE_NETWORK_SCANS === 'true';
  if (!allowPrivate) {
    if (a === 127 || a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)) {
      return { restricted: true, reason: 'Private and loopback IP scanning is disabled by server security policy.' };
    }
  }
  return { restricted: false };
}

export function validateScanTarget(target: string): string {
  const cleaned = (target || '').trim().toLowerCase();
  if (!cleaned || cleaned.length > 253) {
    throw new Error('Invalid scan target length.');
  }
  if (/[;&|`$\s/\\<>]/.test(cleaned) || cleaned.includes('..')) {
    throw new Error('Target contains prohibited characters.');
  }

  const ipVersion = net.isIP(cleaned);
  if (ipVersion === 4) {
    const check = isPrivateOrRestrictedIpv4(cleaned);
    if (check.restricted) {
      throw new Error(check.reason || 'Restricted IPv4 target.');
    }
    return cleaned;
  }
  if (ipVersion === 6) {
    if (cleaned === '::1' || cleaned.startsWith('fe80:') || cleaned.startsWith('fc') || cleaned.startsWith('fd')) {
      throw new Error('Private, link-local, or loopback IPv6 targets are blocked by policy.');
    }
    return cleaned;
  }

  if (!HOSTNAME_REGEX.test(cleaned)) {
    throw new Error('Target must be a valid IPv4 address or RFC-1123 domain/hostname.');
  }

  if (
    process.env.ENABLE_PRIVATE_NETWORK_SCANS !== 'true' &&
    ['localhost', 'localhost.localdomain', 'metadata.google.internal'].includes(cleaned)
  ) {
    throw new Error('Scanning localhost or internal metadata hostnames is disabled by policy.');
  }

  return cleaned;
}

export interface CveCatalogEntry {
  cve_id: string;
  title: string;
  description: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  cvss_score: number;
  exploitability_score: number;
  remediation: string;
}

const PORT_VULN_CATALOG: Record<number, CveCatalogEntry[]> = {
  21: [
    {
      cve_id: 'CVE-2011-2523',
      title: 'Unencrypted FTP Service & Legacy Daemon Exposure',
      description: 'Port 21 (FTP) transmits credentials in cleartext and increases exposure to legacy FTP daemon vulnerabilities.',
      severity: 'high',
      cvss_score: 7.5,
      exploitability_score: 8.4,
      remediation: 'Disable cleartext FTP and migrate transfers to SFTP or FTPS over TLS 1.2+.',
    },
  ],
  22: [
    {
      cve_id: 'CVE-2023-38408',
      title: 'OpenSSH Exposure & Agent Forwarding Hardening',
      description: 'Exposed SSH service detected. Unpatched OpenSSH releases (< 9.3p2) are susceptible to agent-forwarding weaknesses.',
      severity: 'medium',
      cvss_score: 6.8,
      exploitability_score: 6.2,
      remediation: 'Upgrade OpenSSH to 9.6+, disable password auth, and enforce VPN/bastion allowlisting.',
    },
  ],
  23: [
    {
      cve_id: 'CVE-1999-0619',
      title: 'Cleartext Telnet Administration Service Enabled',
      description: 'Telnet transmits credentials and management commands without encryption.',
      severity: 'critical',
      cvss_score: 9.1,
      exploitability_score: 9.0,
      remediation: 'Disable Telnet immediately and enforce hardened SSH access.',
    },
  ],
  80: [
    {
      cve_id: 'CWE-319-HTTP',
      title: 'Unencrypted HTTP Listener Serving Cleartext Traffic',
      description: 'Port 80 accepts unencrypted HTTP requests without mandatory HTTPS/HSTS enforcement.',
      severity: 'medium',
      cvss_score: 5.9,
      exploitability_score: 6.5,
      remediation: 'Enforce permanent 301 HTTPS redirects and configure Strict-Transport-Security headers.',
    },
  ],
  443: [
    {
      cve_id: 'CVE-2023-44487',
      title: 'HTTPS Endpoint HTTP/2 Rapid Reset & TLS Posture Review',
      description: 'Exposed HTTPS endpoint requires validation against HTTP/2 Rapid Reset (CVE-2023-44487) and weak TLS cipher suites.',
      severity: 'high',
      cvss_score: 7.5,
      exploitability_score: 7.9,
      remediation: 'Patch web proxy/server to mitigated versions, enforce TLS 1.2/1.3, and bound concurrent HTTP/2 streams.',
    },
  ],
  445: [
    {
      cve_id: 'CVE-2020-0796',
      title: 'Exposed SMBv3 File Sharing Service',
      description: 'TCP 445 (SMB) is reachable across the network, elevating lateral movement and credential relay risk.',
      severity: 'critical',
      cvss_score: 9.8,
      exploitability_score: 9.2,
      remediation: 'Block TCP 445 at perimeter firewalls, enforce SMB signing, and patch SMB services.',
    },
  ],
  3306: [
    {
      cve_id: 'CVE-2023-22084',
      title: 'Network-Reachable MySQL Database Listener',
      description: 'MySQL port 3306 is reachable on network interfaces beyond loopback.',
      severity: 'high',
      cvss_score: 8.1,
      exploitability_score: 7.4,
      remediation: 'Restrict MySQL binding to internal subnets/loopback and require TLS client auth.',
    },
  ],
  3389: [
    {
      cve_id: 'CVE-2019-0708',
      title: 'Exposed Remote Desktop Protocol (RDP) Surface',
      description: 'Port 3389 (RDP) is reachable, increasing risk of brute-force and remote protocol exploits.',
      severity: 'critical',
      cvss_score: 9.0,
      exploitability_score: 8.8,
      remediation: 'Place RDP behind VPN or RD Gateway and enforce Network Level Authentication with MFA.',
    },
  ],
  5432: [
    {
      cve_id: 'CVE-2024-0985',
      title: 'Exposed PostgreSQL Database Port',
      description: 'PostgreSQL listener on TCP 5432 is exposed on the network.',
      severity: 'high',
      cvss_score: 7.8,
      exploitability_score: 7.0,
      remediation: 'Restrict pg_hba.conf to trusted application hosts and enforce scram-sha-256 with TLS.',
    },
  ],
  6379: [
    {
      cve_id: 'CVE-2022-24834',
      title: 'Exposed Redis In-Memory Store Listener',
      description: 'Redis port 6379 is exposed, risking unauthorized memory read or code execution if unauthenticated.',
      severity: 'critical',
      cvss_score: 9.3,
      exploitability_score: 9.1,
      remediation: 'Bind Redis to private loopback, enable ACL authentication, and disable dangerous commands.',
    },
  ],
  8080: [
    {
      cve_id: 'CVE-2023-46604',
      title: 'Alternate HTTP Port & Application Server Exposure',
      description: 'Port 8080 detected open, commonly hosting unhardened application proxies or admin consoles.',
      severity: 'medium',
      cvss_score: 6.4,
      exploitability_score: 6.8,
      remediation: 'Terminate TLS on a hardened reverse proxy and restrict administrative routes.',
    },
  ],
  27017: [
    {
      cve_id: 'CVE-2021-20329',
      title: 'Network-Exposed MongoDB Listener',
      description: 'MongoDB listener detected on TCP 27017. Exposed NoSQL ports risk unauthorized database access.',
      severity: 'critical',
      cvss_score: 8.9,
      exploitability_score: 8.2,
      remediation: 'Enforce SCRAM-SHA-256 authentication, TLS transport, and VPC-only bindIp rules.',
    },
  ],
};

function probeTcpPort(target: string, port: number, service: string, timeoutMs = 1500): Promise<OpenPortInfo | null> {
  return new Promise((resolve) => {
    const socket = new net.Socket();
    let settled = false;
    let banner = '';

    const finish = (result: OpenPortInfo | null) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve(result);
    };

    socket.setTimeout(timeoutMs);

    socket.connect(port, target, () => {
      if (port === 80 || port === 8080) {
        socket.write(`HEAD / HTTP/1.0\r\nHost: ${target}\r\n\r\n`);
      }
      setTimeout(() => {
        finish({
          port,
          protocol: 'tcp',
          state: 'open',
          service,
          version: banner || 'tcp-open',
        });
      }, 250);
    });

    socket.on('data', (chunk) => {
      const text = chunk.toString('utf8').split(/\r?\n/)[0]?.slice(0, 64) || '';
      if (text && !banner) banner = text;
    });

    socket.on('timeout', () => finish(null));
    socket.on('error', () => finish(null));
  });
}

async function tryNmapScan(target: string, portsSpec: string, timeoutSeconds: number): Promise<OpenPortInfo[] | null> {
  const nmapPath = process.env.NMAP_PATH || 'nmap';
  try {
    const { stdout } = await execFileAsync(
      nmapPath,
      ['-Pn', '-sT', '-sV', '-p', portsSpec, '--host-timeout', `${timeoutSeconds}s`, '-oX', '-', target],
      { timeout: (timeoutSeconds + 5) * 1000 }
    );
    const ports: OpenPortInfo[] = [];
    const portRegex = /<port\s+protocol="([^"]+)"\s+portid="(\d+)">[\s\S]*?<state\s+state="([^"]+)"[\s\S]*?(?:<service\s+([^>]*?)\/>)?[\s\S]*?<\/port>/g;
    let match: RegExpExecArray | null;
    while ((match = portRegex.exec(stdout)) !== null) {
      if (match[3] !== 'open') continue;
      const attrs = match[4] || '';
      const nameMatch = /name="([^"]*)"/.exec(attrs);
      const prodMatch = /product="([^"]*)"/.exec(attrs);
      const verMatch = /version="([^"]*)"/.exec(attrs);
      ports.push({
        port: Number(match[2]),
        protocol: match[1],
        state: 'open',
        service: nameMatch?.[1] || 'unknown',
        version: `${prodMatch?.[1] || ''} ${verMatch?.[1] || ''}`.trim() || 'detected',
      });
    }
    return ports;
  } catch (err: unknown) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code === 'ENOENT') return null;
    if ((err as { killed?: boolean })?.killed) {
      throw new Error(`Nmap scan exceeded timeout of ${timeoutSeconds}s.`);
    }
    return null;
  }
}

export async function executeAuthorizedScan(target: string, scanProfile: string) {
  const validated = validateScanTarget(target);
  const started = Date.now();
  const timeoutSeconds = Number(process.env.SCAN_TIMEOUT_SECONDS || '45');
  const profilePorts = PROFILE_PORTS[scanProfile] || PROFILE_PORTS.service_version;
  const portsSpec = profilePorts.map((p) => p.port).join(',');

  const nmapPorts = await tryNmapScan(validated, portsSpec, timeoutSeconds);
  if (nmapPorts !== null) {
    const durationMs = Date.now() - started;
    return {
      status: 'completed' as const,
      scanner_engine: 'nmap',
      open_ports: nmapPorts,
      duration_ms: durationMs,
      raw_summary: `Nmap scan completed across ${profilePorts.length} ports in ${durationMs} ms; ${nmapPorts.length} open port(s) discovered.`,
    };
  }

  const probeResults = await Promise.all(
    profilePorts.map((p) => probeTcpPort(validated, p.port, p.service, 1500))
  );
  const openPorts = probeResults.filter((r): r is OpenPortInfo => r !== null);
  const durationMs = Date.now() - started;
  return {
    status: 'completed' as const,
    scanner_engine: 'tcp_inspector',
    open_ports: openPorts,
    duration_ms: durationMs,
    raw_summary: `TCP inspector scanned ${profilePorts.length} ports in ${durationMs} ms; ${openPorts.length} open port(s) discovered.`,
  };
}

export function mapPortsToFindings(openPorts: OpenPortInfo[]) {
  const findings: Array<
    CveCatalogEntry & { port: number; protocol: string; service_name: string; detected_version: string }
  > = [];
  const seen = new Set<string>();

  for (const p of openPorts) {
    const entries = PORT_VULN_CATALOG[p.port] || [];
    for (const entry of entries) {
      const key = `${p.port}:${entry.cve_id}`;
      if (!seen.has(key)) {
        seen.add(key);
        findings.push({
          ...entry,
          port: p.port,
          protocol: p.protocol,
          service_name: p.service,
          detected_version: p.version || 'detected-open',
        });
      }
    }
  }
  return findings;
}
