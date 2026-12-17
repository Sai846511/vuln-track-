import fs from 'fs';
import path from 'path';

export interface OrganizationDoc {
  id: string;
  name: string;
  slug: string;
  domain: string;
  industry: string;
  plan: string;
  created_by: string;
  created_at: string;
}

export interface UserDoc {
  id: string;
  email: string;
  full_name: string;
  password_hash: string;
  role: 'org_admin' | 'analyst' | 'viewer';
  organization_id: string | null;
  job_title: string;
  is_active: boolean;
  created_at: string;
}

export interface AssetDoc {
  id: string;
  organization_id: string;
  name: string;
  target: string;
  asset_type: 'ip' | 'domain' | 'hostname';
  criticality: 'critical' | 'high' | 'medium' | 'low';
  exposure_level: 'internet_facing' | 'dmz' | 'internal' | 'isolated';
  owner_name: string;
  environment: 'production' | 'staging' | 'development';
  is_authorized: boolean;
  authorization_note: string;
  tags: string[];
  last_scanned_at: string | null;
  created_by: string;
  created_at: string;
  updated_at: string;
}

export interface OpenPortInfo {
  port: number;
  protocol: string;
  state: string;
  service: string;
  version: string;
}

export interface ScanDoc {
  id: string;
  organization_id: string;
  asset_id: string;
  asset_name: string;
  target: string;
  scan_profile: 'quick_ports' | 'service_version' | 'tls_audit' | 'full_authorized';
  status: 'queued' | 'running' | 'completed' | 'failed' | 'timeout';
  scanner_engine: string;
  initiated_by: string;
  initiated_by_name: string;
  started_at: string;
  completed_at: string | null;
  duration_ms: number;
  open_ports: OpenPortInfo[];
  findings_count: number;
  critical_count: number;
  high_count: number;
  medium_count: number;
  low_count: number;
  error_message: string | null;
  raw_summary: string;
}

export interface VulnHistoryEntry {
  timestamp: string;
  actor: string;
  action: string;
  note: string;
}

export interface VulnerabilityDoc {
  id: string;
  organization_id: string;
  asset_id: string;
  asset_name: string;
  asset_target: string;
  scan_id: string;
  cve_id: string;
  title: string;
  description: string;
  port: number;
  protocol: string;
  service_name: string;
  detected_version: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  cvss_score: number;
  exploitability_score: number;
  asset_criticality: string;
  exposure_level: string;
  risk_score: number;
  risk_tier: 'Critical' | 'High' | 'Medium' | 'Low';
  prioritization_reason: string;
  score_breakdown: {
    cvss_points: number;
    exploitability_points: number;
    criticality_points: number;
    exposure_points: number;
    effective_cvss: number;
    effective_exploitability: number;
  };
  remediation: string;
  status: 'open' | 'in_progress' | 'resolved' | 'accepted_risk';
  history: VulnHistoryEntry[];
  first_seen_at: string;
  last_seen_at: string;
  updated_at: string;
}

export interface ReportDoc {
  id: string;
  organization_id: string;
  title: string;
  report_type: 'vulnerability_summary' | 'asset_wise' | 'risk_prioritized' | 'scan_history';
  format: 'pdf' | 'csv';
  generated_by: string;
  generated_by_name: string;
  filters_applied: {
    severity_filter: string[];
    asset_id: string | null;
  };
  summary_metrics: {
    record_count: number;
  };
  created_at: string;
}

export interface DatabaseSchema {
  organizations: OrganizationDoc[];
  users: UserDoc[];
  assets: AssetDoc[];
  scans: ScanDoc[];
  vulnerabilities: VulnerabilityDoc[];
  reports: ReportDoc[];
}

const DATA_DIR = path.resolve(process.cwd(), '.data');
const DB_FILE = path.join(DATA_DIR, 'vulntrack_db.json');

const EMPTY_DB: DatabaseSchema = {
  organizations: [],
  users: [],
  assets: [],
  scans: [],
  vulnerabilities: [],
  reports: [],
};

let cache: DatabaseSchema | null = null;

function ensureDir() {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
}

export function loadDb(): DatabaseSchema {
  if (cache) return cache;
  ensureDir();
  if (!fs.existsSync(DB_FILE)) {
    cache = structuredClone(EMPTY_DB);
    saveDb(cache);
    return cache;
  }
  try {
    const raw = fs.readFileSync(DB_FILE, 'utf-8');
    const parsed = JSON.parse(raw) as Partial<DatabaseSchema>;
    cache = {
      organizations: parsed.organizations ?? [],
      users: parsed.users ?? [],
      assets: parsed.assets ?? [],
      scans: parsed.scans ?? [],
      vulnerabilities: parsed.vulnerabilities ?? [],
      reports: parsed.reports ?? [],
    };
    return cache;
  } catch {
    cache = structuredClone(EMPTY_DB);
    return cache;
  }
}

export function saveDb(data: DatabaseSchema): void {
  ensureDir();
  cache = data;
  const tmpPath = `${DB_FILE}.${process.pid}.tmp`;
  fs.writeFileSync(tmpPath, JSON.stringify(data, null, 2), 'utf-8');
  fs.renameSync(tmpPath, DB_FILE);
}

export function resetDbForTests(): void {
  cache = structuredClone(EMPTY_DB);
  saveDb(cache);
}
