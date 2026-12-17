export type UserRole = 'org_admin' | 'analyst' | 'viewer';

export interface User {
  id: string;
  email: string;
  full_name: string;
  role: UserRole;
  organization_id: string | null;
  job_title: string;
  is_active: boolean;
  created_at: string;
}

export interface Organization {
  id: string;
  name: string;
  slug: string;
  domain: string;
  industry: string;
  plan: string;
  created_by: string;
  created_at: string;
}

export interface Asset {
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
  created_at: string;
  updated_at: string;
  open_vulnerabilities?: number;
  highest_risk_score?: number;
}

export interface OpenPort {
  port: number;
  protocol: string;
  state: string;
  service: string;
  version: string;
}

export interface ScanRecord {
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
  open_ports: OpenPort[];
  findings_count: number;
  critical_count: number;
  high_count: number;
  medium_count: number;
  low_count: number;
  error_message: string | null;
  raw_summary: string;
}

export interface VulnerabilityHistoryItem {
  timestamp: string;
  actor: string;
  action: string;
  note: string;
}

export interface Vulnerability {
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
  history: VulnerabilityHistoryItem[];
  first_seen_at: string;
  last_seen_at: string;
  updated_at: string;
}

export interface DashboardSummary {
  metrics: {
    total_assets: number;
    total_scans: number;
    total_vulnerabilities: number;
    all_time_vulnerabilities: number;
    critical_vulnerabilities: number;
    high_vulnerabilities: number;
    medium_vulnerabilities: number;
    low_vulnerabilities: number;
  };
  risk_distribution: {
    Critical: number;
    High: number;
    Medium: number;
    Low: number;
  };
  status_breakdown: {
    open: number;
    in_progress: number;
    resolved: number;
    accepted_risk: number;
  };
  highest_risk_assets: Array<{
    asset_id: string;
    asset_name: string;
    asset_target: string;
    max_risk_score: number;
    avg_risk_score: number;
    open_findings: number;
    critical_findings: number;
  }>;
  recent_scans: ScanRecord[];
  vulnerability_trends: Array<{
    date: string;
    critical: number;
    high: number;
    medium: number;
    low: number;
  }>;
}

export interface ReportRecord {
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
