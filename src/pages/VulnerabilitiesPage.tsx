import { useCallback, useEffect, useState } from 'react';
import { ChevronDown, ChevronUp, Search, ShieldAlert } from 'lucide-react';
import { apiRequest } from '../api/client';
import { LayoutShell } from '../components/LayoutShell';
import { SeverityIndicator, StatusLabel } from '../components/SeverityTag';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import type { Vulnerability } from '../types/api';

export function VulnerabilitiesPage() {
  const { user } = useAuth();
  const { notifyError, notifySuccess } = useToast();

  const [vulns, setVulns] = useState<Vulnerability[]>([]);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState('');
  const [severityFilter, setSeverityFilter] = useState('all');
  const [statusFilter, setStatusFilter] = useState('all');
  const [sortBy, setSortBy] = useState('risk_score');
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [updatingId, setUpdatingId] = useState<string | null>(null);

  const canMutate = user?.role === 'org_admin' || user?.role === 'analyst';

  const loadVulnerabilities = useCallback(async () => {
    setLoading(true);
    try {
      const params = new URLSearchParams();
      if (search.trim()) params.set('search', search.trim());
      if (severityFilter !== 'all') params.set('severity', severityFilter);
      if (statusFilter !== 'all') params.set('status', statusFilter);
      params.set('sort_by', sortBy);
      const res = await apiRequest<{ vulnerabilities: Vulnerability[] }>(`/vulnerabilities?${params.toString()}`);
      setVulns(res.vulnerabilities);
    } catch (err) {
      notifyError((err as Error).message || 'Unable to load vulnerabilities.');
    } finally {
      setLoading(false);
    }
  }, [search, severityFilter, statusFilter, sortBy, notifyError]);

  useEffect(() => {
    loadVulnerabilities();
  }, [loadVulnerabilities]);

  const handleStatusChange = async (vulnId: string, newStatus: Vulnerability['status']) => {
    setUpdatingId(vulnId);
    try {
      const res = await apiRequest<{ vulnerability: Vulnerability }>(`/vulnerabilities/${vulnId}/status`, {
        method: 'PATCH',
        body: JSON.stringify({ status: newStatus }),
      });
      setVulns((prev) => prev.map((v) => (v.id === vulnId ? res.vulnerability : v)));
      notifySuccess(`Updated status to ${newStatus.replace(/_/g, ' ')}.`);
    } catch (err) {
      notifyError((err as Error).message || 'Failed to update vulnerability status.');
    } finally {
      setUpdatingId(null);
    }
  };

  return (
    <LayoutShell title="Vulnerability Management">
      <div className="space-y-6">
        {/* Search & Filter Bar */}
        <div className="rounded-lg border border-slate-200 bg-white p-4 flex flex-col lg:flex-row lg:items-center gap-3">
          <div className="relative flex-1">
            <Search className="h-4 w-4 text-slate-400 absolute left-3 top-2.5" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search CVE ID, title, affected asset, or service..."
              className="w-full rounded-md border border-slate-300 pl-9 pr-3 py-2 text-sm focus:border-cyan-600 focus:outline-none"
            />
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <select
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
              aria-label="Filter by severity"
              className="rounded-md border border-slate-300 bg-white px-3 py-2 text-sm"
            >
              <option value="all">All Severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>

            <select
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              aria-label="Filter by remediation status"
              className="rounded-md border border-slate-300 bg-white px-3 py-2 text-sm"
            >
              <option value="all">All Statuses</option>
              <option value="open">Open</option>
              <option value="in_progress">In Progress</option>
              <option value="resolved">Resolved</option>
              <option value="accepted_risk">Accepted Risk</option>
            </select>

            <select
              value={sortBy}
              onChange={(e) => setSortBy(e.target.value)}
              aria-label="Sort findings"
              className="rounded-md border border-slate-300 bg-white px-3 py-2 text-sm"
            >
              <option value="risk_score">Sort: Risk Score</option>
              <option value="cvss_score">Sort: CVSS Score</option>
              <option value="first_seen_at">Sort: Most Recent</option>
            </select>
          </div>
        </div>

        {/* Findings List */}
        <div className="rounded-lg border border-slate-200 bg-white overflow-hidden">
          {loading ? (
            <div className="p-6 space-y-3">
              {[1, 2, 3, 4].map((i) => (
                <div key={i} className="h-14 bg-slate-100 rounded animate-pulse" />
              ))}
            </div>
          ) : vulns.length === 0 ? (
            <div className="p-12 text-center space-y-2">
              <ShieldAlert className="h-8 w-8 text-slate-400 mx-auto" />
              <h2 className="font-display text-base font-semibold text-slate-900">No matching vulnerabilities</h2>
              <p className="text-sm text-slate-500">
                Adjust your filters or run an authorized scan on a registered asset to populate findings.
              </p>
            </div>
          ) : (
            <div className="divide-y divide-slate-200">
              {vulns.map((v) => {
                const isExpanded = expandedId === v.id;
                return (
                  <div key={v.id} className="p-5 hover:bg-slate-50/40 transition-colors">
                    <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
                      <div className="space-y-1.5 min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-2.5">
                          <SeverityIndicator level={v.severity} />
                          <span className="font-mono text-xs font-semibold text-slate-800">{v.cve_id}</span>
                          <span className="text-slate-300" aria-hidden="true">·</span>
                          <span className="text-xs text-slate-500 font-mono tabular-nums">
                            CVSS {v.cvss_score.toFixed(1)}
                          </span>
                          <span className="text-slate-300" aria-hidden="true">·</span>
                          <span className="text-xs font-mono text-purple-700 font-semibold tabular-nums">
                            Risk {v.risk_score.toFixed(1)}/100 ({v.risk_tier})
                          </span>
                        </div>
                        <h3 className="font-display text-sm sm:text-base font-semibold text-slate-900">
                          {v.title}
                        </h3>
                        <p className="text-xs text-slate-500">
                          Asset: <span className="font-medium text-slate-700">{v.asset_name}</span>{' '}
                          <span className="font-mono">({v.asset_target}:{v.port}/{v.protocol})</span>
                          {' · '}
                          Service: <span className="font-mono">{v.service_name}</span>
                        </p>
                      </div>

                      <div className="flex flex-wrap items-center gap-3 shrink-0">
                        <StatusLabel status={v.status} />

                        {canMutate && (
                          <select
                            value={v.status}
                            disabled={updatingId === v.id}
                            onChange={(e) => handleStatusChange(v.id, e.target.value as Vulnerability['status'])}
                            aria-label={`Change status for ${v.cve_id}`}
                            className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700"
                          >
                            <option value="open">Open</option>
                            <option value="in_progress">In Progress</option>
                            <option value="resolved">Resolved</option>
                            <option value="accepted_risk">Accepted Risk</option>
                          </select>
                        )}

                        <button
                          type="button"
                          onClick={() => setExpandedId(isExpanded ? null : v.id)}
                          className="inline-flex items-center gap-1 rounded-md border border-slate-200 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-100"
                        >
                          <span>Details</span>
                          {isExpanded ? <ChevronUp className="h-3.5 w-3.5" /> : <ChevronDown className="h-3.5 w-3.5" />}
                        </button>
                      </div>
                    </div>

                    {isExpanded && (
                      <div className="mt-4 pt-4 border-t border-slate-200 grid lg:grid-cols-12 gap-5 text-xs">
                        <div className="lg:col-span-7 space-y-3">
                          <div>
                            <p className="font-semibold text-slate-800">Technical Description</p>
                            <p className="text-slate-600 mt-1 leading-relaxed">{v.description}</p>
                          </div>
                          <div>
                            <p className="font-semibold text-slate-800">Recommended Remediation</p>
                            <p className="text-slate-600 mt-1 leading-relaxed">{v.remediation}</p>
                          </div>
                          <div>
                            <p className="font-semibold text-slate-800">Prioritization Rationale</p>
                            <p className="text-purple-800 mt-1 leading-relaxed">{v.prioritization_reason}</p>
                          </div>
                        </div>

                        <div className="lg:col-span-5">
                          <p className="font-semibold text-slate-800 mb-2">Audit & Status History</p>
                          <div className="space-y-2 border-l border-slate-200 pl-3">
                            {v.history.map((h, idx) => (
                              <div key={idx} className="space-y-0.5">
                                <p className="text-slate-800 font-medium">
                                  {h.action} · <span className="text-slate-500 font-normal">{h.actor}</span>
                                </p>
                                <p className="text-slate-600">{h.note}</p>
                                <p className="text-[11px] font-mono text-slate-400 tabular-nums">
                                  {h.timestamp.slice(0, 19).replace('T', ' ')} UTC
                                </p>
                              </div>
                            ))}
                          </div>
                        </div>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </div>
    </LayoutShell>
  );
}
