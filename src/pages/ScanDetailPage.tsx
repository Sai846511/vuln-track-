import { useCallback, useEffect, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { ArrowLeft } from 'lucide-react';
import { apiRequest } from '../api/client';
import { LayoutShell } from '../components/LayoutShell';
import { SeverityIndicator, StatusLabel } from '../components/SeverityTag';
import { useToast } from '../context/ToastContext';
import type { ScanRecord, Vulnerability } from '../types/api';

export function ScanDetailPage() {
  const { scanId } = useParams<{ scanId: string }>();
  const { notifyError } = useToast();
  const [scan, setScan] = useState<ScanRecord | null>(null);
  const [findings, setFindings] = useState<Vulnerability[]>([]);
  const [loading, setLoading] = useState(true);

  const loadDetail = useCallback(async () => {
    if (!scanId) return;
    setLoading(true);
    try {
      const res = await apiRequest<{ scan: ScanRecord; findings: Vulnerability[] }>(`/scans/${scanId}`);
      setScan(res.scan);
      setFindings(res.findings);
    } catch (err) {
      notifyError((err as Error).message || 'Failed to load scan details.');
    } finally {
      setLoading(false);
    }
  }, [scanId, notifyError]);

  useEffect(() => {
    loadDetail();
  }, [loadDetail]);

  return (
    <LayoutShell title={scan ? `Scan Report · ${scan.asset_name}` : 'Scan Detail'}>
      <div className="space-y-6">
        <div>
          <Link
            to="/scan-history"
            className="inline-flex items-center gap-1.5 text-sm font-medium text-slate-600 hover:text-slate-900"
          >
            <ArrowLeft className="h-4 w-4" />
            <span>Back to Scan History</span>
          </Link>
        </div>

        {loading ? (
          <div className="h-48 rounded-lg border border-slate-200 bg-white animate-pulse" />
        ) : !scan ? (
          <div className="rounded-lg border border-slate-200 bg-white p-8 text-sm text-slate-600">
            Scan record not found.
          </div>
        ) : (
          <>
            <div className="rounded-lg border border-slate-200 bg-white p-6 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-4">
                <div>
                  <h2 className="font-display text-lg font-semibold text-slate-900">
                    {scan.asset_name} (<span className="font-mono">{scan.target}</span>)
                  </h2>
                  <p className="text-xs text-slate-500 mt-1">
                    Scan ID: <span className="font-mono">{scan.id}</span> · Initiated by {scan.initiated_by_name} ·{' '}
                    <span className="font-mono">{scan.started_at.slice(0, 19).replace('T', ' ')} UTC</span>
                  </p>
                </div>
                <StatusLabel status={scan.status} />
              </div>

              <div className="grid grid-cols-2 sm:grid-cols-5 gap-3 text-xs">
                <div className="rounded border border-slate-200 p-3">
                  <p className="text-slate-500">Profile</p>
                  <p className="font-medium text-slate-900 mt-1">{scan.scan_profile}</p>
                </div>
                <div className="rounded border border-slate-200 p-3">
                  <p className="text-slate-500">Engine</p>
                  <p className="font-mono font-medium text-slate-900 mt-1">{scan.scanner_engine}</p>
                </div>
                <div className="rounded border border-slate-200 p-3">
                  <p className="text-slate-500">Duration</p>
                  <p className="font-mono font-medium text-slate-900 mt-1 tabular-nums">{scan.duration_ms} ms</p>
                </div>
                <div className="rounded border border-slate-200 p-3">
                  <p className="text-slate-500">Open Ports</p>
                  <p className="font-mono font-medium text-cyan-700 mt-1 tabular-nums">{scan.open_ports.length}</p>
                </div>
                <div className="rounded border border-slate-200 p-3">
                  <p className="text-slate-500">Findings</p>
                  <p className="font-mono font-medium text-purple-700 mt-1 tabular-nums">{scan.findings_count}</p>
                </div>
              </div>

              <div className="rounded-md border border-slate-200 bg-slate-50 p-3.5 text-xs text-slate-700">
                {scan.raw_summary}
              </div>
            </div>

            {scan.open_ports.length > 0 && (
              <div className="rounded-lg border border-slate-200 bg-white overflow-hidden">
                <div className="px-6 py-4 border-b border-slate-200">
                  <h3 className="font-display text-sm font-semibold text-slate-900">Open Ports Discovered</h3>
                </div>
                <table className="w-full text-left text-sm">
                  <thead className="bg-slate-50 text-xs text-slate-500 border-b border-slate-200">
                    <tr>
                      <th className="px-6 py-3 font-medium">Port / Protocol</th>
                      <th className="px-4 py-3 font-medium">Service</th>
                      <th className="px-6 py-3 font-medium">Detected Banner / Version</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {scan.open_ports.map((p) => (
                      <tr key={`${p.port}-${p.protocol}`}>
                        <td className="px-6 py-3 font-mono tabular-nums font-medium text-slate-900">
                          {p.port}/{p.protocol}
                        </td>
                        <td className="px-4 py-3 font-mono text-slate-700">{p.service}</td>
                        <td className="px-6 py-3 font-mono text-xs text-slate-600">{p.version}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}

            <div className="rounded-lg border border-slate-200 bg-white overflow-hidden">
              <div className="px-6 py-4 border-b border-slate-200">
                <h3 className="font-display text-sm font-semibold text-slate-900">
                  Vulnerabilities Linked to This Scan ({findings.length})
                </h3>
              </div>
              {findings.length === 0 ? (
                <div className="p-6 text-sm text-slate-500">No vulnerability advisories mapped in this scan.</div>
              ) : (
                <div className="divide-y divide-slate-100">
                  {findings.map((f) => (
                    <div key={f.id} className="p-5 space-y-2">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2.5">
                          <SeverityIndicator level={f.risk_tier} />
                          <span className="font-mono text-xs font-semibold text-slate-900">{f.cve_id}</span>
                          <span className="text-xs font-mono text-purple-700 font-semibold tabular-nums">
                            Risk {f.risk_score.toFixed(1)}/100
                          </span>
                        </div>
                        <StatusLabel status={f.status} />
                      </div>
                      <h4 className="font-medium text-slate-900 text-sm">{f.title}</h4>
                      <p className="text-xs text-slate-600 leading-relaxed">{f.prioritization_reason}</p>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </>
        )}
      </div>
    </LayoutShell>
  );
}
