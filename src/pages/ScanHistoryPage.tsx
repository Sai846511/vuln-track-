import { useCallback, useEffect, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { History, ArrowRight } from 'lucide-react';
import { apiRequest } from '../api/client';
import { LayoutShell } from '../components/LayoutShell';
import { StatusLabel } from '../components/SeverityTag';
import { useToast } from '../context/ToastContext';
import type { ScanRecord } from '../types/api';

export function ScanHistoryPage() {
  const { notifyError } = useToast();
  const navigate = useNavigate();
  const [scans, setScans] = useState<ScanRecord[]>([]);
  const [loading, setLoading] = useState(true);

  const loadScans = useCallback(async () => {
    setLoading(true);
    try {
      const res = await apiRequest<{ scans: ScanRecord[] }>('/scans');
      setScans(res.scans);
    } catch (err) {
      notifyError((err as Error).message || 'Failed to load scan history.');
    } finally {
      setLoading(false);
    }
  }, [notifyError]);

  useEffect(() => {
    loadScans();
  }, [loadScans]);

  return (
    <LayoutShell
      title="Scan History & Monitoring"
      primaryAction={{ label: 'New Scan', onClick: () => navigate('/scans') }}
    >
      <div className="rounded-lg border border-slate-200 bg-white overflow-hidden">
        {loading ? (
          <div className="p-6 space-y-3">
            {[1, 2, 3].map((i) => (
              <div key={i} className="h-12 bg-slate-100 rounded animate-pulse" />
            ))}
          </div>
        ) : scans.length === 0 ? (
          <div className="p-12 text-center space-y-3">
            <History className="h-8 w-8 text-slate-400 mx-auto" />
            <h2 className="font-display text-base font-semibold text-slate-900">No scans recorded yet</h2>
            <p className="text-sm text-slate-500">
              All completed, failed, and timed-out scan runs are archived here for audit verification.
            </p>
            <button
              type="button"
              onClick={() => navigate('/scans')}
              className="inline-flex items-center gap-2 rounded-md bg-[#0F172A] px-4 py-2 text-sm font-medium text-white hover:bg-slate-800"
            >
              Launch First Scan
            </button>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="bg-slate-50 text-xs text-slate-500 border-b border-slate-200">
                <tr>
                  <th className="px-5 py-3 font-medium">Asset & Target</th>
                  <th className="px-4 py-3 font-medium">Profile & Engine</th>
                  <th className="px-4 py-3 font-medium">Status</th>
                  <th className="px-4 py-3 font-medium text-right">Findings</th>
                  <th className="px-4 py-3 font-medium text-right">Duration</th>
                  <th className="px-4 py-3 font-medium">Timestamp</th>
                  <th className="px-5 py-3 font-medium text-right">Details</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {scans.map((s) => (
                  <tr key={s.id} className="hover:bg-slate-50/70">
                    <td className="px-5 py-3.5">
                      <p className="font-medium text-slate-900">{s.asset_name}</p>
                      <p className="text-xs font-mono text-slate-500">{s.target}</p>
                    </td>
                    <td className="px-4 py-3.5 text-xs text-slate-600">
                      <p className="font-medium text-slate-800">{s.scan_profile.replace(/_/g, ' ')}</p>
                      <p className="font-mono text-slate-400">{s.scanner_engine}</p>
                    </td>
                    <td className="px-4 py-3.5">
                      <StatusLabel status={s.status} />
                    </td>
                    <td className="px-4 py-3.5 text-right font-mono tabular-nums text-slate-900">
                      {s.findings_count}
                    </td>
                    <td className="px-4 py-3.5 text-right font-mono tabular-nums text-xs text-slate-600">
                      {s.duration_ms} ms
                    </td>
                    <td className="px-4 py-3.5 text-xs font-mono tabular-nums text-slate-500">
                      {s.started_at.slice(0, 19).replace('T', ' ')}
                    </td>
                    <td className="px-5 py-3.5 text-right">
                      <Link
                        to={`/scan-history/${s.id}`}
                        className="inline-flex items-center gap-1 text-xs font-medium text-cyan-700 hover:text-cyan-800"
                      >
                        <span>Inspect</span>
                        <ArrowRight className="h-3.5 w-3.5" />
                      </Link>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </LayoutShell>
  );
}
