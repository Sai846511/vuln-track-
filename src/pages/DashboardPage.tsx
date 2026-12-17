import { useCallback, useEffect, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import {
  ArcElement,
  BarElement,
  CategoryScale,
  Chart as ChartJS,
  Filler,
  Legend,
  LinearScale,
  LineElement,
  PointElement,
  Tooltip,
} from 'chart.js';
import { Bar, Line } from 'react-chartjs-2';
import { ArrowRight, Database, Radar, Server, ShieldAlert } from 'lucide-react';
import { apiRequest } from '../api/client';
import { LayoutShell } from '../components/LayoutShell';
import { SeverityIndicator, StatusLabel } from '../components/SeverityTag';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import type { DashboardSummary } from '../types/api';

ChartJS.register(
  CategoryScale,
  LinearScale,
  BarElement,
  PointElement,
  LineElement,
  ArcElement,
  Tooltip,
  Legend,
  Filler
);

export function DashboardPage() {
  const { user } = useAuth();
  const { notifyError, notifySuccess } = useToast();
  const navigate = useNavigate();

  const [data, setData] = useState<DashboardSummary | null>(null);
  const [loading, setLoading] = useState(true);
  const [seeding, setSeeding] = useState(false);

  const fetchSummary = useCallback(async () => {
    setLoading(true);
    try {
      const res = await apiRequest<DashboardSummary>('/dashboard/summary');
      setData(res);
    } catch (err) {
      notifyError((err as Error).message || 'Unable to load dashboard metrics.');
    } finally {
      setLoading(false);
    }
  }, [notifyError]);

  useEffect(() => {
    fetchSummary();
  }, [fetchSummary]);

  const handleSeedLab = async () => {
    setSeeding(true);
    try {
      await apiRequest('/organizations/seed-lab', { method: 'POST' });
      notifySuccess('Authorized lab targets and baseline scans stored in database.');
      await fetchSummary();
    } catch (err) {
      notifyError((err as Error).message || 'Unable to load sample lab.');
    } finally {
      setSeeding(false);
    }
  };

  const metrics = data?.metrics;

  const riskChartData = {
    labels: ['Critical', 'High', 'Medium', 'Low'],
    datasets: [
      {
        label: 'Open Findings',
        data: [
          data?.risk_distribution.Critical || 0,
          data?.risk_distribution.High || 0,
          data?.risk_distribution.Medium || 0,
          data?.risk_distribution.Low || 0,
        ],
        backgroundColor: ['#DC2626', '#EA580C', '#D97706', '#0891B2'],
        borderRadius: 4,
        maxBarThickness: 44,
      },
    ],
  };

  const trendLabels = data?.vulnerability_trends.map((t) => t.date) || [];
  const trendChartData = {
    labels: trendLabels,
    datasets: [
      {
        label: 'Critical',
        data: data?.vulnerability_trends.map((t) => t.critical) || [],
        borderColor: '#DC2626',
        backgroundColor: 'rgba(220, 38, 38, 0.08)',
        tension: 0.25,
        fill: true,
      },
      {
        label: 'High',
        data: data?.vulnerability_trends.map((t) => t.high) || [],
        borderColor: '#6D28D9',
        backgroundColor: 'rgba(109, 40, 217, 0.08)',
        tension: 0.25,
        fill: true,
      },
      {
        label: 'Medium / Low',
        data: data?.vulnerability_trends.map((t) => t.medium + t.low) || [],
        borderColor: '#0891B2',
        backgroundColor: 'rgba(8, 145, 178, 0.08)',
        tension: 0.25,
        fill: true,
      },
    ],
  };

  return (
    <LayoutShell
      title="Security Dashboard"
      primaryAction={{ label: 'Run Authorized Scan', onClick: () => navigate('/scans') }}
    >
      {loading ? (
        <div className="space-y-6">
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
            {[1, 2, 3, 4].map((i) => (
              <div key={i} className="h-28 rounded-lg border border-slate-200 bg-white animate-pulse" />
            ))}
          </div>
          <div className="grid lg:grid-cols-2 gap-6">
            <div className="h-72 rounded-lg border border-slate-200 bg-white animate-pulse" />
            <div className="h-72 rounded-lg border border-slate-200 bg-white animate-pulse" />
          </div>
        </div>
      ) : (
        <div className="space-y-6">
          {/* Empty onboarding banner when org has zero assets */}
          {metrics && metrics.total_assets === 0 && (
            <div className="rounded-lg border border-slate-200 bg-white p-6 flex flex-col md:flex-row md:items-center md:justify-between gap-4">
              <div className="space-y-1">
                <h2 className="font-display text-lg font-semibold text-slate-900">
                  Register your first authorized asset to begin vulnerability tracking
                </h2>
                <p className="text-sm text-slate-600 max-w-2xl">
                  All metrics on this dashboard are aggregated directly from the database. Add your own target host or load authorized public test targets to evaluate risk prioritization.
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-3 shrink-0">
                <button
                  type="button"
                  onClick={() => navigate('/assets')}
                  className="inline-flex items-center gap-2 rounded-md bg-[#0F172A] px-4 py-2 text-sm font-medium text-white hover:bg-slate-800 whitespace-nowrap"
                >
                  <Server className="h-4 w-4 text-cyan-400" />
                  <span>Add Asset</span>
                </button>
                {user?.role !== 'viewer' && (
                  <button
                    type="button"
                    disabled={seeding}
                    onClick={handleSeedLab}
                    className="inline-flex items-center gap-2 rounded-md border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50 disabled:opacity-60 whitespace-nowrap"
                  >
                    <Database className="h-4 w-4 text-purple-600" />
                    <span>{seeding ? 'Populating...' : 'Load Sample Lab Targets'}</span>
                  </button>
                )}
              </div>
            </div>
          )}

          {/* Top KPI Row */}
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
            <div className="rounded-lg border border-slate-200 bg-white p-5">
              <p className="text-xs font-medium text-slate-500">Registered Assets</p>
              <p className="font-mono text-3xl font-bold text-slate-900 mt-2 tabular-nums">
                {metrics?.total_assets ?? 0}
              </p>
              <p className="text-xs text-slate-500 mt-2">Authorized targets in scope</p>
            </div>

            <div className="rounded-lg border border-slate-200 bg-white p-5">
              <p className="text-xs font-medium text-slate-500">Executed Scans</p>
              <p className="font-mono text-3xl font-bold text-cyan-700 mt-2 tabular-nums">
                {metrics?.total_scans ?? 0}
              </p>
              <p className="text-xs text-slate-500 mt-2">Recorded scan assessments</p>
            </div>

            <div className="rounded-lg border border-slate-200 bg-white p-5">
              <p className="text-xs font-medium text-slate-500">Active Vulnerabilities</p>
              <p className="font-mono text-3xl font-bold text-purple-700 mt-2 tabular-nums">
                {metrics?.total_vulnerabilities ?? 0}
              </p>
              <p className="text-xs text-slate-500 mt-2 tabular-nums">
                {metrics?.all_time_vulnerabilities ?? 0} total discovered
              </p>
            </div>

            <div className="rounded-lg border border-slate-200 bg-white p-5">
              <p className="text-xs font-medium text-slate-500">Critical Priority</p>
              <p className="font-mono text-3xl font-bold text-red-600 mt-2 tabular-nums">
                {metrics?.critical_vulnerabilities ?? 0}
              </p>
              <p className="text-xs text-slate-500 mt-2 tabular-nums">
                High {metrics?.high_vulnerabilities ?? 0} · Med {metrics?.medium_vulnerabilities ?? 0} · Low{' '}
                {metrics?.low_vulnerabilities ?? 0}
              </p>
            </div>
          </div>

          {/* Severity Breakdown Strip */}
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
            {[
              { label: 'Critical', val: metrics?.critical_vulnerabilities ?? 0, color: 'text-red-700' },
              { label: 'High', val: metrics?.high_vulnerabilities ?? 0, color: 'text-orange-700' },
              { label: 'Medium', val: metrics?.medium_vulnerabilities ?? 0, color: 'text-amber-700' },
              { label: 'Low', val: metrics?.low_vulnerabilities ?? 0, color: 'text-cyan-700' },
            ].map((item) => (
              <div key={item.label} className="rounded-lg border border-slate-200 bg-white px-4 py-3 flex items-center justify-between">
                <span className="text-xs font-medium text-slate-600">{item.label}</span>
                <span className={`font-mono text-lg font-semibold tabular-nums ${item.color}`}>{item.val}</span>
              </div>
            ))}
          </div>

          {/* Charts Row */}
          <div className="grid lg:grid-cols-12 gap-6">
            <div className="lg:col-span-5 rounded-lg border border-slate-200 bg-white p-6">
              <div className="flex items-center justify-between mb-4">
                <div>
                  <h2 className="font-display text-base font-semibold text-slate-900">Risk Distribution</h2>
                  <p className="text-xs text-slate-500 mt-0.5">Active findings grouped by calculated risk tier</p>
                </div>
                <Link to="/risk-prioritization" className="text-xs font-medium text-cyan-700 hover:text-cyan-800 whitespace-nowrap">
                  Prioritization Queue
                </Link>
              </div>
              <div className="h-60">
                <Bar
                  data={riskChartData}
                  options={{
                    responsive: true,
                    maintainAspectRatio: false,
                    plugins: { legend: { display: false } },
                    scales: {
                      y: { beginAtZero: true, ticks: { precision: 0 } },
                      x: { grid: { display: false } },
                    },
                  }}
                />
              </div>
            </div>

            <div className="lg:col-span-7 rounded-lg border border-slate-200 bg-white p-6">
              <div className="flex items-center justify-between mb-4">
                <div>
                  <h2 className="font-display text-base font-semibold text-slate-900">Vulnerability Discovery Trend</h2>
                  <p className="text-xs text-slate-500 mt-0.5">Findings recorded over time across organization scans</p>
                </div>
                <Link to="/vulnerabilities" className="text-xs font-medium text-purple-700 hover:text-purple-800 whitespace-nowrap">
                  View All Findings
                </Link>
              </div>
              <div className="h-60">
                {trendLabels.length === 0 ? (
                  <div className="h-full flex items-center justify-center text-sm text-slate-500">
                    Run a scan to populate vulnerability timeline trends.
                  </div>
                ) : (
                  <Line
                    data={trendChartData}
                    options={{
                      responsive: true,
                      maintainAspectRatio: false,
                      plugins: { legend: { position: 'bottom' } },
                      scales: {
                        y: { beginAtZero: true, ticks: { precision: 0 } },
                        x: { grid: { display: false } },
                      },
                    }}
                  />
                )}
              </div>
            </div>
          </div>

          {/* Bottom Tables: Highest Risk Assets & Recent Scan Activity */}
          <div className="grid lg:grid-cols-12 gap-6">
            <div className="lg:col-span-6 rounded-lg border border-slate-200 bg-white overflow-hidden">
              <div className="flex items-center justify-between px-6 py-4 border-b border-slate-200">
                <div className="flex items-center gap-2">
                  <ShieldAlert className="h-4 w-4 text-purple-700" />
                  <h2 className="font-display text-base font-semibold text-slate-900">Highest-Risk Assets</h2>
                </div>
                <Link to="/assets" className="text-xs font-medium text-cyan-700 hover:text-cyan-800 inline-flex items-center gap-1">
                  <span>All Assets</span>
                  <ArrowRight className="h-3.5 w-3.5" />
                </Link>
              </div>
              {data?.highest_risk_assets.length === 0 ? (
                <div className="p-6 text-sm text-slate-500">No open vulnerabilities mapped to assets yet.</div>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-sm">
                    <thead className="bg-slate-50 text-xs text-slate-500 border-b border-slate-200">
                      <tr>
                        <th className="px-5 py-3 font-medium">Asset</th>
                        <th className="px-4 py-3 font-medium text-right">Open</th>
                        <th className="px-4 py-3 font-medium text-right">Peak Risk</th>
                        <th className="px-5 py-3 font-medium text-right">Avg Risk</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100">
                      {data?.highest_risk_assets.map((asset) => (
                        <tr key={asset.asset_id} className="hover:bg-slate-50/70">
                          <td className="px-5 py-3">
                            <p className="font-medium text-slate-900">{asset.asset_name}</p>
                            <p className="text-xs font-mono text-slate-500">{asset.asset_target}</p>
                          </td>
                          <td className="px-4 py-3 text-right font-mono tabular-nums text-slate-700">
                            {asset.open_findings}
                          </td>
                          <td className="px-4 py-3 text-right">
                            <span className="font-mono font-semibold text-red-700 tabular-nums">
                              {asset.max_risk_score.toFixed(1)}
                            </span>
                          </td>
                          <td className="px-5 py-3 text-right font-mono tabular-nums text-slate-600">
                            {asset.avg_risk_score.toFixed(1)}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>

            <div className="lg:col-span-6 rounded-lg border border-slate-200 bg-white overflow-hidden">
              <div className="flex items-center justify-between px-6 py-4 border-b border-slate-200">
                <div className="flex items-center gap-2">
                  <Radar className="h-4 w-4 text-cyan-700" />
                  <h2 className="font-display text-base font-semibold text-slate-900">Recent Scan Activity</h2>
                </div>
                <Link to="/scan-history" className="text-xs font-medium text-cyan-700 hover:text-cyan-800 inline-flex items-center gap-1">
                  <span>Scan History</span>
                  <ArrowRight className="h-3.5 w-3.5" />
                </Link>
              </div>
              {data?.recent_scans.length === 0 ? (
                <div className="p-6 text-sm text-slate-500">No scans executed yet.</div>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-sm">
                    <thead className="bg-slate-50 text-xs text-slate-500 border-b border-slate-200">
                      <tr>
                        <th className="px-5 py-3 font-medium">Target</th>
                        <th className="px-4 py-3 font-medium">Status</th>
                        <th className="px-4 py-3 font-medium text-right">Findings</th>
                        <th className="px-5 py-3 font-medium text-right">Date</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100">
                      {data?.recent_scans.map((scan) => (
                        <tr
                          key={scan.id}
                          onClick={() => navigate(`/scan-history/${scan.id}`)}
                          className="hover:bg-slate-50/70 cursor-pointer"
                        >
                          <td className="px-5 py-3">
                            <p className="font-medium text-slate-900">{scan.asset_name}</p>
                            <p className="text-xs font-mono text-slate-500">{scan.target}</p>
                          </td>
                          <td className="px-4 py-3">
                            <StatusLabel status={scan.status} />
                          </td>
                          <td className="px-4 py-3 text-right font-mono tabular-nums text-slate-800">
                            {scan.findings_count}
                          </td>
                          <td className="px-5 py-3 text-right text-xs font-mono tabular-nums text-slate-500">
                            {scan.started_at.slice(0, 10)}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          </div>

          {metrics && metrics.total_vulnerabilities > 0 && (
            <div className="rounded-lg border border-slate-200 bg-white px-6 py-4 flex flex-wrap items-center justify-between gap-4">
              <div className="flex items-center gap-3 text-sm text-slate-600">
                <SeverityIndicator level="critical" />
                <span>
                  Top findings are continuously scored and ranked in the Risk Prioritization queue.
                </span>
              </div>
              <Link
                to="/risk-prioritization"
                className="text-sm font-medium text-[#0F172A] hover:text-cyan-700 inline-flex items-center gap-1.5 whitespace-nowrap"
              >
                <span>Open Prioritized Remediation Queue</span>
                <ArrowRight className="h-4 w-4" />
              </Link>
            </div>
          )}
        </div>
      )}
    </LayoutShell>
  );
}
