import { useCallback, useEffect, useState } from 'react';
import { BarElement, CategoryScale, Chart as ChartJS, Legend, LinearScale, Tooltip } from 'chart.js';
import { Bar } from 'react-chartjs-2';
import { BarChart3 } from 'lucide-react';
import { apiRequest } from '../api/client';
import { LayoutShell } from '../components/LayoutShell';
import { SeverityIndicator, StatusLabel } from '../components/SeverityTag';
import { useToast } from '../context/ToastContext';
import type { Vulnerability } from '../types/api';

ChartJS.register(CategoryScale, LinearScale, BarElement, Tooltip, Legend);

const TIERS = ['all', 'Critical', 'High', 'Medium', 'Low'] as const;

export function RiskPrioritizationPage() {
  const { notifyError } = useToast();
  const [vulns, setVulns] = useState<Vulnerability[]>([]);
  const [tierFilter, setTierFilter] = useState<string>('all');
  const [loading, setLoading] = useState(true);

  const loadRanked = useCallback(async () => {
    setLoading(true);
    try {
      const params = new URLSearchParams({ sort_by: 'risk_score' });
      if (tierFilter !== 'all') params.set('risk_tier', tierFilter);
      const res = await apiRequest<{ vulnerabilities: Vulnerability[] }>(`/vulnerabilities?${params.toString()}`);
      setVulns(res.vulnerabilities);
    } catch (err) {
      notifyError((err as Error).message || 'Failed to load risk prioritization queue.');
    } finally {
      setLoading(false);
    }
  }, [tierFilter, notifyError]);

  useEffect(() => {
    loadRanked();
  }, [loadRanked]);

  const topEight = vulns.slice(0, 8);
  const stackedChartData = {
    labels: topEight.map((v) => `${v.cve_id} (${v.asset_target})`),
    datasets: [
      {
        label: 'CVSS (max 45)',
        data: topEight.map((v) => v.score_breakdown?.cvss_points ?? 0),
        backgroundColor: '#0F172A',
      },
      {
        label: 'Exploitability (max 25)',
        data: topEight.map((v) => v.score_breakdown?.exploitability_points ?? 0),
        backgroundColor: '#6D28D9',
      },
      {
        label: 'Criticality (max 18)',
        data: topEight.map((v) => v.score_breakdown?.criticality_points ?? 0),
        backgroundColor: '#0891B2',
      },
      {
        label: 'Exposure (max 12)',
        data: topEight.map((v) => v.score_breakdown?.exposure_points ?? 0),
        backgroundColor: '#EA580C',
      },
    ],
  };

  return (
    <LayoutShell title="Risk-Based Prioritization">
      <div className="space-y-6">
        {/* Formula Explanation + Segmented Tier Filter */}
        <div className="rounded-lg border border-slate-200 bg-white p-5 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
          <div className="space-y-1">
            <h2 className="font-display text-base font-semibold text-slate-900">
              Multi-Factor Risk Scoring Model (0 – 100 Scale)
            </h2>
            <p className="text-xs text-slate-600">
              Calculated from CVSS Base Score (45%) · Exploitability (25%) · Asset Criticality (18%) · Network Exposure (12%)
            </p>
          </div>

          <div className="flex items-center gap-1 p-1 bg-slate-100 rounded-lg self-start lg:self-auto">
            {TIERS.map((tier) => (
              <button
                key={tier}
                type="button"
                onClick={() => setTierFilter(tier)}
                className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                  tierFilter === tier
                    ? 'bg-white text-slate-900 shadow-sm'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                {tier === 'all' ? 'All Tiers' : tier}
              </button>
            ))}
          </div>
        </div>

        {/* Score Composition Chart */}
        {topEight.length > 0 && (
          <div className="rounded-lg border border-slate-200 bg-white p-6">
            <h3 className="font-display text-sm font-semibold text-slate-900 mb-1">
              Top Findings Risk Factor Composition
            </h3>
            <p className="text-xs text-slate-500 mb-4">
              Exact point contribution per risk factor for the highest-ranked vulnerabilities
            </p>
            <div className="h-64">
              <Bar
                data={stackedChartData}
                options={{
                  responsive: true,
                  maintainAspectRatio: false,
                  scales: {
                    x: { stacked: true, grid: { display: false } },
                    y: { stacked: true, max: 100, beginAtZero: true },
                  },
                  plugins: { legend: { position: 'bottom' } },
                }}
              />
            </div>
          </div>
        )}

        {/* Ranked Queue */}
        <div className="rounded-lg border border-slate-200 bg-white overflow-hidden">
          {loading ? (
            <div className="p-6 space-y-3">
              {[1, 2, 3].map((i) => (
                <div key={i} className="h-16 bg-slate-100 rounded animate-pulse" />
              ))}
            </div>
          ) : vulns.length === 0 ? (
            <div className="p-12 text-center space-y-2">
              <BarChart3 className="h-8 w-8 text-slate-400 mx-auto" />
              <h3 className="font-display text-base font-semibold text-slate-900">
                No prioritized findings in this tier
              </h3>
              <p className="text-sm text-slate-500">
                Initiate an authorized asset scan to populate the risk-ranked remediation queue.
              </p>
            </div>
          ) : (
            <div className="divide-y divide-slate-200">
              {vulns.map((v, idx) => (
                <div key={v.id} className="p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
                  <div className="flex items-start gap-4 min-w-0 flex-1">
                    <div className="w-16 shrink-0 rounded-md border border-slate-200 bg-slate-50 py-2 text-center">
                      <p className="text-[11px] text-slate-500">Rank #{idx + 1}</p>
                      <p className="font-mono text-lg font-bold text-slate-900 tabular-nums">
                        {v.risk_score.toFixed(1)}
                      </p>
                    </div>

                    <div className="space-y-1.5 min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <SeverityIndicator level={v.risk_tier} />
                        <span className="font-mono text-xs font-semibold text-slate-800">{v.cve_id}</span>
                        <span className="text-slate-300" aria-hidden="true">·</span>
                        <span className="text-xs text-slate-600">
                          {v.asset_name} (<span className="font-mono">{v.asset_target}:{v.port}</span>)
                        </span>
                      </div>
                      <h3 className="font-display text-sm font-semibold text-slate-900">{v.title}</h3>
                      <p className="text-xs text-slate-700 leading-relaxed">{v.prioritization_reason}</p>
                    </div>
                  </div>

                  <div className="flex items-center gap-4 shrink-0 lg:flex-col lg:items-end">
                    <StatusLabel status={v.status} />
                    <div className="text-xs font-mono text-slate-500 tabular-nums text-right">
                      CVSS {v.score_breakdown?.cvss_points.toFixed(1)} + Exp{' '}
                      {v.score_breakdown?.exploitability_points.toFixed(1)} + Crit{' '}
                      {v.score_breakdown?.criticality_points.toFixed(1)} + ExpLvl{' '}
                      {v.score_breakdown?.exposure_points.toFixed(1)}
                    </div>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </LayoutShell>
  );
}
