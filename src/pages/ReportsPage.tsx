import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { Download, FileText } from 'lucide-react';
import { apiRequest, downloadReportFile } from '../api/client';
import { LayoutShell } from '../components/LayoutShell';
import { useToast } from '../context/ToastContext';
import type { Asset, ReportRecord } from '../types/api';

export function ReportsPage() {
  const { notifyError, notifySuccess } = useToast();

  const [reports, setReports] = useState<ReportRecord[]>([]);
  const [assets, setAssets] = useState<Asset[]>([]);
  const [loading, setLoading] = useState(true);
  const [generating, setGenerating] = useState(false);
  const [downloadingId, setDownloadingId] = useState<string | null>(null);

  const [title, setTitle] = useState('Executive Risk-Prioritized Security Report');
  const [reportType, setReportType] = useState<ReportRecord['report_type']>('risk_prioritized');
  const [format, setFormat] = useState<ReportRecord['format']>('pdf');
  const [assetId, setAssetId] = useState('');

  const loadData = useCallback(async () => {
    setLoading(true);
    try {
      const [repRes, astRes] = await Promise.all([
        apiRequest<{ reports: ReportRecord[] }>('/reports'),
        apiRequest<{ assets: Asset[] }>('/assets'),
      ]);
      setReports(repRes.reports);
      setAssets(astRes.assets);
    } catch (err) {
      notifyError((err as Error).message || 'Failed to load reports.');
    } finally {
      setLoading(false);
    }
  }, [notifyError]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const handleGenerate = async (e: FormEvent) => {
    e.preventDefault();
    setGenerating(true);
    try {
      const res = await apiRequest<{ report: ReportRecord }>('/reports/generate', {
        method: 'POST',
        body: JSON.stringify({
          title,
          report_type: reportType,
          format,
          asset_id: assetId || null,
        }),
      });
      notifySuccess(`Report generated (${res.report.summary_metrics.record_count} records).`);
      await loadData();
    } catch (err) {
      notifyError((err as Error).message || 'Failed to generate report.');
    } finally {
      setGenerating(false);
    }
  };

  const handleDownload = async (report: ReportRecord) => {
    setDownloadingId(report.id);
    try {
      await downloadReportFile(report.id, `${report.id}.${report.format}`);
      notifySuccess(`Downloaded ${report.id}.${report.format}`);
    } catch (err) {
      notifyError((err as Error).message || 'Failed to download report.');
    } finally {
      setDownloadingId(null);
    }
  };

  return (
    <LayoutShell title="Security Reports & Exports">
      <div className="grid lg:grid-cols-12 gap-6">
        {/* Report Builder */}
        <div className="lg:col-span-5 rounded-lg border border-slate-200 bg-white p-6 space-y-5 h-fit">
          <div>
            <h2 className="font-display text-base font-semibold text-slate-900">Generate Audit Report</h2>
            <p className="text-xs text-slate-500 mt-1">
              Build real-time PDF or CSV exports compiled directly from stored organization records.
            </p>
          </div>

          <form onSubmit={handleGenerate} className="space-y-4">
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1.5">Report Title</label>
              <input
                type="text"
                required
                minLength={3}
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1.5">Report Type</label>
              <select
                value={reportType}
                onChange={(e) => setReportType(e.target.value as ReportRecord['report_type'])}
                className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm"
              >
                <option value="risk_prioritized">Risk-Prioritized Remediation Report</option>
                <option value="vulnerability_summary">All Vulnerabilities Summary</option>
                <option value="asset_wise">Asset-Wise Vulnerability Breakdown</option>
                <option value="scan_history">Scan Execution History Report</option>
              </select>
            </div>

            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1.5">Export Format</label>
                <select
                  value={format}
                  onChange={(e) => setFormat(e.target.value as ReportRecord['format'])}
                  className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm"
                >
                  <option value="pdf">PDF Document</option>
                  <option value="csv">CSV Spreadsheet</option>
                </select>
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1.5">Asset Scope</label>
                <select
                  value={assetId}
                  onChange={(e) => setAssetId(e.target.value)}
                  className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm"
                >
                  <option value="">All Assets</option>
                  {assets.map((a) => (
                    <option key={a.id} value={a.id}>
                      {a.name}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            <button
              type="submit"
              disabled={generating}
              className="flex w-full items-center justify-center gap-2 rounded-md bg-[#0F172A] px-4 py-2.5 text-sm font-medium text-white hover:bg-slate-800 disabled:opacity-60"
            >
              <FileText className="h-4 w-4 text-cyan-400" />
              <span>{generating ? 'Generating report...' : 'Generate Report'}</span>
            </button>
          </form>
        </div>

        {/* Report Archive */}
        <div className="lg:col-span-7 rounded-lg border border-slate-200 bg-white overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-200">
            <h2 className="font-display text-base font-semibold text-slate-900">Generated Report Archive</h2>
          </div>

          {loading ? (
            <div className="p-6 space-y-3">
              {[1, 2, 3].map((i) => (
                <div key={i} className="h-12 bg-slate-100 rounded animate-pulse" />
              ))}
            </div>
          ) : reports.length === 0 ? (
            <div className="p-12 text-center space-y-2">
              <FileText className="h-8 w-8 text-slate-400 mx-auto" />
              <p className="text-sm font-medium text-slate-800">No reports generated yet</p>
              <p className="text-xs text-slate-500">
                Use the builder on the left to compile a downloadable PDF or CSV report.
              </p>
            </div>
          ) : (
            <div className="divide-y divide-slate-100">
              {reports.map((r) => (
                <div key={r.id} className="px-6 py-4 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
                  <div className="space-y-1">
                    <p className="font-medium text-slate-900 text-sm">{r.title}</p>
                    <p className="text-xs text-slate-500">
                      <span className="uppercase font-mono font-medium text-purple-700">{r.format}</span>
                      {' · '}
                      <span className="capitalize">{r.report_type.replace(/_/g, ' ')}</span>
                      {' · '}
                      <span className="font-mono tabular-nums">{r.summary_metrics.record_count} records</span>
                      {' · '}
                      <span className="font-mono">{r.created_at.slice(0, 10)}</span>
                    </p>
                  </div>
                  <button
                    type="button"
                    disabled={downloadingId === r.id}
                    onClick={() => handleDownload(r)}
                    className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-3.5 py-2 text-xs font-medium text-slate-800 hover:bg-slate-50 disabled:opacity-50 shrink-0"
                  >
                    <Download className="h-3.5 w-3.5 text-cyan-700" />
                    <span>{downloadingId === r.id ? 'Downloading...' : `Download ${r.format.toUpperCase()}`}</span>
                  </button>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </LayoutShell>
  );
}
