import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { CheckCircle2, Play, Radar, ShieldCheck } from 'lucide-react';
import { apiRequest } from '../api/client';
import { LayoutShell } from '../components/LayoutShell';
import { StatusLabel } from '../components/SeverityTag';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import type { Asset, ScanRecord } from '../types/api';

export function ScansPage() {
  const { user } = useAuth();
  const { notifyError, notifySuccess } = useToast();
  const [searchParams] = useSearchParams();

  const [assets, setAssets] = useState<Asset[]>([]);
  const [selectedAssetId, setSelectedAssetId] = useState('');
  const [scanProfile, setScanProfile] = useState<ScanRecord['scan_profile']>('service_version');
  const [authConfirmed, setAuthConfirmed] = useState(false);
  const [scanning, setScanning] = useState(false);
  const [latestScan, setLatestScan] = useState<ScanRecord | null>(null);
  const [loadingAssets, setLoadingAssets] = useState(true);

  const canScan = user?.role === 'org_admin' || user?.role === 'analyst';

  const loadAssets = useCallback(async () => {
    setLoadingAssets(true);
    try {
      const res = await apiRequest<{ assets: Asset[] }>('/assets');
      const authorized = res.assets.filter((a) => a.is_authorized);
      setAssets(authorized);
      const paramId = searchParams.get('assetId');
      if (paramId && authorized.some((a) => a.id === paramId)) {
        setSelectedAssetId(paramId);
      } else if (authorized.length > 0) {
        setSelectedAssetId(authorized[0].id);
      }
    } catch (err) {
      notifyError((err as Error).message || 'Failed to load authorized assets.');
    } finally {
      setLoadingAssets(false);
    }
  }, [notifyError, searchParams]);

  useEffect(() => {
    loadAssets();
  }, [loadAssets]);

  const handleInitiateScan = async (e: FormEvent) => {
    e.preventDefault();
    if (!selectedAssetId || !authConfirmed) return;
    setScanning(true);
    setLatestScan(null);
    try {
      const res = await apiRequest<{ scan: ScanRecord }>('/scans/initiate', {
        method: 'POST',
        body: JSON.stringify({
          asset_id: selectedAssetId,
          scan_profile: scanProfile,
          authorization_confirmed: authConfirmed,
        }),
      });
      setLatestScan(res.scan);
      if (res.scan.status === 'completed') {
        notifySuccess(`Scan completed: ${res.scan.findings_count} findings prioritized.`);
      } else {
        notifyError(res.scan.error_message || `Scan finished with status: ${res.scan.status}`);
      }
    } catch (err) {
      notifyError((err as Error).message || 'Scan initiation failed.');
    } finally {
      setScanning(false);
    }
  };

  const selectedAsset = assets.find((a) => a.id === selectedAssetId);

  return (
    <LayoutShell title="Vulnerability Scanning">
      <div className="grid lg:grid-cols-12 gap-6">
        {/* Scan Launcher Form */}
        <div className="lg:col-span-5 rounded-lg border border-slate-200 bg-white p-6 space-y-5 h-fit">
          <div>
            <h2 className="font-display text-base font-semibold text-slate-900">Launch Authorized Scan</h2>
            <p className="text-xs text-slate-500 mt-1">
              Scans are strictly restricted to verified, authorized targets within your organization tenant.
            </p>
          </div>

          {loadingAssets ? (
            <div className="h-44 rounded bg-slate-100 animate-pulse" />
          ) : assets.length === 0 ? (
            <div className="rounded-md border border-slate-200 bg-slate-50 p-4 space-y-2 text-sm">
              <p className="font-medium text-slate-800">No authorized assets available</p>
              <p className="text-xs text-slate-600">
                Register an asset and mark it as authorized in Asset Inventory before initiating a scan.
              </p>
              <Link to="/assets" className="inline-block text-xs font-medium text-cyan-700 underline">
                Go to Asset Inventory
              </Link>
            </div>
          ) : (
            <form onSubmit={handleInitiateScan} className="space-y-4">
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1.5">Authorized Target Asset</label>
                <select
                  value={selectedAssetId}
                  onChange={(e) => setSelectedAssetId(e.target.value)}
                  disabled={!canScan || scanning}
                  className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm"
                >
                  {assets.map((asset) => (
                    <option key={asset.id} value={asset.id}>
                      {asset.name} ({asset.target})
                    </option>
                  ))}
                </select>
                {selectedAsset && (
                  <p className="text-xs text-slate-500 mt-1.5">
                    Criticality: <span className="capitalize font-medium text-slate-700">{selectedAsset.criticality}</span>
                    {' · '}
                    Exposure: <span className="capitalize font-medium text-slate-700">{selectedAsset.exposure_level.replace(/_/g, ' ')}</span>
                  </p>
                )}
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1.5">Scan Profile</label>
                <select
                  value={scanProfile}
                  onChange={(e) => setScanProfile(e.target.value as ScanRecord['scan_profile'])}
                  disabled={!canScan || scanning}
                  className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm"
                >
                  <option value="quick_ports">Quick Port Discovery (22, 80, 443, 8080)</option>
                  <option value="service_version">Service & Database Audit (21, 22, 80, 443, 3306, 5432, 8080)</option>
                  <option value="tls_audit">HTTPS / TLS Surface Audit (443, 8443)</option>
                  <option value="full_authorized">Comprehensive Service Audit (12 Standard Ports)</option>
                </select>
              </div>

              <label className="flex items-start gap-2.5 rounded-md border border-slate-200 bg-slate-50 p-3 cursor-pointer">
                <input
                  type="checkbox"
                  checked={authConfirmed}
                  onChange={(e) => setAuthConfirmed(e.target.checked)}
                  disabled={!canScan || scanning}
                  className="mt-0.5 rounded border-slate-300"
                />
                <span className="text-xs text-slate-700 leading-relaxed">
                  I confirm written authorization exists to run active service discovery against{' '}
                  <span className="font-mono font-medium">{selectedAsset?.target}</span>.
                </span>
              </label>

              {!canScan ? (
                <p className="text-xs text-amber-700">
                  Viewer accounts have read-only access and cannot initiate scans.
                </p>
              ) : (
                <button
                  type="submit"
                  disabled={scanning || !authConfirmed || !selectedAssetId}
                  className="flex w-full items-center justify-center gap-2 rounded-md bg-[#0F172A] px-4 py-2.5 text-sm font-medium text-white hover:bg-slate-800 disabled:opacity-50 transition-colors"
                >
                  <Play className="h-4 w-4 text-cyan-400" />
                  <span>{scanning ? 'Scanning target ports...' : 'Initiate Scan'}</span>
                </button>
              )}
            </form>
          )}
        </div>

        {/* Live Result Panel */}
        <div className="lg:col-span-7 rounded-lg border border-slate-200 bg-white p-6 space-y-5">
          <div className="flex items-center justify-between border-b border-slate-200 pb-4">
            <div className="flex items-center gap-2.5">
              <Radar className="h-4 w-4 text-cyan-700" />
              <h2 className="font-display text-base font-semibold text-slate-900">Execution Telemetry & Findings</h2>
            </div>
            {latestScan && <StatusLabel status={latestScan.status} />}
          </div>

          {scanning ? (
            <div className="py-12 text-center space-y-3">
              <div className="h-8 w-8 rounded-full border-2 border-cyan-600 border-t-transparent animate-spin mx-auto" />
              <p className="text-sm font-medium text-slate-900">Running authorized port & service discovery...</p>
              <p className="text-xs text-slate-500">
                Validating target, probing profile ports, correlating CVEs, and calculating multi-factor risk scores.
              </p>
            </div>
          ) : !latestScan ? (
            <div className="py-12 text-center space-y-2.5">
              <ShieldCheck className="h-8 w-8 text-slate-400 mx-auto" />
              <p className="text-sm font-medium text-slate-800">Ready for authorized scan</p>
              <p className="text-xs text-slate-500 max-w-md mx-auto">
                Select a registered asset and scan profile on the left. Discovered ports and prioritized vulnerabilities are automatically stored in the database.
              </p>
            </div>
          ) : (
            <div className="space-y-5">
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
                <div className="rounded border border-slate-200 p-3">
                  <p className="text-slate-500">Engine</p>
                  <p className="font-mono font-medium text-slate-900 mt-1">{latestScan.scanner_engine}</p>
                </div>
                <div className="rounded border border-slate-200 p-3">
                  <p className="text-slate-500">Duration</p>
                  <p className="font-mono font-medium text-slate-900 mt-1 tabular-nums">{latestScan.duration_ms} ms</p>
                </div>
                <div className="rounded border border-slate-200 p-3">
                  <p className="text-slate-500">Open Ports</p>
                  <p className="font-mono font-medium text-cyan-700 mt-1 tabular-nums">{latestScan.open_ports.length}</p>
                </div>
                <div className="rounded border border-slate-200 p-3">
                  <p className="text-slate-500">Findings</p>
                  <p className="font-mono font-medium text-purple-700 mt-1 tabular-nums">{latestScan.findings_count}</p>
                </div>
              </div>

              <div className="rounded-md border border-slate-200 bg-slate-50 p-3.5 text-xs text-slate-700">
                {latestScan.raw_summary}
              </div>

              {latestScan.open_ports.length > 0 && (
                <div>
                  <h3 className="text-xs font-semibold text-slate-700 mb-2">Discovered Open Ports</h3>
                  <div className="overflow-x-auto border border-slate-200 rounded-md">
                    <table className="w-full text-left text-xs">
                      <thead className="bg-slate-50 text-slate-500 border-b border-slate-200">
                        <tr>
                          <th className="px-4 py-2 font-medium">Port</th>
                          <th className="px-4 py-2 font-medium">Service</th>
                          <th className="px-4 py-2 font-medium">Detected Banner / State</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-100">
                        {latestScan.open_ports.map((p) => (
                          <tr key={`${p.port}-${p.protocol}`}>
                            <td className="px-4 py-2 font-mono tabular-nums font-medium text-slate-900">
                              {p.port}/{p.protocol}
                            </td>
                            <td className="px-4 py-2 font-mono text-slate-700">{p.service}</td>
                            <td className="px-4 py-2 font-mono text-slate-600">{p.version}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )}

              <div className="flex items-center justify-between pt-2">
                <Link
                  to={`/scan-history/${latestScan.id}`}
                  className="inline-flex items-center gap-1.5 text-sm font-medium text-cyan-700 hover:text-cyan-800"
                >
                  <CheckCircle2 className="h-4 w-4" />
                  <span>Open Detailed Scan Report</span>
                </Link>
                <Link
                  to="/risk-prioritization"
                  className="text-sm font-medium text-purple-700 hover:text-purple-800"
                >
                  Review Risk Queue
                </Link>
              </div>
            </div>
          )}
        </div>
      </div>
    </LayoutShell>
  );
}
