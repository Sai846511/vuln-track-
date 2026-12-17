import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { Edit2, Plus, Radar, Search, Server, Trash2, X } from 'lucide-react';
import { useNavigate } from 'react-router-dom';
import { apiRequest } from '../api/client';
import { LayoutShell } from '../components/LayoutShell';
import { SeverityIndicator } from '../components/SeverityTag';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import type { Asset } from '../types/api';

interface AssetFormState {
  name: string;
  target: string;
  asset_type: Asset['asset_type'];
  criticality: Asset['criticality'];
  exposure_level: Asset['exposure_level'];
  owner_name: string;
  environment: Asset['environment'];
  is_authorized: boolean;
  authorization_note: string;
}

const DEFAULT_FORM: AssetFormState = {
  name: '',
  target: '',
  asset_type: 'domain',
  criticality: 'high',
  exposure_level: 'internet_facing',
  owner_name: '',
  environment: 'production',
  is_authorized: true,
  authorization_note: 'Written authorization confirmed by asset owner',
};

export function AssetsPage() {
  const { user } = useAuth();
  const { notifyError, notifySuccess } = useToast();
  const navigate = useNavigate();

  const [assets, setAssets] = useState<Asset[]>([]);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState('');
  const [critFilter, setCritFilter] = useState('all');
  const [typeFilter, setTypeFilter] = useState('all');

  const [modalOpen, setModalOpen] = useState(false);
  const [editingAsset, setEditingAsset] = useState<Asset | null>(null);
  const [form, setForm] = useState<AssetFormState>(DEFAULT_FORM);
  const [saving, setSaving] = useState(false);

  const canMutate = user?.role === 'org_admin' || user?.role === 'analyst';

  const loadAssets = useCallback(async () => {
    setLoading(true);
    try {
      const params = new URLSearchParams();
      if (search.trim()) params.set('search', search.trim());
      if (critFilter !== 'all') params.set('criticality', critFilter);
      if (typeFilter !== 'all') params.set('asset_type', typeFilter);
      const res = await apiRequest<{ assets: Asset[] }>(`/assets?${params.toString()}`);
      setAssets(res.assets);
    } catch (err) {
      notifyError((err as Error).message || 'Failed to load assets.');
    } finally {
      setLoading(false);
    }
  }, [search, critFilter, typeFilter, notifyError]);

  useEffect(() => {
    loadAssets();
  }, [loadAssets]);

  const openCreateModal = () => {
    setEditingAsset(null);
    setForm({ ...DEFAULT_FORM, owner_name: user?.full_name || '' });
    setModalOpen(true);
  };

  const openEditModal = (asset: Asset) => {
    setEditingAsset(asset);
    setForm({
      name: asset.name,
      target: asset.target,
      asset_type: asset.asset_type,
      criticality: asset.criticality,
      exposure_level: asset.exposure_level,
      owner_name: asset.owner_name,
      environment: asset.environment,
      is_authorized: asset.is_authorized,
      authorization_note: asset.authorization_note || '',
    });
    setModalOpen(true);
  };

  const handleSave = async (e: FormEvent) => {
    e.preventDefault();
    setSaving(true);
    try {
      if (editingAsset) {
        await apiRequest(`/assets/${editingAsset.id}`, {
          method: 'PATCH',
          body: JSON.stringify(form),
        });
        notifySuccess('Asset updated.');
      } else {
        await apiRequest('/assets', {
          method: 'POST',
          body: JSON.stringify(form),
        });
        notifySuccess('Authorized asset registered.');
      }
      setModalOpen(false);
      await loadAssets();
    } catch (err) {
      notifyError((err as Error).message || 'Failed to save asset.');
    } finally {
      setSaving(false);
    }
  };

  const handleDelete = async (asset: Asset) => {
    try {
      await apiRequest(`/assets/${asset.id}`, { method: 'DELETE' });
      notifySuccess(`Removed "${asset.name}" and its associated records.`);
      await loadAssets();
    } catch (err) {
      notifyError((err as Error).message || 'Unable to delete asset.');
    }
  };

  return (
    <LayoutShell
      title="Asset Inventory"
      primaryAction={canMutate ? { label: 'Register Asset', onClick: openCreateModal } : undefined}
    >
      <div className="space-y-6">
        {/* Filter Toolbar */}
        <div className="rounded-lg border border-slate-200 bg-white p-4 flex flex-col md:flex-row md:items-center gap-3">
          <div className="relative flex-1">
            <Search className="h-4 w-4 text-slate-400 absolute left-3 top-2.5" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search by asset name, IP, domain, or owner..."
              className="w-full rounded-md border border-slate-300 pl-9 pr-3 py-2 text-sm focus:border-cyan-600 focus:outline-none"
            />
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <select
              value={critFilter}
              onChange={(e) => setCritFilter(e.target.value)}
              aria-label="Filter by criticality"
              className="rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-700"
            >
              <option value="all">All Criticality</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>

            <select
              value={typeFilter}
              onChange={(e) => setTypeFilter(e.target.value)}
              aria-label="Filter by asset type"
              className="rounded-md border border-slate-300 bg-white px-3 py-2 text-sm text-slate-700"
            >
              <option value="all">All Types</option>
              <option value="domain">Domain</option>
              <option value="ip">IP Address</option>
              <option value="hostname">Hostname</option>
            </select>
          </div>
        </div>

        {/* Assets Table */}
        <div className="rounded-lg border border-slate-200 bg-white overflow-hidden">
          {loading ? (
            <div className="p-6 space-y-3">
              {[1, 2, 3].map((i) => (
                <div key={i} className="h-12 bg-slate-100 rounded animate-pulse" />
              ))}
            </div>
          ) : assets.length === 0 ? (
            <div className="p-12 text-center space-y-3">
              <Server className="h-8 w-8 text-slate-400 mx-auto" />
              <h2 className="font-display text-base font-semibold text-slate-900">No registered assets</h2>
              <p className="text-sm text-slate-500 max-w-md mx-auto">
                Register authorized IPs, domains, or hostnames in your organization inventory before initiating vulnerability scans.
              </p>
              {canMutate && (
                <button
                  type="button"
                  onClick={openCreateModal}
                  className="inline-flex items-center gap-2 rounded-md bg-[#0F172A] px-4 py-2 text-sm font-medium text-white hover:bg-slate-800"
                >
                  <Plus className="h-4 w-4 text-cyan-400" />
                  <span>Add First Asset</span>
                </button>
              )}
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead className="bg-slate-50 text-xs text-slate-500 border-b border-slate-200">
                  <tr>
                    <th className="px-5 py-3 font-medium">Asset & Target</th>
                    <th className="px-4 py-3 font-medium">Criticality</th>
                    <th className="px-4 py-3 font-medium">Exposure & Env</th>
                    <th className="px-4 py-3 font-medium">Owner & Auth</th>
                    <th className="px-4 py-3 font-medium text-right">Open Vulns</th>
                    <th className="px-4 py-3 font-medium text-right">Max Risk</th>
                    <th className="px-5 py-3 font-medium text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                  {assets.map((asset) => (
                    <tr key={asset.id} className="hover:bg-slate-50/70">
                      <td className="px-5 py-3.5">
                        <p className="font-medium text-slate-900">{asset.name}</p>
                        <p className="text-xs font-mono text-slate-500 mt-0.5">
                          {asset.target} · {asset.asset_type}
                        </p>
                      </td>
                      <td className="px-4 py-3.5">
                        <SeverityIndicator level={asset.criticality} />
                      </td>
                      <td className="px-4 py-3.5 text-xs text-slate-600">
                        <p className="capitalize">{asset.exposure_level.replace(/_/g, ' ')}</p>
                        <p className="text-slate-400 capitalize mt-0.5">{asset.environment}</p>
                      </td>
                      <td className="px-4 py-3.5 text-xs text-slate-600">
                        <p className="text-slate-800">{asset.owner_name}</p>
                        <p className={asset.is_authorized ? 'text-emerald-700 mt-0.5' : 'text-red-600 mt-0.5'}>
                          {asset.is_authorized ? 'Authorized for scanning' : 'Scanning disabled'}
                        </p>
                      </td>
                      <td className="px-4 py-3.5 text-right font-mono tabular-nums text-slate-800">
                        {asset.open_vulnerabilities ?? 0}
                      </td>
                      <td className="px-4 py-3.5 text-right font-mono font-semibold tabular-nums text-purple-700">
                        {(asset.highest_risk_score ?? 0).toFixed(1)}
                      </td>
                      <td className="px-5 py-3.5 text-right">
                        <div className="inline-flex items-center gap-2">
                          {canMutate && asset.is_authorized && (
                            <button
                              type="button"
                              onClick={() => navigate(`/scans?assetId=${asset.id}`)}
                              className="rounded border border-slate-200 p-1.5 text-cyan-700 hover:bg-cyan-50"
                              title="Scan this asset"
                              aria-label={`Scan ${asset.name}`}
                            >
                              <Radar className="h-3.5 w-3.5" />
                            </button>
                          )}
                          {canMutate && (
                            <>
                              <button
                                type="button"
                                onClick={() => openEditModal(asset)}
                                className="rounded border border-slate-200 p-1.5 text-slate-600 hover:bg-slate-100"
                                title="Edit asset"
                                aria-label={`Edit ${asset.name}`}
                              >
                                <Edit2 className="h-3.5 w-3.5" />
                              </button>
                              <button
                                type="button"
                                onClick={() => handleDelete(asset)}
                                className="rounded border border-slate-200 p-1.5 text-red-600 hover:bg-red-50"
                                title="Delete asset"
                                aria-label={`Delete ${asset.name}`}
                              >
                                <Trash2 className="h-3.5 w-3.5" />
                              </button>
                            </>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>

      {/* Add/Edit Asset Modal */}
      {modalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 p-4">
          <div className="w-full max-w-lg rounded-lg border border-slate-200 bg-white overflow-hidden">
            <div className="flex items-center justify-between px-6 py-4 border-b border-slate-200">
              <h2 className="font-display text-base font-semibold text-slate-900">
                {editingAsset ? 'Edit Registered Asset' : 'Register Authorized Asset'}
              </h2>
              <button
                type="button"
                onClick={() => setModalOpen(false)}
                className="text-slate-400 hover:text-slate-600"
                aria-label="Close modal"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <form onSubmit={handleSave} className="p-6 space-y-4">
              <div className="grid sm:grid-cols-2 gap-4">
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">Asset Name</label>
                  <input
                    type="text"
                    required
                    minLength={2}
                    value={form.name}
                    onChange={(e) => setForm({ ...form, name: e.target.value })}
                    placeholder="Production API Gateway"
                    className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">Asset Type</label>
                  <select
                    value={form.asset_type}
                    onChange={(e) => setForm({ ...form, asset_type: e.target.value as Asset['asset_type'] })}
                    className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm"
                  >
                    <option value="domain">Domain</option>
                    <option value="ip">IPv4 Address</option>
                    <option value="hostname">Hostname</option>
                  </select>
                </div>
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">
                  Target (IP, Domain, or Hostname)
                </label>
                <input
                  type="text"
                  required
                  value={form.target}
                  onChange={(e) => setForm({ ...form, target: e.target.value })}
                  placeholder="example.com or scanme.nmap.org"
                  className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm font-mono"
                />
              </div>

              <div className="grid sm:grid-cols-3 gap-4">
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">Criticality</label>
                  <select
                    value={form.criticality}
                    onChange={(e) => setForm({ ...form, criticality: e.target.value as Asset['criticality'] })}
                    className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm"
                  >
                    <option value="critical">Critical</option>
                    <option value="high">High</option>
                    <option value="medium">Medium</option>
                    <option value="low">Low</option>
                  </select>
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">Exposure Level</label>
                  <select
                    value={form.exposure_level}
                    onChange={(e) =>
                      setForm({ ...form, exposure_level: e.target.value as Asset['exposure_level'] })
                    }
                    className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm"
                  >
                    <option value="internet_facing">Internet Facing</option>
                    <option value="dmz">DMZ</option>
                    <option value="internal">Internal</option>
                    <option value="isolated">Isolated</option>
                  </select>
                </div>
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">Environment</label>
                  <select
                    value={form.environment}
                    onChange={(e) => setForm({ ...form, environment: e.target.value as Asset['environment'] })}
                    className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-sm"
                  >
                    <option value="production">Production</option>
                    <option value="staging">Staging</option>
                    <option value="development">Development</option>
                  </select>
                </div>
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">Asset Owner</label>
                <input
                  type="text"
                  required
                  value={form.owner_name}
                  onChange={(e) => setForm({ ...form, owner_name: e.target.value })}
                  placeholder="Cloud Infrastructure Team"
                  className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
                />
              </div>

              <label className="flex items-start gap-2.5 rounded-md border border-slate-200 bg-slate-50 p-3 cursor-pointer">
                <input
                  type="checkbox"
                  checked={form.is_authorized}
                  onChange={(e) => setForm({ ...form, is_authorized: e.target.checked })}
                  className="mt-0.5 rounded border-slate-300"
                />
                <span className="text-xs text-slate-700 leading-relaxed">
                  <strong>Scan Authorization Attestation:</strong> This asset is explicitly owned or authorized by our organization for vulnerability scanning.
                </span>
              </label>

              <div className="flex items-center justify-end gap-3 pt-2">
                <button
                  type="button"
                  onClick={() => setModalOpen(false)}
                  className="rounded-md border border-slate-300 px-4 py-2 text-sm font-medium text-slate-700 hover:bg-slate-50"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={saving}
                  className="rounded-md bg-[#0F172A] px-4 py-2 text-sm font-medium text-white hover:bg-slate-800 disabled:opacity-60"
                >
                  {saving ? 'Saving...' : editingAsset ? 'Update Asset' : 'Register Asset'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </LayoutShell>
  );
}
