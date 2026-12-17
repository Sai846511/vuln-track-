import { useState, type FormEvent } from 'react';
import { useNavigate } from 'react-router-dom';
import { Building2, Globe, Layers, Shield, LogOut } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';

export function OrgSetupPage() {
  const { user, setupOrganization, logout } = useAuth();
  const { notifyError, notifySuccess } = useToast();
  const navigate = useNavigate();

  const [name, setName] = useState('');
  const [domain, setDomain] = useState('');
  const [industry, setIndustry] = useState('Technology & Cloud SaaS');
  const [submitting, setSubmitting] = useState(false);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    try {
      await setupOrganization({ name, domain, industry });
      notifySuccess('Organization tenant initialized.');
      navigate('/dashboard');
    } catch (err) {
      notifyError((err as Error).message || 'Failed to create organization.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen bg-slate-50 flex flex-col">
      <header className="flex items-center justify-between px-6 sm:px-10 py-4 bg-white border-b border-slate-200">
        <div className="flex items-center gap-2.5">
          <span className="flex h-8 w-8 items-center justify-center rounded-md bg-cyan-600 text-white">
            <Shield className="h-4 w-4" />
          </span>
          <span className="font-display font-bold text-slate-900">VulnTrack SaaS</span>
        </div>
        <button
          type="button"
          onClick={() => logout().then(() => navigate('/login'))}
          className="inline-flex items-center gap-2 rounded-md border border-slate-200 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50"
        >
          <LogOut className="h-3.5 w-3.5" />
          <span>Sign Out</span>
        </button>
      </header>

      <main className="flex-1 flex items-center justify-center px-6 py-12">
        <div className="w-full max-w-xl rounded-lg border border-slate-200 bg-white p-8 space-y-6">
          <div>
            <p className="text-xs font-medium text-cyan-700">Tenant Provisioning · {user?.email}</p>
            <h1 className="font-display text-2xl font-bold text-slate-900 mt-1">Set up your organization</h1>
            <p className="text-sm text-slate-600 mt-1.5">
              All assets, vulnerability scans, risk scores, and PDF/CSV reports are strictly isolated to your organization tenant.
            </p>
          </div>

          <form onSubmit={handleSubmit} className="space-y-5">
            <div>
              <label htmlFor="org-name" className="block text-sm font-medium text-slate-700 mb-1.5">
                Organization Name
              </label>
              <div className="relative">
                <Building2 className="h-4 w-4 text-slate-400 absolute left-3.5 top-3" />
                <input
                  id="org-name"
                  type="text"
                  required
                  minLength={2}
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="Northstar FinTech"
                  className="w-full rounded-md border border-slate-300 pl-10 pr-3.5 py-2.5 text-sm focus:border-cyan-600 focus:outline-none focus:ring-2 focus:ring-cyan-600/20"
                />
              </div>
            </div>

            <div>
              <label htmlFor="org-domain" className="block text-sm font-medium text-slate-700 mb-1.5">
                Primary Domain
              </label>
              <div className="relative">
                <Globe className="h-4 w-4 text-slate-400 absolute left-3.5 top-3" />
                <input
                  id="org-domain"
                  type="text"
                  required
                  minLength={3}
                  value={domain}
                  onChange={(e) => setDomain(e.target.value)}
                  placeholder="northstar-fintech.com"
                  className="w-full rounded-md border border-slate-300 pl-10 pr-3.5 py-2.5 text-sm font-mono focus:border-cyan-600 focus:outline-none focus:ring-2 focus:ring-cyan-600/20"
                />
              </div>
            </div>

            <div>
              <label htmlFor="org-industry" className="block text-sm font-medium text-slate-700 mb-1.5">
                Industry Sector
              </label>
              <div className="relative">
                <Layers className="h-4 w-4 text-slate-400 absolute left-3.5 top-3" />
                <select
                  id="org-industry"
                  value={industry}
                  onChange={(e) => setIndustry(e.target.value)}
                  className="w-full rounded-md border border-slate-300 bg-white pl-10 pr-3.5 py-2.5 text-sm focus:border-cyan-600 focus:outline-none focus:ring-2 focus:ring-cyan-600/20"
                >
                  <option>Technology & Cloud SaaS</option>
                  <option>Financial Services & FinTech</option>
                  <option>Healthcare & Biotech</option>
                  <option>Education & Cybersecurity Lab</option>
                  <option>E-Commerce & Retail</option>
                  <option>Critical Infrastructure</option>
                </select>
              </div>
            </div>

            <button
              type="submit"
              disabled={submitting}
              className="w-full rounded-md bg-[#0F172A] px-4 py-2.5 text-sm font-medium text-white hover:bg-slate-800 disabled:opacity-60 transition-colors"
            >
              {submitting ? 'Creating tenant workspace...' : 'Complete Organization Setup'}
            </button>
          </form>
        </div>
      </main>
    </div>
  );
}
