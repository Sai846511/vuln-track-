import { useState, type FormEvent } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { Lock, Mail, Shield, ArrowRight } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';

export function LoginPage() {
  const { login } = useAuth();
  const { notifyError, notifySuccess } = useToast();
  const navigate = useNavigate();

  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    try {
      await login(email, password);
      notifySuccess('Signed in to VulnTrack.');
      navigate('/dashboard');
    } catch (err) {
      notifyError((err as Error).message || 'Unable to sign in.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen grid lg:grid-cols-12 bg-slate-50">
      <div className="hidden lg:flex lg:col-span-6 flex-col justify-between bg-[#0F172A] text-white p-12">
        <div className="flex items-center gap-3">
          <span className="flex h-10 w-10 items-center justify-center rounded-md bg-cyan-600 text-white">
            <Shield className="h-5 w-5" />
          </span>
          <span className="font-display text-xl font-bold tracking-tight">VulnTrack SaaS</span>
        </div>

        <div className="max-w-lg space-y-6">
          <h2 className="font-display text-4xl font-bold leading-tight text-balance">
            Multi-tenant vulnerability management built for risk-first remediation.
          </h2>
          <p className="text-slate-300 text-base leading-relaxed">
            Discover exposed services on authorized assets, correlate CVEs, and prioritize fixes using transparent CVSS, exploitability, asset criticality, and exposure scoring.
          </p>
          <div className="grid grid-cols-3 gap-6 pt-6 border-t border-slate-800">
            <div>
              <p className="font-mono text-2xl font-semibold text-cyan-400 tabular-nums">100%</p>
              <p className="text-xs text-slate-400 mt-1">Tenant-isolated data</p>
            </div>
            <div>
              <p className="font-mono text-2xl font-semibold text-purple-400 tabular-nums">4-Factor</p>
              <p className="text-xs text-slate-400 mt-1">Risk prioritization model</p>
            </div>
            <div>
              <p className="font-mono text-2xl font-semibold text-white tabular-nums">PDF/CSV</p>
              <p className="text-xs text-slate-400 mt-1">Audit-ready reports</p>
            </div>
          </div>
        </div>

        <p className="text-xs text-slate-400">
          Authorized Security Operations Platform · Strict Asset Verification Enforced
        </p>
      </div>

      <div className="lg:col-span-6 flex items-center justify-center px-6 py-12 bg-white">
        <div className="w-full max-w-md space-y-8">
          <div className="lg:hidden flex items-center gap-2.5">
            <span className="flex h-9 w-9 items-center justify-center rounded-md bg-cyan-600 text-white">
              <Shield className="h-4 w-4" />
            </span>
            <span className="font-display text-lg font-bold text-slate-900">VulnTrack SaaS</span>
          </div>

          <div>
            <h1 className="font-display text-2xl font-bold text-slate-900">Sign in to your workspace</h1>
            <p className="text-sm text-slate-600 mt-1.5">
              Access your organization security dashboard, assets, and risk reports.
            </p>
          </div>

          <form onSubmit={handleSubmit} className="space-y-5">
            <div>
              <label htmlFor="login-email" className="block text-sm font-medium text-slate-700 mb-1.5">
                Work Email
              </label>
              <div className="relative">
                <Mail className="h-4 w-4 text-slate-400 absolute left-3.5 top-3" />
                <input
                  id="login-email"
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="analyst@organization.com"
                  className="w-full rounded-md border border-slate-300 bg-white pl-10 pr-3.5 py-2.5 text-sm text-slate-900 focus:border-cyan-600 focus:outline-none focus:ring-2 focus:ring-cyan-600/20"
                />
              </div>
            </div>

            <div>
              <label htmlFor="login-password" className="block text-sm font-medium text-slate-700 mb-1.5">
                Password
              </label>
              <div className="relative">
                <Lock className="h-4 w-4 text-slate-400 absolute left-3.5 top-3" />
                <input
                  id="login-password"
                  type="password"
                  required
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Enter your password"
                  className="w-full rounded-md border border-slate-300 bg-white pl-10 pr-3.5 py-2.5 text-sm text-slate-900 focus:border-cyan-600 focus:outline-none focus:ring-2 focus:ring-cyan-600/20"
                />
              </div>
            </div>

            <button
              type="submit"
              disabled={submitting}
              className="flex w-full items-center justify-center gap-2 rounded-md bg-[#0F172A] px-4 py-2.5 text-sm font-medium text-white hover:bg-slate-800 disabled:opacity-60 transition-colors"
            >
              <span>{submitting ? 'Signing in...' : 'Sign In'}</span>
              <ArrowRight className="h-4 w-4" />
            </button>
          </form>

          <div className="border-t border-slate-200 pt-6 text-sm text-slate-600">
            New to VulnTrack?{' '}
            <Link to="/register" className="font-medium text-cyan-700 hover:text-cyan-800 underline underline-offset-2">
              Create an organization account
            </Link>
          </div>
        </div>
      </div>
    </div>
  );
}
