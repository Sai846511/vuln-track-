import { useState, type FormEvent } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { Building2, Lock, Mail, Shield, User, Briefcase, ArrowRight } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';

export function RegisterPage() {
  const { register } = useAuth();
  const { notifyError, notifySuccess } = useToast();
  const navigate = useNavigate();

  const [fullName, setFullName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [jobTitle, setJobTitle] = useState('Security Engineer');
  const [organizationName, setOrganizationName] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    try {
      await register({
        full_name: fullName,
        email,
        password,
        job_title: jobTitle,
        organization_name: organizationName.trim() || undefined,
      });
      notifySuccess('Account created successfully.');
      navigate(organizationName.trim() ? '/dashboard' : '/org-setup');
    } catch (err) {
      notifyError((err as Error).message || 'Registration failed.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen grid lg:grid-cols-12 bg-slate-50">
      <div className="hidden lg:flex lg:col-span-5 flex-col justify-between bg-[#0F172A] text-white p-12">
        <div className="flex items-center gap-3">
          <span className="flex h-10 w-10 items-center justify-center rounded-md bg-cyan-600 text-white">
            <Shield className="h-5 w-5" />
          </span>
          <span className="font-display text-xl font-bold tracking-tight">VulnTrack SaaS</span>
        </div>

        <div className="space-y-5 max-w-md">
          <h2 className="font-display text-3xl font-bold leading-tight text-balance">
            Launch your isolated security tenant in under a minute.
          </h2>
          <p className="text-sm text-slate-300 leading-relaxed">
            Every organization receives dedicated data isolation, role-based team controls, authorized target verification, and automated risk prioritization.
          </p>
        </div>

        <p className="text-xs text-slate-400">
          Role-Based Access Control · Bcrypt Password Hashing · JWT Auth
        </p>
      </div>

      <div className="lg:col-span-7 flex items-center justify-center px-6 py-12 bg-white">
        <div className="w-full max-w-lg space-y-7">
          <div>
            <h1 className="font-display text-2xl font-bold text-slate-900">Create your VulnTrack account</h1>
            <p className="text-sm text-slate-600 mt-1.5">
              Provide an organization name now or configure your tenant in the next step.
            </p>
          </div>

          <form onSubmit={handleSubmit} className="space-y-4">
            <div className="grid sm:grid-cols-2 gap-4">
              <div>
                <label htmlFor="reg-name" className="block text-sm font-medium text-slate-700 mb-1.5">
                  Full Name
                </label>
                <div className="relative">
                  <User className="h-4 w-4 text-slate-400 absolute left-3.5 top-3" />
                  <input
                    id="reg-name"
                    type="text"
                    required
                    minLength={2}
                    value={fullName}
                    onChange={(e) => setFullName(e.target.value)}
                    placeholder="Priya Sharma"
                    className="w-full rounded-md border border-slate-300 pl-10 pr-3.5 py-2.5 text-sm focus:border-cyan-600 focus:outline-none focus:ring-2 focus:ring-cyan-600/20"
                  />
                </div>
              </div>

              <div>
                <label htmlFor="reg-title" className="block text-sm font-medium text-slate-700 mb-1.5">
                  Job Title
                </label>
                <div className="relative">
                  <Briefcase className="h-4 w-4 text-slate-400 absolute left-3.5 top-3" />
                  <input
                    id="reg-title"
                    type="text"
                    value={jobTitle}
                    onChange={(e) => setJobTitle(e.target.value)}
                    placeholder="Security Lead"
                    className="w-full rounded-md border border-slate-300 pl-10 pr-3.5 py-2.5 text-sm focus:border-cyan-600 focus:outline-none focus:ring-2 focus:ring-cyan-600/20"
                  />
                </div>
              </div>
            </div>

            <div>
              <label htmlFor="reg-email" className="block text-sm font-medium text-slate-700 mb-1.5">
                Email Address
              </label>
              <div className="relative">
                <Mail className="h-4 w-4 text-slate-400 absolute left-3.5 top-3" />
                <input
                  id="reg-email"
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="priya@acme-security.com"
                  className="w-full rounded-md border border-slate-300 pl-10 pr-3.5 py-2.5 text-sm focus:border-cyan-600 focus:outline-none focus:ring-2 focus:ring-cyan-600/20"
                />
              </div>
            </div>

            <div>
              <label htmlFor="reg-password" className="block text-sm font-medium text-slate-700 mb-1.5">
                Password (minimum 8 characters)
              </label>
              <div className="relative">
                <Lock className="h-4 w-4 text-slate-400 absolute left-3.5 top-3" />
                <input
                  id="reg-password"
                  type="password"
                  required
                  minLength={8}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Create a strong password"
                  className="w-full rounded-md border border-slate-300 pl-10 pr-3.5 py-2.5 text-sm focus:border-cyan-600 focus:outline-none focus:ring-2 focus:ring-cyan-600/20"
                />
              </div>
            </div>

            <div>
              <label htmlFor="reg-org" className="block text-sm font-medium text-slate-700 mb-1.5">
                Organization Name (optional — leave blank to configure on next screen)
              </label>
              <div className="relative">
                <Building2 className="h-4 w-4 text-slate-400 absolute left-3.5 top-3" />
                <input
                  id="reg-org"
                  type="text"
                  value={organizationName}
                  onChange={(e) => setOrganizationName(e.target.value)}
                  placeholder="Acme Cyber Defense"
                  className="w-full rounded-md border border-slate-300 pl-10 pr-3.5 py-2.5 text-sm focus:border-cyan-600 focus:outline-none focus:ring-2 focus:ring-cyan-600/20"
                />
              </div>
            </div>

            <button
              type="submit"
              disabled={submitting}
              className="flex w-full items-center justify-center gap-2 rounded-md bg-[#0F172A] px-4 py-2.5 text-sm font-medium text-white hover:bg-slate-800 disabled:opacity-60 transition-colors"
            >
              <span>{submitting ? 'Creating account...' : 'Create Account'}</span>
              <ArrowRight className="h-4 w-4" />
            </button>
          </form>

          <div className="border-t border-slate-200 pt-5 text-sm text-slate-600">
            Already registered?{' '}
            <Link to="/login" className="font-medium text-cyan-700 hover:text-cyan-800 underline underline-offset-2">
              Sign in here
            </Link>
          </div>
        </div>
      </div>
    </div>
  );
}
