import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { Building2, KeyRound, UserPlus, Users } from 'lucide-react';
import { apiRequest } from '../api/client';
import { LayoutShell } from '../components/LayoutShell';
import { useAuth } from '../context/AuthContext';
import { useToast } from '../context/ToastContext';
import type { User } from '../types/api';

export function SettingsPage() {
  const { user, organization, refreshSession } = useAuth();
  const { notifyError, notifySuccess } = useToast();

  const [fullName, setFullName] = useState(user?.full_name || '');
  const [jobTitle, setJobTitle] = useState(user?.job_title || '');
  const [savingProfile, setSavingProfile] = useState(false);

  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [savingPass, setSavingPass] = useState(false);

  const [members, setMembers] = useState<User[]>([]);
  const [newMemberName, setNewMemberName] = useState('');
  const [newMemberEmail, setNewMemberEmail] = useState('');
  const [newMemberPassword, setNewMemberPassword] = useState('');
  const [newMemberRole, setNewMemberRole] = useState<User['role']>('analyst');
  const [addingMember, setAddingMember] = useState(false);

  const loadMembers = useCallback(async () => {
    try {
      const res = await apiRequest<{ members: User[] }>('/organizations/members');
      setMembers(res.members);
    } catch {
      // ignore if viewer or not loaded
    }
  }, []);

  useEffect(() => {
    loadMembers();
  }, [loadMembers]);

  const handleProfileSave = async (e: FormEvent) => {
    e.preventDefault();
    setSavingProfile(true);
    try {
      await apiRequest('/auth/me', {
        method: 'PATCH',
        body: JSON.stringify({ full_name: fullName, job_title: jobTitle }),
      });
      await refreshSession();
      notifySuccess('Profile updated.');
    } catch (err) {
      notifyError((err as Error).message || 'Failed to update profile.');
    } finally {
      setSavingProfile(false);
    }
  };

  const handlePasswordChange = async (e: FormEvent) => {
    e.preventDefault();
    setSavingPass(true);
    try {
      await apiRequest('/auth/change-password', {
        method: 'POST',
        body: JSON.stringify({ current_password: currentPassword, new_password: newPassword }),
      });
      setCurrentPassword('');
      setNewPassword('');
      notifySuccess('Password changed successfully.');
    } catch (err) {
      notifyError((err as Error).message || 'Unable to change password.');
    } finally {
      setSavingPass(false);
    }
  };

  const handleAddMember = async (e: FormEvent) => {
    e.preventDefault();
    setAddingMember(true);
    try {
      await apiRequest('/organizations/members', {
        method: 'POST',
        body: JSON.stringify({
          full_name: newMemberName,
          email: newMemberEmail,
          password: newMemberPassword,
          role: newMemberRole,
        }),
      });
      setNewMemberName('');
      setNewMemberEmail('');
      setNewMemberPassword('');
      notifySuccess('Organization team member created.');
      await loadMembers();
    } catch (err) {
      notifyError((err as Error).message || 'Unable to add member.');
    } finally {
      setAddingMember(false);
    }
  };

  const handleRoleChange = async (memberId: string, role: User['role']) => {
    try {
      await apiRequest(`/organizations/members/${memberId}/role`, {
        method: 'PATCH',
        body: JSON.stringify({ role }),
      });
      notifySuccess('Member role updated.');
      await loadMembers();
    } catch (err) {
      notifyError((err as Error).message || 'Unable to change role.');
    }
  };

  return (
    <LayoutShell title="Profile & Organization Settings">
      <div className="space-y-6">
        <div className="grid lg:grid-cols-2 gap-6">
          {/* Profile Form */}
          <div className="rounded-lg border border-slate-200 bg-white p-6 space-y-4">
            <h2 className="font-display text-base font-semibold text-slate-900">User Profile</h2>
            <form onSubmit={handleProfileSave} className="space-y-4">
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">Email</label>
                <input
                  type="email"
                  disabled
                  value={user?.email || ''}
                  className="w-full rounded-md border border-slate-200 bg-slate-50 px-3 py-2 text-sm text-slate-500"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">Full Name</label>
                <input
                  type="text"
                  required
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                  className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">Job Title</label>
                <input
                  type="text"
                  value={jobTitle}
                  onChange={(e) => setJobTitle(e.target.value)}
                  className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
                />
              </div>
              <button
                type="submit"
                disabled={savingProfile}
                className="rounded-md bg-[#0F172A] px-4 py-2 text-sm font-medium text-white hover:bg-slate-800 disabled:opacity-60"
              >
                {savingProfile ? 'Saving...' : 'Save Profile'}
              </button>
            </form>
          </div>

          {/* Password Change + Org Summary */}
          <div className="space-y-6">
            <div className="rounded-lg border border-slate-200 bg-white p-6 space-y-4">
              <div className="flex items-center gap-2">
                <KeyRound className="h-4 w-4 text-purple-700" />
                <h2 className="font-display text-base font-semibold text-slate-900">Change Password</h2>
              </div>
              <form onSubmit={handlePasswordChange} className="space-y-3">
                <input
                  type="password"
                  required
                  value={currentPassword}
                  onChange={(e) => setCurrentPassword(e.target.value)}
                  placeholder="Current password"
                  className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
                />
                <input
                  type="password"
                  required
                  minLength={8}
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  placeholder="New password (min 8 characters)"
                  className="w-full rounded-md border border-slate-300 px-3 py-2 text-sm"
                />
                <button
                  type="submit"
                  disabled={savingPass}
                  className="rounded-md border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-800 hover:bg-slate-50 disabled:opacity-60"
                >
                  {savingPass ? 'Updating...' : 'Update Password'}
                </button>
              </form>
            </div>

            <div className="rounded-lg border border-slate-200 bg-white p-6 space-y-2 text-sm">
              <div className="flex items-center gap-2">
                <Building2 className="h-4 w-4 text-cyan-700" />
                <h2 className="font-display text-base font-semibold text-slate-900">Tenant Organization</h2>
              </div>
              <p className="text-slate-700 font-medium">{organization?.name}</p>
              <p className="text-xs text-slate-500 font-mono">
                Domain: {organization?.domain} · Tenant ID: {organization?.id}
              </p>
              <p className="text-xs text-slate-500">Industry: {organization?.industry}</p>
            </div>
          </div>
        </div>

        {/* Organization Team & RBAC */}
        <div className="rounded-lg border border-slate-200 bg-white overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-200 flex items-center justify-between">
            <div className="flex items-center gap-2">
              <Users className="h-4 w-4 text-slate-700" />
              <h2 className="font-display text-base font-semibold text-slate-900">Organization Team & Roles</h2>
            </div>
            <span className="text-xs font-mono text-slate-500 tabular-nums">{members.length} members</span>
          </div>

          {user?.role === 'org_admin' && (
            <form
              onSubmit={handleAddMember}
              className="p-5 border-b border-slate-200 bg-slate-50 grid sm:grid-cols-5 gap-3 items-end"
            >
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">Full Name</label>
                <input
                  type="text"
                  required
                  value={newMemberName}
                  onChange={(e) => setNewMemberName(e.target.value)}
                  placeholder="Rohan Mehta"
                  className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-xs"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">Email</label>
                <input
                  type="email"
                  required
                  value={newMemberEmail}
                  onChange={(e) => setNewMemberEmail(e.target.value)}
                  placeholder="rohan@org.com"
                  className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-xs"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">Initial Password</label>
                <input
                  type="password"
                  required
                  minLength={8}
                  value={newMemberPassword}
                  onChange={(e) => setNewMemberPassword(e.target.value)}
                  placeholder="Min 8 chars"
                  className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-xs"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">Role</label>
                <select
                  value={newMemberRole}
                  onChange={(e) => setNewMemberRole(e.target.value as User['role'])}
                  className="w-full rounded-md border border-slate-300 bg-white px-3 py-2 text-xs"
                >
                  <option value="analyst">Analyst</option>
                  <option value="viewer">Viewer</option>
                  <option value="org_admin">Org Admin</option>
                </select>
              </div>
              <button
                type="submit"
                disabled={addingMember}
                className="inline-flex items-center justify-center gap-1.5 rounded-md bg-[#0F172A] px-3 py-2 text-xs font-medium text-white hover:bg-slate-800 disabled:opacity-60"
              >
                <UserPlus className="h-3.5 w-3.5 text-cyan-400" />
                <span>{addingMember ? 'Adding...' : 'Add Member'}</span>
              </button>
            </form>
          )}

          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="bg-slate-50 text-xs text-slate-500 border-b border-slate-200">
                <tr>
                  <th className="px-6 py-3 font-medium">Name</th>
                  <th className="px-4 py-3 font-medium">Email</th>
                  <th className="px-4 py-3 font-medium">Job Title</th>
                  <th className="px-6 py-3 font-medium text-right">Role</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {members.map((m) => (
                  <tr key={m.id}>
                    <td className="px-6 py-3 font-medium text-slate-900">{m.full_name}</td>
                    <td className="px-4 py-3 font-mono text-xs text-slate-600">{m.email}</td>
                    <td className="px-4 py-3 text-xs text-slate-600">{m.job_title}</td>
                    <td className="px-6 py-3 text-right">
                      {user?.role === 'org_admin' && m.id !== user.id ? (
                        <select
                          value={m.role}
                          onChange={(e) => handleRoleChange(m.id, e.target.value as User['role'])}
                          className="rounded border border-slate-300 bg-white px-2.5 py-1 text-xs"
                        >
                          <option value="org_admin">Org Admin</option>
                          <option value="analyst">Analyst</option>
                          <option value="viewer">Viewer</option>
                        </select>
                      ) : (
                        <span className="text-xs font-medium text-slate-700 capitalize">
                          {m.role.replace(/_/g, ' ')}
                        </span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </LayoutShell>
  );
}
