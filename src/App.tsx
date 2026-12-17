import type { ReactNode } from 'react';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { AuthProvider, useAuth } from './context/AuthContext';
import { ToastProvider } from './context/ToastContext';
import { AssetsPage } from './pages/AssetsPage';
import { DashboardPage } from './pages/DashboardPage';
import { LoginPage } from './pages/LoginPage';
import { OrgSetupPage } from './pages/OrgSetupPage';
import { RegisterPage } from './pages/RegisterPage';
import { ReportsPage } from './pages/ReportsPage';
import { RiskPrioritizationPage } from './pages/RiskPrioritizationPage';
import { ScanDetailPage } from './pages/ScanDetailPage';
import { ScanHistoryPage } from './pages/ScanHistoryPage';
import { ScansPage } from './pages/ScansPage';
import { SettingsPage } from './pages/SettingsPage';
import { VulnerabilitiesPage } from './pages/VulnerabilitiesPage';

function FullScreenLoader() {
  return (
    <div className="min-h-screen bg-slate-50 flex items-center justify-center">
      <div className="text-center space-y-2">
        <div className="h-7 w-7 rounded-full border-2 border-cyan-600 border-t-transparent animate-spin mx-auto" />
        <p className="text-xs text-slate-500">Loading workspace...</p>
      </div>
    </div>
  );
}

function ProtectedTenantRoute({ children }: { children: ReactNode }) {
  const { user, organization, loading } = useAuth();
  if (loading) return <FullScreenLoader />;
  if (!user) return <Navigate to="/login" replace />;
  if (!organization && !user.organization_id) return <Navigate to="/org-setup" replace />;
  return <>{children}</>;
}

function SetupOnlyRoute({ children }: { children: ReactNode }) {
  const { user, organization, loading } = useAuth();
  if (loading) return <FullScreenLoader />;
  if (!user) return <Navigate to="/login" replace />;
  if (organization || user.organization_id) return <Navigate to="/dashboard" replace />;
  return <>{children}</>;
}

function PublicAuthRoute({ children }: { children: ReactNode }) {
  const { user, organization, loading } = useAuth();
  if (loading) return <FullScreenLoader />;
  if (user && (organization || user.organization_id)) return <Navigate to="/dashboard" replace />;
  if (user) return <Navigate to="/org-setup" replace />;
  return <>{children}</>;
}

export default function App() {
  return (
    <ToastProvider>
      <AuthProvider>
        <BrowserRouter>
          <Routes>
            <Route path="/login" element={<PublicAuthRoute><LoginPage /></PublicAuthRoute>} />
            <Route path="/register" element={<PublicAuthRoute><RegisterPage /></PublicAuthRoute>} />
            <Route path="/org-setup" element={<SetupOnlyRoute><OrgSetupPage /></SetupOnlyRoute>} />

            <Route path="/dashboard" element={<ProtectedTenantRoute><DashboardPage /></ProtectedTenantRoute>} />
            <Route path="/assets" element={<ProtectedTenantRoute><AssetsPage /></ProtectedTenantRoute>} />
            <Route path="/scans" element={<ProtectedTenantRoute><ScansPage /></ProtectedTenantRoute>} />
            <Route path="/vulnerabilities" element={<ProtectedTenantRoute><VulnerabilitiesPage /></ProtectedTenantRoute>} />
            <Route path="/risk-prioritization" element={<ProtectedTenantRoute><RiskPrioritizationPage /></ProtectedTenantRoute>} />
            <Route path="/scan-history" element={<ProtectedTenantRoute><ScanHistoryPage /></ProtectedTenantRoute>} />
            <Route path="/scan-history/:scanId" element={<ProtectedTenantRoute><ScanDetailPage /></ProtectedTenantRoute>} />
            <Route path="/reports" element={<ProtectedTenantRoute><ReportsPage /></ProtectedTenantRoute>} />
            <Route path="/settings" element={<ProtectedTenantRoute><SettingsPage /></ProtectedTenantRoute>} />

            <Route path="*" element={<Navigate to="/dashboard" replace />} />
          </Routes>
        </BrowserRouter>
      </AuthProvider>
    </ToastProvider>
  );
}
