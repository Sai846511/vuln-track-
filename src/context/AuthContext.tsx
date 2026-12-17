import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from 'react';
import { apiRequest, setAuthToken } from '../api/client';
import type { Organization, User } from '../types/api';

interface AuthResponse {
  access_token: string;
  user: User;
  organization: Organization | null;
}

interface AuthContextValue {
  user: User | null;
  organization: Organization | null;
  loading: boolean;
  login: (email: string, password: string) => Promise<void>;
  register: (payload: {
    full_name: string;
    email: string;
    password: string;
    job_title?: string;
    organization_name?: string;
  }) => Promise<void>;
  setupOrganization: (payload: { name: string; domain: string; industry: string }) => Promise<void>;
  logout: () => Promise<void>;
  refreshSession: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [organization, setOrganization] = useState<Organization | null>(null);
  const [loading, setLoading] = useState(true);

  const applySession = useCallback((data: AuthResponse) => {
    setAuthToken(data.access_token);
    setUser(data.user);
    setOrganization(data.organization);
  }, []);

  const refreshSession = useCallback(async () => {
    try {
      const data = await apiRequest<AuthResponse>('/auth/session');
      applySession(data);
    } catch {
      setAuthToken(null);
      setUser(null);
      setOrganization(null);
    }
  }, [applySession]);

  useEffect(() => {
    let active = true;
    (async () => {
      try {
        const data = await apiRequest<AuthResponse>('/auth/session');
        if (active) applySession(data);
      } catch {
        if (active) {
          setAuthToken(null);
          setUser(null);
          setOrganization(null);
        }
      } finally {
        if (active) setLoading(false);
      }
    })();
    return () => {
      active = false;
    };
  }, [applySession]);

  const login = useCallback(
    async (email: string, password: string) => {
      const data = await apiRequest<AuthResponse>('/auth/login', {
        method: 'POST',
        body: JSON.stringify({ email, password }),
      });
      applySession(data);
    },
    [applySession]
  );

  const register = useCallback(
    async (payload: {
      full_name: string;
      email: string;
      password: string;
      job_title?: string;
      organization_name?: string;
    }) => {
      const data = await apiRequest<AuthResponse>('/auth/register', {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      applySession(data);
    },
    [applySession]
  );

  const setupOrganization = useCallback(
    async (payload: { name: string; domain: string; industry: string }) => {
      const data = await apiRequest<AuthResponse>('/organizations/setup', {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      applySession(data);
    },
    [applySession]
  );

  const logout = useCallback(async () => {
    try {
      await apiRequest('/auth/logout', { method: 'POST' });
    } finally {
      setAuthToken(null);
      setUser(null);
      setOrganization(null);
    }
  }, []);

  return (
    <AuthContext.Provider
      value={{
        user,
        organization,
        loading,
        login,
        register,
        setupOrganization,
        logout,
        refreshSession,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used inside AuthProvider');
  return ctx;
}
