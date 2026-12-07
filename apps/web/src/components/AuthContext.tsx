"use client";

import React, { createContext, useCallback, useContext, useEffect, useState } from "react";
import {
  apiFetch,
  getStoredRefreshToken,
  getStoredToken,
  setStoredRefreshToken,
  setStoredToken,
} from "@/lib/api";

export interface AuthUser {
  id: string;
  email: string;
  name: string;
  email_verified?: boolean;
  role: string;
  permissions: string[];
}

export interface AuthWorkspace {
  id: string;
  name: string;
  slug: string;
}

interface AuthContextValue {
  user: AuthUser | null;
  workspace: AuthWorkspace | null;
  loading: boolean;
  login: (email: string, password: string) => Promise<void>;
  register: (email: string, name: string, password: string, workspaceName?: string) => Promise<void>;
  logout: () => Promise<void>;
  hasPermission: (perm: string) => boolean;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [user, setUser] = useState<AuthUser | null>(null);
  const [workspace, setWorkspace] = useState<AuthWorkspace | null>(null);
  const [loading, setLoading] = useState(true);

  const loadSession = useCallback(async () => {
    const token = getStoredToken();
    if (!token) {
      setLoading(false);
      return;
    }
    try {
      const data = await apiFetch<{ user: AuthUser; workspace: AuthWorkspace }>("/v1/auth/me");
      setUser(data.user);
      setWorkspace(data.workspace);
    } catch {
      setStoredToken(null);
      setStoredRefreshToken(null);
      setUser(null);
      setWorkspace(null);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadSession();
  }, [loadSession]);

  const login = async (email: string, password: string) => {
    const data = await apiFetch<{
      access_token: string;
      refresh_token: string;
      user: AuthUser;
      workspace: AuthWorkspace;
    }>("/v1/auth/login", {
      method: "POST",
      token: null,
      body: JSON.stringify({ email, password }),
    });
    setStoredToken(data.access_token);
    setStoredRefreshToken(data.refresh_token);
    setUser(data.user);
    setWorkspace(data.workspace);
  };

  const register = async (email: string, name: string, password: string, workspaceName?: string) => {
    const data = await apiFetch<{
      access_token: string;
      refresh_token: string;
      user: AuthUser;
      workspace: AuthWorkspace;
    }>("/v1/auth/register", {
      method: "POST",
      token: null,
      body: JSON.stringify({ email, name, password, workspace_name: workspaceName || undefined }),
    });
    setStoredToken(data.access_token);
    setStoredRefreshToken(data.refresh_token);
    setUser(data.user);
    setWorkspace(data.workspace);
  };

  const logout = async () => {
    const rt = getStoredRefreshToken();
    if (rt) {
      await apiFetch("/v1/auth/logout", {
        method: "POST",
        token: null,
        body: JSON.stringify({ refresh_token: rt }),
      }).catch(() => {});
    }
    setStoredToken(null);
    setStoredRefreshToken(null);
    setUser(null);
    setWorkspace(null);
  };

  const hasPermission = (perm: string) => {
    return user?.permissions?.includes(perm) ?? false;
  };

  return (
    <AuthContext.Provider value={{ user, workspace, loading, login, register, logout, hasPermission }}>
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used inside AuthProvider");
  return ctx;
}
