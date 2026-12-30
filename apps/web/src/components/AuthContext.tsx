"use client";

import React, { createContext, useCallback, useContext, useEffect, useState } from "react";
import { apiFetch } from "@/lib/api";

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

export interface RegisterResult {
  requiresVerification: boolean;
  email: string;
  message: string;
}

interface AuthContextValue {
  user: AuthUser | null;
  workspace: AuthWorkspace | null;
  loading: boolean;
  login: (email: string, password: string) => Promise<void>;
  register: (
    email: string,
    name: string,
    password: string,
    workspaceName?: string
  ) => Promise<RegisterResult>;
  verifyEmail: (email: string, otp: string) => Promise<string>;
  resendOtp: (email: string, purpose: "email_verify" | "password_reset") => Promise<string>;
  forgotPassword: (email: string) => Promise<string>;
  resetPassword: (email: string, otp: string, newPassword: string) => Promise<void>;
  logout: () => Promise<void>;
  hasPermission: (perm: string) => boolean;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [user, setUser] = useState<AuthUser | null>(null);
  const [workspace, setWorkspace] = useState<AuthWorkspace | null>(null);
  const [loading, setLoading] = useState(true);

  const loadSession = useCallback(async () => {
    try {
      const data = await apiFetch<{ user: AuthUser; workspace: AuthWorkspace }>("/v1/auth/me");
      setUser(data.user);
      setWorkspace(data.workspace);
    } catch {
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
    const data = await apiFetch<{ user: AuthUser; workspace: AuthWorkspace }>("/v1/auth/login", {
      method: "POST",
      token: null,
      body: JSON.stringify({ email, password }),
    });
    setUser(data.user);
    setWorkspace(data.workspace);
  };

  const register = async (
    email: string,
    name: string,
    password: string,
    workspaceName?: string
  ): Promise<RegisterResult> => {
    const data = await apiFetch<{
      requires_verification?: boolean;
      email?: string;
      message?: string;
      user?: AuthUser;
      workspace?: AuthWorkspace;
    }>("/v1/auth/register", {
      method: "POST",
      token: null,
      body: JSON.stringify({ email, name, password, workspace_name: workspaceName || undefined }),
    });
    if (data.user && data.workspace && !data.requires_verification) {
      setUser(data.user);
      setWorkspace(data.workspace);
      return {
        requiresVerification: false,
        email: data.user.email,
        message: data.message || "Account created.",
      };
    }
    return {
      requiresVerification: true,
      email: data.email || email,
      message:
        data.message ||
        "Verification code sent. Enter the 6-digit OTP to verify your email and create your account.",
    };
  };

  const verifyEmail = async (email: string, otp: string): Promise<string> => {
    const data = await apiFetch<{ message: string }>("/v1/auth/verify-email", {
      method: "POST",
      token: null,
      body: JSON.stringify({ email, otp }),
    });
    return data.message || "Email verified successfully. You may now sign in.";
  };

  const resendOtp = async (
    email: string,
    purpose: "email_verify" | "password_reset"
  ): Promise<string> => {
    const data = await apiFetch<{ message: string }>("/v1/auth/resend-otp", {
      method: "POST",
      token: null,
      body: JSON.stringify({ email, purpose }),
    });
    return data.message || "Verification code sent.";
  };

  const forgotPassword = async (email: string): Promise<string> => {
    const data = await apiFetch<{ message: string }>("/v1/auth/forgot-password", {
      method: "POST",
      token: null,
      body: JSON.stringify({ email }),
    });
    return data.message || "If a verified account exists, a recovery code has been sent.";
  };

  const resetPassword = async (email: string, otp: string, newPassword: string): Promise<void> => {
    await apiFetch("/v1/auth/reset-password", {
      method: "POST",
      token: null,
      body: JSON.stringify({ email, otp, new_password: newPassword }),
    });
  };

  const logout = async () => {
    await apiFetch("/v1/auth/logout", {
      method: "POST",
      body: JSON.stringify({}),
    }).catch(() => {});
    setUser(null);
    setWorkspace(null);
  };

  const hasPermission = useCallback(
    (perm: string) => user?.permissions?.includes(perm) ?? false,
    [user]
  );

  return (
    <AuthContext.Provider
      value={{
        user,
        workspace,
        loading,
        login,
        register,
        verifyEmail,
        resendOtp,
        forgotPassword,
        resetPassword,
        logout,
        hasPermission,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used inside AuthProvider");
  return ctx;
}
