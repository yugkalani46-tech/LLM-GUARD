const API_BASE = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";

export function getStoredToken(): string | null {
  if (typeof window === "undefined") return null;
  return localStorage.getItem("lg_token");
}

export function setStoredToken(token: string | null): void {
  if (typeof window === "undefined") return;
  if (token) localStorage.setItem("lg_token", token);
  else localStorage.removeItem("lg_token");
}

export function getStoredRefreshToken(): string | null {
  if (typeof window === "undefined") return null;
  return localStorage.getItem("lg_refresh_token");
}

export function setStoredRefreshToken(token: string | null): void {
  if (typeof window === "undefined") return;
  if (token) localStorage.setItem("lg_refresh_token", token);
  else localStorage.removeItem("lg_refresh_token");
}

export class ApiError extends Error {
  status: number;
  code: string;
  requestId?: string;

  constructor(status: number, code: string, message: string, requestId?: string) {
    super(message);
    this.status = status;
    this.code = code;
    this.requestId = requestId;
  }
}

async function tryRefreshAccessToken(): Promise<string | null> {
  const rt = getStoredRefreshToken();
  if (!rt) return null;
  try {
    const res = await fetch(`${API_BASE}/v1/auth/refresh`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ refresh_token: rt }),
      cache: "no-store",
    });
    if (!res.ok) {
      setStoredToken(null);
      setStoredRefreshToken(null);
      return null;
    }
    const data = await res.json();
    if (data.access_token && data.refresh_token) {
      setStoredToken(data.access_token);
      setStoredRefreshToken(data.refresh_token);
      return data.access_token as string;
    }
    return null;
  } catch {
    return null;
  }
}

export async function apiFetch<T>(
  path: string,
  options: RequestInit & { token?: string | null } = {},
  _retried = false
): Promise<T> {
  const token = options.token !== undefined ? options.token : getStoredToken();
  const headers = new Headers(options.headers || {});
  if (!headers.has("Content-Type") && options.body) {
    headers.set("Content-Type", "application/json");
  }
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }

  const res = await fetch(`${API_BASE}${path}`, {
    ...options,
    headers,
    cache: "no-store",
  });

  if (res.status === 401 && !_retried && options.token === undefined) {
    const newToken = await tryRefreshAccessToken();
    if (newToken) {
      return apiFetch<T>(path, { ...options, token: newToken }, true);
    }
  }

  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const err = data?.error || {};
    throw new ApiError(
      res.status,
      err.code || `http_${res.status}`,
      err.message || `Request failed with status ${res.status}`,
      data?.request_id
    );
  }
  return data as T;
}

export { API_BASE };
