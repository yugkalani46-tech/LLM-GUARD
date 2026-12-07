import type { NextConfig } from "next";

const BACKEND_URL = process.env.BACKEND_INTERNAL_URL || "http://127.0.0.1:8000";

const nextConfig: NextConfig = {
  reactStrictMode: true,
  async rewrites() {
    return [
      { source: "/v1/:path*", destination: `${BACKEND_URL}/v1/:path*` },
      { source: "/health", destination: `${BACKEND_URL}/health` },
      { source: "/ready", destination: `${BACKEND_URL}/ready` },
      { source: "/status", destination: `${BACKEND_URL}/status` },
    ];
  },
};

export default nextConfig;
