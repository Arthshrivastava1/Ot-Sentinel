import type { NextConfig } from "next";
import { PHASE_DEVELOPMENT_SERVER } from "next/constants";

export default function nextConfig(phase: string): NextConfig {
  const config: NextConfig = {
    reactStrictMode: true,
    agentRules: false,
  };

  if (phase === PHASE_DEVELOPMENT_SERVER) {
    const apiTarget = process.env.OT_SENTINEL_API_URL ?? "http://127.0.0.1:8001";
    config.rewrites = async () => [
      {
        source: "/api/v1/:path*",
        destination: `${apiTarget}/api/v1/:path*`,
      },
    ];
  }

  return config;
}
