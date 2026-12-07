import axios from "axios";
import { ShodanResult, ShodanHost } from "../types";

/**
 * Queries Shodan's host search for hosts whose hostname matches the domain.
 * Requires a Shodan API key (https://developer.shodan.io/api).
 * Docs: https://developer.shodan.io/api/search-filters (hostname: filter)
 */
export async function queryShodan(
  domain: string,
  apiKey: string | undefined,
  timeoutMs: number
): Promise<ShodanResult> {
  if (!apiKey) {
    return { queried: false, error: "No SHODAN_API_KEY provided", hosts: [] };
  }

  try {
    const url = "https://api.shodan.io/shodan/host/search";
    const { data } = await axios.get(url, {
      params: {
        key: apiKey,
        query: `hostname:${domain}`,
      },
      timeout: timeoutMs,
    });

    const hosts: ShodanHost[] = (data.matches ?? []).map((m: any) => ({
      ip_str: m.ip_str,
      port: m.port,
      org: m.org,
      os: m.os ?? null,
      hostnames: m.hostnames ?? [],
      product: m.product,
      version: m.version,
      transport: m.transport,
      timestamp: m.timestamp,
      vulns: m.vulns ? Object.keys(m.vulns) : [],
    }));

    return {
      queried: true,
      totalResults: data.total ?? hosts.length,
      hosts,
    };
  } catch (err: any) {
    return {
      queried: true,
      error: formatAxiosError(err),
      hosts: [],
    };
  }
}

function formatAxiosError(err: any): string {
  if (err.response) {
    return `HTTP ${err.response.status}: ${JSON.stringify(err.response.data)}`;
  }
  return err.message ?? String(err);
}
