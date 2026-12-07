import axios from "axios";
import { VirusTotalResult } from "../types";

/**
 * Queries VirusTotal v3 domain endpoint.
 * Requires a VirusTotal API key (https://docs.virustotal.com/reference/domain-info).
 */
export async function queryVirusTotal(
  domain: string,
  apiKey: string | undefined,
  timeoutMs: number
): Promise<VirusTotalResult> {
  if (!apiKey) {
    return { queried: false, error: "No VIRUSTOTAL_API_KEY provided" };
  }

  try {
    const url = `https://www.virustotal.com/api/v3/domains/${encodeURIComponent(domain)}`;
    const { data } = await axios.get(url, {
      headers: { "x-apikey": apiKey },
      timeout: timeoutMs,
    });

    const attrs = data?.data?.attributes ?? {};

    return {
      queried: true,
      reputation: attrs.reputation,
      categories: attrs.categories,
      lastAnalysisStats: attrs.last_analysis_stats,
      lastDnsRecords: (attrs.last_dns_records ?? []).map((r: any) => ({
        type: r.type,
        value: r.value,
      })),
    };
  } catch (err: any) {
    return {
      queried: true,
      error: formatAxiosError(err),
    };
  }
}

function formatAxiosError(err: any): string {
  if (err.response) {
    return `HTTP ${err.response.status}: ${JSON.stringify(err.response.data)}`;
  }
  return err.message ?? String(err);
}
