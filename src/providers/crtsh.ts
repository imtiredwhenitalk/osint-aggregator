import axios from "axios";
import { CrtShResult, CrtShCertificate } from "../types";

/**
 * Queries crt.sh (Certificate Transparency logs) for certificates issued
 * for the domain and its subdomains. No API key required.
 * https://crt.sh/?q=example.com&output=json
 */
export async function queryCrtSh(
  domain: string,
  timeoutMs: number
): Promise<CrtShResult> {
  try {
    const url = "https://crt.sh/";
    const { data } = await axios.get(url, {
      params: { q: `%.${domain}`, output: "json" },
      timeout: timeoutMs,
      // crt.sh can return invalid JSON (duplicate concatenated objects) on
      // some mirrors; axios + content-type json handles the common case.
    });

    const rows: any[] = Array.isArray(data) ? data : [];

    const certificates: CrtShCertificate[] = rows.map((r) => ({
      id: r.id,
      nameValue: r.name_value,
      issuerName: r.issuer_name,
      notBefore: r.not_before,
      notAfter: r.not_after,
    }));

    const subdomainSet = new Set<string>();
    for (const cert of certificates) {
      for (const name of cert.nameValue.split("\n")) {
        const clean = name.trim().toLowerCase();
        if (clean.endsWith(domain.toLowerCase())) {
          subdomainSet.add(clean);
        }
      }
    }

    return {
      queried: true,
      certificates,
      subdomains: Array.from(subdomainSet).sort(),
    };
  } catch (err: any) {
    return {
      queried: true,
      error: err.message ?? String(err),
      certificates: [],
      subdomains: [],
    };
  }
}
