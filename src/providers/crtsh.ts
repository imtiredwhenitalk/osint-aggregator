import axios from "axios";
import { CrtShCertificate, CrtShHostname, CrtShResult } from "../types";

const CRTSH_ATTEMPTS = 3;
const CRTSH_RETRY_DELAY_MS = 500;
const CERTSPOTTER_URL = "https://api.certspotter.com/v1/issuances";

/**
 * Queries crt.sh (Certificate Transparency logs) for certificates issued
 * for the domain and its subdomains. No API key required.
 * https://crt.sh/?q=example.com&output=json
 */
export async function queryCrtSh(
  domain: string,
  timeoutMs: number
): Promise<CrtShResult> {
  const normalizedDomain = normalizeDomain(domain);
  if (!isValidDomain(normalizedDomain)) {
    return emptyResult("Invalid domain name");
  }

  let crtShData: unknown[];
  try {
    crtShData = await requestCrtSh(normalizedDomain, timeoutMs);
    return parseCertificateRows(crtShData, normalizedDomain, "crt.sh");
  } catch (crtShError: unknown) {
    try {
      const { data } = await axios.get(CERTSPOTTER_URL, {
        params: {
          domain: normalizedDomain,
          include_subdomains: "true",
          match_wildcards: "true",
          expand: "dns_names",
        },
        timeout: timeoutMs,
      });

      if (!Array.isArray(data)) {
        throw new Error("Unexpected response from Cert Spotter (expected a JSON array)");
      }

      const result = parseCertificateRows(data, normalizedDomain, "Cert Spotter fallback");
      return {
        ...result,
        warning: `crt.sh failed (${errorMessage(crtShError)}); transient failures are retried up to ${CRTSH_ATTEMPTS} times. Cert Spotter fallback only returns unexpired issuances.`,
      };
    } catch (fallbackError: unknown) {
      return emptyResult(
        `crt.sh failed (${errorMessage(crtShError)}); Cert Spotter fallback failed (${errorMessage(fallbackError)}).`
      );
    }
  }
}

async function requestCrtSh(domain: string, timeoutMs: number): Promise<unknown[]> {
  for (let attempt = 1; attempt <= CRTSH_ATTEMPTS; attempt += 1) {
    try {
      const { data } = await axios.get("https://crt.sh/", {
        params: { q: `%.${domain}`, output: "json" },
        timeout: timeoutMs,
      });
      if (!Array.isArray(data)) {
        throw new Error("Unexpected response from crt.sh (expected a JSON array)");
      }
      return data;
    } catch (error: unknown) {
      if (attempt === CRTSH_ATTEMPTS || !isTransientError(error)) throw error;
      await delay(CRTSH_RETRY_DELAY_MS * attempt);
    }
  }

  throw new Error("crt.sh request did not complete");
}

function parseCertificateRows(
  rows: unknown[],
  domain: string,
  source: string
): CrtShResult {
  const certificatesById = new Map<string, CrtShCertificate>();

  for (const value of rows) {
    if (!value || typeof value !== "object") continue;
    const row = value as Record<string, unknown>;
    const id = normalizeCertificateId(row.id);
    if (id === undefined) continue;

    const rawNames =
      typeof row.name_value === "string"
        ? row.name_value.split(/\r?\n/)
        : Array.isArray(row.dns_names)
          ? row.dns_names.filter((name): name is string => typeof name === "string")
          : [];
    const names = Array.from(
      new Set(
        rawNames
          .map((name) => normalizeHostname(name))
          .filter(
            (name): name is string =>
              name !== undefined && isInDomainScope(name, domain)
          )
      )
    ).sort();
    const idKey = String(id);
    if (names.length === 0 || certificatesById.has(idKey)) continue;

    certificatesById.set(idKey, {
      id,
      nameValue: names.join("\n"),
      issuerName: getIssuerName(row),
      notBefore: typeof row.not_before === "string" ? row.not_before : "",
      notAfter: typeof row.not_after === "string" ? row.not_after : "",
    });
  }

  const certificates = Array.from(certificatesById.values());
  const hostnameCounts = new Map<string, { count: number; latestIssuedAt?: string }>();
  for (const cert of certificates) {
    for (const name of cert.nameValue.split("\n")) {
      if (name.startsWith("*.") || name === domain) continue;

      const detail = hostnameCounts.get(name) ?? { count: 0 };
      detail.count += 1;
      if (
        cert.notBefore &&
        (!detail.latestIssuedAt || cert.notBefore > detail.latestIssuedAt)
      ) {
        detail.latestIssuedAt = cert.notBefore;
      }
      hostnameCounts.set(name, detail);
    }
  }

  const hostnameDetails: CrtShHostname[] = Array.from(hostnameCounts, ([hostname, detail]) => ({
    hostname,
    certificateCount: detail.count,
    latestIssuedAt: detail.latestIssuedAt,
  })).sort(
    (a, b) =>
      b.certificateCount - a.certificateCount ||
      a.hostname.localeCompare(b.hostname)
  );

  return {
    queried: true,
    source,
    certificates,
    subdomains: hostnameDetails.map(({ hostname }) => hostname),
    hostnameDetails,
  };
}

function emptyResult(error?: string): CrtShResult {
  return {
    queried: true,
    error,
    certificates: [],
    subdomains: [],
    hostnameDetails: [],
  };
}

function normalizeCertificateId(value: unknown): number | string | undefined {
  if (typeof value === "number") {
    return Number.isSafeInteger(value) && value > 0 ? value : undefined;
  }
  if (typeof value !== "string" || value.trim().length === 0) return undefined;

  const numericId = Number(value);
  return Number.isSafeInteger(numericId) && numericId > 0 ? numericId : value.trim();
}

function getIssuerName(row: Record<string, unknown>): string {
  if (typeof row.issuer_name === "string") return row.issuer_name;
  if (!row.issuer || typeof row.issuer !== "object") return "";

  const issuer = row.issuer as Record<string, unknown>;
  if (typeof issuer.friendly_name === "string") return issuer.friendly_name;
  return typeof issuer.name === "string" ? issuer.name : "";
}

function isTransientError(error: unknown): boolean {
  if (!axios.isAxiosError(error)) return false;

  const status = error.response?.status;
  if (status !== undefined) {
    return status === 408 || status === 429 || (status >= 500 && status <= 599);
  }

  return ["ECONNABORTED", "ETIMEDOUT", "ECONNRESET", "EAI_AGAIN"].includes(
    error.code ?? ""
  );
}

function delay(milliseconds: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, milliseconds));
}

function errorMessage(error: unknown): string {
  if (axios.isAxiosError(error)) {
    const status = error.response?.status;
    if (status !== undefined) return `HTTP ${status}`;
  }
  return error instanceof Error ? error.message : String(error);
}

function normalizeDomain(domain: string): string {
  return domain.trim().toLowerCase().replace(/\.$/, "");
}

function normalizeHostname(value: string): string | undefined {
  const hostname = value.trim().toLowerCase().replace(/\.$/, "");
  const candidate = hostname.startsWith("*.") ? hostname.slice(2) : hostname;
  return isValidDomain(candidate) ? hostname : undefined;
}

function isValidDomain(domain: string): boolean {
  if (domain.length > 253 || domain.length === 0) return false;
  return domain.split(".").every(
    (label) =>
      label.length >= 1 &&
      label.length <= 63 &&
      /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label)
  );
}

function isInDomainScope(hostname: string, domain: string): boolean {
  const candidate = hostname.startsWith("*.") ? hostname.slice(2) : hostname;
  return candidate === domain || candidate.endsWith(`.${domain}`);
}
