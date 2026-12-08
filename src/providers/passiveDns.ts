import { isIP } from "net";
import axios from "axios";
import {
  PassiveDnsProviderStatus,
  PassiveDnsRecord,
  PassiveDnsResult,
} from "../types";

const HACKERTARGET_URL = "https://api.hackertarget.com/hostsearch/";
const OTX_URL = "https://otx.alienvault.com/api/v1/indicators/domain";
const OTX_SOURCE = "AlienVault OTX";
const HACKERTARGET_SOURCE = "HackerTarget HostSearch";

export async function queryPassiveDns(
  domain: string,
  otxApiKey: string | undefined,
  timeoutMs: number
): Promise<PassiveDnsResult> {
  const normalizedDomain = normalizeDomain(domain);
  if (!isValidDomain(normalizedDomain)) {
    return {
      queried: true,
      error: "Invalid domain name",
      records: [],
      filteredRecordCount: 0,
      providers: [],
    };
  }

  const [otx, hostSearch] = await Promise.all([
    queryOtx(normalizedDomain, otxApiKey, timeoutMs),
    queryHackerTarget(normalizedDomain, timeoutMs),
  ]);
  const providerRecords = [...otx.records, ...hostSearch.records];
  const records = aggregateRecords(providerRecords);
  const providers = [otx.status, hostSearch.status];
  const crossProviderDuplicates = providerRecords.length - records.length;

  return {
    queried: true,
    error:
      records.length === 0
        ? "No passive DNS or hostname/IP association records were returned."
        : undefined,
    records,
    filteredRecordCount:
      otx.status.filteredRecordCount +
      hostSearch.status.filteredRecordCount +
      crossProviderDuplicates,
    providers,
  };
}

async function queryOtx(
  domain: string,
  apiKey: string | undefined,
  timeoutMs: number
): Promise<{ status: PassiveDnsProviderStatus; records: PassiveDnsRecord[] }> {
  if (!apiKey) {
    return {
      status: {
        name: OTX_SOURCE,
        queried: false,
        recordCount: 0,
        filteredRecordCount: 0,
        note: "Set OTX_API_KEY to query historical Passive DNS. OTX offers a free account/API key.",
      },
      records: [],
    };
  }

  try {
    const { data } = await axios.get(
      `${OTX_URL}/${encodeURIComponent(domain)}/passive_dns`,
      {
        headers: { "X-OTX-API-KEY": apiKey },
        timeout: timeoutMs,
      }
    );

    if (!data || typeof data !== "object" || !Array.isArray(data.passive_dns)) {
      throw new Error("Unexpected OTX response (expected passive_dns array)");
    }

    const parsedRecords = data.passive_dns
      .map((value: unknown) => parseOtxRecord(value, domain))
      .filter((record: PassiveDnsRecord | undefined): record is PassiveDnsRecord =>
        record !== undefined
      );
    const records = aggregateRecords(parsedRecords);
    return {
      status: {
        name: OTX_SOURCE,
        queried: true,
        recordCount: records.length,
        filteredRecordCount: data.passive_dns.length - records.length,
        note: "Historical DNS observations from OTX community data.",
      },
      records,
    };
  } catch (error: unknown) {
    return {
      status: {
        name: OTX_SOURCE,
        queried: true,
        error: errorMessage(error),
        recordCount: 0,
        filteredRecordCount: 0,
      },
      records: [],
    };
  }
}

async function queryHackerTarget(
  domain: string,
  timeoutMs: number
): Promise<{ status: PassiveDnsProviderStatus; records: PassiveDnsRecord[] }> {
  try {
    const { data } = await axios.get(HACKERTARGET_URL, {
      params: { q: domain },
      responseType: "text",
      timeout: timeoutMs,
    });
    if (typeof data !== "string") {
      throw new Error("Unexpected HackerTarget response (expected plain text)");
    }

    const body = data.trim();
    if (/^(error|api count exceeded|api rate limit|usage limit)/i.test(body)) {
      throw new Error(body);
    }

    const observedAt = new Date().toISOString();
    const lines = body.split(/\r?\n/).filter((line) => line.trim().length > 0);
    const parsedRecords = lines
      .map((line) => parseHackerTargetRecord(line, domain, observedAt))
      .filter((record): record is PassiveDnsRecord => record !== undefined);
    const records = aggregateRecords(parsedRecords);
    return {
      status: {
        name: HACKERTARGET_SOURCE,
        queried: true,
        recordCount: records.length,
        filteredRecordCount: lines.length - records.length,
        note: "Host-to-IP associations; this source does not provide historical first/last-seen dates.",
      },
      records,
    };
  } catch (error: unknown) {
    return {
      status: {
        name: HACKERTARGET_SOURCE,
        queried: true,
        error: errorMessage(error),
        recordCount: 0,
        filteredRecordCount: 0,
        note: "Free API quota is limited; see HackerTarget IP Tools API limits.",
      },
      records: [],
    };
  }
}

function parseOtxRecord(
  value: unknown,
  domain: string
): PassiveDnsRecord | undefined {
  if (!value || typeof value !== "object") return undefined;
  const record = value as Record<string, unknown>;
  const hostname = normalizeHostname(record.hostname ?? record.rrname, domain);
  const rawRecordType = record.record_type ?? record.rrtype;
  const recordType =
    typeof rawRecordType === "string" ? rawRecordType.toUpperCase() : "";
  const dnsValue =
    typeof record.address === "string"
      ? record.address.trim()
      : typeof record.rdata === "string"
        ? record.rdata.trim()
        : "";
  if (
    !hostname ||
    !/^(?:[A-Z][A-Z0-9]{0,9}|[0-9]{1,5})$/.test(recordType) ||
    !isUsefulRdata(recordType, dnsValue)
  ) {
    return undefined;
  }

  return {
    hostname,
    recordType,
    value: dnsValue,
    firstSeen: normalizeTimestamp(record.first ?? record.time_first),
    lastSeen: normalizeTimestamp(record.last ?? record.time_last),
    count: parseCount(record.count),
    source: [OTX_SOURCE],
  };
}

function parseHackerTargetRecord(
  line: string,
  domain: string,
  observedAt: string
): PassiveDnsRecord | undefined {
  const separator = line.lastIndexOf(",");
  if (separator <= 0) return undefined;

  const hostname = normalizeHostname(line.slice(0, separator), domain);
  const address = line.slice(separator + 1).trim();
  if (!hostname || isIP(address) === 0 || !isPublicIp(address)) return undefined;

  return {
    hostname,
    recordType: isIP(address) === 6 ? "AAAA" : "A",
    value: address,
    observedAt,
    source: [HACKERTARGET_SOURCE],
  };
}

function normalizeHostname(
  value: unknown,
  domain: string
): string | undefined {
  if (typeof value !== "string") return undefined;
  const hostname = value.trim().toLowerCase().replace(/\.$/, "");
  if (!isValidDomain(hostname)) return undefined;
  return hostname === domain || hostname.endsWith(`.${domain}`)
    ? hostname
    : undefined;
}

function normalizeDomain(domain: string): string {
  return domain.trim().toLowerCase().replace(/\.$/, "");
}

function normalizeTimestamp(value: unknown): string | undefined {
  if (typeof value === "number" && Number.isFinite(value)) {
    const date = new Date(value * 1000);
    return Number.isNaN(date.getTime()) ? undefined : date.toISOString();
  }
  if (typeof value === "string" && value.trim()) {
    const numericValue = Number(value);
    if (Number.isFinite(numericValue) && numericValue > 0) {
      const date = new Date(numericValue * 1000);
      return Number.isNaN(date.getTime()) ? undefined : date.toISOString();
    }
    const parsedDate = new Date(value);
    return Number.isNaN(parsedDate.getTime()) ? undefined : parsedDate.toISOString();
  }
  return undefined;
}

function parseCount(value: unknown): number | undefined {
  if (value === undefined || value === null || value === "") return undefined;
  const count = typeof value === "number" ? value : Number(value);
  return Number.isSafeInteger(count) && count >= 0 ? count : undefined;
}

function aggregateRecords(records: PassiveDnsRecord[]): PassiveDnsRecord[] {
  const unique = new Map<string, PassiveDnsRecord>();
  for (const record of records) {
    const key = [
      record.hostname,
      record.recordType,
      canonicalizeValue(record.recordType, record.value),
    ].join("\0");
    const existing = unique.get(key);
    if (existing) {
      existing.source = Array.from(new Set([...existing.source, ...record.source]));
      existing.firstSeen = earliest(existing.firstSeen, record.firstSeen);
      existing.lastSeen = latest(existing.lastSeen, record.lastSeen);
      existing.observedAt = latest(existing.observedAt, record.observedAt);
      if (existing.count !== undefined || record.count !== undefined) {
        existing.count = Math.max(existing.count ?? 0, record.count ?? 0);
      }
    } else {
      unique.set(key, { ...record, source: [...record.source] });
    }
  }
  return Array.from(unique.values()).sort(
    (a, b) =>
      timestampValue(b.lastSeen ?? b.observedAt) -
        timestampValue(a.lastSeen ?? a.observedAt) ||
      a.hostname.localeCompare(b.hostname) ||
      a.recordType.localeCompare(b.recordType) ||
      a.value.localeCompare(b.value)
  );
}

function isUsefulRdata(recordType: string, value: string): boolean {
  if (!value || /[\u0000-\u001f\u007f]/.test(value)) return false;
  if (["UNKNOWN", "N/A", "NULL", "NONE", "LOCALHOST"].includes(value.toUpperCase())) {
    return false;
  }
  if (recordType === "A" && isIP(value) !== 4) return false;
  if (recordType === "AAAA" && isIP(value) !== 6) return false;
  return isPublicIp(value);
}

function isPublicIp(value: string): boolean {
  const version = isIP(value);
  if (version === 0) return true;

  if (version === 4) {
    const [first, second, third] = value.split(".").map(Number);
    return !(
      first === 0 ||
      first === 10 ||
      first === 127 ||
      first >= 224 ||
      (first === 100 && second >= 64 && second <= 127) ||
      (first === 169 && second === 254) ||
      (first === 172 && second >= 16 && second <= 31) ||
      (first === 192 && second === 0 && (third === 0 || third === 2)) ||
      (first === 192 && second === 168) ||
      (first === 192 && second === 88 && third === 99) ||
      (first === 198 && (second === 18 || second === 19)) ||
      (first === 198 && second === 51 && third === 100) ||
      (first === 203 && second === 0 && third === 113)
    );
  }

  const normalized = value.toLowerCase().split("%")[0];
  const mappedIpv4 = normalized.match(/^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/);
  if (mappedIpv4) return isPublicIp(mappedIpv4[1]);
  if (normalized === "::" || normalized === "::1") return false;
  const firstGroup = Number.parseInt(normalized.split(":")[0] || "0", 16);
  return (firstGroup & 0xe000) === 0x2000 && !normalized.startsWith("2001:db8:");
}

function canonicalizeValue(recordType: string, value: string): string {
  const normalized = value.trim();
  if (["CNAME", "DNAME", "NS", "PTR"].includes(recordType)) {
    return normalized.toLowerCase().replace(/\.$/, "");
  }
  return normalized;
}

function earliest(a: string | undefined, b: string | undefined): string | undefined {
  if (!a) return b;
  if (!b) return a;
  return timestampValue(a) <= timestampValue(b) ? a : b;
}

function latest(a: string | undefined, b: string | undefined): string | undefined {
  if (!a) return b;
  if (!b) return a;
  return timestampValue(a) >= timestampValue(b) ? a : b;
}

function timestampValue(value: string | undefined): number {
  if (!value) return 0;
  const parsed = Date.parse(value);
  return Number.isNaN(parsed) ? 0 : parsed;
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

function errorMessage(error: unknown): string {
  if (axios.isAxiosError(error)) {
    const status = error.response?.status;
    if (status !== undefined) return `HTTP ${status}`;
  }
  return error instanceof Error ? error.message : String(error);
}
