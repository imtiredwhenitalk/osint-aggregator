import { Resolver } from "dns/promises";
import { SrvRecord, SrvResult } from "../types";

const SRV_SERVICES = [
  "_autodiscover._tcp",
  "_caldav._tcp",
  "_carddav._tcp",
  "_imaps._tcp",
  "_kerberos._tcp",
  "_ldap._tcp",
  "_sip._tcp",
  "_sip._tls",
  "_submission._tcp",
  "_xmpp-client._tcp",
  "_xmpp-server._tcp",
];

export async function querySrvRecords(
  domain: string,
  timeoutMs: number
): Promise<SrvResult> {
  const normalizedDomain = domain.trim().toLowerCase().replace(/\.$/, "");
  if (!isValidDomain(normalizedDomain)) {
    return { queried: true, error: "Invalid domain name", records: [] };
  }

  const resolver = new Resolver({ timeout: timeoutMs, tries: 1 });
  const results: Array<{ records: SrvRecord[]; error?: string }> = await Promise.all(
    SRV_SERVICES.map(async (service) => {
      try {
        const answers = await resolver.resolveSrv(`${service}.${normalizedDomain}`);
        const records: SrvRecord[] = answers
          .filter((answer) => answer.name !== ".")
          .map((answer) => ({
            service,
            target: answer.name.replace(/\.$/, "").toLowerCase(),
            port: answer.port,
            priority: answer.priority,
            weight: answer.weight,
          }));
        return { records };
      } catch (error: unknown) {
        if (isNoRecordError(error)) return { records: [] };
        return {
          records: [],
          error: `${service}: ${errorMessage(error)}`,
        };
      }
    })
  );

  const records = results
    .flatMap((result) => result.records)
    .sort(
      (a, b) =>
        a.service.localeCompare(b.service) ||
        a.priority - b.priority ||
        a.target.localeCompare(b.target) ||
        a.port - b.port
    );
  const errors = results.flatMap((result) => (result.error ? [result.error] : []));

  return {
    queried: true,
    error: errors.length > 0 ? errors.join("; ") : undefined,
    records,
  };
}

function isNoRecordError(error: unknown): boolean {
  if (typeof error !== "object" || error === null || !("code" in error)) {
    return false;
  }
  return error.code === "ENODATA" || error.code === "ENOTFOUND";
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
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
