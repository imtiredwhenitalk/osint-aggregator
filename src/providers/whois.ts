import axios from "axios";
import { WhoisResult } from "../types";

/**
 * Queries domain registration data via RDAP (the modern, structured
 * successor to WHOIS - no API key required, returns JSON directly).
 * Uses rdap.org as a bootstrap redirector to the authoritative registry.
 * https://rdap.org/
 *
 * If you have a paid WHOIS provider (e.g. WhoisXML, Whoxy) instead, swap
 * this implementation out; the raw WHOIS text format is messier to parse.
 */
export async function queryWhois(
  domain: string,
  timeoutMs: number
): Promise<WhoisResult> {
  try {
    const url = `https://rdap.org/domain/${encodeURIComponent(domain)}`;
    const { data } = await axios.get(url, {
      timeout: timeoutMs,
      headers: { Accept: "application/rdap+json" },
    });

    const registrar = extractRegistrar(data);
    const events: any[] = data.events ?? [];
    const creation = events.find((e) => e.eventAction === "registration");
    const expiration = events.find((e) => e.eventAction === "expiration");

    return {
      queried: true,
      registrar,
      creationDate: creation?.eventDate,
      expirationDate: expiration?.eventDate,
      nameServers: (data.nameservers ?? []).map((ns: any) => ns.ldhName),
      status: data.status ?? [],
    };
  } catch (err: any) {
    return {
      queried: true,
      error: formatAxiosError(err),
    };
  }
}

function extractRegistrar(data: any): string | undefined {
  const entities: any[] = data.entities ?? [];
  const registrarEntity = entities.find((e: any) =>
    (e.roles ?? []).includes("registrar")
  );
  if (!registrarEntity) return undefined;

  const vcard = registrarEntity.vcardArray?.[1] ?? [];
  const fnEntry = vcard.find((v: any[]) => v[0] === "fn");
  return fnEntry ? fnEntry[3] : registrarEntity.handle;
}

function formatAxiosError(err: any): string {
  if (err.response) {
    return `HTTP ${err.response.status}: ${JSON.stringify(err.response.data)}`;
  }
  return err.message ?? String(err);
}
