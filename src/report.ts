import { DomainReport } from "./types";

export function toJson(report: DomainReport): string {
  return JSON.stringify(report, null, 2);
}

export function toMarkdown(report: DomainReport): string {
  const lines: string[] = [];

  lines.push(`# OSINT Report: ${report.domain}`);
  lines.push("");
  lines.push(`_Generated: ${report.generatedAt}_`);
  lines.push("");

  // WHOIS / RDAP
  lines.push("## WHOIS / Registration (RDAP)");
  if (!report.whois.queried) {
    lines.push(`- Not queried: ${report.whois.error}`);
  } else if (report.whois.error) {
    lines.push(`- Error: ${report.whois.error}`);
  } else {
    lines.push(`- Registrar: ${report.whois.registrar ?? "n/a"}`);
    lines.push(`- Created: ${report.whois.creationDate ?? "n/a"}`);
    lines.push(`- Expires: ${report.whois.expirationDate ?? "n/a"}`);
    lines.push(`- Status: ${(report.whois.status ?? []).join(", ") || "n/a"}`);
    lines.push(
      `- Name servers: ${(report.whois.nameServers ?? []).join(", ") || "n/a"}`
    );
  }
  lines.push("");

  // crt.sh
  lines.push("## Certificate Transparency (crt.sh)");
  if (report.crtsh.error) {
    lines.push(`- Error: ${report.crtsh.error}`);
  } else {
    lines.push(`- Certificates found: ${report.crtsh.certificates.length}`);
    lines.push(`- Unique subdomains discovered: ${report.crtsh.subdomains.length}`);
    if (report.crtsh.subdomains.length > 0) {
      lines.push("");
      lines.push("| Subdomain |");
      lines.push("|---|");
      for (const sub of report.crtsh.subdomains.slice(0, 200)) {
        lines.push(`| ${sub} |`);
      }
      if (report.crtsh.subdomains.length > 200) {
        lines.push(`| ...and ${report.crtsh.subdomains.length - 200} more (see JSON) |`);
      }
    }
  }
  lines.push("");

  // Shodan
  lines.push("## Shodan - Exposed Hosts/Services");
  if (!report.shodan.queried) {
    lines.push(`- Not queried: ${report.shodan.error}`);
  } else if (report.shodan.error) {
    lines.push(`- Error: ${report.shodan.error}`);
  } else {
    lines.push(`- Total matches reported by Shodan: ${report.shodan.totalResults ?? 0}`);
    if (report.shodan.hosts.length > 0) {
      lines.push("");
      lines.push("| IP | Port | Org | Product | Vulns |");
      lines.push("|---|---|---|---|---|");
      for (const h of report.shodan.hosts) {
        lines.push(
          `| ${h.ip_str} | ${h.port} | ${h.org ?? "n/a"} | ${h.product ?? "n/a"} | ${
            (h.vulns ?? []).join(", ") || "-"
          } |`
        );
      }
    }
  }
  lines.push("");

  // VirusTotal
  lines.push("## VirusTotal - Reputation");
  if (!report.virustotal.queried) {
    lines.push(`- Not queried: ${report.virustotal.error}`);
  } else if (report.virustotal.error) {
    lines.push(`- Error: ${report.virustotal.error}`);
  } else {
    lines.push(`- Reputation score: ${report.virustotal.reputation ?? "n/a"}`);
    const stats = report.virustotal.lastAnalysisStats;
    if (stats) {
      lines.push(
        `- Last analysis: ${stats.malicious} malicious / ${stats.suspicious} suspicious / ${stats.harmless} harmless / ${stats.undetected} undetected`
      );
    }
    const cats = report.virustotal.categories;
    if (cats && Object.keys(cats).length > 0) {
      lines.push(
        `- Categories: ${Object.entries(cats)
          .map(([k, v]) => `${k}: ${v}`)
          .join("; ")}`
      );
    }
    if (report.virustotal.lastDnsRecords && report.virustotal.lastDnsRecords.length > 0) {
      lines.push("");
      lines.push("| DNS Type | Value |");
      lines.push("|---|---|");
      for (const rec of report.virustotal.lastDnsRecords) {
        lines.push(`| ${rec.type} | ${rec.value} |`);
      }
    }
  }
  lines.push("");

  return lines.join("\n");
}
