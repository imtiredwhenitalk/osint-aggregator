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
  if (!report.crtsh.queried) {
    lines.push(`- Not queried: ${report.crtsh.error ?? "Skipped"}`);
  } else if (report.crtsh.error) {
    lines.push(`- Error: ${report.crtsh.error}`);
  } else {
    if (report.crtsh.source) lines.push(`- Source: ${report.crtsh.source}`);
    if (report.crtsh.warning) lines.push(`- Note: ${report.crtsh.warning}`);
    lines.push(`- Certificates found: ${report.crtsh.certificates.length}`);
    lines.push(`- Unique subdomains discovered: ${report.crtsh.subdomains.length}`);
    if (report.crtsh.hostnameDetails.length > 0) {
      lines.push("");
      lines.push("| Hostname | Certificates | Latest certificate issued |");
      lines.push("|---|---:|---|");
      for (const host of report.crtsh.hostnameDetails.slice(0, 200)) {
        lines.push(
          `| ${host.hostname} | ${host.certificateCount} | ${host.latestIssuedAt ?? "n/a"} |`
        );
      }
      if (report.crtsh.subdomains.length > 200) {
        lines.push(
          `| ...and ${report.crtsh.subdomains.length - 200} more (see JSON) | | |`
        );
      }
    }
  }
  lines.push("");

  // DNS SRV
  lines.push("## DNS SRV records");
  if (!report.srv.queried) {
    lines.push(`- Not queried: ${report.srv.error ?? "Skipped"}`);
  } else if (report.srv.error) {
    lines.push(`- Lookup warning: ${report.srv.error}`);
  }
  if (report.srv.records.length > 0) {
    lines.push("");
    lines.push("| Service | Target | Port | Priority | Weight |");
    lines.push("|---|---|---:|---:|---:|");
    for (const record of report.srv.records) {
      lines.push(
        `| ${record.service} | ${record.target} | ${record.port} | ${record.priority} | ${record.weight} |`
      );
    }
  } else if (report.srv.queried && !report.srv.error) {
    lines.push("- No records found for the checked common services.");
  }
  lines.push("");

  // Passive DNS
  lines.push("## Passive DNS");
  if (!report.passiveDns.queried) {
    lines.push(`- Not queried: ${report.passiveDns.error ?? "Skipped"}`);
  } else {
    if (report.passiveDns.error) {
      lines.push(`- Result: ${report.passiveDns.error}`);
    }
    lines.push(
      `- Filtered/duplicate records removed: ${report.passiveDns.filteredRecordCount}`
    );
    for (const provider of report.passiveDns.providers) {
      if (!provider.queried) {
        lines.push(`- ${provider.name}: not queried (${provider.note ?? "not configured"})`);
      } else if (provider.error) {
        lines.push(`- ${provider.name}: error — ${provider.error}`);
      } else {
        lines.push(
          `- ${provider.name}: ${provider.recordCount} records; ${provider.filteredRecordCount} filtered/duplicate`
        );
        if (provider.note) lines.push(`  - ${provider.note}`);
      }
    }
    if (report.passiveDns.records.length > 0) {
      lines.push("");
      lines.push("| Hostname | Type | Value | First seen | Last seen / queried | Count | Source |");
      lines.push("|---|---|---|---|---|---:|---|");
      for (const record of report.passiveDns.records.slice(0, 200)) {
        lines.push(
          `| ${record.hostname} | ${record.recordType} | ${record.value} | ${
            record.firstSeen ?? "n/a"
          } | ${record.lastSeen ?? record.observedAt ?? "n/a"} | ${
            record.count ?? "n/a"
          } | ${record.source.join(", ")} |`
        );
      }
      if (report.passiveDns.records.length > 200) {
        lines.push(
          `| ...and ${report.passiveDns.records.length - 200} more (see JSON) | | | | | | |`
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
