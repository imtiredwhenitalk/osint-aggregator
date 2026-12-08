#!/usr/bin/env node
import "dotenv/config";
import fs from "fs";
import path from "path";
import { Command } from "commander";

import { queryPassiveDns } from "./providers/passiveDns";
import { queryVirusTotal } from "./providers/virustotal";
import { queryCrtSh } from "./providers/crtsh";
import { querySrvRecords } from "./providers/srv";
import { queryWhois } from "./providers/whois";
import { toJson, toMarkdown } from "./report";
import { toHtml } from "./htmlReport";
import { DomainReport } from "./types";

const program = new Command();

program
  .name("osint-aggregator")
  .description(
    "Collects open-source domain intelligence (Passive DNS, VirusTotal, crt.sh, DNS, WHOIS/RDAP) and generates an HTML, JSON, or Markdown report."
  )
  .argument("<domain>", "Target domain, e.g. example.com")
  .option(
    "-f, --format <type>",
    "Output format: html | json | markdown | both | all",
    "html"
  )
  .option("-o, --out <dir>", "Output directory", "./reports")
  .option("--timeout <ms>", "Per-request timeout in milliseconds", "15000")
  .option("--no-passive-dns", "Skip Passive DNS lookups")
  .option("--no-virustotal", "Skip the VirusTotal lookup")
  .option("--no-crtsh", "Skip the crt.sh lookup")
  .option("--no-srv", "Skip DNS SRV record lookups")
  .option("--no-whois", "Skip the WHOIS/RDAP lookup")
  .action(async (domain: string, opts) => {
    const supportedFormats = ["html", "json", "markdown", "both", "all"];
    if (!supportedFormats.includes(opts.format)) {
      program.error(
        `Invalid format "${opts.format}". Choose html, json, markdown, both, or all.`
      );
    }

    const timeoutMs = parseInt(opts.timeout, 10);

    console.log(`[*] Target domain: ${domain}`);
    console.log("[*] Querying sources (this calls public/third-party APIs)...");

    const [passiveDns, virustotal, crtsh, srv, whois] = await Promise.all([
      opts.passiveDns
        ? queryPassiveDns(domain, process.env.OTX_API_KEY, timeoutMs)
        : Promise.resolve({
            queried: false,
            error: "Skipped by user",
            records: [],
            filteredRecordCount: 0,
            providers: [],
          }),
      opts.virustotal
        ? queryVirusTotal(domain, process.env.VIRUSTOTAL_API_KEY, timeoutMs)
        : Promise.resolve({ queried: false, error: "Skipped by user" }),
      opts.crtsh
        ? queryCrtSh(domain, timeoutMs)
        : Promise.resolve({
            queried: false,
            error: "Skipped by user",
            certificates: [],
            subdomains: [],
            hostnameDetails: [],
          }),
      opts.srv
        ? querySrvRecords(domain, timeoutMs)
        : Promise.resolve({ queried: false, error: "Skipped by user", records: [] }),
      opts.whois
        ? queryWhois(domain, timeoutMs)
        : Promise.resolve({ queried: false, error: "Skipped by user" }),
    ]);

    const report: DomainReport = {
      domain,
      generatedAt: new Date().toISOString(),
      passiveDns: passiveDns as any,
      virustotal: virustotal as any,
      crtsh: crtsh as any,
      srv: srv as any,
      whois: whois as any,
    };

    fs.mkdirSync(opts.out, { recursive: true });
    const base = path.join(opts.out, domain.replace(/[^a-z0-9.-]/gi, "_"));

    if (opts.format === "html" || opts.format === "all") {
      const htmlPath = `${base}.html`;
      fs.writeFileSync(htmlPath, toHtml(report), "utf-8");
      console.log(`[+] HTML report:     ${htmlPath}`);
    }

    if (opts.format === "json" || opts.format === "both" || opts.format === "all") {
      const jsonPath = `${base}.json`;
      fs.writeFileSync(jsonPath, toJson(report), "utf-8");
      console.log(`[+] JSON report:     ${jsonPath}`);
    }

    if (
      opts.format === "markdown" ||
      opts.format === "both" ||
      opts.format === "all"
    ) {
      const mdPath = `${base}.md`;
      fs.writeFileSync(mdPath, toMarkdown(report), "utf-8");
      console.log(`[+] Markdown report: ${mdPath}`);
    }

    console.log("[*] Done.");
  });

program.parseAsync(process.argv);
