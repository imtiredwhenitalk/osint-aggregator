#!/usr/bin/env node
import "dotenv/config";
import fs from "fs";
import path from "path";
import { Command } from "commander";

import { queryShodan } from "./providers/shodan";
import { queryVirusTotal } from "./providers/virustotal";
import { queryCrtSh } from "./providers/crtsh";
import { queryWhois } from "./providers/whois";
import { toJson, toMarkdown } from "./report";
import { DomainReport } from "./types";

const program = new Command();

program
  .name("osint-aggregator")
  .description(
    "Collects open-source domain intelligence (Shodan, VirusTotal, crt.sh, WHOIS/RDAP) and generates a JSON or Markdown report."
  )
  .argument("<domain>", "Target domain, e.g. example.com")
  .option("-f, --format <type>", "Output format: json | markdown | both", "both")
  .option("-o, --out <dir>", "Output directory", "./reports")
  .option("--timeout <ms>", "Per-request timeout in milliseconds", "15000")
  .option("--no-shodan", "Skip the Shodan lookup")
  .option("--no-virustotal", "Skip the VirusTotal lookup")
  .option("--no-crtsh", "Skip the crt.sh lookup")
  .option("--no-whois", "Skip the WHOIS/RDAP lookup")
  .action(async (domain: string, opts) => {
    const timeoutMs = parseInt(opts.timeout, 10);

    console.log(`[*] Target domain: ${domain}`);
    console.log("[*] Querying sources (this calls public/third-party APIs)...");

    const [shodan, virustotal, crtsh, whois] = await Promise.all([
      opts.shodan
        ? queryShodan(domain, process.env.SHODAN_API_KEY, timeoutMs)
        : Promise.resolve({ queried: false, error: "Skipped by user", hosts: [] }),
      opts.virustotal
        ? queryVirusTotal(domain, process.env.VIRUSTOTAL_API_KEY, timeoutMs)
        : Promise.resolve({ queried: false, error: "Skipped by user" }),
      opts.crtsh
        ? queryCrtSh(domain, timeoutMs)
        : Promise.resolve({ queried: false, error: "Skipped by user", certificates: [], subdomains: [] }),
      opts.whois
        ? queryWhois(domain, timeoutMs)
        : Promise.resolve({ queried: false, error: "Skipped by user" }),
    ]);

    const report: DomainReport = {
      domain,
      generatedAt: new Date().toISOString(),
      shodan: shodan as any,
      virustotal: virustotal as any,
      crtsh: crtsh as any,
      whois: whois as any,
    };

    fs.mkdirSync(opts.out, { recursive: true });
    const base = path.join(opts.out, domain.replace(/[^a-z0-9.-]/gi, "_"));

    if (opts.format === "json" || opts.format === "both") {
      const jsonPath = `${base}.json`;
      fs.writeFileSync(jsonPath, toJson(report), "utf-8");
      console.log(`[+] JSON report:     ${jsonPath}`);
    }

    if (opts.format === "markdown" || opts.format === "both") {
      const mdPath = `${base}.md`;
      fs.writeFileSync(mdPath, toMarkdown(report), "utf-8");
      console.log(`[+] Markdown report: ${mdPath}`);
    }

    console.log("[*] Done.");
  });

program.parseAsync(process.argv);
