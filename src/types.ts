export interface ShodanHost {
  ip_str: string;
  port: number;
  org?: string;
  os?: string | null;
  hostnames?: string[];
  product?: string;
  version?: string;
  transport?: string;
  timestamp?: string;
  vulns?: string[];
}

export interface ShodanResult {
  queried: boolean;
  error?: string;
  totalResults?: number;
  hosts: ShodanHost[];
}

export interface VirusTotalResult {
  queried: boolean;
  error?: string;
  reputation?: number;
  categories?: Record<string, string>;
  lastAnalysisStats?: {
    harmless: number;
    malicious: number;
    suspicious: number;
    undetected: number;
    timeout: number;
  };
  lastDnsRecords?: Array<{ type: string; value: string }>;
}

export interface CrtShCertificate {
  id: number;
  nameValue: string;
  issuerName: string;
  notBefore: string;
  notAfter: string;
}

export interface CrtShResult {
  queried: boolean;
  error?: string;
  certificates: CrtShCertificate[];
  subdomains: string[];
}

export interface WhoisResult {
  queried: boolean;
  error?: string;
  raw?: string;
  registrar?: string;
  creationDate?: string;
  expirationDate?: string;
  nameServers?: string[];
  status?: string[];
}

export interface DomainReport {
  domain: string;
  generatedAt: string;
  shodan: ShodanResult;
  virustotal: VirusTotalResult;
  crtsh: CrtShResult;
  whois: WhoisResult;
}

export interface AggregatorConfig {
  domain: string;
  shodanApiKey?: string;
  virustotalApiKey?: string;
  whoisApiKey?: string; // optional, e.g. whoisjson.com / whoxy provider
  timeoutMs: number;
}
