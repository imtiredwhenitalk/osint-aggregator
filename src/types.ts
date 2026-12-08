export interface PassiveDnsRecord {
  hostname: string;
  recordType: string;
  value: string;
  firstSeen?: string;
  lastSeen?: string;
  observedAt?: string;
  count?: number;
  source: string[];
}

export interface PassiveDnsProviderStatus {
  name: string;
  queried: boolean;
  error?: string;
  recordCount: number;
  filteredRecordCount: number;
  note?: string;
}

export interface PassiveDnsResult {
  queried: boolean;
  error?: string;
  records: PassiveDnsRecord[];
  filteredRecordCount: number;
  providers: PassiveDnsProviderStatus[];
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
  id: number | string;
  nameValue: string;
  issuerName: string;
  notBefore: string;
  notAfter: string;
}

export interface CrtShResult {
  queried: boolean;
  error?: string;
  source?: string;
  warning?: string;
  certificates: CrtShCertificate[];
  subdomains: string[];
  hostnameDetails: CrtShHostname[];
}

export interface CrtShHostname {
  hostname: string;
  certificateCount: number;
  latestIssuedAt?: string;
}

export interface SrvRecord {
  service: string;
  target: string;
  port: number;
  priority: number;
  weight: number;
}

export interface SrvResult {
  queried: boolean;
  error?: string;
  records: SrvRecord[];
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
  passiveDns: PassiveDnsResult;
  virustotal: VirusTotalResult;
  crtsh: CrtShResult;
  srv: SrvResult;
  whois: WhoisResult;
}

export interface AggregatorConfig {
  domain: string;
  otxApiKey?: string;
  virustotalApiKey?: string;
  whoisApiKey?: string; // optional, e.g. whoisjson.com / whoxy provider
  timeoutMs: number;
}
