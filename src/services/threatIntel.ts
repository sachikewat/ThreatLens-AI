import { eq } from 'drizzle-orm';
import { db } from '../db/index.ts';
import { threatIndicators, threatIntelligenceResults } from '../db/schema.ts';
import { ProviderConfigStatus } from '../types/threatlens.ts';

export type IndicatorType = 'ip' | 'domain' | 'url' | 'email' | 'hash' | 'cve';

export function getProviderConfigStatus(): ProviderConfigStatus {
  return {
    geminiConfigured: Boolean(process.env.GEMINI_API_KEY?.trim()),
    virusTotalConfigured: Boolean(process.env.VIRUSTOTAL_API_KEY?.trim()),
    abuseIpDbConfigured: Boolean(process.env.ABUSEIPDB_API_KEY?.trim()),
    urlScanConfigured: Boolean(process.env.URLSCAN_API_KEY?.trim()),
    nvdConfigured: Boolean(process.env.NVD_API_KEY?.trim()),
    urlHausPublicEnabled: true,
  };
}

export function extractIndicatorsFromText(text: string): {
  ips: string[];
  domains: string[];
  urls: string[];
  emails: string[];
  hashes: string[];
  cves: string[];
} {
  const ips = Array.from(
    new Set(
      text.match(
        /\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b/g
      ) || []
    )
  );
  const urls = Array.from(
    new Set(text.match(/https?:\/\/[^\s"'<>]+/gi) || [])
  );
  const emails = Array.from(
    new Set(text.match(/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g) || [])
  );
  const cves = Array.from(
    new Set((text.match(/\bCVE-\d{4}-\d{4,7}\b/gi) || []).map((c) => c.toUpperCase()))
  );
  const hashes = Array.from(
    new Set(
      text.match(/\b(?:[a-fA-F0-9]{64}|[a-fA-F0-9]{40}|[a-fA-F0-9]{32})\b/g) || []
    )
  );
  const rawDomains = Array.from(
    new Set(
      text.match(
        /\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|ru|cn|info|biz|xyz|top|internal|local)\b/gi
      ) || []
    )
  );
  const emailDomains = new Set(emails.map((e) => e.split('@')[1]?.toLowerCase()));
  const domains = rawDomains.filter((d) => !emailDomains.has(d.toLowerCase()));

  return { ips, domains, urls, emails, hashes, cves };
}

export function detectIndicatorType(value: string): IndicatorType {
  const trimmed = value.trim();
  if (/^CVE-\d{4}-\d{4,7}$/i.test(trimmed)) return 'cve';
  if (/^https?:\/\//i.test(trimmed)) return 'url';
  if (/^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/.test(trimmed))
    return 'ip';
  if (/^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$/.test(trimmed))
    return 'hash';
  if (/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(trimmed)) return 'email';
  return 'domain';
}

const DEMO_INTEL_FIXTURES: Record<
  string,
  {
    riskLevel: string;
    abuseScore: number;
    country: string;
    asn: string;
    summary: string;
    conclusion: string;
    evidence: Record<string, unknown>;
  }
> = {
  '185.220.101.47': {
    riskLevel: 'Critical',
    abuseScore: 98,
    country: 'Germany',
    asn: 'AS205100',
    summary:
      '[DEMO SAMPLE] Reported in 34 simulated intrusion campaigns for Cobalt Strike C2 and credential stuffing.',
    conclusion: 'High-confidence malicious infrastructure (Demo Sample). Recommend firewall block pending human approval.',
    evidence: { sampleMode: true, openPorts: [80, 443, 50050], malware: ['Cobalt Strike 4.9'] },
  },
  '45.155.205.91': {
    riskLevel: 'High',
    abuseScore: 94,
    country: 'Netherlands',
    asn: 'AS209588',
    summary:
      '[DEMO SAMPLE] Bulletproof hosting ASN associated with DNS TXT tunneling and automated exfiltration.',
    conclusion: 'High-risk DNS exfiltration endpoint (Demo Sample). Recommend blocking UDP/TCP 53 & 443.',
    evidence: { sampleMode: true, openPorts: [53, 443], malware: ['dnscat2', 'iodine'] },
  },
  '194.26.135.88': {
    riskLevel: 'High',
    abuseScore: 89,
    country: 'Russia',
    asn: 'AS49505',
    summary:
      '[DEMO SAMPLE] Automated Kubernetes API and Docker socket exploitation scanner.',
    conclusion: 'Malicious scanner (Demo Sample). Recommend perimeter block and token rotation.',
    evidence: { sampleMode: true, openPorts: [22, 80, 6443], malware: ['Peirates', 'Kinsing'] },
  },
  '91.219.236.174': {
    riskLevel: 'Medium',
    abuseScore: 82,
    country: 'Romania',
    asn: 'AS200651',
    summary:
      '[DEMO SAMPLE] Adversary-in-the-Middle OAuth consent phishing relay.',
    conclusion: 'Suspicious AiTM proxy (Demo Sample). Recommend revoking user OAuth grants.',
    evidence: { sampleMode: true, openPorts: [80, 443], tooling: ['Evilginx2'] },
  },
  'c2-updates.cdn-edge-dns.net': {
    riskLevel: 'High',
    abuseScore: 92,
    country: 'Netherlands',
    asn: 'AS209588',
    summary: '[DEMO SAMPLE] High-entropy TXT record receiver domain linked to 45.155.205.91.',
    conclusion: 'Malicious C2 domain (Demo Sample). Recommend DNS sinkhole pending approval.',
    evidence: { sampleMode: true, registrar: 'Bulletproof Registry', resolvedIp: '45.155.205.91' },
  },
};

async function fetchJsonWithTimeout(url: string, init: RequestInit = {}) {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 8000);
  try {
    const res = await fetch(url, { ...init, signal: controller.signal });
    const text = await res.text();
    let json: Record<string, unknown> = {};
    try {
      json = JSON.parse(text) as Record<string, unknown>;
    } catch {
      json = { raw: text.slice(0, 300) };
    }
    return { ok: res.ok, status: res.status, json };
  } finally {
    clearTimeout(timeout);
  }
}

export async function lookupThreatIntelligence(params: {
  indicatorValue: string;
  indicatorType?: IndicatorType;
  incidentId?: number;
  demoMode?: boolean;
}) {
  const value = params.indicatorValue.trim();
  const type = params.indicatorType || detectIndicatorType(value);
  const demoMode = Boolean(params.demoMode);

  // Upsert threat_indicators row
  const existingInd = await db
    .select()
    .from(threatIndicators)
    .where(eq(threatIndicators.indicatorValue, value));

  let indicatorRow;
  if (existingInd.length > 0) {
    const updated = await db
      .update(threatIndicators)
      .set({
        lastSeenAt: new Date(),
        ...(params.incidentId ? { incidentId: params.incidentId } : {}),
      })
      .where(eq(threatIndicators.id, existingInd[0].id))
      .returning();
    indicatorRow = updated[0];
  } else {
    const inserted = await db
      .insert(threatIndicators)
      .values({
        indicatorValue: value,
        indicatorType: type,
        incidentId: params.incidentId ?? null,
        riskLevel: 'Unknown',
        isDemo: demoMode,
      })
      .returning();
    indicatorRow = inserted[0];
  }

  const resultsToPersist: {
    provider: string;
    providerStatus: 'ok' | 'unconfigured' | 'error';
    riskLevel: string;
    abuseScore: number | null;
    country: string | null;
    asn: string | null;
    reputationSummary: string;
    evidence: Record<string, unknown>;
    conclusion: string;
    isDemo: boolean;
  }[] = [];

  // Demo sample enrichment ONLY if demoMode is explicitly enabled and fixture exists
  if (demoMode && DEMO_INTEL_FIXTURES[value]) {
    const fx = DEMO_INTEL_FIXTURES[value];
    resultsToPersist.push({
      provider: 'Demo Sample Feed',
      providerStatus: 'ok',
      riskLevel: fx.riskLevel,
      abuseScore: fx.abuseScore,
      country: fx.country,
      asn: fx.asn,
      reputationSummary: fx.summary,
      evidence: fx.evidence,
      conclusion: fx.conclusion,
      isDemo: true,
    });
  }

  // 1. VirusTotal API (IP, domain, hash, url)
  const vtKey = process.env.VIRUSTOTAL_API_KEY?.trim();
  if (type === 'ip' || type === 'domain' || type === 'hash' || type === 'url') {
    if (!vtKey) {
      resultsToPersist.push({
        provider: 'VirusTotal',
        providerStatus: 'unconfigured',
        riskLevel: 'Unknown',
        abuseScore: null,
        country: null,
        asn: null,
        reputationSummary:
          'VIRUSTOTAL_API_KEY is not configured. Add it in Settings > Secrets to query live VirusTotal telemetry.',
        evidence: { configured: false },
        conclusion: 'Inconclusive: VirusTotal key missing (cannot confirm indicator is safe).',
        isDemo: false,
      });
    } else {
      try {
        const endpoint =
          type === 'ip'
            ? `https://www.virustotal.com/api/v3/ip_addresses/${encodeURIComponent(value)}`
            : type === 'domain'
            ? `https://www.virustotal.com/api/v3/domains/${encodeURIComponent(value)}`
            : type === 'hash'
            ? `https://www.virustotal.com/api/v3/files/${encodeURIComponent(value)}`
            : `https://www.virustotal.com/api/v3/urls/${Buffer.from(value).toString('base64url')}`;

        const res = await fetchJsonWithTimeout(endpoint, {
          headers: { 'x-apikey': vtKey },
        });
        if (!res.ok) {
          resultsToPersist.push({
            provider: 'VirusTotal',
            providerStatus: 'error',
            riskLevel: 'Unknown',
            abuseScore: null,
            country: null,
            asn: null,
            reputationSummary: `VirusTotal API returned HTTP ${res.status}.`,
            evidence: res.json,
            conclusion: 'VirusTotal lookup failed; manual verification required.',
            isDemo: false,
          });
        } else {
          const dataObj = (res.json.data || {}) as Record<string, unknown>;
          const attrs = (dataObj.attributes || {}) as Record<string, unknown>;
          const stats = (attrs.last_analysis_stats || {}) as Record<string, number>;
          const malicious = Number(stats.malicious || 0);
          const suspicious = Number(stats.suspicious || 0);
          const harmless = Number(stats.harmless || 0);
          const risk =
            malicious >= 5
              ? 'Critical'
              : malicious >= 1 || suspicious >= 2
              ? 'High'
              : 'Low';
          resultsToPersist.push({
            provider: 'VirusTotal',
            providerStatus: 'ok',
            riskLevel: risk,
            abuseScore: Math.min(100, malicious * 12 + suspicious * 5),
            country: typeof attrs.country === 'string' ? attrs.country : null,
            asn: attrs.asn ? `AS${attrs.asn}` : null,
            reputationSummary: `${malicious} malicious, ${suspicious} suspicious, ${harmless} harmless vendor detections.`,
            evidence: { last_analysis_stats: stats, reputation: attrs.reputation },
            conclusion:
              malicious > 0
                ? `Flagged by ${malicious} security vendors on VirusTotal.`
                : 'No active VirusTotal vendor detections found.',
            isDemo: false,
          });
        }
      } catch (err) {
        resultsToPersist.push({
          provider: 'VirusTotal',
          providerStatus: 'error',
          riskLevel: 'Unknown',
          abuseScore: null,
          country: null,
          asn: null,
          reputationSummary: err instanceof Error ? err.message : 'VirusTotal request failed.',
          evidence: {},
          conclusion: 'VirusTotal request error; status unknown.',
          isDemo: false,
        });
      }
    }
  }

  // 2. AbuseIPDB API (IP)
  if (type === 'ip') {
    const abuseKey = process.env.ABUSEIPDB_API_KEY?.trim();
    if (!abuseKey) {
      resultsToPersist.push({
        provider: 'AbuseIPDB',
        providerStatus: 'unconfigured',
        riskLevel: 'Unknown',
        abuseScore: null,
        country: null,
        asn: null,
        reputationSummary:
          'ABUSEIPDB_API_KEY is not configured. Add it in Settings > Secrets for live IP abuse confidence scores.',
        evidence: { configured: false },
        conclusion: 'Inconclusive: AbuseIPDB key missing (missing data does not imply safe).',
        isDemo: false,
      });
    } else {
      try {
        const res = await fetchJsonWithTimeout(
          `https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(value)}&maxAgeInDays=90`,
          { headers: { Key: abuseKey, Accept: 'application/json' } }
        );
        if (!res.ok) {
          resultsToPersist.push({
            provider: 'AbuseIPDB',
            providerStatus: 'error',
            riskLevel: 'Unknown',
            abuseScore: null,
            country: null,
            asn: null,
            reputationSummary: `AbuseIPDB returned HTTP ${res.status}.`,
            evidence: res.json,
            conclusion: 'AbuseIPDB lookup error.',
            isDemo: false,
          });
        } else {
          const d = (res.json.data || {}) as Record<string, unknown>;
          const score = Number(d.abuseConfidenceScore || 0);
          const risk =
            score >= 80 ? 'Critical' : score >= 50 ? 'High' : score >= 20 ? 'Medium' : 'Low';
          resultsToPersist.push({
            provider: 'AbuseIPDB',
            providerStatus: 'ok',
            riskLevel: risk,
            abuseScore: score,
            country: typeof d.countryCode === 'string' ? d.countryCode : null,
            asn: typeof d.isp === 'string' ? d.isp : null,
            reputationSummary: `Abuse confidence ${score}% across ${Number(d.totalReports || 0)} reports (${String(d.usageType || 'Unknown usage')}).`,
            evidence: d,
            conclusion:
              score >= 50
                ? `AbuseIPDB reports elevated malicious activity (${score}% confidence).`
                : `Low abuse confidence (${score}%) on AbuseIPDB.`,
            isDemo: false,
          });
        }
      } catch (err) {
        resultsToPersist.push({
          provider: 'AbuseIPDB',
          providerStatus: 'error',
          riskLevel: 'Unknown',
          abuseScore: null,
          country: null,
          asn: null,
          reputationSummary: err instanceof Error ? err.message : 'AbuseIPDB request failed.',
          evidence: {},
          conclusion: 'AbuseIPDB request error.',
          isDemo: false,
        });
      }
    }
  }

  // 3. URLScan.io (domain / url / ip)
  if (type === 'domain' || type === 'url' || type === 'ip') {
    const urlScanKey = process.env.URLSCAN_API_KEY?.trim();
    if (!urlScanKey) {
      resultsToPersist.push({
        provider: 'URLScan.io',
        providerStatus: 'unconfigured',
        riskLevel: 'Unknown',
        abuseScore: null,
        country: null,
        asn: null,
        reputationSummary:
          'URLSCAN_API_KEY is not configured. Add it in Settings > Secrets to retrieve URLScan.io sandbox telemetry.',
        evidence: { configured: false },
        conclusion: 'Inconclusive: URLScan.io key not configured.',
        isDemo: false,
      });
    } else {
      try {
        const q = type === 'ip' ? `ip:${value}` : `domain:${value.replace(/^https?:\/\//i, '').split('/')[0]}`;
        const res = await fetchJsonWithTimeout(
          `https://urlscan.io/api/v1/search/?q=${encodeURIComponent(q)}&size=5`,
          { headers: { 'API-Key': urlScanKey } }
        );
        if (!res.ok) {
          resultsToPersist.push({
            provider: 'URLScan.io',
            providerStatus: 'error',
            riskLevel: 'Unknown',
            abuseScore: null,
            country: null,
            asn: null,
            reputationSummary: `URLScan.io returned HTTP ${res.status}.`,
            evidence: res.json,
            conclusion: 'URLScan.io search error.',
            isDemo: false,
          });
        } else {
          const results = Array.isArray(res.json.results) ? res.json.results : [];
          resultsToPersist.push({
            provider: 'URLScan.io',
            providerStatus: 'ok',
            riskLevel: results.length > 0 ? 'Medium' : 'Unknown',
            abuseScore: null,
            country: null,
            asn: null,
            reputationSummary: `Found ${results.length} historical URLScan.io scan snapshots.`,
            evidence: { total: res.json.total, sampleCount: results.length },
            conclusion:
              results.length > 0
                ? 'Historical scan records found on URLScan.io.'
                : 'No prior URLScan.io scans recorded (absence of scans does not imply safety).',
            isDemo: false,
          });
        }
      } catch (err) {
        resultsToPersist.push({
          provider: 'URLScan.io',
          providerStatus: 'error',
          riskLevel: 'Unknown',
          abuseScore: null,
          country: null,
          asn: null,
          reputationSummary: err instanceof Error ? err.message : 'URLScan.io request failed.',
          evidence: {},
          conclusion: 'URLScan.io request error.',
          isDemo: false,
        });
      }
    }
  }

  // 4. URLhaus (url / domain / ip)
  if (type === 'url' || type === 'domain' || type === 'ip') {
    const urlhausKey = process.env.URLHAUS_AUTH_KEY?.trim();
    try {
      const formBody =
        type === 'url'
          ? new URLSearchParams({ url: value })
          : new URLSearchParams({ host: value.replace(/^https?:\/\//i, '').split('/')[0] });
      const endpoint =
        type === 'url'
          ? 'https://urlhaus-api.abuse.ch/v1/url/'
          : 'https://urlhaus-api.abuse.ch/v1/host/';

      const headers: Record<string, string> = {
        'Content-Type': 'application/x-www-form-urlencoded',
      };
      if (urlhausKey) {
        headers['Auth-Key'] = urlhausKey;
      }

      const res = await fetchJsonWithTimeout(endpoint, {
        method: 'POST',
        headers,
        body: formBody.toString(),
      });

      if (!res.ok) {
        resultsToPersist.push({
          provider: 'URLhaus',
          providerStatus: res.status === 401 ? 'unconfigured' : 'error',
          riskLevel: 'Unknown',
          abuseScore: null,
          country: null,
          asn: null,
          reputationSummary:
            res.status === 401
              ? 'URLhaus Auth-Key required (URLHAUS_AUTH_KEY not configured).'
              : `URLhaus API returned HTTP ${res.status}.`,
          evidence: res.json,
          conclusion: 'URLhaus lookup inconclusive.',
          isDemo: false,
        });
      } else {
        const queryStatus = String(res.json.query_status || 'unknown');
        const isListed = queryStatus === 'ok' || queryStatus === 'is_host';
        const urlCount = Number(res.json.url_count || 0);
        resultsToPersist.push({
          provider: 'URLhaus',
          providerStatus: 'ok',
          riskLevel: isListed && urlCount > 0 ? 'High' : 'Unknown',
          abuseScore: isListed && urlCount > 0 ? 85 : null,
          country: null,
          asn: null,
          reputationSummary: isListed
            ? `URLhaus matched ${urlCount} malware distribution URLs (${String(res.json.threat || 'malware')}).`
            : `URLhaus status: ${queryStatus}.`,
          evidence: res.json,
          conclusion:
            isListed && urlCount > 0
              ? 'Listed on URLhaus as active malware distribution infrastructure.'
              : 'Not currently listed in URLhaus (does not guarantee indicator is benign).',
          isDemo: false,
        });
      }
    } catch (err) {
      resultsToPersist.push({
        provider: 'URLhaus',
        providerStatus: 'error',
        riskLevel: 'Unknown',
        abuseScore: null,
        country: null,
        asn: null,
        reputationSummary: err instanceof Error ? err.message : 'URLhaus network error.',
        evidence: {},
        conclusion: 'URLhaus request failed; status unknown.',
        isDemo: false,
      });
    }
  }

  // 5. National Vulnerability Database (NVD 2.0) for CVEs
  if (type === 'cve') {
    const nvdKey = process.env.NVD_API_KEY?.trim();
    try {
      const headers: Record<string, string> = {};
      if (nvdKey) headers['apiKey'] = nvdKey;

      const res = await fetchJsonWithTimeout(
        `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${encodeURIComponent(value.toUpperCase())}`,
        { headers }
      );
      if (!res.ok) {
        resultsToPersist.push({
          provider: 'NVD',
          providerStatus: 'error',
          riskLevel: 'Unknown',
          abuseScore: null,
          country: null,
          asn: null,
          reputationSummary: `NVD API returned HTTP ${res.status}.`,
          evidence: res.json,
          conclusion: 'CVE lookup failed.',
          isDemo: false,
        });
      } else {
        const vulns = Array.isArray(res.json.vulnerabilities) ? res.json.vulnerabilities : [];
        const first = (vulns[0] as Record<string, unknown> | undefined)?.cve as
          | Record<string, unknown>
          | undefined;
        const descriptions = Array.isArray(first?.descriptions)
          ? (first?.descriptions as { lang: string; value: string }[])
          : [];
        const enDesc =
          descriptions.find((d) => d.lang === 'en')?.value || 'CVE record retrieved from NVD.';
        const metrics = (first?.metrics || {}) as Record<string, unknown>;
        const cvss31 = Array.isArray(metrics.cvssMetricV31)
          ? (metrics.cvssMetricV31[0] as Record<string, unknown> | undefined)
          : undefined;
        const cvssData = (cvss31?.cvssData || {}) as Record<string, unknown>;
        const baseScore = typeof cvssData.baseScore === 'number' ? cvssData.baseScore : null;
        const severity =
          baseScore !== null
            ? baseScore >= 9
              ? 'Critical'
              : baseScore >= 7
              ? 'High'
              : baseScore >= 4
              ? 'Medium'
              : 'Low'
            : 'Unknown';

        resultsToPersist.push({
          provider: 'NVD',
          providerStatus: 'ok',
          riskLevel: severity,
          abuseScore: baseScore !== null ? Math.round(baseScore * 10) : null,
          country: null,
          asn: null,
          reputationSummary: `${value.toUpperCase()} (CVSS ${baseScore ?? 'N/A'}): ${enDesc.slice(0, 260)}`,
          evidence: { baseScore, vectorString: cvssData.vectorString, published: first?.published },
          conclusion: `Verified NVD vulnerability record (${severity}).`,
          isDemo: false,
        });
      }
    } catch (err) {
      resultsToPersist.push({
        provider: 'NVD',
        providerStatus: 'error',
        riskLevel: 'Unknown',
        abuseScore: null,
        country: null,
        asn: null,
        reputationSummary: err instanceof Error ? err.message : 'NVD request failed.',
        evidence: {},
        conclusion: 'NVD lookup error.',
        isDemo: false,
      });
    }
  }

  // Persist results and update aggregate indicator riskLevel
  const insertedResults = [];
  for (const r of resultsToPersist) {
    const inserted = await db
      .insert(threatIntelligenceResults)
      .values({
        indicatorId: indicatorRow.id,
        ...r,
      })
      .returning();
    insertedResults.push(inserted[0]);
  }

  const rank: Record<string, number> = {
    Critical: 4,
    High: 3,
    Medium: 2,
    Low: 1,
    Unknown: 0,
  };
  let highestRisk = indicatorRow.riskLevel;
  for (const r of resultsToPersist) {
    if ((rank[r.riskLevel] ?? 0) > (rank[highestRisk] ?? 0)) {
      highestRisk = r.riskLevel;
    }
  }
  await db
    .update(threatIndicators)
    .set({ riskLevel: highestRisk, lastSeenAt: new Date() })
    .where(eq(threatIndicators.id, indicatorRow.id));

  return {
    indicator: { ...indicatorRow, riskLevel: highestRisk },
    results: insertedResults,
  };
}
