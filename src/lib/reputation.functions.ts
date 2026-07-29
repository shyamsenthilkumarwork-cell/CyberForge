import { createServerFn } from "@tanstack/react-start";

export type ReputationCheck = {
  provider: "google_safe_browsing" | "virustotal" | "urlscan";
  status: "clean" | "flagged" | "unavailable" | "error";
  weight: number; // points to add to risk score
  summary: string;
  detail?: string;
  reportUrl?: string;
};

export type ReputationResult = {
  url: string;
  domain: string;
  checks: ReputationCheck[];
  totalWeight: number;
  cached: boolean;
  fetchedAt: string;
};

const CACHE_TTL_HOURS = 24;

/**
 * Public server fn — callable by guests and signed-in users. Calls Google
 * Safe Browsing, VirusTotal and URLScan.io with server-side 24h caching by
 * domain. All three API keys live in server env; nothing is exposed to the
 * client.
 */
export const checkUrlReputation = createServerFn({ method: "POST" })
  .inputValidator((input: { url: string }) => {
    if (typeof input?.url !== "string" || input.url.length > 2048) {
      throw new Error("Invalid URL");
    }
    return input;
  })
  .handler(async ({ data }): Promise<ReputationResult> => {
    const parsed = safeParseUrl(data.url);
    if (!parsed) {
      return {
        url: data.url,
        domain: "",
        checks: [],
        totalWeight: 0,
        cached: false,
        fetchedAt: new Date().toISOString(),
      };
    }
    const domain = parsed.hostname.toLowerCase();
    const cacheKey = domain;

    const { supabaseAdmin } = await import("@/integrations/supabase/client.server");
    // Read cache
    const { data: cached } = await supabaseAdmin
      .from("url_reputation_cache")
      .select("result, expires_at")
      .eq("cache_key", cacheKey)
      .maybeSingle();

    if (cached && new Date(cached.expires_at).getTime() > Date.now()) {
      const result = cached.result as ReputationResult;
      return { ...result, url: parsed.href, cached: true };
    }

    const [gsb, vt, urlscan] = await Promise.all([
      checkGoogleSafeBrowsing(parsed.href),
      checkVirusTotal(parsed.href),
      checkUrlScan(parsed.href),
    ]);
    const checks = [gsb, vt, urlscan];
    const totalWeight = checks.reduce((sum, c) => sum + c.weight, 0);

    const result: ReputationResult = {
      url: parsed.href,
      domain,
      checks,
      totalWeight,
      cached: false,
      fetchedAt: new Date().toISOString(),
    };

    // Write cache (best-effort, don't block on failure)
    const expiresAt = new Date(Date.now() + CACHE_TTL_HOURS * 3600 * 1000).toISOString();
    await supabaseAdmin
      .from("url_reputation_cache")
      .upsert({ cache_key: cacheKey, result: result as any, expires_at: expiresAt })
      .then(() => undefined, () => undefined);

    return result;
  });

function safeParseUrl(input: string): URL | null {
  const t = input.trim();
  const withProto = /^https?:\/\//i.test(t) ? t : `http://${t}`;
  try { return new URL(withProto); } catch { return null; }
}

// ---------------- Providers ----------------

async function checkGoogleSafeBrowsing(url: string): Promise<ReputationCheck> {
  const key = process.env.GOOGLE_SAFE_BROWSING_API_KEY;
  if (!key) return { provider: "google_safe_browsing", status: "unavailable", weight: 0, summary: "Safe Browsing key not configured." };
  try {
    const res = await fetch(
      `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(key)}`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          client: { clientId: "qrshield", clientVersion: "1.0.0" },
          threatInfo: {
            threatTypes: ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
            platformTypes: ["ANY_PLATFORM"],
            threatEntryTypes: ["URL"],
            threatEntries: [{ url }],
          },
        }),
        signal: AbortSignal.timeout(6000),
      },
    );
    if (!res.ok) return { provider: "google_safe_browsing", status: "error", weight: 0, summary: `Safe Browsing HTTP ${res.status}.` };
    const json = await res.json();
    const matches: Array<{ threatType: string }> = json?.matches ?? [];
    if (matches.length === 0) {
      return { provider: "google_safe_browsing", status: "clean", weight: 0, summary: "Google Safe Browsing: no threat match." };
    }
    const types = [...new Set(matches.map((m) => m.threatType))];
    return {
      provider: "google_safe_browsing",
      status: "flagged",
      weight: 40,
      summary: `Google Safe Browsing flagged this URL (${types.join(", ")}).`,
      detail: `Threat types: ${types.join(", ")}.`,
    };
  } catch (e) {
    return { provider: "google_safe_browsing", status: "error", weight: 0, summary: "Safe Browsing lookup failed.", detail: e instanceof Error ? e.message : String(e) };
  }
}

async function checkVirusTotal(url: string): Promise<ReputationCheck> {
  const key = process.env.VIRUSTOTAL_API_KEY;
  if (!key) return { provider: "virustotal", status: "unavailable", weight: 0, summary: "VirusTotal key not configured." };
  try {
    // VT v3: URL id = url-safe base64 of the URL without padding.
    const id = base64UrlNoPad(url);
    let stats: { malicious?: number; suspicious?: number; harmless?: number; undetected?: number } | undefined;
    let reportUrl: string | undefined;

    let res = await fetch(`https://www.virustotal.com/api/v3/urls/${id}`, {
      headers: { "x-apikey": key },
      signal: AbortSignal.timeout(6000),
    });
    if (res.status === 404) {
      // Submit for scanning
      const submit = await fetch("https://www.virustotal.com/api/v3/urls", {
        method: "POST",
        headers: { "x-apikey": key, "Content-Type": "application/x-www-form-urlencoded" },
        body: `url=${encodeURIComponent(url)}`,
        signal: AbortSignal.timeout(6000),
      });
      if (!submit.ok) return { provider: "virustotal", status: "error", weight: 0, summary: `VirusTotal submit HTTP ${submit.status}.` };
      // Refetch summary
      res = await fetch(`https://www.virustotal.com/api/v3/urls/${id}`, {
        headers: { "x-apikey": key },
        signal: AbortSignal.timeout(6000),
      });
    }
    if (!res.ok) return { provider: "virustotal", status: "error", weight: 0, summary: `VirusTotal HTTP ${res.status}.` };
    const json = await res.json();
    stats = json?.data?.attributes?.last_analysis_stats;
    reportUrl = `https://www.virustotal.com/gui/url/${id}`;
    if (!stats) return { provider: "virustotal", status: "unavailable", weight: 0, summary: "VirusTotal analysis pending.", reportUrl };
    const malicious = stats.malicious ?? 0;
    const suspicious = stats.suspicious ?? 0;
    const flagging = malicious + suspicious;
    const total = flagging + (stats.harmless ?? 0) + (stats.undetected ?? 0);
    const weight = Math.min(40, flagging * 2);
    return {
      provider: "virustotal",
      status: flagging > 0 ? "flagged" : "clean",
      weight,
      summary: `VirusTotal: ${flagging}/${total} vendor${total === 1 ? "" : "s"} flagged this URL.`,
      detail: `Malicious: ${malicious}, Suspicious: ${suspicious}, Harmless: ${stats.harmless ?? 0}, Undetected: ${stats.undetected ?? 0}.`,
      reportUrl,
    };
  } catch (e) {
    return { provider: "virustotal", status: "error", weight: 0, summary: "VirusTotal lookup failed.", detail: e instanceof Error ? e.message : String(e) };
  }
}

async function checkUrlScan(url: string): Promise<ReputationCheck> {
  const key = process.env.URLSCAN_API_KEY;
  if (!key) return { provider: "urlscan", status: "unavailable", weight: 0, summary: "URLScan key not configured." };
  try {
    // Submit as PRIVATE — user-supplied URLs from QR codes may contain PII.
    const submit = await fetch("https://urlscan.io/api/v1/scan/", {
      method: "POST",
      headers: { "API-Key": key, "Content-Type": "application/json" },
      body: JSON.stringify({ url, visibility: "private" }),
      signal: AbortSignal.timeout(6000),
    });
    if (!submit.ok) {
      // 400/429 etc — surface but don't fail the whole scan.
      return { provider: "urlscan", status: "error", weight: 0, summary: `URLScan submit HTTP ${submit.status}.` };
    }
    const submitJson = await submit.json();
    const resultUrl: string | undefined = submitJson?.api;
    const reportUrl: string | undefined = submitJson?.result;
    if (!resultUrl) return { provider: "urlscan", status: "unavailable", weight: 0, summary: "URLScan submitted; result pending." };

    // Poll up to 3x (URLScan typically takes ~10-30s; we keep total <=12s).
    for (let i = 0; i < 3; i++) {
      await new Promise((r) => setTimeout(r, 4000));
      const poll = await fetch(resultUrl, { headers: { "API-Key": key }, signal: AbortSignal.timeout(6000) });
      if (poll.status === 404) continue;
      if (!poll.ok) break;
      const pj = await poll.json();
      const malicious = !!pj?.verdicts?.overall?.malicious;
      const score = Number(pj?.verdicts?.overall?.score ?? 0);
      const tags: string[] = pj?.verdicts?.overall?.tags ?? [];
      if (malicious || score > 0) {
        return {
          provider: "urlscan",
          status: "flagged",
          weight: Math.min(35, 15 + Math.max(0, Math.round(score / 5))),
          summary: `URLScan flagged this URL (verdict score ${score}${tags.length ? `, tags: ${tags.join(", ")}` : ""}).`,
          reportUrl,
        };
      }
      return { provider: "urlscan", status: "clean", weight: 0, summary: "URLScan: no malicious verdict.", reportUrl };
    }
    return { provider: "urlscan", status: "unavailable", weight: 0, summary: "URLScan submitted; result still pending.", reportUrl };
  } catch (e) {
    return { provider: "urlscan", status: "error", weight: 0, summary: "URLScan lookup failed.", detail: e instanceof Error ? e.message : String(e) };
  }
}

function base64UrlNoPad(s: string): string {
  const b64 = typeof btoa !== "undefined" ? btoa(s) : Buffer.from(s).toString("base64");
  return b64.replace(/=+$/g, "").replace(/\+/g, "-").replace(/\//g, "_");
}
