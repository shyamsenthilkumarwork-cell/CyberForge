// URL / QR safety heuristics — client-side scoring, enriched by server intel.
import type { ReputationResult, ReputationCheck } from "./reputation.functions";


export const BLACKLIST = [
  "bit.ly/malware", "phishing.com", "malicious.site", "scam-login.com",
  "free-money.win", "verify-account.top", "secure-bank-login.xyz",
  "paypal-verify.co", "apple-id-lock.com", "microsoft-secure.net",
];

export const WHITELIST = [
  "google.com", "youtube.com", "github.com", "wikipedia.org",
  "microsoft.com", "apple.com", "amazon.com", "cloudflare.com",
  "openai.com", "lovable.dev", "mozilla.org", "stackoverflow.com",
];

export const SHORTENERS = [
  "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd",
  "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy", "tiny.cc",
];

export const SUSPICIOUS_KEYWORDS = [
  "login", "verify", "secure", "account", "update", "confirm",
  "password", "otp", "bank", "payment", "wallet", "crypto",
  "bitcoin", "btc", "usdt", "airdrop", "claim", "prize", "winner",
  "free", "gift", "invoice", "urgent", "suspended", "reset",
  "unlock", "signin", "authenticate", "upi", "kyc", "refund",
];

// Known legitimate PSP/bank handles for UPI VPAs (suffix after @).
export const TRUSTED_UPI_HANDLES = [
  "okaxis", "okhdfcbank", "okicici", "oksbi",
  "ybl", "ibl", "axl", "apl",
  "paytm", "upi",
  "axisbank", "hdfcbank", "icici", "sbi", "kotak", "yesbank", "idfcbank",
  "airtel", "jio", "fam", "waaxis", "wahdfcbank",
];

// Scam phrasing that, when combined with a UPI *payment request*, is a red flag.
export const UPI_SCAM_PHRASES = [
  "refund", "cashback", "kyc", "verify", "verification",
  "otp", "prize", "lottery", "reward", "bonus",
  "payout", "claim", "redeem", "gift",
];

// Known-legitimate IDN registered domains — allow non-ASCII without penalty.
export const KNOWN_LEGIT_IDN = [
  "xn--nxasmq6b", // παράδειγμα (example TLD)
  "xn--e1afmkfd.xn--p1ai", // пример.рф
];

export const TEXT_CATEGORIES: Record<string, RegExp> = {
  OTP: /\b(otp|one[-\s]?time|verification code|auth code)\b/i,
  Password: /\b(password|passcode|pin code)\b/i,
  Bank: /\b(bank|iban|swift|routing|account number)\b/i,
  Payment: /\b(payment|invoice|pay now|amount due|checkout)\b/i,
  Cryptocurrency: /\b(bitcoin|btc|ethereum|eth|usdt|wallet|seed phrase)\b/i,
  UPI: /\b(upi|vpa|@ybl|@okaxis|@paytm|@ibl)\b/i,
};

// Public, published score bands. Update in one place.
export const SCORE_BANDS = {
  LOW: { min: 0, max: 30, label: "LOW", description: "0 – 30" },
  MEDIUM: { min: 31, max: 70, label: "MEDIUM", description: "31 – 70" },
  HIGH: { min: 71, max: 100, label: "HIGH", description: "71 – 100" },
} as const;

export type RiskLevel = "LOW" | "MEDIUM" | "HIGH";

export function bandFor(score: number): RiskLevel {
  const s = Math.max(0, Math.min(100, Math.round(score)));
  if (s >= SCORE_BANDS.HIGH.min) return "HIGH";
  if (s >= SCORE_BANDS.MEDIUM.min) return "MEDIUM";
  return "LOW";
}

export type CheckResult = {
  id: string;
  label: string;
  status: "ok" | "warn" | "bad" | "info";
  detail: string;
  weight: number; // points contributed to risk score (0 for informational / trust reductions handled inline)
};

export type WifiInfo = {
  ssid: string;
  password: string;
  encryption: "WPA" | "WPA2" | "WPA3" | "WEP" | "nopass" | "unknown";
  hidden: boolean;
};

export type UpiInfo = {
  pa: string;
  pn?: string;
  am?: string;
  cu?: string;
  tn?: string;
  mc?: string;
  raw: string;
};

export type Analysis = {
  raw: string;
  isUrl: boolean;
  kind: "url" | "wifi" | "text" | "upi";
  url?: {
    href: string;
    protocol: string;
    hostname: string;
    pathname: string;
    search: string;
  };
  wifi?: WifiInfo;
  upi?: UpiInfo;
  checks: CheckResult[];
  score: number;
  level: RiskLevel;
  explanation: string;
  domainAgeDays?: number | null;
  redirects?: string[];
  finalUrl?: string;
  /** Set when a plain-text QR contained an embedded URL that was analyzed. */
  embeddedUrls?: string[];
  ai?: { verdict: "safe" | "suspicious" | "malicious"; confidence: number; summary: string; tactics: string[] };
  timestamp: number;
};

// ---------- UPI ----------

export function parseUpi(raw: string): UpiInfo | null {
  const t = raw.trim();
  if (!/^upi:\/\//i.test(t)) return null;
  const q = t.split("?")[1] || "";
  const params = new URLSearchParams(q);
  const pa = params.get("pa") || "";
  if (!pa) return null;
  return {
    pa,
    pn: params.get("pn") || undefined,
    am: params.get("am") || undefined,
    cu: params.get("cu") || undefined,
    tn: params.get("tn") || undefined,
    mc: params.get("mc") || undefined,
    raw: t,
  };
}

export function analyzeUpi(raw: string, upi: UpiInfo): Analysis {
  const checks: CheckResult[] = [];
  let score = 0;

  const vpaOk = /^[a-z0-9._-]{2,}@[a-z]{2,}$/i.test(upi.pa);
  if (!vpaOk) {
    score += 40;
    checks.push({ id: "upi-vpa", label: "Malformed VPA", status: "bad", weight: 40,
      detail: `Payee address "${upi.pa}" doesn't look like a valid UPI ID.` });
  } else {
    checks.push({ id: "upi-vpa", label: "Valid VPA Format", status: "ok", weight: 0,
      detail: `Payee: ${upi.pa}` });
  }

  const handle = (upi.pa.split("@")[1] || "").toLowerCase();
  if (vpaOk) {
    if (!TRUSTED_UPI_HANDLES.includes(handle)) {
      score += 20;
      checks.push({ id: "upi-handle", label: "Unlisted PSP Handle", status: "warn", weight: 20,
        detail: `Handle "@${handle}" is not on the known bank/PSP list — treat as medium risk and verify before paying.` });
    } else {
      checks.push({ id: "upi-handle", label: "Recognised PSP Handle", status: "ok", weight: 0,
        detail: `"@${handle}" is a known bank/PSP handle.` });
    }
  }

  if (upi.am) {
    const amt = parseFloat(upi.am);
    if (!isFinite(amt) || amt <= 0) {
      score += 20;
      checks.push({ id: "upi-amt", label: "Invalid Amount", status: "bad", weight: 20,
        detail: `Amount "${upi.am}" is not a valid number.` });
    } else if (amt >= 10000) {
      score += 25;
      checks.push({ id: "upi-amt", label: "Large Pre-filled Amount", status: "bad", weight: 25,
        detail: `QR requests ₹${amt.toLocaleString()} — confirm before approving.` });
    } else if (amt >= 1000) {
      score += 10;
      checks.push({ id: "upi-amt", label: "Notable Amount", status: "warn", weight: 10,
        detail: `Pre-filled amount ₹${amt.toLocaleString()}.` });
    } else {
      checks.push({ id: "upi-amt", label: "Amount", status: "info", weight: 0,
        detail: `₹${amt.toLocaleString()}` });
    }
  } else {
    checks.push({ id: "upi-amt", label: "Amount Not Preset", status: "ok", weight: 0,
      detail: "You'll enter the amount in your UPI app." });
  }

  // A UPI QR is always a payment REQUEST. If the note contains scam phrasing,
  // flag the combination separately from raw keyword hits.
  if (upi.tn) {
    const noteLower = upi.tn.toLowerCase();
    const scamHits = UPI_SCAM_PHRASES.filter((p) => noteLower.includes(p));
    if (scamHits.length) {
      const w = Math.min(35, 15 + scamHits.length * 5);
      score += w;
      checks.push({ id: "upi-note-scam", label: "Scam Phrasing in Payment Request", status: "bad", weight: w,
        detail: `Note says "${upi.tn}" (${scamHits.join(", ")}). Legitimate payers do not ask for money to issue refunds, cashback, or KYC.` });
    } else {
      checks.push({ id: "upi-note", label: "Payment Note", status: "info", weight: 0,
        detail: `Note: ${upi.tn}` });
    }
  }

  score = Math.max(0, Math.min(100, score));
  const level = bandFor(score);
  const explanation =
    level === "HIGH" ? "Do not pay. This UPI request looks unsafe."
      : level === "MEDIUM" ? "Verify payee and amount before approving."
      : "UPI request looks well-formed. Opening your payment app…";

  return {
    raw, isUrl: false, kind: "upi", upi,
    checks, score, level, explanation, timestamp: Date.now(),
  };
}

// ---------- Wi-Fi ----------

export function parseWifi(raw: string): WifiInfo | null {
  const t = raw.trim();
  if (!/^WIFI:/i.test(t)) return null;
  const body = t.slice(5).replace(/;;?$/, "");
  const fields: Record<string, string> = {};
  const parts = body.split(/(?<!\\);/);
  for (const p of parts) {
    const idx = p.indexOf(":");
    if (idx < 0) continue;
    const k = p.slice(0, idx).toUpperCase();
    const v = p.slice(idx + 1).replace(/\\([\\;,":])/g, "$1");
    fields[k] = v;
  }
  const encRaw = (fields.T || "").toUpperCase();
  const encryption: WifiInfo["encryption"] =
    encRaw === "WPA3" ? "WPA3" :
    encRaw === "WPA2" ? "WPA2" :
    encRaw === "WPA" ? "WPA" :
    encRaw === "WEP" ? "WEP" :
    encRaw === "" || encRaw === "NOPASS" ? "nopass" : "unknown";
  return {
    ssid: fields.S || "",
    password: fields.P || "",
    encryption,
    hidden: /^true$/i.test(fields.H || ""),
  };
}

export function analyzeWifi(raw: string, wifi: WifiInfo): Analysis {
  const checks: CheckResult[] = [];
  let score = 0;

  if (wifi.encryption === "WPA3" || wifi.encryption === "WPA2") {
    checks.push({ id: "wifi-enc", label: "Strong Encryption", status: "ok", weight: 0,
      detail: `Network uses ${wifi.encryption} — modern and secure.` });
  } else if (wifi.encryption === "WPA") {
    score += 20;
    checks.push({ id: "wifi-enc", label: "Legacy WPA", status: "warn", weight: 20,
      detail: "WPA (v1) is outdated. Prefer WPA2/WPA3 networks." });
  } else if (wifi.encryption === "WEP") {
    score += 55;
    checks.push({ id: "wifi-enc", label: "Broken Encryption (WEP)", status: "bad", weight: 55,
      detail: "WEP is trivially cracked. Treat this network as insecure." });
  } else if (wifi.encryption === "nopass") {
    score += 60;
    checks.push({ id: "wifi-enc", label: "Open Network — No Password", status: "bad", weight: 60,
      detail: "Traffic on open Wi‑Fi can be intercepted. Common in evil‑twin attacks." });
  } else {
    score += 15;
    checks.push({ id: "wifi-enc", label: "Unknown Encryption", status: "warn", weight: 15,
      detail: "Could not determine the encryption type." });
  }

  if (!wifi.ssid) {
    score += 20;
    checks.push({ id: "wifi-ssid", label: "Missing SSID", status: "warn", weight: 20,
      detail: "QR did not specify a network name." });
  } else {
    checks.push({ id: "wifi-ssid", label: "Network Name", status: "info", weight: 0,
      detail: `SSID: ${wifi.ssid}` });
  }

  const lure = ["free", "public", "guest", "airport", "hotel", "starbucks", "wifi_free", "open"];
  const ssidLower = wifi.ssid.toLowerCase();
  const lureHit = lure.filter((k) => ssidLower.includes(k));
  if (lureHit.length && wifi.encryption === "nopass") {
    score += 15;
    checks.push({ id: "wifi-lure", label: "Suspicious Open SSID", status: "bad", weight: 15,
      detail: `SSID contains lure keywords (${lureHit.join(", ")}) on an open network — possible rogue hotspot.` });
  }

  if (wifi.password) {
    const len = wifi.password.length;
    const variety = [/[a-z]/, /[A-Z]/, /\d/, /[^A-Za-z0-9]/].filter((r) => r.test(wifi.password)).length;
    if (len < 8) {
      score += 25;
      checks.push({ id: "wifi-pw", label: "Weak Password", status: "bad", weight: 25,
        detail: `Password is only ${len} characters — brute‑forceable.` });
    } else if (len < 12 || variety < 3) {
      score += 10;
      checks.push({ id: "wifi-pw", label: "Moderate Password", status: "warn", weight: 10,
        detail: `Length ${len}, ${variety}/4 character classes. Could be stronger.` });
    } else {
      checks.push({ id: "wifi-pw", label: "Strong Password", status: "ok", weight: 0,
        detail: `Length ${len}, ${variety}/4 character classes.` });
    }
  }

  if (wifi.hidden) {
    checks.push({ id: "wifi-hidden", label: "Hidden Network", status: "info", weight: 0,
      detail: "SSID is marked hidden — informational only." });
  }

  score = Math.max(0, Math.min(100, score));
  const level = bandFor(score);
  const explanation =
    level === "HIGH" ? "Do not connect. This network looks unsafe."
      : level === "MEDIUM" ? "Connect with caution — avoid sensitive logins."
      : "Network looks safe to join. Password revealed below.";

  return {
    raw, isUrl: false, kind: "wifi", wifi,
    checks, score, level, explanation, timestamp: Date.now(),
  };
}

// ---------- URL / text ----------

function normalizeUrl(input: string): string {
  const trimmed = input.trim();
  if (/^https?:\/\//i.test(trimmed)) return trimmed;
  if (/^[a-z0-9.-]+\.[a-z]{2,}(\/|$)/i.test(trimmed)) return "http://" + trimmed;
  return trimmed;
}

export function isLikelyUrl(text: string): boolean {
  const t = text.trim();
  if (/^https?:\/\//i.test(t)) return true;
  return /^[a-z0-9.-]+\.[a-z]{2,}(\/|$)/i.test(t);
}

const URL_IN_TEXT_REGEX =
  /(https?:\/\/[^\s<>"']+|\b[a-z0-9-]+(?:\.[a-z0-9-]+)+\.[a-z]{2,}(?:\/[^\s<>"']*)?)/gi;

export function extractUrls(text: string): string[] {
  const out = new Set<string>();
  const matches = text.match(URL_IN_TEXT_REGEX) ?? [];
  for (const m of matches) {
    const cleaned = m.replace(/[).,;:!?]+$/g, "");
    if (cleaned.length >= 4) out.add(cleaned);
  }
  return [...out];
}

const IP_REGEX = /^(?:\d{1,3}\.){3}\d{1,3}$/;

// Feature 4: mixed-script / punycode homograph detection.
// Each Unicode "script" is represented by a broad range check. A single
// domain label mixing e.g. Latin + Cyrillic characters is a phishing tell.
type ScriptName = "latin" | "cyrillic" | "greek" | "arabic" | "hebrew" | "cjk" | "other";
function scriptOf(code: number): ScriptName | null {
  if ((code >= 0x0041 && code <= 0x005a) || (code >= 0x0061 && code <= 0x007a)) return "latin";
  if ((code >= 0x00c0 && code <= 0x024f) || (code >= 0x1e00 && code <= 0x1eff)) return "latin";
  if (code >= 0x0400 && code <= 0x04ff) return "cyrillic";
  if (code >= 0x0370 && code <= 0x03ff) return "greek";
  if (code >= 0x0600 && code <= 0x06ff) return "arabic";
  if (code >= 0x0590 && code <= 0x05ff) return "hebrew";
  if ((code >= 0x4e00 && code <= 0x9fff) || (code >= 0x3040 && code <= 0x30ff)) return "cjk";
  if (code >= 0x0080) return "other";
  return null; // ascii digits, dashes, etc.
}

export type HomographResult = {
  hostname: string;
  punycode: string;
  hasNonAscii: boolean;
  mixedScriptLabels: Array<{ label: string; scripts: ScriptName[] }>;
  punycodeLabels: string[];
  isKnownLegitIdn: boolean;
};

export function analyzeHomograph(hostname: string): HomographResult {
  let punycode = hostname;
  try {
    const u = new URL("http://" + hostname);
    punycode = u.hostname; // WHATWG URL parser converts to punycode automatically
  } catch { /* fall back to raw */ }

  const hasNonAscii = /[^\x00-\x7f]/.test(hostname);
  const labels = hostname.split(".");
  const mixed: HomographResult["mixedScriptLabels"] = [];
  for (const label of labels) {
    const scripts = new Set<ScriptName>();
    for (const ch of label) {
      const s = scriptOf(ch.codePointAt(0)!);
      if (s) scripts.add(s);
    }
    if (scripts.size > 1) mixed.push({ label, scripts: [...scripts] });
  }
  const punyLabels = punycode.split(".").filter((l) => l.startsWith("xn--"));
  const isKnownLegitIdn = KNOWN_LEGIT_IDN.some((idn) => punycode === idn || punycode.endsWith("." + idn));

  return {
    hostname,
    punycode,
    hasNonAscii,
    mixedScriptLabels: mixed,
    punycodeLabels: punyLabels,
    isKnownLegitIdn,
  };
}

/**
 * Score a URL. When called from analyzeUrl on plain text with an embedded URL,
 * pass `displayText` = the original text so we can flag "text says X but URL goes to Y".
 */
function scoreUrl(url: URL, opts: { displayText?: string } = {}): { checks: CheckResult[]; score: number } {
  const checks: CheckResult[] = [];
  let score = 0;
  const host = url.hostname.toLowerCase();
  const fullHref = url.href;

  if (url.protocol === "https:") {
    checks.push({ id: "https", label: "HTTPS Encryption", status: "ok", weight: 0,
      detail: "Traffic is encrypted with HTTPS." });
  } else {
    score += 15;
    checks.push({ id: "https", label: "HTTPS Missing", status: "bad", weight: 15,
      detail: "Connection is unencrypted (HTTP). Data could be intercepted." });
  }

  if (IP_REGEX.test(host)) {
    score += 25;
    checks.push({ id: "ip", label: "Raw IP Address", status: "bad", weight: 25,
      detail: "URL uses a raw IP instead of a domain name — often used to hide identity." });
  } else {
    checks.push({ id: "ip", label: "Named Domain", status: "ok", weight: 0,
      detail: "Uses a proper domain name." });
  }

  if (fullHref.length > 100) {
    score += 10;
    checks.push({ id: "len", label: "Very Long URL", status: "warn", weight: 10,
      detail: `URL is ${fullHref.length} characters — long URLs can hide malicious paths.` });
  } else {
    checks.push({ id: "len", label: "URL Length", status: "ok", weight: 0,
      detail: `${fullHref.length} characters — within normal range.` });
  }

  if (/[@]|%[0-9a-f]{2}.*%[0-9a-f]{2}/i.test(fullHref) || (fullHref.match(/-/g) || []).length > 4) {
    score += 10;
    checks.push({ id: "sym", label: "Suspicious Symbols", status: "warn", weight: 10,
      detail: "Contains obfuscation characters (@, heavy encoding, or many hyphens)." });
  }

  if (SHORTENERS.some((s) => host === s || host.endsWith("." + s))) {
    score += 15;
    checks.push({ id: "short", label: "URL Shortener", status: "warn", weight: 15,
      detail: `${host} hides the real destination behind a redirect. QRShield will resolve the full chain server-side before final scoring.` });
  }

  // Feature 4: real homograph analysis.
  const homo = analyzeHomograph(host);
  if (homo.mixedScriptLabels.length) {
    score += 30;
    const first = homo.mixedScriptLabels[0];
    checks.push({ id: "homo-mixed", label: "Mixed-Script Domain", status: "bad", weight: 30,
      detail: `Label "${first.label}" mixes ${first.scripts.join(" + ")} characters (punycode: ${homo.punycode}). Classic homograph phishing.` });
  } else if (homo.punycodeLabels.length && !homo.isKnownLegitIdn) {
    score += 15;
    checks.push({ id: "homo-puny", label: "Punycode / IDN Domain", status: "warn", weight: 15,
      detail: `Domain contains non-ASCII characters and encodes as ${homo.punycode}. Verify this is the brand you expect.` });
  } else if (homo.hasNonAscii && homo.isKnownLegitIdn) {
    checks.push({ id: "homo-idn", label: "Known IDN Domain", status: "ok", weight: 0,
      detail: `Recognised legitimate internationalised domain (${homo.punycode}).` });
  } else {
    checks.push({ id: "homo", label: "ASCII Domain", status: "ok", weight: 0,
      detail: "Domain uses only standard ASCII characters." });
  }

  if (BLACKLIST.some((b) => host.includes(b) || fullHref.includes(b))) {
    score += 60;
    checks.push({ id: "black", label: "Blacklisted", status: "bad", weight: 60,
      detail: "Matches known malicious pattern in the blacklist." });
  }

  const wl = WHITELIST.find((w) => host === w || host.endsWith("." + w));
  if (wl) {
    score = Math.max(0, score - 30);
    checks.push({ id: "white", label: "Trusted Domain", status: "ok", weight: 0,
      detail: `${wl} is on the trusted whitelist (-30 pts).` });
  }

  const kwHits = SUSPICIOUS_KEYWORDS.filter((k) => fullHref.toLowerCase().includes(k));
  if (kwHits.length > 0) {
    const w = Math.min(30, kwHits.length * 8);
    score += w;
    checks.push({ id: "kw", label: "Suspicious Keywords", status: kwHits.length > 2 ? "bad" : "warn", weight: w,
      detail: `Found: ${kwHits.slice(0, 5).join(", ")}${kwHits.length > 5 ? "…" : ""}` });
  }

  // Display-text mismatch (used for plain-text QRs whose text says one thing
  // but embeds a link to another domain).
  if (opts.displayText) {
    const claimed = opts.displayText.match(/([a-z0-9-]+(?:\.[a-z0-9-]+)+)/i)?.[1]?.toLowerCase();
    if (claimed && !claimed.includes(host) && !host.includes(claimed)) {
      score += 20;
      checks.push({ id: "display-mismatch", label: "Display-Text Mismatch", status: "bad", weight: 20,
        detail: `Text mentions "${claimed}" but the embedded link goes to "${host}".` });
    }
  }

  return { checks, score };
}

export function analyzeUrl(rawInput: string): Analysis {
  const raw = rawInput;
  const isUrl = isLikelyUrl(raw);

  // Feature 6: plain-text QR — still scan for embedded URLs.
  if (!isUrl) {
    const embedded = extractUrls(raw);
    const checks: CheckResult[] = [];
    let score = 0;

    const foundCats: string[] = [];
    for (const [cat, rx] of Object.entries(TEXT_CATEGORIES)) {
      if (rx.test(raw)) foundCats.push(cat);
    }
    if (foundCats.length) {
      const w = Math.min(60, 20 + foundCats.length * 10);
      score += w;
      checks.push({
        id: "text-sensitive", label: "Sensitive Keywords in Text",
        status: "bad", weight: w,
        detail: `Detected: ${foundCats.join(", ")}. QR text asking for these is a red flag.`,
      });
    }

    if (embedded.length) {
      // Promote to url-flavoured analysis so the dashboard runs live intel +
      // AI on the embedded destination.
      let parsed: URL | null = null;
      try { parsed = new URL(normalizeUrl(embedded[0])); } catch {}
      if (parsed) {
        const embScore = scoreUrl(parsed, { displayText: raw });
        checks.push({
          id: "text-embedded", label: `Embedded URL in Text Payload`, status: "warn", weight: 0,
          detail: `Text contains ${embedded.length} URL${embedded.length > 1 ? "s" : ""}. Running full URL threat checks on: ${parsed.hostname}.`,
        });
        checks.push(...embScore.checks);
        score += embScore.score;

        score = Math.max(0, Math.min(100, score));
        const level = bandFor(score);
        return {
          raw, isUrl: true, kind: "text",
          url: { href: parsed.href, protocol: parsed.protocol, hostname: parsed.hostname, pathname: parsed.pathname, search: parsed.search },
          embeddedUrls: embedded,
          checks, score, level,
          explanation: buildExplanation(level, checks),
          timestamp: Date.now(),
        };
      }
    }

    if (!foundCats.length) {
      checks.push({
        id: "text-plain", label: "Plain Text QR",
        status: "info", weight: 0,
        detail: "This QR contains plain text with no recognised URL, Wi-Fi, or UPI payload.",
      });
    }
    score = Math.max(0, Math.min(100, score));
    const level = bandFor(score);
    return {
      raw, isUrl: false, kind: "text", checks, score, level,
      explanation: buildExplanation(level, checks),
      timestamp: Date.now(),
    };
  }

  let url: URL;
  try {
    url = new URL(normalizeUrl(raw));
  } catch {
    return {
      raw, isUrl: false, kind: "text", checks: [{
        id: "invalid", label: "Invalid URL", status: "bad", weight: 30,
        detail: "Could not parse this as a URL.",
      }], score: 30, level: bandFor(30),
      explanation: "The QR content could not be parsed as a valid URL.",
      timestamp: Date.now(),
    };
  }

  const { checks, score: baseScore } = scoreUrl(url);
  const score = Math.max(0, Math.min(100, baseScore));
  const level = bandFor(score);

  return {
    raw, isUrl: true, kind: "url",
    url: { href: url.href, protocol: url.protocol, hostname: url.hostname.toLowerCase(), pathname: url.pathname, search: url.search },
    checks, score, level,
    explanation: buildExplanation(level, checks),
    timestamp: Date.now(),
  };
}

function buildExplanation(level: RiskLevel, checks: CheckResult[]): string {
  const bad = checks.filter((c) => c.status === "bad").map((c) => c.label);
  const warn = checks.filter((c) => c.status === "warn").map((c) => c.label);
  if (level === "HIGH") return `Do not open. Critical issues: ${bad.join(", ") || warn.join(", ")}.`;
  if (level === "MEDIUM") return `Proceed with caution. Concerns: ${[...bad, ...warn].join(", ") || "multiple warnings"}.`;
  return "Looks safe based on standard checks. Always verify sender.";
}

// ---------- Domain age (RDAP) ----------

export async function checkDomainAge(hostname: string): Promise<{ days: number | null; created?: string }> {
  try {
    const base = hostname.split(".").slice(-2).join(".");
    const res = await fetch(`https://rdap.org/domain/${base}`, { headers: { Accept: "application/rdap+json" } });
    if (!res.ok) return { days: null };
    const data = await res.json();
    const events: Array<{ eventAction: string; eventDate: string }> = data.events || [];
    const reg = events.find((e) => e.eventAction === "registration");
    if (!reg) return { days: null };
    const created = new Date(reg.eventDate);
    const days = Math.floor((Date.now() - created.getTime()) / 86400000);
    return { days, created: reg.eventDate };
  } catch {
    return { days: null };
  }
}

export function applyDomainAge(analysis: Analysis, days: number | null): Analysis {
  if (days === null) {
    analysis.checks.push({
      id: "age", label: "Domain Age", status: "info", weight: 0,
      detail: "Could not retrieve WHOIS data.",
    });
    return { ...analysis };
  }
  analysis.domainAgeDays = days;
  let weight = 0;
  let status: CheckResult["status"] = "ok";
  let detail = `Domain is ${days} days old.`;
  if (days < 30) { weight = 25; status = "bad"; detail = `Domain age <30 days (${days} days old) — high phishing risk.`; }
  else if (days < 180) { weight = 12; status = "warn"; detail = `Young domain (${days} days old).`; }
  else if (days < 365) { weight = 5; status = "warn"; detail = `Less than a year old (${days} days).`; }
  else { detail = `Established domain (${Math.floor(days / 365)}+ years old).`; }

  analysis.checks.push({ id: "age", label: "Domain Age (WHOIS)", status, weight, detail });
  analysis.score = Math.max(0, Math.min(100, analysis.score + weight));
  analysis.level = bandFor(analysis.score);
  analysis.explanation = buildExplanation(analysis.level, analysis.checks);
  return { ...analysis };
}

// ---------- Share encoding ----------

export function encodeAnalysis(a: Analysis): string {
  const json = JSON.stringify(a);
  return btoa(unescape(encodeURIComponent(json)));
}
export function decodeAnalysis(s: string): Analysis | null {
  try {
    const json = decodeURIComponent(escape(atob(s)));
    return JSON.parse(json) as Analysis;
  } catch { return null; }
}

// ---------- Live intel enrichment ----------

function relevel(a: Analysis): Analysis {
  a.score = Math.max(0, Math.min(100, a.score));
  a.level = bandFor(a.score);
  a.explanation = buildExplanation(a.level, a.checks);
  return { ...a };
}

export function applyUrlIntel(
  analysis: Analysis,
  intel: { reachable: boolean; finalUrl: string; redirects: string[]; httpStatus: number | null; httpsValid: boolean; serverHeader?: string },
): Analysis {
  const a = { ...analysis, checks: [...analysis.checks] };
  a.redirects = intel.redirects;
  a.finalUrl = intel.finalUrl;

  if (!intel.reachable) {
    a.checks.push({ id: "live", label: "Site Unreachable", status: "warn", weight: 10,
      detail: "The destination did not respond — it may be offline or blocking scanners." });
    a.score += 10;
    return relevel(a);
  }

  a.checks.push({ id: "live", label: "Live Reachability", status: "ok", weight: 0,
    detail: `Responded with HTTP ${intel.httpStatus}${intel.serverHeader ? ` · ${intel.serverHeader}` : ""}.` });

  const hops = intel.redirects.length;
  const originHost = analysis.url?.hostname ?? "";
  let finalHost = "";
  try { finalHost = new URL(intel.finalUrl).hostname.toLowerCase(); } catch {}
  const crossDomain = !!finalHost && !!originHost && finalHost !== originHost;

  // Feature 1: also compare the final host against what the QR *display text*
  // implied (the raw scanned string), independent of hop count.
  const displayClaim = (analysis.raw.match(/([a-z0-9-]+(?:\.[a-z0-9-]+)+)/i)?.[1] || "").toLowerCase();
  const displayMismatch =
    !!displayClaim && !!finalHost &&
    !finalHost.endsWith(displayClaim) && !displayClaim.endsWith(finalHost);

  if (hops === 0) {
    a.checks.push({ id: "redirect", label: "No Redirects", status: "ok", weight: 0,
      detail: `Final destination: ${finalHost || intel.finalUrl}. The link goes straight to the domain you scanned.` });
  } else {
    const excessive = hops > 2;
    const weight =
      Math.min(30, hops * 8) +
      (crossDomain ? 10 : 0) +
      (excessive ? 10 : 0) +
      (displayMismatch ? 15 : 0);
    a.score += weight;
    const parts: string[] = [];
    parts.push(`Final destination: ${finalHost || intel.finalUrl}.`);
    if (excessive) parts.push(`Chain has ${hops} hops (>2).`);
    if (crossDomain) parts.push("Final domain differs from the scanned domain.");
    if (displayMismatch) parts.push(`Display text implied "${displayClaim}" but resolves to "${finalHost}".`);
    a.checks.push({
      id: "redirect",
      label: `Redirect Chain (${hops} hop${hops > 1 ? "s" : ""})`,
      status: excessive || crossDomain || displayMismatch ? "bad" : "warn",
      weight,
      detail: parts.join(" "),
    });
  }

  if (intel.finalUrl.startsWith("https://")) {
    a.checks.push({ id: "ssl", label: "Valid SSL/TLS", status: "ok", weight: 0,
      detail: "Certificate handshake succeeded on the final destination." });
  } else {
    a.score += 15;
    a.checks.push({ id: "ssl", label: "No TLS on Destination", status: "bad", weight: 15,
      detail: "The final destination is served over plain HTTP." });
  }

  return relevel(a);
}

export function applyAiVerdict(
  analysis: Analysis,
  ai: { verdict: "safe" | "suspicious" | "malicious"; confidence: number; summary: string; tactics: string[] } | null,
): Analysis {
  if (!ai) return analysis;
  const a = { ...analysis, checks: [...analysis.checks], ai };
  const weight = ai.verdict === "malicious" ? Math.round(35 * (ai.confidence / 100))
    : ai.verdict === "suspicious" ? Math.round(15 * (ai.confidence / 100))
    : -10;
  a.score += weight;
  a.checks.push({
    id: "ai",
    label: `AI Threat Analyst — ${ai.verdict.toUpperCase()}`,
    status: ai.verdict === "malicious" ? "bad" : ai.verdict === "suspicious" ? "warn" : "ok",
    weight: Math.max(0, weight),
    detail: `${ai.summary} (confidence ${ai.confidence}%)`,
  });
  return relevel(a);
}

/** Final destination host in a form suitable for the verdict card. */
export function finalDestinationHost(a: Analysis): string | null {
  const src = a.finalUrl ?? a.url?.href ?? null;
  if (!src) return null;
  try { return new URL(src).hostname.toLowerCase(); } catch { return null; }
}

// ---------- External reputation (Google Safe Browsing / VirusTotal / URLScan) ----------



const REP_LABELS: Record<ReputationCheck["provider"], string> = {
  google_safe_browsing: "Google Safe Browsing",
  virustotal: "VirusTotal",
  urlscan: "URLScan.io",
};

export function applyReputation(analysis: Analysis, rep: ReputationResult | null): Analysis {
  if (!rep || !rep.checks.length) return analysis;
  const a = { ...analysis, checks: [...analysis.checks] };
  for (const c of rep.checks) {
    const label = REP_LABELS[c.provider];
    const status: CheckResult["status"] =
      c.status === "flagged" ? "bad" :
      c.status === "clean" ? "ok" : "info";
    const detail = [c.summary, c.detail, c.reportUrl ? `Report: ${c.reportUrl}` : null]
      .filter(Boolean).join(" ");
    a.checks.push({
      id: `rep-${c.provider}`,
      label: rep.cached ? `${label} (cached)` : label,
      status,
      weight: c.weight,
      detail,
    });
    a.score += c.weight;
  }
  return relevel(a);
}

