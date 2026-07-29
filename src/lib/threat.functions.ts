import { createServerFn } from "@tanstack/react-start";
import { requireSupabaseAuth } from "@/integrations/supabase/auth-middleware";

export type UrlIntel = {
  reachable: boolean;
  finalUrl: string;
  redirects: string[];
  httpStatus: number | null;
  httpsValid: boolean;
  serverHeader?: string;
  error?: string;
};

export type AiVerdict = {
  verdict: "safe" | "suspicious" | "malicious";
  confidence: number;
  summary: string;
  tactics: string[];
};

/** Server-side redirect unwrapping + TLS reachability (no CORS limits, no API key). */
export const inspectUrl = createServerFn({ method: "POST" })
  .middleware([requireSupabaseAuth])
  .inputValidator((input: { url: string }) => input)
  .handler(async ({ data }): Promise<UrlIntel> => {
    const redirects: string[] = [];
    let current = data.url;
    let status: number | null = null;
    let serverHeader: string | undefined;
    let httpsValid = false;

    try {
      for (let i = 0; i < 6; i++) {
        const res = await fetch(current, {
          method: "GET",
          redirect: "manual",
          headers: { "User-Agent": "QRShield-Scanner/1.0" },
          signal: AbortSignal.timeout(8000),
        });
        status = res.status;
        serverHeader = res.headers.get("server") ?? serverHeader;
        if (current.startsWith("https://")) httpsValid = true;
        const loc = res.headers.get("location");
        if (res.status >= 300 && res.status < 400 && loc) {
          const next = new URL(loc, current).href;
          redirects.push(next);
          current = next;
          continue;
        }
        break;
      }
      return { reachable: true, finalUrl: current, redirects, httpStatus: status, httpsValid, serverHeader };
    } catch (e) {
      return {
        reachable: false,
        finalUrl: current,
        redirects,
        httpStatus: status,
        httpsValid,
        serverHeader,
        error: e instanceof Error ? e.message : "request failed",
      };
    }
  });

/** AI threat analyst verdict via Lovable AI (no user API key required). */
export const aiThreatVerdict = createServerFn({ method: "POST" })
  .middleware([requireSupabaseAuth])
  .inputValidator((input: { content: string; kind: string; findings: string[] }) => input)
  .handler(async ({ data }): Promise<AiVerdict | null> => {
    const apiKey = process.env.LOVABLE_API_KEY;
    if (!apiKey) return null;

    const res = await fetch("https://ai.gateway.lovable.dev/v1/chat/completions", {
      method: "POST",
      headers: { Authorization: `Bearer ${apiKey}`, "Content-Type": "application/json" },
      body: JSON.stringify({
        model: "google/gemini-2.5-flash",
        messages: [
          {
            role: "system",
            content:
              "You are a QR/URL threat intelligence analyst. Judge phishing, malware, scam and social-engineering risk. Reply with STRICT JSON only: {\"verdict\":\"safe|suspicious|malicious\",\"confidence\":0-100,\"summary\":\"one or two sentences for a non-technical user\",\"tactics\":[\"short tactic names\"]}",
          },
          {
            role: "user",
            content: `Type: ${data.kind}\nContent: ${data.content}\nHeuristic findings:\n- ${data.findings.join("\n- ")}`,
          },
        ],
      }),
    });

    if (!res.ok) return null;
    const json = await res.json();
    const text: string = json?.choices?.[0]?.message?.content ?? "";
    const match = text.match(/\{[\s\S]*\}/);
    if (!match) return null;
    try {
      const parsed = JSON.parse(match[0]);
      return {
        verdict: ["safe", "suspicious", "malicious"].includes(parsed.verdict) ? parsed.verdict : "suspicious",
        confidence: Math.max(0, Math.min(100, Number(parsed.confidence) || 0)),
        summary: String(parsed.summary ?? ""),
        tactics: Array.isArray(parsed.tactics) ? parsed.tactics.slice(0, 6).map(String) : [],
      };
    } catch {
      return null;
    }
  });
