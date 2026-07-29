import { defineTool } from "@lovable.dev/mcp-js";
import { z } from "zod";

export default defineTool({
  name: "analyze_url",
  title: "Analyze URL for threats",
  description:
    "Run QRShield's threat analysis on a URL: Google Safe Browsing, VirusTotal, URLScan.io, plus local heuristics (HTTPS, domain age, homograph, redirect chain). Returns a risk level (LOW/MEDIUM/HIGH), a 0-100 score, and an itemized breakdown of every check with its point contribution.",
  inputSchema: {
    url: z.string().url().describe("The URL to analyze."),
  },
  annotations: { readOnlyHint: true, idempotentHint: true, openWorldHint: true },
  handler: async ({ url }) => {
    const { analyzeUrl, applyDomainAge, applyUrlIntel, applyReputation, checkDomainAge } =
      await import("@/lib/qr-analyzer");
    const { inspectUrl } = await import("@/lib/threat.functions");
    const { checkUrlReputation } = await import("@/lib/reputation.functions");

    let a = analyzeUrl(url);
    if (a.isUrl && a.url) {
      const host = a.url.hostname;
      const href = a.url.href;
      const { days } = await checkDomainAge(host);
      a = applyDomainAge(a, days);
      try {
        const intel = await inspectUrl({ data: { url: href } });
        a = applyUrlIntel(a, intel);
      } catch {}
      try {
        const rep = await checkUrlReputation({ data: { url: a.finalUrl ?? href } });
        a = applyReputation(a, rep);
      } catch {}
    }

    const summary = {
      url,
      finalUrl: a.finalUrl ?? a.url?.href ?? url,
      level: a.level,
      score: a.score,
      kind: a.kind,
      hops: a.redirects?.length ?? 0,
      checks: a.checks.map((c) => ({
        label: c.label,
        status: c.status,
        points: c.weight,
        detail: c.detail,
      })),
    };
    return {
      content: [{ type: "text", text: JSON.stringify(summary, null, 2) }],
      structuredContent: summary,
    };
  },
});
