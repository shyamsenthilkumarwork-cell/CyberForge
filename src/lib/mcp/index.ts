import { auth, defineMcp } from "@lovable.dev/mcp-js";
import analyzeUrlTool from "./tools/analyze-url";
import listScansTool from "./tools/list-scans";
import getScanTool from "./tools/get-scan";
import listOverridesTool from "./tools/list-overrides";

// OAuth issuer MUST be the direct Supabase host, not the `.lovable.cloud` proxy.
// The project ref survives publish; read it from Vite's inlined VITE_* literal.
const projectRef = import.meta.env.VITE_SUPABASE_PROJECT_ID ?? "project-ref-unset";

export default defineMcp({
  name: "qrshield-mcp",
  title: "QRShield",
  version: "0.1.0",
  instructions:
    "Tools for QRShield, a QR code threat scanner. Use `analyze_url` to score a URL against Google Safe Browsing, VirusTotal, URLScan, and local heuristics. Use `list_scans`, `get_scan`, and `list_overrides` to read the signed-in user's scan history and MEDIUM/HIGH warning overrides.",
  auth: auth.oauth.issuer({
    issuer: `https://${projectRef}.supabase.co/auth/v1`,
    acceptedAudiences: "authenticated",
  }),
  tools: [analyzeUrlTool, listScansTool, getScanTool, listOverridesTool],
});
