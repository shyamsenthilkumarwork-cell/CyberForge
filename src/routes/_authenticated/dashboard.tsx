import { createFileRoute, useNavigate } from "@tanstack/react-router";
import { useEffect, useRef, useState } from "react";
import jsQR from "jsqr";
import { toPng } from "html-to-image";
import { Camera, Upload, Link as LinkIcon, ShieldCheck, Share2, Download, Loader2, FileText, Wifi, IndianRupee, Type as TypeIcon, Globe, History, Trash2, LogOut, User } from "lucide-react";
import {
  analyzeUrl, analyzeWifi, analyzeUpi, applyDomainAge, checkDomainAge, decodeAnalysis, encodeAnalysis,
  applyUrlIntel, applyAiVerdict, applyReputation,
  parseWifi, parseUpi, type Analysis,
} from "@/lib/qr-analyzer";
import { RiskReport } from "@/components/RiskReport";
import { CameraScanner } from "@/components/CameraScanner";
import { supabase } from "@/integrations/supabase/client";
import { listScans, saveScan, clearScans, logOverride } from "@/lib/scans.functions";
import { inspectUrl, aiThreatVerdict } from "@/lib/threat.functions";
import { checkUrlReputation } from "@/lib/reputation.functions";
import { Link } from "@tanstack/react-router";

export const Route = createFileRoute("/_authenticated/dashboard")({
  head: () => ({
    meta: [
      { title: "Security Dashboard — QRShield" },
      { name: "description", content: "Scan QR codes with your camera or an image, get an instant threat verdict, and manage your scan history." },
      { name: "robots", content: "noindex" },
    ],
  }),
  component: Dashboard,
});

function Dashboard() {
  const navigate = useNavigate();
  const [email, setEmail] = useState<string>("");
  const [analysis, setAnalysis] = useState<Analysis | null>(null);
  const [loading, setLoading] = useState(false);
  const [status, setStatus] = useState<string>("");
  const [camOpen, setCamOpen] = useState(false);
  const [urlInput, setUrlInput] = useState("");
  const [history, setHistory] = useState<Analysis[]>([]);
  const [shareUrl, setShareUrl] = useState<string | null>(null);
  const [dragging, setDragging] = useState(false);
  const reportRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    supabase.auth.getUser().then(({ data }) => setEmail(data.user?.email ?? ""));
    listScans()
      .then((rows) => setHistory(rows.map((r) => r.analysis)))
      .catch(() => {
        try {
          const h = localStorage.getItem("qrshield.history");
          if (h) setHistory(JSON.parse(h));
        } catch {}
      });
    if (typeof window !== "undefined" && window.location.hash.startsWith("#r=")) {
      const shared = decodeAnalysis(window.location.hash.slice(3));
      if (shared) setAnalysis(shared);
    }
  }, []);


  useEffect(() => {
    const onPaste = (e: ClipboardEvent) => {
      const file = Array.from(e.clipboardData?.files ?? [])[0];
      if (file && file.type.startsWith("image/")) {
        e.preventDefault();
        void handleImage(file);
      }
    };
    window.addEventListener("paste", onPaste);
    return () => window.removeEventListener("paste", onPaste);
  }, []);


  const signOut = async () => {
    await supabase.auth.signOut();
    navigate({ to: "/" });
  };

  const runAnalysis = async (raw: string) => {
    setLoading(true);
    setStatus("Analyzing content…");
    setShareUrl(null);

    const upi = parseUpi(raw);
    if (upi) {
      const a = analyzeUpi(raw, upi);
      setAnalysis(a); setStatus(""); setLoading(false);
      saveHistory(a);
      if (a.level === "LOW") {
        setStatus("Safe UPI request — opening your payment app…");
        setTimeout(() => { window.location.href = upi.raw; }, 700);
      }
      return;
    }

    const wifi = parseWifi(raw);
    if (wifi) {
      const a = analyzeWifi(raw, wifi);
      setAnalysis(a); setStatus(""); setLoading(false);
      saveHistory(a);
      return;
    }

    let a = analyzeUrl(raw);
    setAnalysis(a);
    if (a.isUrl && a.url) {
      const href = a.url.href;
      const hostname = a.url.hostname;
      setStatus("Fetching live WHOIS domain age…");
      const { days } = await checkDomainAge(hostname);
      a = applyDomainAge(a, days);
      setAnalysis(a);

      setStatus("Unwrapping redirects & verifying SSL…");
      try {
        const intel = await inspectUrl({ data: { url: href } });
        a = applyUrlIntel(a, intel);
        setAnalysis(a);
      } catch {}

      setStatus("Cross-checking Safe Browsing, VirusTotal & URLScan…");
      try {
        const target = a.finalUrl ?? href;
        const rep = await checkUrlReputation({ data: { url: target } });
        a = applyReputation(a, rep);
        setAnalysis(a);
      } catch {}
    }

    setStatus("Running AI threat analyst…");
    try {
      const ai = await aiThreatVerdict({
        data: {
          content: a.finalUrl ?? a.raw,
          kind: a.kind,
          findings: a.checks.map((c) => `${c.label}: ${c.detail}`),
        },
      });
      a = applyAiVerdict(a, ai);
      setAnalysis(a);
    } catch {}

    setStatus(""); setLoading(false);
    saveHistory(a);
    if (a.isUrl && a.url && a.level === "LOW") {
      const href = a.finalUrl ?? a.url.href;
      const host = (() => { try { return new URL(href).hostname; } catch { return a.url!.hostname; } })();
      setStatus(`Safe link — opening ${host}…`);
      setTimeout(() => { window.location.href = href; }, 700);
    }
  };

  const saveHistory = (a: Analysis) => {
    setHistory((prev) => [a, ...prev].slice(0, 30));
    void saveScan({ data: { analysis: a } }).catch(() => {
      try {
        const next = [a, ...history].slice(0, 12);
        localStorage.setItem("qrshield.history", JSON.stringify(next));
      } catch {}
    });
  };

  const clearAllHistory = async () => {
    setHistory([]);
    try { localStorage.removeItem("qrshield.history"); } catch {}
    await clearScans().catch(() => {});
  };


  const handleImage = async (file: File) => {
    setLoading(true); setStatus("Decoding QR image…");
    try {
      const img = await fileToImage(file);
      const canvas = document.createElement("canvas");
      canvas.width = img.width; canvas.height = img.height;
      const ctx = canvas.getContext("2d")!;
      ctx.drawImage(img, 0, 0);
      const data = ctx.getImageData(0, 0, canvas.width, canvas.height);
      const code = jsQR(data.data, data.width, data.height);
      if (!code) { setStatus("No QR code detected in that image."); setLoading(false); return; }
      await runAnalysis(code.data);
    } catch { setStatus("Failed to read image."); setLoading(false); }
  };

  const handleShare = async () => {
    if (!analysis) return;
    const url = `${window.location.origin}/dashboard#r=${encodeAnalysis(analysis)}`;
    setShareUrl(url);
    try {
      await navigator.clipboard.writeText(url);
      setStatus("Share link copied to clipboard.");
      setTimeout(() => setStatus(""), 2500);
    } catch {}
  };

  const handleDownload = async () => {
    if (!reportRef.current) return;
    setStatus("Rendering PNG…");
    const dataUrl = await toPng(reportRef.current, { cacheBust: true, pixelRatio: 2, backgroundColor: "#0a0f0a" });
    const link = document.createElement("a");
    link.download = `qrshield-report-${Date.now()}.png`;
    link.href = dataUrl; link.click();
    setStatus("");
  };

  const handlePdf = async () => {
    if (!reportRef.current) return;
    setStatus("Building PDF report…");
    const dataUrl = await toPng(reportRef.current, { cacheBust: true, pixelRatio: 2, backgroundColor: "#0a0f0a" });
    const { jsPDF } = await import("jspdf");
    const img = await new Promise<HTMLImageElement>((res) => { const i = new Image(); i.onload = () => res(i); i.src = dataUrl; });
    const pdf = new jsPDF({ orientation: img.width > img.height ? "l" : "p", unit: "pt", format: "a4" });
    const pw = pdf.internal.pageSize.getWidth();
    const ph = pdf.internal.pageSize.getHeight();
    const margin = 24;
    const scale = Math.min((pw - margin * 2) / img.width, (ph - margin * 2) / img.height);
    pdf.setFillColor(10, 15, 10);
    pdf.rect(0, 0, pw, ph, "F");
    pdf.addImage(dataUrl, "PNG", (pw - img.width * scale) / 2, margin, img.width * scale, img.height * scale);
    pdf.save(`qrshield-report-${Date.now()}.pdf`);
    setStatus("");
  };

  const onDrop = (e: React.DragEvent) => {
    e.preventDefault();
    setDragging(false);
    const file = e.dataTransfer.files?.[0];
    if (file && file.type.startsWith("image/")) void handleImage(file);
    else {
      const text = e.dataTransfer.getData("text");
      if (text?.trim()) void runAnalysis(text.trim());
    }
  };

  return (
    <main
      className="min-h-screen relative"
      onDragOver={(e) => { e.preventDefault(); setDragging(true); }}
      onDragLeave={() => setDragging(false)}
      onDrop={onDrop}
    >
      <div className="pointer-events-none absolute inset-0 grid-bg opacity-40" />
      <div className="pointer-events-none absolute top-1/4 -left-32 h-96 w-96 rounded-full bg-[color:var(--primary)]/20 blur-3xl animate-pulse-glow" />
      <div className="pointer-events-none absolute bottom-1/4 -right-32 h-96 w-96 rounded-full bg-[color:var(--accent)]/20 blur-3xl animate-pulse-glow" />

      {dragging && (
        <div className="fixed inset-0 z-40 flex items-center justify-center bg-background/80 backdrop-blur-sm">
          <div className="rounded-3xl border-2 border-dashed border-[color:var(--primary)] px-10 py-8 text-center glass">
            <Upload className="mx-auto h-8 w-8 text-[color:var(--primary)]" />
            <div className="mt-3 font-mono text-sm tracking-widest">DROP QR IMAGE TO SCAN</div>
          </div>
        </div>
      )}


      <div className="relative mx-auto max-w-6xl px-4 py-8 md:py-12">
        <header className="grid grid-cols-[minmax(0,1fr)_auto] items-center gap-4">
          <div className="flex min-w-0 items-center gap-3">
            <div className="rounded-2xl bg-gradient-to-br from-[color:var(--primary)] to-[color:var(--accent)] p-2.5 shrink-0 glow-primary">
              <ShieldCheck className="h-6 w-6 text-background" />
            </div>
            <div className="min-w-0">
              <div className="text-lg font-bold tracking-tight truncate">QRShield Dashboard</div>
              <div className="text-[10px] font-mono tracking-widest text-muted-foreground truncate flex items-center gap-1">
                <User className="h-2.5 w-2.5" /> {email || "signed in"}
              </div>
            </div>
          </div>
          <div className="shrink-0 flex items-center gap-2">
            <Link to="/profile" className="inline-flex items-center gap-2 rounded-full border border-border bg-background/50 px-3 py-1.5 text-xs hover:bg-secondary transition">
              <User className="h-3.5 w-3.5" /> Profile
            </Link>
            <button onClick={signOut} className="inline-flex items-center gap-2 rounded-full border border-border bg-background/50 px-3 py-1.5 text-xs hover:bg-secondary transition">
              <LogOut className="h-3.5 w-3.5" /> Sign out
            </button>
          </div>
        </header>

        <section className="mt-10 text-center max-w-3xl mx-auto">
          <div className="inline-flex items-center gap-2 rounded-full border border-border bg-background/50 px-4 py-1.5 text-xs font-mono text-muted-foreground">
            <span className="h-2 w-2 rounded-full bg-[color:var(--safe)] animate-pulse" />
            LIVE THREAT INTELLIGENCE
          </div>
          <h1 className="mt-4 text-4xl md:text-5xl font-bold tracking-tight">
            Scan any QR. <span className="text-gradient">Know before you tap.</span>
          </h1>
        </section>

        <section className="mt-8 grid gap-4 md:grid-cols-3 max-w-4xl mx-auto">
          <ActionCard icon={<Camera className="h-6 w-6" />} title="Live Camera" subtitle="Real-time detection" onClick={() => setCamOpen(true)} featured />
          <label className="cursor-pointer">
            <ActionCard icon={<Upload className="h-6 w-6" />} title="Upload or Drop" subtitle="Drag, paste or pick a photo" as="div" />
            <input type="file" accept="image/*" className="hidden" onChange={(e) => e.target.files?.[0] && handleImage(e.target.files[0])} />
          </label>
          <ActionCard icon={<LinkIcon className="h-6 w-6" />} title="Paste URL" subtitle="Analyze without a QR" onClick={() => document.getElementById("url-in")?.focus()} />
        </section>

        <p className="mt-3 text-center text-xs font-mono text-muted-foreground">
          Tip: drag a QR image anywhere on this page, or press ⌘/Ctrl+V to paste a screenshot.
        </p>


        <div className="mt-6 max-w-2xl mx-auto flex gap-2">
          <div className="flex-1 flex items-center gap-2 glass rounded-2xl px-4 py-3">
            <LinkIcon className="h-4 w-4 text-muted-foreground shrink-0" />
            <input id="url-in" value={urlInput} onChange={(e) => setUrlInput(e.target.value)}
              onKeyDown={(e) => e.key === "Enter" && urlInput.trim() && runAnalysis(urlInput.trim())}
              placeholder="https://suspicious-link.example/…"
              className="flex-1 min-w-0 bg-transparent outline-none font-mono text-sm placeholder:text-muted-foreground/60" />
          </div>
          <button disabled={!urlInput.trim() || loading} onClick={() => runAnalysis(urlInput.trim())}
            className="shrink-0 rounded-2xl px-6 py-3 font-semibold bg-gradient-to-br from-[color:var(--primary)] to-[color:var(--accent)] text-background hover:opacity-90 transition disabled:opacity-40 glow-primary">
            {loading ? <Loader2 className="h-5 w-5 animate-spin" /> : "Analyze"}
          </button>
        </div>

        {status && (
          <div className="mt-6 text-center text-sm text-muted-foreground font-mono flex items-center justify-center gap-2">
            {loading && <Loader2 className="h-4 w-4 animate-spin" />}
            {status}
          </div>
        )}

        {analysis && (
          <section className="mt-12 max-w-4xl mx-auto">
            <div className="mb-3 flex justify-center"><KindBadge kind={analysis.kind} /></div>
            <RiskReport
              ref={reportRef}
              analysis={analysis}
              onOverride={({ analysis: a, destination }) => {
                if (a.level === "LOW") return;
                void logOverride({
                  data: {
                    raw: a.raw,
                    kind: a.kind,
                    level: a.level,
                    score: a.score,
                    destination,
                  },
                }).catch(() => {
                  // Non-blocking: user has already chosen to proceed.
                });
              }}
            />
            <div className="mt-4 flex flex-wrap gap-2 justify-center">
              <ActionButton onClick={handleShare} icon={<Share2 className="h-4 w-4" />}>Copy Share Link</ActionButton>
              <ActionButton onClick={handlePdf} icon={<FileText className="h-4 w-4" />}>Download PDF</ActionButton>
              <ActionButton onClick={handleDownload} icon={<Download className="h-4 w-4" />}>Download PNG</ActionButton>
              <ActionButton onClick={() => { setAnalysis(null); setShareUrl(null); if (window.location.hash) window.history.replaceState(null, "", window.location.pathname); }} icon={<Trash2 className="h-4 w-4" />}>Clear</ActionButton>
            </div>
            {shareUrl && <div className="mt-3 rounded-xl glass p-3 font-mono text-xs break-all text-center text-muted-foreground">{shareUrl}</div>}
          </section>
        )}


        {history.length > 0 && (
          <section className="mt-16 max-w-4xl mx-auto">
            <div className="flex items-center justify-between gap-2 mb-4">
              <div className="flex items-center gap-2">
                <History className="h-4 w-4 text-muted-foreground" />
                <h2 className="text-sm font-mono tracking-widest text-muted-foreground">SCAN HISTORY · SYNCED</h2>
              </div>
              <button onClick={clearAllHistory} className="inline-flex items-center gap-1.5 rounded-full border border-border bg-background/50 px-3 py-1 text-[10px] font-mono hover:bg-secondary transition">
                <Trash2 className="h-3 w-3" /> CLEAR ALL
              </button>
            </div>

            <div className="grid gap-2 md:grid-cols-2">
              {history.map((h, i) => (
                <button key={i} onClick={() => setAnalysis(h)} className="text-left glass rounded-xl p-3 hover:ring-1 hover:ring-[color:var(--primary)]/40 transition">
                  <div className="flex items-center justify-between gap-2">
                    <span className={`text-[10px] font-mono tracking-widest ${h.level === "HIGH" ? "text-[color:var(--danger)]" : h.level === "MEDIUM" ? "text-[color:var(--warn)]" : "text-[color:var(--safe)]"}`}>
                      {h.level} · {h.score}
                    </span>
                    <span className="flex items-center gap-2">
                      <KindBadge kind={h.kind} compact />
                      <span className="text-[10px] text-muted-foreground">{new Date(h.timestamp).toLocaleTimeString()}</span>
                    </span>
                  </div>

                  <div className="mt-1 font-mono text-xs truncate">{h.raw}</div>
                </button>
              ))}
            </div>
          </section>
        )}
      </div>

      {camOpen && <CameraScanner onResult={(t) => { setCamOpen(false); runAnalysis(t); }} onClose={() => setCamOpen(false)} />}
    </main>
  );
}

function KindBadge({ kind, compact }: { kind: Analysis["kind"]; compact?: boolean }) {
  const map = {
    url: { icon: <Globe className="h-3 w-3" />, label: "LINK" },
    wifi: { icon: <Wifi className="h-3 w-3" />, label: "WI-FI" },
    upi: { icon: <IndianRupee className="h-3 w-3" />, label: "PAYMENT" },
    text: { icon: <TypeIcon className="h-3 w-3" />, label: "TEXT" },
  } as const;
  const m = map[kind] ?? map.text;
  return (
    <span className={`inline-flex items-center gap-1.5 rounded-full border border-border bg-background/50 font-mono tracking-widest text-muted-foreground ${compact ? "px-2 py-0.5 text-[9px]" : "px-3 py-1 text-[10px]"}`}>
      {m.icon} {m.label}
    </span>
  );
}

function ActionCard({ icon, title, subtitle, onClick, featured, as = "button" }: {

  icon: React.ReactNode; title: string; subtitle: string;
  onClick?: () => void; featured?: boolean; as?: "button" | "div";
}) {
  const cls = `group relative w-full text-left glass rounded-2xl p-5 transition hover:-translate-y-0.5 hover:ring-1 hover:ring-[color:var(--primary)]/50 ${featured ? "ring-1 ring-[color:var(--primary)]/40 glow-primary" : ""}`;
  const inner = (
    <div className="flex items-center gap-3">
      <div className={`rounded-xl p-2.5 shrink-0 ${featured ? "bg-gradient-to-br from-[color:var(--primary)] to-[color:var(--accent)] text-background" : "bg-secondary text-foreground"}`}>
        {icon}
      </div>
      <div className="min-w-0">
        <div className="font-semibold truncate">{title}</div>
        <div className="text-xs text-muted-foreground truncate">{subtitle}</div>
      </div>
    </div>
  );
  if (as === "div") return <div className={cls}>{inner}</div>;
  return <button onClick={onClick} className={cls}>{inner}</button>;
}

function ActionButton({ children, icon, onClick }: { children: React.ReactNode; icon: React.ReactNode; onClick: () => void }) {
  return (
    <button onClick={onClick} className="inline-flex items-center gap-2 rounded-full border border-border bg-background/50 px-4 py-2 text-sm font-medium hover:bg-secondary transition">
      {icon} {children}
    </button>
  );
}

function fileToImage(file: File): Promise<HTMLImageElement> {
  return new Promise((resolve, reject) => {
    const url = URL.createObjectURL(file);
    const img = new Image();
    img.onload = () => { URL.revokeObjectURL(url); resolve(img); };
    img.onerror = reject;
    img.src = url;
  });
}
