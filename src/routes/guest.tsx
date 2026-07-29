import { createFileRoute, Link } from "@tanstack/react-router";
import { useEffect, useRef, useState } from "react";
import jsQR from "jsqr";
import { Camera, Upload, Link as LinkIcon, ShieldCheck, Loader2, ArrowLeft, ArrowRight, Sparkles } from "lucide-react";
import {
  analyzeUrl, analyzeWifi, analyzeUpi, applyDomainAge, checkDomainAge,
  applyReputation, parseWifi, parseUpi, type Analysis,
} from "@/lib/qr-analyzer";
import { RiskReport } from "@/components/RiskReport";
import { CameraScanner } from "@/components/CameraScanner";
import { checkUrlReputation } from "@/lib/reputation.functions";

const GUEST_SCAN_LIMIT = 4;
const GUEST_KEY = "qrshield.guest.count";

export const Route = createFileRoute("/guest")({
  head: () => ({
    meta: [
      { title: "Guest scan — QRShield" },
      { name: "description", content: "Try QRShield without signing up — scan up to 4 QR codes or URLs and get an instant threat verdict." },
      { property: "og:title", content: "Guest scan — QRShield" },
      { property: "og:description", content: "Try QRShield without signing up — scan up to 4 QR codes with real-time threat intel." },
    ],
  }),
  component: GuestScanner,
});

function readCount(): number {
  try { return Number(localStorage.getItem(GUEST_KEY) ?? "0") || 0; } catch { return 0; }
}
function bumpCount(): number {
  const next = readCount() + 1;
  try { localStorage.setItem(GUEST_KEY, String(next)); } catch {}
  return next;
}

function GuestScanner() {
  const [analysis, setAnalysis] = useState<Analysis | null>(null);
  const [loading, setLoading] = useState(false);
  const [status, setStatus] = useState("");
  const [urlInput, setUrlInput] = useState("");
  const [camOpen, setCamOpen] = useState(false);
  const [used, setUsed] = useState(0);
  const reportRef = useRef<HTMLDivElement>(null);

  useEffect(() => { setUsed(readCount()); }, []);

  const remaining = Math.max(0, GUEST_SCAN_LIMIT - used);
  const exhausted = remaining === 0;

  const runAnalysis = async (raw: string) => {
    if (exhausted) return;
    setLoading(true);
    setStatus("Analyzing content…");

    const upi = parseUpi(raw);
    if (upi) {
      const a = analyzeUpi(raw, upi);
      setAnalysis(a); setStatus(""); setLoading(false);
      setUsed(bumpCount());
      return;
    }
    const wifi = parseWifi(raw);
    if (wifi) {
      const a = analyzeWifi(raw, wifi);
      setAnalysis(a); setStatus(""); setLoading(false);
      setUsed(bumpCount());
      return;
    }

    let a = analyzeUrl(raw);
    setAnalysis(a);
    if (a.isUrl && a.url) {
      const href = a.url.href;
      setStatus("Fetching WHOIS domain age…");
      const { days } = await checkDomainAge(a.url.hostname);
      a = applyDomainAge(a, days);
      setAnalysis(a);

      setStatus("Cross-checking Safe Browsing, VirusTotal & URLScan…");
      try {
        const rep = await checkUrlReputation({ data: { url: href } });
        a = applyReputation(a, rep);
        setAnalysis(a);
      } catch {}
    }

    setStatus(""); setLoading(false);
    setUsed(bumpCount());
  };

  const handleImage = async (file: File) => {
    if (exhausted) return;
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

  return (
    <main className="min-h-screen relative">
      <div className="pointer-events-none absolute inset-0 grid-bg opacity-40" />
      <div className="pointer-events-none absolute top-1/4 -left-32 h-96 w-96 rounded-full bg-[color:var(--primary)]/20 blur-3xl animate-pulse-glow" />
      <div className="pointer-events-none absolute bottom-1/4 -right-32 h-96 w-96 rounded-full bg-[color:var(--accent)]/20 blur-3xl animate-pulse-glow" />

      <div className="relative mx-auto max-w-4xl px-4 py-8 md:py-12">
        <header className="flex items-center justify-between gap-4">
          <Link to="/" className="inline-flex items-center gap-2 text-xs font-mono text-muted-foreground hover:text-foreground transition">
            <ArrowLeft className="h-3.5 w-3.5" /> Back to home
          </Link>
          <div className="flex items-center gap-3">
            <div className="rounded-2xl bg-gradient-to-br from-[color:var(--primary)] to-[color:var(--accent)] p-2 glow-primary">
              <ShieldCheck className="h-5 w-5 text-background" />
            </div>
            <div>
              <div className="text-lg font-bold tracking-tight">Guest Scanner</div>
              <div className="text-[10px] font-mono tracking-widest text-muted-foreground">NO SIGN-UP REQUIRED</div>
            </div>
          </div>
        </header>

        <section className="mt-10 text-center max-w-2xl mx-auto">
          <div className={`inline-flex items-center gap-2 rounded-full border px-4 py-1.5 text-xs font-mono ${exhausted ? "border-[color:var(--danger)]/40 text-[color:var(--danger)]" : "border-border bg-background/50 text-muted-foreground"}`}>
            <Sparkles className="h-3 w-3" />
            {exhausted ? "GUEST LIMIT REACHED" : `${remaining} of ${GUEST_SCAN_LIMIT} FREE SCANS LEFT`}
          </div>
          <h1 className="mt-4 text-3xl md:text-4xl font-bold tracking-tight">
            Try QRShield free. <span className="text-gradient">No account needed.</span>
          </h1>
          <p className="mt-3 text-sm text-muted-foreground">
            Scan up to {GUEST_SCAN_LIMIT} QR codes or URLs on this device. For unlimited scans, cloud history and PDF reports,{" "}
            <Link to="/auth" search={{ next: undefined }} className="text-[color:var(--primary)] hover:underline">create an account</Link>.
          </p>
        </section>

        {exhausted ? (
          <div className="mt-10 max-w-md mx-auto glass rounded-3xl p-8 text-center ring-1 ring-[color:var(--danger)]/30">
            <ShieldCheck className="mx-auto h-10 w-10 text-[color:var(--danger)]" />
            <div className="mt-3 font-semibold">You've used your 4 guest scans</div>
            <p className="mt-2 text-sm text-muted-foreground">Sign up for a free account to keep scanning — you'll get unlimited scans, synced history and downloadable PDF reports.</p>
            <Link to="/auth" search={{ next: undefined }} className="mt-5 inline-flex items-center gap-2 rounded-xl px-5 py-3 font-semibold bg-gradient-to-br from-[color:var(--primary)] to-[color:var(--accent)] text-background hover:opacity-90 transition glow-primary">
              Create account <ArrowRight className="h-4 w-4" />
            </Link>
          </div>
        ) : (
          <>
            <section className="mt-8 grid gap-4 md:grid-cols-3 max-w-3xl mx-auto">
              <GuestAction icon={<Camera className="h-6 w-6" />} title="Live Camera" subtitle="Scan with your device camera" onClick={() => setCamOpen(true)} featured />
              <label className="cursor-pointer">
                <GuestAction icon={<Upload className="h-6 w-6" />} title="Upload image" subtitle="Pick a QR photo" as="div" />
                <input type="file" accept="image/*" className="hidden" onChange={(e) => e.target.files?.[0] && handleImage(e.target.files[0])} />
              </label>
              <GuestAction icon={<LinkIcon className="h-6 w-6" />} title="Paste URL" subtitle="Analyze without a QR" onClick={() => document.getElementById("g-url")?.focus()} />
            </section>

            <div className="mt-6 max-w-2xl mx-auto flex gap-2">
              <div className="flex-1 flex items-center gap-2 glass rounded-2xl px-4 py-3">
                <LinkIcon className="h-4 w-4 text-muted-foreground shrink-0" />
                <input
                  id="g-url" value={urlInput} onChange={(e) => setUrlInput(e.target.value)}
                  onKeyDown={(e) => e.key === "Enter" && urlInput.trim() && runAnalysis(urlInput.trim())}
                  placeholder="https://suspicious-link.example/…"
                  className="flex-1 min-w-0 bg-transparent outline-none font-mono text-sm placeholder:text-muted-foreground/60"
                />
              </div>
              <button
                disabled={!urlInput.trim() || loading}
                onClick={() => runAnalysis(urlInput.trim())}
                className="shrink-0 rounded-2xl px-6 py-3 font-semibold bg-gradient-to-br from-[color:var(--primary)] to-[color:var(--accent)] text-background hover:opacity-90 transition disabled:opacity-40 glow-primary"
              >
                {loading ? <Loader2 className="h-5 w-5 animate-spin" /> : "Analyze"}
              </button>
            </div>
          </>
        )}

        {status && (
          <div className="mt-6 text-center text-sm text-muted-foreground font-mono flex items-center justify-center gap-2">
            {loading && <Loader2 className="h-4 w-4 animate-spin" />}
            {status}
          </div>
        )}

        {analysis && (
          <section className="mt-12 max-w-4xl mx-auto">
            <RiskReport ref={reportRef} analysis={analysis} />
            <div className="mt-4 text-center text-xs text-muted-foreground">
              Guest mode — history &amp; PDF export are unlocked when you{" "}
              <Link to="/auth" search={{ next: undefined }} className="text-[color:var(--primary)] hover:underline">create an account</Link>.
            </div>
          </section>
        )}
      </div>

      {camOpen && <CameraScanner onResult={(t) => { setCamOpen(false); void runAnalysis(t); }} onClose={() => setCamOpen(false)} />}
    </main>
  );
}

function GuestAction({
  icon, title, subtitle, onClick, featured, as = "button",
}: {
  icon: React.ReactNode; title: string; subtitle: string;
  onClick?: () => void; featured?: boolean; as?: "button" | "div";
}) {
  const cls = `w-full text-left glass rounded-2xl p-5 ring-1 transition hover:ring-[color:var(--primary)]/60 ${featured ? "ring-[color:var(--primary)]/40 glow-primary" : "ring-border"}`;
  const inner = (
    <>
      <div className="flex items-center gap-3">
        <div className="rounded-xl bg-background/60 p-2 text-[color:var(--primary)]">{icon}</div>
        <div>
          <div className="font-semibold">{title}</div>
          <div className="text-xs text-muted-foreground">{subtitle}</div>
        </div>
      </div>
    </>
  );
  if (as === "div") return <div className={cls}>{inner}</div>;
  return <button type="button" onClick={onClick} className={cls}>{inner}</button>;
}

function fileToImage(file: File): Promise<HTMLImageElement> {
  return new Promise((resolve, reject) => {
    const img = new Image();
    img.onload = () => resolve(img);
    img.onerror = reject;
    img.src = URL.createObjectURL(file);
  });
}
