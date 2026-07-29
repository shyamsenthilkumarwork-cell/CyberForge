import { forwardRef, useState } from "react";
import type { Analysis } from "@/lib/qr-analyzer";
import { SCORE_BANDS, finalDestinationHost } from "@/lib/qr-analyzer";
import {
  ShieldCheck, ShieldAlert, ShieldX, Link as LinkIcon, Clock, Lock, Globe,
  AlertTriangle, Check, X, Info, Wifi, Eye, EyeOff, Copy, IndianRupee, Smartphone,
  Sparkles, GitBranch, ChevronDown, ChevronUp, Calculator, Target, ExternalLink,
} from "lucide-react";

const levelStyle = {
  LOW: {
    ring: "ring-[color:var(--safe)]/50",
    grad: "from-[color:var(--safe)] to-[color:var(--primary)]",
    text: "text-[color:var(--safe)]",
    Icon: ShieldCheck,
    label: "LOW RISK",
    tag: "Safe to Open",
  },
  MEDIUM: {
    ring: "ring-[color:var(--warn)]/50",
    grad: "from-[color:var(--warn)] to-[color:var(--accent)]",
    text: "text-[color:var(--warn)]",
    Icon: ShieldAlert,
    label: "MEDIUM RISK",
    tag: "Proceed with Caution",
  },
  HIGH: {
    ring: "ring-[color:var(--danger)]/60",
    grad: "from-[color:var(--danger)] to-[color:var(--accent)]",
    text: "text-[color:var(--danger)]",
    Icon: ShieldX,
    label: "HIGH RISK",
    tag: "Do Not Open",
  },
} as const;

const statusIcon = {
  ok: <Check className="h-4 w-4 text-[color:var(--safe)]" />,
  warn: <AlertTriangle className="h-4 w-4 text-[color:var(--warn)]" />,
  bad: <X className="h-4 w-4 text-[color:var(--danger)]" />,
  info: <Info className="h-4 w-4 text-muted-foreground" />,
};

export type OverrideEvent = {
  analysis: Analysis;
  destination: string | null;
};

export const RiskReport = forwardRef<
  HTMLDivElement,
  {
    analysis: Analysis;
    compact?: boolean;
    /** Called when the user clicks "Proceed anyway" on a MEDIUM/HIGH verdict. */
    onOverride?: (e: OverrideEvent) => void;
  }
>(function RiskReport({ analysis, compact, onOverride }, ref) {
  const s = levelStyle[analysis.level];
  const Icon = s.Icon;
  const [breakdownOpen, setBreakdownOpen] = useState(analysis.level !== "LOW");
  const [overridden, setOverridden] = useState(false);

  const isBlocked = analysis.level === "MEDIUM" || analysis.level === "HIGH";
  const revealSensitive = !isBlocked || overridden;
  const finalHost = finalDestinationHost(analysis);

  const proceedAnyway = () => {
    if (overridden) return;
    setOverridden(true);
    const destination =
      analysis.finalUrl ??
      analysis.url?.href ??
      analysis.upi?.raw ??
      analysis.raw;
    onOverride?.({ analysis, destination });

    if (analysis.kind === "upi" && analysis.upi) {
      setTimeout(() => { window.location.href = analysis.upi!.raw; }, 300);
    } else if (analysis.isUrl) {
      setTimeout(() => { window.location.href = destination; }, 300);
    }
  };

  // Only checks that added risk points are shown in the breakdown.
  const weightedChecks = analysis.checks.filter((c) => c.weight > 0);
  const trustedReductions = analysis.checks.filter(
    (c) => c.id === "white" && c.status === "ok",
  );

  return (
    <div ref={ref} className={`glass rounded-3xl p-6 md:p-8 ring-1 ${s.ring} relative overflow-hidden`}>
      <div className={`pointer-events-none absolute -top-24 -right-24 h-64 w-64 rounded-full bg-gradient-to-br ${s.grad} opacity-25 blur-3xl`} />

      <div className="flex items-start justify-between gap-4 relative">
        <div className="flex items-center gap-4">
          <div className={`rounded-2xl p-3 bg-gradient-to-br ${s.grad} shadow-lg animate-pulse-glow`}>
            <Icon className="h-8 w-8 text-background" />
          </div>
          <div>
            <div className={`text-xs font-mono tracking-widest ${s.text}`}>{s.label}</div>
            <div className="text-2xl md:text-3xl font-bold">{s.tag}</div>
          </div>
        </div>
        <div className="text-right">
          <div className="text-4xl md:text-5xl font-bold font-mono tabular-nums text-gradient">{analysis.score}</div>
          <div className="text-[10px] font-mono tracking-widest text-muted-foreground">RISK / 100</div>
        </div>
      </div>

      {/* Feature 5: published score bands, with the active one highlighted. */}
      <ScoreBands active={analysis.level} score={analysis.score} />

      <div className="mt-6 rounded-xl bg-background/40 border border-border p-4 font-mono text-sm break-all">
        <div className="flex items-center gap-2 text-xs text-muted-foreground mb-2">
          <LinkIcon className="h-3 w-3" /> CONTENT
        </div>
        {analysis.raw}
      </div>

      {/* Feature 1: prominent final destination for URL scans. */}
      {analysis.isUrl && finalHost && (
        <div className="mt-3 flex flex-wrap items-center gap-2 rounded-xl border border-border bg-background/30 p-3">
          <Target className="h-4 w-4 text-[color:var(--primary)]" />
          <span className="text-[10px] font-mono tracking-widest text-muted-foreground">FINAL DESTINATION</span>
          <span className="font-mono text-sm truncate">{finalHost}</span>
          {analysis.redirects && analysis.redirects.length > 0 && (
            <span className="ml-auto rounded-full border border-border bg-background/50 px-2 py-0.5 text-[10px] font-mono text-muted-foreground">
              {analysis.redirects.length} hop{analysis.redirects.length > 1 ? "s" : ""}
            </span>
          )}
        </div>
      )}

      {analysis.kind === "wifi" && analysis.wifi && (
        <WifiBlock wifi={analysis.wifi} reveal={revealSensitive} />
      )}

      {analysis.kind === "upi" && analysis.upi && (
        <UpiBlock upi={analysis.upi} reveal={revealSensitive} />
      )}

      {analysis.isUrl && analysis.url && (
        <div className="mt-4 grid grid-cols-2 md:grid-cols-4 gap-3">
          <MiniStat icon={<Globe className="h-3 w-3" />} label="DOMAIN" value={analysis.url.hostname} />
          <MiniStat icon={<Lock className="h-3 w-3" />} label="PROTOCOL" value={analysis.url.protocol.replace(":", "")} />
          <MiniStat icon={<LinkIcon className="h-3 w-3" />} label="PATH" value={analysis.url.pathname || "/"} />
          <MiniStat icon={<Clock className="h-3 w-3" />} label="DOMAIN AGE"
            value={analysis.domainAgeDays == null ? "—" : analysis.domainAgeDays < 365 ? `${analysis.domainAgeDays}d` : `${Math.floor(analysis.domainAgeDays / 365)}y`} />
        </div>
      )}

      {analysis.ai && (
        <div className="mt-4 rounded-2xl border border-border bg-background/40 p-4">
          <div className="flex items-center gap-2 text-xs font-mono tracking-widest text-muted-foreground mb-2">
            <Sparkles className="h-3.5 w-3.5" /> AI THREAT ANALYST
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <span className={`rounded-full px-3 py-1 text-[10px] font-mono tracking-widest border ${
              analysis.ai.verdict === "malicious" ? "border-[color:var(--danger)]/50 text-[color:var(--danger)]"
              : analysis.ai.verdict === "suspicious" ? "border-[color:var(--warn)]/50 text-[color:var(--warn)]"
              : "border-[color:var(--safe)]/50 text-[color:var(--safe)]"}`}>
              {analysis.ai.verdict.toUpperCase()} · {analysis.ai.confidence}%
            </span>
            {analysis.ai.tactics.map((t) => (
              <span key={t} className="rounded-full border border-border bg-background/50 px-2.5 py-1 text-[10px] font-mono text-muted-foreground">{t}</span>
            ))}
          </div>
          <p className="mt-3 text-sm leading-relaxed">{analysis.ai.summary}</p>
        </div>
      )}

      {analysis.redirects && analysis.redirects.length > 0 && (
        <div className="mt-4 rounded-2xl border border-border bg-background/40 p-4">
          <div className="flex items-center gap-2 text-xs font-mono tracking-widest text-muted-foreground mb-3">
            <GitBranch className="h-3.5 w-3.5" /> REDIRECT CHAIN
          </div>
          <ol className="space-y-1.5">
            {[analysis.url?.href ?? analysis.raw, ...analysis.redirects].map((u, i, arr) => (
              <li key={i} className="flex items-start gap-2 font-mono text-xs break-all">
                <span className="shrink-0 text-muted-foreground">{i === arr.length - 1 ? "→" : String(i + 1).padStart(2, "0")}</span>
                <span className={i === arr.length - 1 ? "text-[color:var(--primary)]" : "text-muted-foreground"}>{u}</span>
              </li>
            ))}
          </ol>
        </div>
      )}

      {/* Feature 6: surface embedded URLs found inside plain-text QRs. */}
      {analysis.kind === "text" && analysis.embeddedUrls && analysis.embeddedUrls.length > 0 && (
        <div className="mt-4 rounded-2xl border border-border bg-background/40 p-4">
          <div className="flex items-center gap-2 text-xs font-mono tracking-widest text-muted-foreground mb-3">
            <LinkIcon className="h-3.5 w-3.5" /> URLs FOUND IN TEXT
          </div>
          <ul className="space-y-1.5">
            {analysis.embeddedUrls.map((u, i) => (
              <li key={i} className="font-mono text-xs break-all text-muted-foreground">• {u}</li>
            ))}
          </ul>
          <p className="mt-2 text-xs text-muted-foreground">
            Full URL threat checks were run on the first embedded link and folded into this score.
          </p>
        </div>
      )}

      <div className="mt-6">
        <div className="text-xs font-mono tracking-widest text-muted-foreground mb-3">SECURITY CHECKS</div>
        <div className="grid gap-2 md:grid-cols-2">
          {analysis.checks.map((c) => (
            <div key={c.id} className="flex items-start gap-3 rounded-xl border border-border bg-background/30 p-3">
              <div className="mt-0.5">{statusIcon[c.status]}</div>
              <div className="min-w-0 flex-1">
                <div className="flex items-baseline justify-between gap-2">
                  <div className="text-sm font-semibold">{c.label}</div>
                  {c.weight > 0 && (
                    <span className={`shrink-0 rounded-full px-1.5 py-0.5 text-[10px] font-mono tabular-nums ${
                      c.status === "bad" ? "bg-[color:var(--danger)]/15 text-[color:var(--danger)]"
                      : "bg-[color:var(--warn)]/15 text-[color:var(--warn)]"
                    }`}>+{c.weight}</span>
                  )}
                </div>
                <div className="text-xs text-muted-foreground leading-relaxed">{c.detail}</div>
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Feature 2: expandable score-calculation breakdown. */}
      <div className="mt-6 rounded-2xl border border-border bg-background/30 overflow-hidden">
        <button
          type="button"
          onClick={() => setBreakdownOpen((v) => !v)}
          className="w-full flex items-center justify-between gap-3 p-4 hover:bg-background/50 transition text-left"
        >
          <div className="flex items-center gap-2">
            <Calculator className="h-4 w-4 text-[color:var(--primary)]" />
            <span className="text-sm font-semibold">How this score was calculated</span>
            <span className="rounded-full border border-border bg-background/50 px-2 py-0.5 text-[10px] font-mono text-muted-foreground">
              {weightedChecks.length} contribution{weightedChecks.length === 1 ? "" : "s"}
            </span>
          </div>
          {breakdownOpen ? <ChevronUp className="h-4 w-4 text-muted-foreground" /> : <ChevronDown className="h-4 w-4 text-muted-foreground" />}
        </button>
        {breakdownOpen && (
          <div className="border-t border-border p-4 space-y-2">
            {weightedChecks.length === 0 && trustedReductions.length === 0 && (
              <p className="text-xs text-muted-foreground">No risk points were added — every check passed.</p>
            )}
            {weightedChecks.map((c) => (
              <div key={"bd-" + c.id} className="flex items-start justify-between gap-3 rounded-lg bg-background/40 border border-border px-3 py-2">
                <div className="min-w-0">
                  <div className="text-sm font-medium">{c.label}</div>
                  <div className="text-[11px] text-muted-foreground">{c.detail}</div>
                </div>
                <span className={`shrink-0 rounded-md px-2 py-0.5 text-xs font-mono tabular-nums ${
                  c.status === "bad" ? "bg-[color:var(--danger)]/15 text-[color:var(--danger)]"
                  : "bg-[color:var(--warn)]/15 text-[color:var(--warn)]"
                }`}>+{c.weight} pts</span>
              </div>
            ))}
            {trustedReductions.map((c) => (
              <div key={"bd-" + c.id} className="flex items-start justify-between gap-3 rounded-lg bg-background/40 border border-border px-3 py-2">
                <div className="min-w-0">
                  <div className="text-sm font-medium">{c.label}</div>
                  <div className="text-[11px] text-muted-foreground">{c.detail}</div>
                </div>
                <span className="shrink-0 rounded-md px-2 py-0.5 text-xs font-mono tabular-nums bg-[color:var(--safe)]/15 text-[color:var(--safe)]">
                  −30 pts
                </span>
              </div>
            ))}
            <div className="mt-3 flex items-center justify-between rounded-lg bg-background/60 border border-border px-3 py-2">
              <span className="text-xs font-mono tracking-widest text-muted-foreground">TOTAL RISK SCORE</span>
              <span className="font-mono tabular-nums text-lg font-bold text-gradient">{analysis.score} / 100</span>
            </div>
          </div>
        )}
      </div>

      <div className={`mt-6 rounded-xl border p-4 bg-gradient-to-r ${s.grad} bg-opacity-10 border-current/20`}>
        <div className="text-xs font-mono tracking-widest opacity-80 mb-1">VERDICT</div>
        <div className="text-sm font-medium">{analysis.explanation}</div>
      </div>

      {/* Safe-open button — only shown for LOW risk verdicts. */}
      {analysis.level === "LOW" && (analysis.isUrl || analysis.kind === "upi") && (() => {
        const dest = analysis.finalUrl ?? analysis.url?.href ?? (analysis.kind === "upi" ? analysis.upi?.raw : null);
        if (!dest) return null;
        const isUpi = analysis.kind === "upi";
        return (
          <div className="mt-4 flex flex-wrap items-center justify-between gap-3 rounded-xl border border-[color:var(--safe)]/40 bg-[color:var(--safe)]/5 p-4">
            <div className="flex items-center gap-2 min-w-0">
              <ShieldCheck className="h-5 w-5 shrink-0 text-[color:var(--safe)]" />
              <div className="min-w-0">
                <div className="text-sm font-semibold">Verified safe to open</div>
                <div className="text-[11px] text-muted-foreground truncate font-mono">{dest}</div>
              </div>
            </div>
            {isUpi ? (
              <a
                href={dest}
                className="inline-flex items-center gap-2 rounded-full bg-gradient-to-br from-[color:var(--safe)] to-[color:var(--primary)] px-5 py-2 text-xs font-semibold text-background hover:opacity-90 transition glow-primary"
              >
                <Smartphone className="h-3.5 w-3.5" />
                Open in payment app
              </a>
            ) : (
              <a
                href={dest}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-2 rounded-full bg-gradient-to-br from-[color:var(--safe)] to-[color:var(--primary)] px-5 py-2 text-xs font-semibold text-background hover:opacity-90 transition glow-primary"
              >
                <ExternalLink className="h-3.5 w-3.5" />
                Open link
              </a>
            )}
          </div>
        );
      })()}


      {/* Feature 5: proceed-anyway override for MEDIUM/HIGH instead of a silent block. */}
      {isBlocked && !overridden && (
        <div className="mt-4 rounded-xl border border-[color:var(--danger)]/40 bg-[color:var(--danger)]/5 p-4">
          <div className="flex items-start gap-3">
            <AlertTriangle className="h-5 w-5 shrink-0 text-[color:var(--danger)] mt-0.5" />
            <div className="flex-1 min-w-0">
              <div className="text-sm font-semibold">
                Blocked at {analysis.level} risk — QRShield will not open this automatically.
              </div>
              <p className="mt-1 text-xs text-muted-foreground">
                You can still proceed if you understand the risk. The override is logged to your account.
              </p>
              <button
                onClick={proceedAnyway}
                className="mt-3 inline-flex items-center gap-2 rounded-full border border-[color:var(--danger)]/50 bg-background/50 px-4 py-2 text-xs font-semibold hover:bg-[color:var(--danger)]/10 transition"
              >
                <ExternalLink className="h-3.5 w-3.5" />
                Proceed anyway — I understand the risk
              </button>
            </div>
          </div>
        </div>
      )}
      {isBlocked && overridden && (
        <div className="mt-4 rounded-xl border border-[color:var(--warn)]/40 bg-[color:var(--warn)]/5 p-3 text-xs">
          Override logged. Opening the {analysis.kind === "upi" ? "payment app" : "destination"} now…
        </div>
      )}

      {!compact && (
        <div className="mt-4 flex items-center justify-between text-[10px] font-mono text-muted-foreground">
          <span>QRSHIELD · {new Date(analysis.timestamp).toLocaleString()}</span>
          <span>qrshield.app</span>
        </div>
      )}
    </div>
  );
});

function ScoreBands({ active, score }: { active: Analysis["level"]; score: number }) {
  const bands: Array<{ key: Analysis["level"]; color: string; textColor: string }> = [
    { key: "LOW", color: "bg-[color:var(--safe)]", textColor: "text-[color:var(--safe)]" },
    { key: "MEDIUM", color: "bg-[color:var(--warn)]", textColor: "text-[color:var(--warn)]" },
    { key: "HIGH", color: "bg-[color:var(--danger)]", textColor: "text-[color:var(--danger)]" },
  ];
  const pct = Math.max(0, Math.min(100, score));
  return (
    <div className="mt-5">
      <div className="relative h-2 rounded-full overflow-hidden flex">
        <div className="bg-[color:var(--safe)]/40" style={{ width: "31%" }} />
        <div className="bg-[color:var(--warn)]/40" style={{ width: "40%" }} />
        <div className="bg-[color:var(--danger)]/40" style={{ width: "29%" }} />
        <div
          className="absolute top-1/2 -translate-y-1/2 h-3 w-1 rounded bg-foreground shadow"
          style={{ left: `calc(${pct}% - 2px)` }}
          aria-hidden
        />
      </div>
      <div className="mt-2 grid grid-cols-3 gap-2 text-[10px] font-mono tracking-widest">
        {bands.map((b) => {
          const info = SCORE_BANDS[b.key];
          const isActive = active === b.key;
          return (
            <div
              key={b.key}
              className={`rounded-lg border px-2 py-1 flex items-center justify-between gap-2 ${
                isActive ? "border-current bg-background/60 " + b.textColor : "border-border text-muted-foreground bg-background/20"
              }`}
            >
              <span>{info.label}</span>
              <span className="tabular-nums">{info.description}</span>
            </div>
          );
        })}
      </div>
    </div>
  );
}

function MiniStat({ icon, label, value }: { icon: React.ReactNode; label: string; value: string }) {
  return (
    <div className="rounded-xl border border-border bg-background/30 p-3">
      <div className="flex items-center gap-1.5 text-[10px] font-mono tracking-widest text-muted-foreground">
        {icon} {label}
      </div>
      <div className="mt-1 text-sm font-mono truncate">{value}</div>
    </div>
  );
}

function WifiBlock({ wifi, reveal }: { wifi: NonNullable<Analysis["wifi"]>; reveal: boolean }) {
  const [show, setShow] = useState(false);
  const [copied, setCopied] = useState(false);
  const encColor =
    wifi.encryption === "WPA3" || wifi.encryption === "WPA2" ? "text-[color:var(--safe)]" :
    wifi.encryption === "WPA" ? "text-[color:var(--warn)]" :
    "text-[color:var(--danger)]";

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(wifi.password);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {}
  };

  return (
    <div className="mt-4 rounded-2xl border border-border bg-background/40 p-4">
      <div className="flex items-center gap-2 text-xs font-mono tracking-widest text-muted-foreground mb-3">
        <Wifi className="h-3.5 w-3.5" /> WI‑FI NETWORK
      </div>
      <div className="grid gap-3 md:grid-cols-3">
        <div>
          <div className="text-[10px] font-mono tracking-widest text-muted-foreground">SSID</div>
          <div className="mt-1 font-mono text-sm truncate">{wifi.ssid || "—"}</div>
        </div>
        <div>
          <div className="text-[10px] font-mono tracking-widest text-muted-foreground">ENCRYPTION</div>
          <div className={`mt-1 font-mono text-sm ${encColor}`}>{wifi.encryption}</div>
        </div>
        <div>
          <div className="text-[10px] font-mono tracking-widest text-muted-foreground">HIDDEN</div>
          <div className="mt-1 font-mono text-sm">{wifi.hidden ? "Yes" : "No"}</div>
        </div>
      </div>

      <div className="mt-4">
        <div className="text-[10px] font-mono tracking-widest text-muted-foreground mb-1">PASSWORD</div>
        {!wifi.password ? (
          <div className="font-mono text-sm text-muted-foreground">Open network — no password.</div>
        ) : !reveal ? (
          <div className="flex items-center gap-2 rounded-xl border border-[color:var(--danger)]/40 bg-[color:var(--danger)]/10 p-3 text-sm">
            <ShieldX className="h-4 w-4 text-[color:var(--danger)]" />
            <span>Password hidden — this network is not safe. Use "Proceed anyway" below to reveal.</span>
          </div>
        ) : (
          <div className="flex items-center gap-2 rounded-xl border border-border bg-background/50 p-2 pl-3">
            <div className="flex-1 font-mono text-sm truncate select-all">
              {show ? wifi.password : "•".repeat(Math.min(wifi.password.length, 16))}
            </div>
            <button
              onClick={() => setShow((v) => !v)}
              className="inline-flex items-center gap-1 rounded-lg border border-border bg-background/60 px-2.5 py-1.5 text-xs hover:bg-secondary transition"
            >
              {show ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
              {show ? "Hide" : "Reveal"}
            </button>
            <button
              onClick={copy}
              className="inline-flex items-center gap-1 rounded-lg border border-border bg-background/60 px-2.5 py-1.5 text-xs hover:bg-secondary transition"
            >
              <Copy className="h-3.5 w-3.5" />
              {copied ? "Copied" : "Copy"}
            </button>
          </div>
        )}
      </div>
    </div>
  );
}

function UpiBlock({ upi, reveal }: { upi: NonNullable<Analysis["upi"]>; reveal: boolean }) {
  const open = () => { window.location.href = upi.raw; };
  return (
    <div className="mt-4 rounded-2xl border border-border bg-background/40 p-4">
      <div className="flex items-center gap-2 text-xs font-mono tracking-widest text-muted-foreground mb-3">
        <IndianRupee className="h-3.5 w-3.5" /> UPI PAYMENT REQUEST
      </div>
      <div className="grid gap-3 md:grid-cols-3">
        <div>
          <div className="text-[10px] font-mono tracking-widest text-muted-foreground">PAYEE VPA</div>
          <div className="mt-1 font-mono text-sm truncate">{upi.pa}</div>
        </div>
        <div>
          <div className="text-[10px] font-mono tracking-widest text-muted-foreground">PAYEE NAME</div>
          <div className="mt-1 font-mono text-sm truncate">{upi.pn || "—"}</div>
        </div>
        <div>
          <div className="text-[10px] font-mono tracking-widest text-muted-foreground">AMOUNT</div>
          <div className="mt-1 font-mono text-sm">{upi.am ? `₹${Number(upi.am).toLocaleString()}` : "Not preset"}</div>
        </div>
      </div>
      {upi.tn && (
        <div className="mt-3">
          <div className="text-[10px] font-mono tracking-widest text-muted-foreground">NOTE</div>
          <div className="mt-1 font-mono text-sm break-all">{upi.tn}</div>
        </div>
      )}
      <div className="mt-4">
        {reveal ? (
          <button
            onClick={open}
            className="inline-flex items-center gap-2 rounded-xl px-4 py-2.5 font-semibold bg-gradient-to-br from-[color:var(--primary)] to-[color:var(--accent)] text-background hover:opacity-90 transition glow-primary"
          >
            <Smartphone className="h-4 w-4" /> Open in Payment App
          </button>
        ) : (
          <div className="flex items-center gap-2 rounded-xl border border-[color:var(--danger)]/40 bg-[color:var(--danger)]/10 p-3 text-sm">
            <ShieldX className="h-4 w-4 text-[color:var(--danger)]" />
            <span>Payment blocked — use "Proceed anyway" below if you still want to open your payment app.</span>
          </div>
        )}
      </div>
    </div>
  );
}
