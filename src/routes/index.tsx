import { createFileRoute, Link } from "@tanstack/react-router";
import { useEffect, useState } from "react";
import { supabase } from "@/integrations/supabase/client";
import {
  ShieldCheck, ScanLine, Sparkles, Share2, Camera, Lock, Globe, Wifi, IndianRupee,
  Zap, Building2, GraduationCap, Landmark, Users, ArrowRight, Check, ChevronDown,
  Github, Twitter, Mail, Menu, X,
} from "lucide-react";

export const Route = createFileRoute("/")({
  head: () => ({
    meta: [
      { title: "QRShield — Enterprise QR Code Threat Detection" },
      { name: "description", content: "Scan any QR code. Detect threats before you open them. Real-time domain intelligence, phishing detection, Wi-Fi and UPI safety analysis for enterprises and individuals." },
      { property: "og:title", content: "QRShield — Enterprise QR Code Threat Detection" },
      { property: "og:description", content: "Scan any QR code. Detect threats before you open them. Enterprise-grade QR security with live domain intelligence." },
      { property: "og:type", content: "website" },
      { name: "twitter:card", content: "summary_large_image" },
      { name: "twitter:title", content: "QRShield — Enterprise QR Code Threat Detection" },
      { name: "twitter:description", content: "Scan any QR code. Detect threats before you open them." },
    ],
  }),
  component: Landing,
});

function Landing() {
  const [signedIn, setSignedIn] = useState(false);
  const [navOpen, setNavOpen] = useState(false);
  const [scrolled, setScrolled] = useState(false);

  useEffect(() => {
    supabase.auth.getSession().then(({ data }) => setSignedIn(!!data.session));
    const { data: sub } = supabase.auth.onAuthStateChange((_e, s) => setSignedIn(!!s));
    const onScroll = () => setScrolled(window.scrollY > 20);
    window.addEventListener("scroll", onScroll);
    return () => { sub.subscription.unsubscribe(); window.removeEventListener("scroll", onScroll); };
  }, []);

  const primaryHref = signedIn ? "/dashboard" : "/auth";
  const primaryLabel = signedIn ? "Open Dashboard" : "Scan QR Now";

  return (
    <main className="min-h-screen relative overflow-hidden">
      {/* Background layers */}
      <div className="pointer-events-none absolute inset-0 grid-bg opacity-40" />
      <div className="pointer-events-none absolute -top-32 left-1/4 h-[36rem] w-[36rem] rounded-full bg-[color:var(--primary)]/15 blur-3xl animate-pulse-glow" />
      <div className="pointer-events-none absolute top-96 -right-32 h-[36rem] w-[36rem] rounded-full bg-[color:var(--accent)]/15 blur-3xl animate-pulse-glow" />
      <FloatingQrs />

      {/* Nav */}
      <nav className={`sticky top-0 z-40 transition-all ${scrolled ? "backdrop-blur-xl bg-background/70 border-b border-border" : ""}`}>
        <div className="mx-auto max-w-7xl px-4 py-3 flex items-center justify-between">
          <Link to="/" className="flex items-center gap-2.5">
            <div className="rounded-xl bg-gradient-to-br from-[color:var(--primary)] to-[color:var(--accent)] p-2 glow-primary">
              <ShieldCheck className="h-5 w-5 text-background" />
            </div>
            <span className="font-bold text-lg tracking-tight">QRShield</span>
          </Link>
          <div className="hidden md:flex items-center gap-8 text-sm text-muted-foreground">
            <a href="#features" className="hover:text-foreground transition">Features</a>
            <a href="#how" className="hover:text-foreground transition">How it works</a>
            <a href="#enterprise" className="hover:text-foreground transition">Enterprise</a>
            <a href="#faq" className="hover:text-foreground transition">FAQ</a>
          </div>
          <div className="hidden md:flex items-center gap-2">
            {signedIn ? (
              <Link to="/dashboard" className="rounded-full px-4 py-2 text-sm font-medium bg-gradient-to-br from-[color:var(--primary)] to-[color:var(--accent)] text-background hover:opacity-90 transition glow-primary">
                Open Dashboard <ArrowRight className="inline h-3.5 w-3.5 ml-1" />
              </Link>
            ) : (
              <>
                <Link to="/auth" search={{ next: undefined }} className="rounded-full px-4 py-2 text-sm font-medium hover:bg-secondary transition">Sign in</Link>
                <Link to="/auth" search={{ next: undefined }} className="rounded-full px-4 py-2 text-sm font-medium bg-gradient-to-br from-[color:var(--primary)] to-[color:var(--accent)] text-background hover:opacity-90 transition glow-primary">
                  Get started
                </Link>
              </>
            )}
          </div>
          <button onClick={() => setNavOpen((v) => !v)} className="md:hidden rounded-lg p-2 hover:bg-secondary">
            {navOpen ? <X className="h-5 w-5" /> : <Menu className="h-5 w-5" />}
          </button>
        </div>
        {navOpen && (
          <div className="md:hidden border-t border-border backdrop-blur-xl bg-background/80 px-4 py-4 space-y-3">
            <a href="#features" onClick={() => setNavOpen(false)} className="block text-sm">Features</a>
            <a href="#how" onClick={() => setNavOpen(false)} className="block text-sm">How it works</a>
            <a href="#enterprise" onClick={() => setNavOpen(false)} className="block text-sm">Enterprise</a>
            <a href="#faq" onClick={() => setNavOpen(false)} className="block text-sm">FAQ</a>
            <Link to={primaryHref as any} className="block rounded-full text-center px-4 py-2 text-sm font-medium bg-gradient-to-br from-[color:var(--primary)] to-[color:var(--accent)] text-background">
              {primaryLabel}
            </Link>
          </div>
        )}
      </nav>

      {/* Hero */}
      <section className="relative mx-auto max-w-6xl px-4 pt-16 pb-24 md:pt-24 md:pb-32 text-center">
        <div className="inline-flex items-center gap-2 rounded-full border border-border bg-background/50 px-4 py-1.5 text-xs font-mono text-muted-foreground animate-float">
          <Sparkles className="h-3.5 w-3.5 text-[color:var(--primary)]" />
          Trusted by security-first teams · v1.0
        </div>
        <h1 className="mt-6 text-5xl md:text-7xl font-bold tracking-tight leading-[1.05]">
          Scan Any QR Code.<br />
          <span className="text-gradient">Detect Threats Before You Open Them.</span>
        </h1>
        <p className="mt-6 text-lg md:text-xl text-muted-foreground max-w-2xl mx-auto">
          QRShield decodes every QR — URL, Wi-Fi, UPI payment, contact, or plain text — and runs 15+ security checks with live domain intelligence in under a second.
        </p>
        <div className="mt-10 flex flex-wrap items-center justify-center gap-3">
          <Link to={primaryHref as any} className="inline-flex items-center gap-2 rounded-full px-6 py-3.5 font-semibold bg-gradient-to-br from-[color:var(--primary)] to-[color:var(--accent)] text-background hover:opacity-90 transition glow-primary">
            <ScanLine className="h-5 w-5" /> {primaryLabel} <ArrowRight className="h-4 w-4" />
          </Link>
          <a href="#sample" className="inline-flex items-center gap-2 rounded-full px-6 py-3.5 font-medium border border-border bg-background/60 hover:bg-secondary transition">
            View Sample Report
          </a>
        </div>

        {/* Stats */}
        <div className="mt-20 grid grid-cols-2 md:grid-cols-4 gap-4 max-w-4xl mx-auto">
          <Stat value="15+" label="Security checks" />
          <Stat value="<1s" label="Average scan" />
          <Stat value="6" label="QR payload types" />
          <Stat value="100%" label="Client-side privacy" />
        </div>
      </section>

      {/* Features */}
      <section id="features" className="relative mx-auto max-w-6xl px-4 py-20">
        <SectionHead eyebrow="Capabilities" title="Enterprise-grade QR defense" subtitle="Every scan runs through a multi-layered threat pipeline." />
        <div className="mt-12 grid gap-4 md:grid-cols-3">
          <Feature icon={<Camera />} title="Live Camera Scan" body="Point your phone at any QR. Real-time decoding with an animated targeting reticle." />
          <Feature icon={<Globe />} title="Real Domain Intel" body="Live RDAP/WHOIS lookup penalizes brand-new domains, suspicious registrars, and homographs." />
          <Feature icon={<Lock />} title="URL Threat Analysis" body="HTTPS validation, shortener detection, IP-address URLs, encoded redirects, and phishing keywords." />
          <Feature icon={<Wifi />} title="Wi-Fi Safety" body="Decodes SSID and encryption. Only reveals the password when the network scores LOW risk." />
          <Feature icon={<IndianRupee />} title="UPI Payment Guard" body="Extracts VPA, name, amount, note. Blocks payment launch on suspicious VPAs or scam keywords." />
          <Feature icon={<Share2 />} title="Shareable Reports" body="Copy a share link or download a PNG verdict card to warn friends and colleagues." />
        </div>
      </section>

      {/* How it works */}
      <section id="how" className="relative mx-auto max-w-6xl px-4 py-20">
        <SectionHead eyebrow="Workflow" title="Three steps to a verdict" subtitle="No downloads. No accounts required to scan." />
        <div className="mt-12 grid gap-6 md:grid-cols-3">
          <Step n={1} title="Capture" body="Live camera, upload, drag-and-drop, or paste a URL directly." />
          <Step n={2} title="Analyze" body="Decode payload, classify type, run 15+ heuristics + live domain lookup." />
          <Step n={3} title="Act" body="LOW opens automatically. MEDIUM/HIGH is blocked with a full explanation." />
        </div>
      </section>

      {/* Sample report placeholder */}
      <section id="sample" className="relative mx-auto max-w-4xl px-4 py-20">
        <SectionHead eyebrow="Verdict card" title="Every scan produces a shareable report" subtitle="Risk score, checks passed and failed, and a plain-English explanation." />
        <div className="mt-10 glass rounded-3xl p-8 ring-1 ring-[color:var(--primary)]/30 relative overflow-hidden">
          <div className="absolute -top-24 -right-24 h-64 w-64 rounded-full bg-gradient-to-br from-[color:var(--safe)] to-[color:var(--primary)] opacity-25 blur-3xl" />
          <div className="flex items-start justify-between gap-4 relative">
            <div className="flex items-center gap-4">
              <div className="rounded-2xl p-3 bg-gradient-to-br from-[color:var(--safe)] to-[color:var(--primary)] glow-primary">
                <ShieldCheck className="h-8 w-8 text-background" />
              </div>
              <div>
                <div className="text-xs font-mono tracking-widest text-[color:var(--safe)]">LOW RISK</div>
                <div className="text-2xl md:text-3xl font-bold">Safe to Open</div>
              </div>
            </div>
            <div className="text-right">
              <div className="text-5xl font-bold font-mono text-gradient">12</div>
              <div className="text-[10px] font-mono tracking-widest text-muted-foreground">RISK / 100</div>
            </div>
          </div>
          <div className="mt-6 grid md:grid-cols-2 gap-2">
            {["HTTPS enabled","Domain age 4 years","No URL shorteners","No suspicious keywords"].map((c) => (
              <div key={c} className="flex items-center gap-2 rounded-xl border border-border bg-background/30 p-3 text-sm">
                <Check className="h-4 w-4 text-[color:var(--safe)] shrink-0" /> {c}
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Enterprise */}
      <section id="enterprise" className="relative mx-auto max-w-6xl px-4 py-20">
        <SectionHead eyebrow="Enterprise" title="Deploy across your organization" subtitle="Purpose-built protection for teams that can't afford a QR-based breach." />
        <div className="mt-12 grid gap-4 md:grid-cols-3">
          <UseCase icon={<Landmark />} title="Banks & Fintech" body="Protect customers from fake payment QRs and phishing links spread through QR posters." />
          <UseCase icon={<Building2 />} title="Enterprises" body="Scan every QR that reaches an employee inbox or physical space before it becomes an incident." />
          <UseCase icon={<GraduationCap />} title="Schools & Colleges" body="Give students a one-tap way to verify QRs before scanning event, Wi-Fi, or payment codes." />
          <UseCase icon={<Users />} title="Event Organizers" body="Prevent malicious QR replacements from hijacking check-ins and pass distribution." />
          <UseCase icon={<Zap />} title="Cybersec Teams" body="Triage suspicious QRs and share verdict cards with stakeholders in one click." />
          <UseCase icon={<ShieldCheck />} title="Government" body="Vet QR codes on citizen-facing forms and posters before they reach the public." />
        </div>
      </section>

      {/* Testimonials */}
      <section className="relative mx-auto max-w-6xl px-4 py-20">
        <SectionHead eyebrow="Trust" title="Built for security-first teams" />
        <div className="mt-12 grid gap-4 md:grid-cols-3">
          <Testimonial quote="Finally a tool that gives me a straight answer on whether a QR is safe. The domain age check alone has saved us." author="Priya S." role="CISO, Fintech" />
          <Testimonial quote="Our staff no longer have to guess. QRShield's verdict card is clear enough that anyone can act on it." author="Marcus T." role="IT Director, University" />
          <Testimonial quote="The UPI safety layer blocks a class of scams we were seeing weekly. This is table stakes now." author="Ayesha R." role="Payments Ops Lead" />
        </div>
      </section>

      {/* FAQ */}
      <section id="faq" className="relative mx-auto max-w-3xl px-4 py-20">
        <SectionHead eyebrow="FAQ" title="Answers, before you ask" />
        <div className="mt-10 space-y-3">
          <Faq q="Is QRShield really free to use?" a="The core scanner is free. Enterprise features (SSO, shared reports, audit logs) are on the roadmap." />
          <Faq q="Do you send my scans to a server?" a="No. QR decoding and analysis run entirely in your browser. Domain age is fetched from a public RDAP endpoint." />
          <Faq q="Which QR payload types are supported?" a="URLs, plain text, Wi-Fi (WIFI:), UPI (upi://), contacts, and general text — with more coming." />
          <Faq q="Can I share a scan with my team?" a="Yes — every scan generates a share link and a downloadable PNG verdict card." />
          <Faq q="Do I need an account?" a="You can scan a URL directly on the homepage. Camera + history + shareable reports are unlocked when you sign in." />
        </div>
      </section>

      {/* CTA */}
      <section className="relative mx-auto max-w-4xl px-4 py-20 text-center">
        <div className="glass rounded-3xl p-10 md:p-14 ring-1 ring-[color:var(--primary)]/30 relative overflow-hidden">
          <div className="absolute -top-24 -right-24 h-64 w-64 rounded-full bg-gradient-to-br from-[color:var(--primary)] to-[color:var(--accent)] opacity-25 blur-3xl" />
          <h2 className="text-3xl md:text-5xl font-bold tracking-tight">
            Ready to <span className="text-gradient">stop guessing?</span>
          </h2>
          <p className="mt-4 text-muted-foreground max-w-lg mx-auto">
            Sign in and get your first threat verdict in under 10 seconds.
          </p>
          <Link to={primaryHref as any} className="mt-8 inline-flex items-center gap-2 rounded-full px-6 py-3.5 font-semibold bg-gradient-to-br from-[color:var(--primary)] to-[color:var(--accent)] text-background hover:opacity-90 transition glow-primary">
            <ScanLine className="h-5 w-5" /> {primaryLabel} <ArrowRight className="h-4 w-4" />
          </Link>
        </div>
      </section>

      {/* Footer */}
      <footer className="relative mt-10 border-t border-border">
        <div className="mx-auto max-w-6xl px-4 py-10 grid gap-8 md:grid-cols-4 text-sm">
          <div>
            <div className="flex items-center gap-2.5">
              <div className="rounded-xl bg-gradient-to-br from-[color:var(--primary)] to-[color:var(--accent)] p-2">
                <ShieldCheck className="h-5 w-5 text-background" />
              </div>
              <span className="font-bold">QRShield</span>
            </div>
            <p className="mt-3 text-muted-foreground text-xs">Enterprise QR threat detection. Made for teams that treat security as a feature.</p>
          </div>
          <FooterCol title="Product" links={[["Features","#features"],["How it works","#how"],["Enterprise","#enterprise"],["Sample report","#sample"]]} />
          <FooterCol title="Company" links={[["FAQ","#faq"],["Contact","mailto:hello@qrshield.app"]]} />
          <FooterCol title="Get started" links={[[signedIn ? "Dashboard" : "Sign in", primaryHref]]} />
        </div>
        <div className="border-t border-border">
          <div className="mx-auto max-w-6xl px-4 py-4 flex flex-wrap items-center justify-between gap-3 text-xs text-muted-foreground">
            <div>© {new Date().getFullYear()} QRShield · Client-side security · No data leaves your browser</div>
            <div className="flex items-center gap-3">
              <a href="mailto:hello@qrshield.app" aria-label="Email" className="hover:text-foreground"><Mail className="h-4 w-4" /></a>
              <a href="#" aria-label="Twitter" className="hover:text-foreground"><Twitter className="h-4 w-4" /></a>
              <a href="#" aria-label="Github" className="hover:text-foreground"><Github className="h-4 w-4" /></a>
            </div>
          </div>
        </div>
      </footer>
    </main>
  );
}

function Stat({ value, label }: { value: string; label: string }) {
  return (
    <div className="glass rounded-2xl p-5">
      <div className="text-3xl md:text-4xl font-bold text-gradient font-mono tabular-nums">{value}</div>
      <div className="mt-1 text-xs text-muted-foreground font-mono tracking-widest uppercase">{label}</div>
    </div>
  );
}

function SectionHead({ eyebrow, title, subtitle }: { eyebrow: string; title: string; subtitle?: string }) {
  return (
    <div className="text-center max-w-2xl mx-auto">
      <div className="text-xs font-mono tracking-widest text-[color:var(--primary)]">{eyebrow.toUpperCase()}</div>
      <h2 className="mt-3 text-3xl md:text-5xl font-bold tracking-tight">{title}</h2>
      {subtitle && <p className="mt-3 text-muted-foreground">{subtitle}</p>}
    </div>
  );
}

function Feature({ icon, title, body }: { icon: React.ReactNode; title: string; body: string }) {
  return (
    <div className="group glass rounded-2xl p-6 transition hover:-translate-y-0.5 hover:ring-1 hover:ring-[color:var(--primary)]/50">
      <div className="inline-flex rounded-xl bg-gradient-to-br from-[color:var(--primary)]/20 to-[color:var(--accent)]/20 p-3 text-[color:var(--primary)] group-hover:glow-primary transition">
        {icon}
      </div>
      <h3 className="mt-4 font-semibold text-lg">{title}</h3>
      <p className="mt-1 text-sm text-muted-foreground leading-relaxed">{body}</p>
    </div>
  );
}

function Step({ n, title, body }: { n: number; title: string; body: string }) {
  return (
    <div className="glass rounded-2xl p-6 relative">
      <div className="absolute -top-4 left-6 rounded-full bg-gradient-to-br from-[color:var(--primary)] to-[color:var(--accent)] text-background font-bold h-8 w-8 grid place-items-center glow-primary">{n}</div>
      <h3 className="mt-4 font-semibold text-lg">{title}</h3>
      <p className="mt-1 text-sm text-muted-foreground leading-relaxed">{body}</p>
    </div>
  );
}

function UseCase({ icon, title, body }: { icon: React.ReactNode; title: string; body: string }) {
  return (
    <div className="glass rounded-2xl p-6">
      <div className="inline-flex rounded-xl bg-background/60 border border-border p-2.5 text-[color:var(--primary)]">{icon}</div>
      <h3 className="mt-4 font-semibold">{title}</h3>
      <p className="mt-1 text-sm text-muted-foreground leading-relaxed">{body}</p>
    </div>
  );
}

function Testimonial({ quote, author, role }: { quote: string; author: string; role: string }) {
  return (
    <div className="glass rounded-2xl p-6">
      <p className="text-sm leading-relaxed">"{quote}"</p>
      <div className="mt-4 text-xs">
        <div className="font-semibold">{author}</div>
        <div className="text-muted-foreground">{role}</div>
      </div>
    </div>
  );
}

function Faq({ q, a }: { q: string; a: string }) {
  const [open, setOpen] = useState(false);
  return (
    <div className="glass rounded-2xl overflow-hidden">
      <button onClick={() => setOpen((v) => !v)} className="w-full flex items-center justify-between gap-4 p-5 text-left hover:bg-secondary/30 transition">
        <span className="font-medium">{q}</span>
        <ChevronDown className={`h-4 w-4 shrink-0 transition ${open ? "rotate-180" : ""}`} />
      </button>
      {open && <div className="px-5 pb-5 text-sm text-muted-foreground">{a}</div>}
    </div>
  );
}

function FooterCol({ title, links }: { title: string; links: [string, string][] }) {
  return (
    <div>
      <div className="text-xs font-mono tracking-widest text-muted-foreground uppercase">{title}</div>
      <ul className="mt-3 space-y-2">
        {links.map(([label, href]) => (
          <li key={label}>
            <a href={href} className="hover:text-foreground transition text-muted-foreground">{label}</a>
          </li>
        ))}
      </ul>
    </div>
  );
}

function FloatingQrs() {
  const items = [
    { top: "10%", left: "6%", size: 60, delay: "0s" },
    { top: "70%", left: "8%", size: 44, delay: "2s" },
    { top: "20%", right: "10%", size: 72, delay: "1s" },
    { top: "78%", right: "12%", size: 52, delay: "3s" },
  ];
  return (
    <>
      {items.map((it, i) => (
        <div key={i}
          className="pointer-events-none absolute opacity-20 animate-float"
          style={{ top: it.top, left: (it as any).left, right: (it as any).right, animationDelay: it.delay }}>
          <QrBadge size={it.size} />
        </div>
      ))}
    </>
  );
}

function QrBadge({ size }: { size: number }) {
  return (
    <div className="rounded-xl border border-[color:var(--primary)]/40 bg-background/60 p-2 glow-primary" style={{ width: size, height: size }}>
      <div className="grid grid-cols-5 gap-0.5 h-full w-full">
        {Array.from({ length: 25 }).map((_, i) => (
          <div key={i} className={`rounded-[1px] ${Math.random() > 0.45 ? "bg-[color:var(--primary)]" : "bg-transparent"}`} />
        ))}
      </div>
    </div>
  );
}
