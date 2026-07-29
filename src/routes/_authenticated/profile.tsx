import { createFileRoute, Link, useNavigate } from "@tanstack/react-router";
import { useEffect, useState } from "react";
import { ShieldCheck, ArrowLeft, Save, Loader2, LogOut, Mail, Building2, ScanLine } from "lucide-react";
import { getProfile, updateProfile } from "@/lib/profile.functions";
import { supabase } from "@/integrations/supabase/client";

export const Route = createFileRoute("/_authenticated/profile")({
  head: () => ({
    meta: [
      { title: "Your Profile — QRShield" },
      { name: "description", content: "Manage your QRShield account details, organization and scan activity." },
      { name: "robots", content: "noindex" },
    ],
  }),
  component: ProfilePage,
});

function ProfilePage() {
  const navigate = useNavigate();
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [status, setStatus] = useState("");
  const [email, setEmail] = useState("");
  const [scanCount, setScanCount] = useState(0);
  const [displayName, setDisplayName] = useState("");
  const [organization, setOrganization] = useState("");
  const [memberSince, setMemberSince] = useState<string | null>(null);

  useEffect(() => {
    getProfile()
      .then((r) => {
        setEmail(r.email);
        setScanCount(r.scanCount);
        setDisplayName(r.profile.display_name ?? "");
        setOrganization(r.profile.organization ?? "");
        setMemberSince(r.profile.created_at ?? null);
      })
      .catch((e) => setStatus(String(e?.message ?? e)))
      .finally(() => setLoading(false));
  }, []);

  const save = async () => {
    setSaving(true);
    setStatus("");
    try {
      await updateProfile({ data: { display_name: displayName, organization } });
      setStatus("Profile saved.");
      setTimeout(() => setStatus(""), 2500);
    } catch (e) {
      setStatus(String((e as Error)?.message ?? e));
    }
    setSaving(false);
  };

  const signOut = async () => {
    await supabase.auth.signOut();
    navigate({ to: "/" });
  };

  return (
    <main className="min-h-screen relative">
      <div className="pointer-events-none absolute inset-0 grid-bg opacity-40" />
      <div className="pointer-events-none absolute top-0 -left-32 h-96 w-96 rounded-full bg-[color:var(--primary)]/20 blur-3xl animate-pulse-glow" />

      <div className="relative mx-auto max-w-3xl px-4 py-10">
        <header className="flex items-center justify-between gap-4">
          <Link to="/dashboard" className="inline-flex items-center gap-2 text-sm text-muted-foreground hover:text-foreground transition">
            <ArrowLeft className="h-4 w-4" /> Dashboard
          </Link>
          <button onClick={signOut} className="inline-flex items-center gap-2 rounded-full border border-border bg-background/50 px-3 py-1.5 text-xs hover:bg-secondary transition">
            <LogOut className="h-3.5 w-3.5" /> Sign out
          </button>
        </header>

        <section className="mt-8 glass rounded-3xl p-6 md:p-8">
          <div className="flex items-center gap-4">
            <div className="rounded-2xl bg-gradient-to-br from-[color:var(--primary)] to-[color:var(--accent)] p-3 glow-primary">
              <ShieldCheck className="h-7 w-7 text-background" />
            </div>
            <div className="min-w-0">
              <h1 className="text-2xl font-bold tracking-tight truncate">{displayName || "Your profile"}</h1>
              <div className="text-xs font-mono text-muted-foreground flex items-center gap-1 truncate">
                <Mail className="h-3 w-3" /> {email}
              </div>
            </div>
          </div>

          <div className="mt-6 grid gap-3 sm:grid-cols-2">
            <Stat icon={<ScanLine className="h-4 w-4" />} label="Scans saved" value={String(scanCount)} />
            <Stat icon={<Building2 className="h-4 w-4" />} label="Member since" value={memberSince ? new Date(memberSince).toLocaleDateString() : "—"} />
          </div>

          {loading ? (
            <div className="mt-8 flex items-center gap-2 text-sm text-muted-foreground font-mono">
              <Loader2 className="h-4 w-4 animate-spin" /> Loading profile…
            </div>
          ) : (
            <div className="mt-8 grid gap-4">
              <Field label="Display name" value={displayName} onChange={setDisplayName} placeholder="Ada Lovelace" />
              <Field label="Organization" value={organization} onChange={setOrganization} placeholder="Acme Security Team" />
              <div className="flex items-center gap-3">
                <button onClick={save} disabled={saving}
                  className="inline-flex items-center gap-2 rounded-2xl px-5 py-2.5 font-semibold bg-gradient-to-br from-[color:var(--primary)] to-[color:var(--accent)] text-background hover:opacity-90 transition disabled:opacity-40 glow-primary">
                  {saving ? <Loader2 className="h-4 w-4 animate-spin" /> : <Save className="h-4 w-4" />} Save changes
                </button>
                {status && <span className="text-xs font-mono text-muted-foreground">{status}</span>}
              </div>
            </div>
          )}
        </section>
      </div>
    </main>
  );
}

function Stat({ icon, label, value }: { icon: React.ReactNode; label: string; value: string }) {
  return (
    <div className="rounded-2xl border border-border bg-background/40 p-4">
      <div className="flex items-center gap-2 text-[10px] font-mono tracking-widest text-muted-foreground">{icon} {label.toUpperCase()}</div>
      <div className="mt-1 text-xl font-bold">{value}</div>
    </div>
  );
}

function Field({ label, value, onChange, placeholder }: { label: string; value: string; onChange: (v: string) => void; placeholder: string }) {
  return (
    <label className="block">
      <span className="text-[10px] font-mono tracking-widest text-muted-foreground">{label.toUpperCase()}</span>
      <input value={value} onChange={(e) => onChange(e.target.value)} placeholder={placeholder}
        className="mt-1 w-full rounded-2xl border border-border bg-background/50 px-4 py-3 text-sm outline-none focus:ring-1 focus:ring-[color:var(--primary)]/60 transition" />
    </label>
  );
}
