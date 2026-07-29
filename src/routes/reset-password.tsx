import { createFileRoute, useNavigate } from "@tanstack/react-router";
import { useEffect, useState } from "react";
import { supabase } from "@/integrations/supabase/client";
import { Lock, Loader2, ShieldCheck } from "lucide-react";

export const Route = createFileRoute("/reset-password")({
  head: () => ({
    meta: [
      { title: "Reset password — QRShield" },
      { name: "description", content: "Set a new password for your QRShield account." },
      { name: "robots", content: "noindex" },
    ],
  }),
  component: ResetPassword,
});

function ResetPassword() {
  const navigate = useNavigate();
  const [password, setPassword] = useState("");
  const [loading, setLoading] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);

  useEffect(() => {
    // Supabase auto-handles the recovery token in the URL hash.
  }, []);

  const onSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true); setErr(null); setMsg(null);
    const { error } = await supabase.auth.updateUser({ password });
    setLoading(false);
    if (error) return setErr(error.message);
    setMsg("Password updated. Redirecting…");
    setTimeout(() => navigate({ to: "/dashboard" }), 1200);
  };

  return (
    <main className="min-h-screen relative flex items-center justify-center px-4 py-16">
      <div className="pointer-events-none absolute inset-0 grid-bg opacity-30" />
      <div className="relative w-full max-w-md glass rounded-3xl p-8 ring-1 ring-[color:var(--primary)]/20">
        <div className="flex items-center gap-3 mb-4">
          <div className="rounded-2xl bg-gradient-to-br from-[color:var(--primary)] to-[color:var(--accent)] p-2.5 glow-primary">
            <ShieldCheck className="h-6 w-6 text-background" />
          </div>
          <div className="text-lg font-bold">QRShield</div>
        </div>
        <h1 className="text-2xl font-bold">Set a new password</h1>
        <p className="mt-1 text-sm text-muted-foreground">Pick something strong — at least 8 characters.</p>

        <form onSubmit={onSubmit} className="mt-6 space-y-3">
          <div className="flex items-center gap-2 rounded-xl glass px-3 py-2.5">
            <Lock className="h-4 w-4 text-muted-foreground" />
            <input
              type="password" required minLength={8}
              value={password} onChange={(e) => setPassword(e.target.value)}
              placeholder="New password"
              className="flex-1 bg-transparent outline-none text-sm"
            />
          </div>
          {err && <div className="text-xs rounded-lg px-3 py-2 bg-[color:var(--danger)]/10 text-[color:var(--danger)] border border-[color:var(--danger)]/30">{err}</div>}
          {msg && <div className="text-xs rounded-lg px-3 py-2 bg-[color:var(--safe)]/10 text-[color:var(--safe)] border border-[color:var(--safe)]/30">{msg}</div>}
          <button disabled={loading} className="w-full inline-flex items-center justify-center gap-2 rounded-xl px-4 py-3 font-semibold bg-gradient-to-br from-[color:var(--primary)] to-[color:var(--accent)] text-background hover:opacity-90 transition disabled:opacity-50 glow-primary">
            {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : "Update password"}
          </button>
        </form>
      </div>
    </main>
  );
}
