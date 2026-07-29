import { createFileRoute, Link, useNavigate } from "@tanstack/react-router";
import { useEffect, useState } from "react";
import { supabase } from "@/integrations/supabase/client";
import { lovable } from "@/integrations/lovable";
import { ShieldCheck, Loader2, Mail, Lock, ArrowRight, ArrowLeft } from "lucide-react";

function safeNext(raw: unknown): string | undefined {
  if (typeof raw !== "string") return undefined;
  if (!raw.startsWith("/") || raw.startsWith("//")) return undefined;
  return raw;
}

export const Route = createFileRoute("/auth")({
  validateSearch: (s: Record<string, unknown>) => ({ next: safeNext(s.next) }),
  head: () => ({
    meta: [
      { title: "Sign in — QRShield" },
      { name: "description", content: "Sign in or create your QRShield account to access the enterprise QR threat scanner and your scan history." },
      { property: "og:title", content: "Sign in — QRShield" },
      { property: "og:description", content: "Access your QRShield security dashboard." },
    ],
  }),
  component: AuthPage,
});

type Mode = "signin" | "signup" | "forgot";

function AuthPage() {
  const navigate = useNavigate();
  const { next } = Route.useSearch();
  const [mode, setMode] = useState<Mode>("signin");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [loading, setLoading] = useState(false);
  const [msg, setMsg] = useState<{ type: "error" | "info"; text: string } | null>(null);

  const goNext = () => {
    // Same-origin relative path (validated) or default dashboard.
    window.location.href = next ?? "/dashboard";
  };

  useEffect(() => {
    supabase.auth.getSession().then(({ data }) => {
      if (data.session) goNext();
    });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const onSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);
    setMsg(null);
    try {
      if (mode === "signin") {
        const { error } = await supabase.auth.signInWithPassword({ email, password });
        if (error) throw error;
        goNext();
      } else if (mode === "signup") {
        const { error } = await supabase.auth.signUp({
          email,
          password,
          options: { emailRedirectTo: `${window.location.origin}${next ?? "/dashboard"}` },
        });
        if (error) throw error;
        setMsg({ type: "info", text: "Account created. Check your email to confirm, then sign in." });
        setMode("signin");
      } else {
        const { error } = await supabase.auth.resetPasswordForEmail(email, {
          redirectTo: `${window.location.origin}/reset-password`,
        });
        if (error) throw error;
        setMsg({ type: "info", text: "Password reset link sent — check your inbox." });
      }
    } catch (err: any) {
      setMsg({ type: "error", text: err.message ?? "Something went wrong." });
    } finally {
      setLoading(false);
    }
  };

  const onGoogle = async () => {
    setLoading(true);
    setMsg(null);
    const result = await lovable.auth.signInWithOAuth("google", {
      redirect_uri: `${window.location.origin}${next ?? "/dashboard"}`,
    });
    if (result.error) {
      setMsg({ type: "error", text: result.error.message ?? "Google sign-in failed." });
      setLoading(false);
      return;
    }
    if (result.redirected) return;
    goNext();
  };

  return (
    <main className="min-h-screen relative flex items-center justify-center px-4 py-16">
      <div className="pointer-events-none absolute inset-0 grid-bg opacity-30" />
      <div className="pointer-events-none absolute top-1/4 -left-32 h-96 w-96 rounded-full bg-[color:var(--primary)]/20 blur-3xl animate-pulse-glow" />
      <div className="pointer-events-none absolute bottom-1/4 -right-32 h-96 w-96 rounded-full bg-[color:var(--accent)]/20 blur-3xl animate-pulse-glow" />

      <div className="relative w-full max-w-md">
        <Link to="/" className="inline-flex items-center gap-2 text-xs font-mono text-muted-foreground hover:text-foreground transition mb-6">
          <ArrowLeft className="h-3.5 w-3.5" /> Back to home
        </Link>

        <div className="glass rounded-3xl p-8 ring-1 ring-[color:var(--primary)]/20">
          <div className="flex items-center gap-3 mb-6">
            <div className="rounded-2xl bg-gradient-to-br from-[color:var(--primary)] to-[color:var(--accent)] p-2.5 glow-primary">
              <ShieldCheck className="h-6 w-6 text-background" />
            </div>
            <div>
              <div className="text-lg font-bold tracking-tight">QRShield</div>
              <div className="text-[10px] font-mono tracking-widest text-muted-foreground">SECURE ACCESS</div>
            </div>
          </div>

          <h1 className="text-2xl font-bold">
            {mode === "signin" && "Welcome back"}
            {mode === "signup" && "Create your account"}
            {mode === "forgot" && "Reset password"}
          </h1>
          <p className="mt-1 text-sm text-muted-foreground">
            {mode === "signin" && "Sign in to your QRShield security dashboard."}
            {mode === "signup" && "Start scanning QR codes with enterprise-grade protection."}
            {mode === "forgot" && "We'll email you a secure link to reset your password."}
          </p>

          {mode !== "forgot" && (
            <>
              <button
                type="button"
                onClick={onGoogle}
                disabled={loading}
                className="mt-6 w-full inline-flex items-center justify-center gap-3 rounded-xl border border-border bg-background/60 px-4 py-3 text-sm font-medium hover:bg-secondary transition disabled:opacity-50"
              >
                <GoogleIcon />
                Continue with Google
              </button>
              <div className="my-5 flex items-center gap-3 text-[10px] font-mono tracking-widest text-muted-foreground">
                <div className="h-px flex-1 bg-border" /> OR <div className="h-px flex-1 bg-border" />
              </div>
            </>
          )}

          <form onSubmit={onSubmit} className="space-y-3">
            <div className="flex items-center gap-2 rounded-xl glass px-3 py-2.5">
              <Mail className="h-4 w-4 text-muted-foreground" />
              <input
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="you@company.com"
                className="flex-1 bg-transparent outline-none text-sm"
                autoComplete="email"
              />
            </div>
            {mode !== "forgot" && (
              <div className="flex items-center gap-2 rounded-xl glass px-3 py-2.5">
                <Lock className="h-4 w-4 text-muted-foreground" />
                <input
                  type="password"
                  required
                  minLength={6}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="••••••••"
                  className="flex-1 bg-transparent outline-none text-sm"
                  autoComplete={mode === "signin" ? "current-password" : "new-password"}
                />
              </div>
            )}

            {mode === "signin" && (
              <div className="flex items-center justify-end">
                <button type="button" onClick={() => { setMode("forgot"); setMsg(null); }} className="text-xs text-muted-foreground hover:text-foreground transition">
                  Forgot password?
                </button>
              </div>
            )}

            {msg && (
              <div className={`text-xs rounded-lg px-3 py-2 ${msg.type === "error" ? "bg-[color:var(--danger)]/10 text-[color:var(--danger)] border border-[color:var(--danger)]/30" : "bg-[color:var(--safe)]/10 text-[color:var(--safe)] border border-[color:var(--safe)]/30"}`}>
                {msg.text}
              </div>
            )}

            <button
              type="submit"
              disabled={loading}
              className="w-full inline-flex items-center justify-center gap-2 rounded-xl px-4 py-3 font-semibold bg-gradient-to-br from-[color:var(--primary)] to-[color:var(--accent)] text-background hover:opacity-90 transition disabled:opacity-50 glow-primary"
            >
              {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : (
                <>
                  {mode === "signin" && "Sign in"}
                  {mode === "signup" && "Create account"}
                  {mode === "forgot" && "Send reset link"}
                  <ArrowRight className="h-4 w-4" />
                </>
              )}
            </button>
          </form>

          <div className="my-4 flex items-center gap-3 text-[10px] font-mono tracking-widest text-muted-foreground">
            <div className="h-px flex-1 bg-border" /> OR <div className="h-px flex-1 bg-border" />
          </div>
          <Link
            to="/guest"
            className="w-full inline-flex items-center justify-center gap-2 rounded-xl border border-border bg-background/40 px-4 py-3 text-sm font-medium hover:bg-secondary transition"
          >
            Continue as guest <span className="text-[10px] font-mono text-muted-foreground">· 4 free scans</span>
          </Link>

          <div className="mt-6 text-center text-xs text-muted-foreground">
            {mode === "signin" && (
              <>Don't have an account? <button onClick={() => { setMode("signup"); setMsg(null); }} className="text-[color:var(--primary)] hover:underline">Sign up</button></>
            )}
            {mode === "signup" && (
              <>Already have an account? <button onClick={() => { setMode("signin"); setMsg(null); }} className="text-[color:var(--primary)] hover:underline">Sign in</button></>
            )}
            {mode === "forgot" && (
              <button onClick={() => { setMode("signin"); setMsg(null); }} className="text-[color:var(--primary)] hover:underline">Back to sign in</button>
            )}
          </div>

        </div>
      </div>
    </main>
  );
}

function GoogleIcon() {
  return (
    <svg width="18" height="18" viewBox="0 0 24 24" aria-hidden="true">
      <path fill="#4285F4" d="M22.56 12.25c0-.78-.07-1.53-.2-2.25H12v4.26h5.92c-.26 1.37-1.04 2.53-2.21 3.31v2.75h3.57c2.08-1.92 3.28-4.74 3.28-8.07z"/>
      <path fill="#34A853" d="M12 23c2.97 0 5.46-.98 7.28-2.66l-3.57-2.75c-.99.66-2.26 1.06-3.71 1.06-2.86 0-5.29-1.93-6.16-4.53H2.18v2.84C3.99 20.53 7.7 23 12 23z"/>
      <path fill="#FBBC05" d="M5.84 14.12A6.94 6.94 0 0 1 5.5 12c0-.74.13-1.45.34-2.12V7.04H2.18A11 11 0 0 0 1 12c0 1.78.43 3.46 1.18 4.96l3.66-2.84z"/>
      <path fill="#EA4335" d="M12 4.75c1.62 0 3.06.56 4.2 1.64l3.15-3.15C17.45 1.19 14.97 0 12 0 7.7 0 3.99 2.47 2.18 6.04l3.66 2.84C6.71 6.68 9.14 4.75 12 4.75z"/>
    </svg>
  );
}
