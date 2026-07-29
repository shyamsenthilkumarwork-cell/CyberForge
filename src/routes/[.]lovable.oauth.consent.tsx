import { createFileRoute, redirect } from "@tanstack/react-router";
import { useState } from "react";
import { ShieldCheck, Loader2 } from "lucide-react";
import { supabase } from "@/integrations/supabase/client";

// Local typed wrapper — the auth.oauth namespace is beta and may not appear in generated types.
type OAuthDetails = {
  client?: { name?: string; redirect_uri?: string } | null;
  scope?: string;
  redirect_url?: string;
  redirect_to?: string;
} | null;
type OAuthResp<T> = { data: T; error: { message: string } | null };
const oauth = () =>
  (supabase.auth as unknown as {
    oauth: {
      getAuthorizationDetails: (id: string) => Promise<OAuthResp<OAuthDetails>>;
      approveAuthorization: (id: string) => Promise<OAuthResp<{ redirect_url?: string; redirect_to?: string }>>;
      denyAuthorization: (id: string) => Promise<OAuthResp<{ redirect_url?: string; redirect_to?: string }>>;
    };
  }).oauth;

export const Route = createFileRoute("/.lovable/oauth/consent")({
  ssr: false,
  validateSearch: (s: Record<string, unknown>) => ({
    authorization_id: typeof s.authorization_id === "string" ? s.authorization_id : "",
  }),
  beforeLoad: async ({ search, location }) => {
    if (!search.authorization_id) throw new Error("Missing authorization_id");
    const { data } = await supabase.auth.getSession();
    if (!data.session) {
      const next = location.pathname + location.searchStr;
      throw redirect({ to: "/auth", search: { next } });
    }
  },
  loader: async ({ location }) => {
    const authorizationId = new URLSearchParams(location.search).get("authorization_id")!;
    const { data, error } = await oauth().getAuthorizationDetails(authorizationId);
    if (error) throw new Error(error.message);
    const immediate = data?.redirect_url ?? data?.redirect_to;
    if (immediate && !data?.client) throw redirect({ href: immediate });
    return data;
  },
  component: Consent,
  errorComponent: ({ error }) => (
    <main className="min-h-screen flex items-center justify-center px-4">
      <div className="glass rounded-2xl p-6 max-w-md text-sm">
        Could not load this authorization request: {String((error as Error)?.message ?? error)}
      </div>
    </main>
  ),
});

function Consent() {
  const details = Route.useLoaderData();
  const { authorization_id } = Route.useSearch();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const clientName = details?.client?.name ?? "an application";

  async function decide(approve: boolean) {
    setBusy(true);
    setError(null);
    const { data, error } = approve
      ? await oauth().approveAuthorization(authorization_id)
      : await oauth().denyAuthorization(authorization_id);
    if (error) {
      setBusy(false);
      setError(error.message);
      return;
    }
    const target = data?.redirect_url ?? data?.redirect_to;
    if (!target) {
      setBusy(false);
      setError("No redirect returned by the authorization server.");
      return;
    }
    window.location.href = target;
  }

  return (
    <main className="min-h-screen relative flex items-center justify-center px-4 py-16">
      <div className="pointer-events-none absolute inset-0 grid-bg opacity-30" />
      <div className="relative w-full max-w-md">
        <div className="glass rounded-3xl p-8 ring-1 ring-[color:var(--primary)]/20">
          <div className="flex items-center gap-3 mb-6">
            <div className="rounded-2xl bg-gradient-to-br from-[color:var(--primary)] to-[color:var(--accent)] p-2.5 glow-primary">
              <ShieldCheck className="h-6 w-6 text-background" />
            </div>
            <div>
              <div className="text-lg font-bold tracking-tight">QRShield</div>
              <div className="text-[10px] font-mono tracking-widest text-muted-foreground">
                AGENT AUTHORIZATION
              </div>
            </div>
          </div>

          <h1 className="text-2xl font-bold">Connect {clientName} to your account</h1>
          <p className="mt-2 text-sm text-muted-foreground">
            {clientName} will be able to call QRShield's tools while you are signed in — analyze
            URLs, read your scan history, and read your proceed-anyway overrides.
          </p>
          <ul className="mt-4 space-y-1.5 text-xs text-muted-foreground">
            <li>· Share your basic profile</li>
            <li>· Share your email address</li>
            <li>· Read your QRShield scans and overrides</li>
          </ul>
          <p className="mt-3 text-[11px] text-muted-foreground">
            This does not bypass QRShield's permissions or backend policies.
          </p>

          {error && (
            <div
              role="alert"
              className="mt-4 text-xs rounded-lg px-3 py-2 bg-[color:var(--danger)]/10 text-[color:var(--danger)] border border-[color:var(--danger)]/30"
            >
              {error}
            </div>
          )}

          <div className="mt-6 flex gap-2">
            <button
              disabled={busy}
              onClick={() => decide(false)}
              className="flex-1 rounded-xl border border-border bg-background/60 px-4 py-3 text-sm font-medium hover:bg-secondary transition disabled:opacity-50"
            >
              Cancel connection
            </button>
            <button
              disabled={busy}
              onClick={() => decide(true)}
              className="flex-1 inline-flex items-center justify-center gap-2 rounded-xl px-4 py-3 font-semibold bg-gradient-to-br from-[color:var(--primary)] to-[color:var(--accent)] text-background hover:opacity-90 transition disabled:opacity-50 glow-primary"
            >
              {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : "Approve"}
            </button>
          </div>
        </div>
      </div>
    </main>
  );
}
