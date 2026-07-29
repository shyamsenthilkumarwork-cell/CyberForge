import { createServerFn } from "@tanstack/react-start";
import { requireSupabaseAuth } from "@/integrations/supabase/auth-middleware";

export const getProfile = createServerFn({ method: "GET" })
  .middleware([requireSupabaseAuth])
  .handler(async ({ context }) => {
    const { data, error } = await context.supabase
      .from("profiles")
      .select("id, display_name, organization, avatar_url, created_at")
      .eq("id", context.userId)
      .maybeSingle();
    if (error) throw new Error(error.message);
    const { count } = await context.supabase
      .from("scans")
      .select("id", { count: "exact", head: true });
    return {
      profile: data ?? { id: context.userId, display_name: null, organization: null, avatar_url: null, created_at: null },
      email: (context.claims.email as string | undefined) ?? "",
      scanCount: count ?? 0,
    };
  });

export const updateProfile = createServerFn({ method: "POST" })
  .middleware([requireSupabaseAuth])
  .inputValidator((input: { display_name: string; organization: string }) => input)
  .handler(async ({ data, context }) => {
    const { error } = await context.supabase.from("profiles").upsert({
      id: context.userId,
      display_name: data.display_name.slice(0, 80) || null,
      organization: data.organization.slice(0, 120) || null,
    });
    if (error) throw new Error(error.message);
    return { ok: true };
  });
