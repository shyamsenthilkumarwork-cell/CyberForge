import { createServerFn } from "@tanstack/react-start";
import { requireSupabaseAuth } from "@/integrations/supabase/auth-middleware";
import type { Analysis } from "@/lib/qr-analyzer";

export const listScans = createServerFn({ method: "GET" })
  .middleware([requireSupabaseAuth])
  .handler(async ({ context }) => {
    const { data, error } = await context.supabase
      .from("scans")
      .select("id, analysis, created_at")
      .order("created_at", { ascending: false })
      .limit(30);
    if (error) throw new Error(error.message);
    return (data ?? []).map((r) => ({ id: r.id, analysis: r.analysis as unknown as Analysis }));
  });

export const saveScan = createServerFn({ method: "POST" })
  .middleware([requireSupabaseAuth])
  .inputValidator((input: { analysis: Analysis }) => input)
  .handler(async ({ data, context }) => {
    const a = data.analysis;
    const { data: row, error } = await context.supabase
      .from("scans")
      .insert({
        user_id: context.userId,
        raw: a.raw,
        kind: a.kind,
        level: a.level,
        score: a.score,
        analysis: a as never,
      })
      .select("id")
      .single();
    if (error) throw new Error(error.message);
    return { id: row.id };
  });

export const deleteScan = createServerFn({ method: "POST" })
  .middleware([requireSupabaseAuth])
  .inputValidator((input: { id: string }) => input)
  .handler(async ({ data, context }) => {
    const { error } = await context.supabase.from("scans").delete().eq("id", data.id);
    if (error) throw new Error(error.message);
    return { ok: true };
  });

export const clearScans = createServerFn({ method: "POST" })
  .middleware([requireSupabaseAuth])
  .handler(async ({ context }) => {
    const { error } = await context.supabase.from("scans").delete().eq("user_id", context.userId);
    if (error) throw new Error(error.message);
    return { ok: true };
  });

/** Feature 5: log the fact that a user clicked "Proceed anyway" past a MEDIUM/HIGH warning. */
export const logOverride = createServerFn({ method: "POST" })
  .middleware([requireSupabaseAuth])
  .inputValidator((input: {
    raw: string;
    kind: string;
    level: "MEDIUM" | "HIGH";
    score: number;
    destination?: string | null;
  }) => input)
  .handler(async ({ data, context }) => {
    const { data: row, error } = await context.supabase
      .from("scan_overrides")
      .insert({
        user_id: context.userId,
        raw: data.raw,
        kind: data.kind,
        level: data.level,
        score: data.score,
        destination: data.destination ?? null,
      })
      .select("id")
      .single();
    if (error) throw new Error(error.message);
    return { id: row.id };
  });

