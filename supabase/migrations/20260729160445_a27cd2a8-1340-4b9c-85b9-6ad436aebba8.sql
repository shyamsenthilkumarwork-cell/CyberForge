REVOKE ALL ON public.url_reputation_cache FROM anon, authenticated;
GRANT ALL ON public.url_reputation_cache TO service_role;

CREATE POLICY "Deny all client access to reputation cache"
ON public.url_reputation_cache
AS RESTRICTIVE
FOR ALL
TO anon, authenticated
USING (false)
WITH CHECK (false);

COMMENT ON TABLE public.url_reputation_cache IS 'Server-only cache accessed exclusively via service role in server functions. RLS restrictive policy + revoked API grants block all client access by design.';