CREATE TABLE public.url_reputation_cache (
  cache_key text PRIMARY KEY,
  result jsonb NOT NULL,
  expires_at timestamp with time zone NOT NULL,
  created_at timestamp with time zone NOT NULL DEFAULT now()
);

GRANT ALL ON public.url_reputation_cache TO service_role;

ALTER TABLE public.url_reputation_cache ENABLE ROW LEVEL SECURITY;

-- Deny-by-default: no policies means anon/authenticated cannot read or write.
-- Only service_role (used inside server functions) touches this table.

CREATE INDEX url_reputation_cache_expires_at_idx ON public.url_reputation_cache (expires_at);