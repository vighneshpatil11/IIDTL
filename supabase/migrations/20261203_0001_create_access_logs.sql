-- Migration: 20261203_0001_create_access_logs.sql
-- Purpose: Ensure public.access_logs exists in PostgreSQL / Supabase with owner isolation,
--          indexes, UTC timestamp defaults, and Row Level Security (RLS).
-- Safe to run multiple times (idempotent).

CREATE TABLE IF NOT EXISTS public.access_logs (
    id VARCHAR(64) PRIMARY KEY,
    owner_id VARCHAR(64) NULL REFERENCES public.users(id) ON DELETE SET NULL,
    document_id VARCHAR(64) NULL,
    recipient_id VARCHAR(64) NULL,
    event_type VARCHAR(64) NOT NULL,
    ip_address VARCHAR(64) NULL,
    user_agent VARCHAR(255) NULL,
    result VARCHAR(32) NOT NULL,
    "timestamp" TIMESTAMPTZ NOT NULL DEFAULT timezone('utc', now())
);

-- Ensure columns exist if table was partially created earlier
ALTER TABLE public.access_logs
    ADD COLUMN IF NOT EXISTS owner_id VARCHAR(64) NULL;

ALTER TABLE public.access_logs
    ALTER COLUMN document_id DROP NOT NULL;

ALTER TABLE public.access_logs
    ALTER COLUMN "timestamp" SET DEFAULT timezone('utc', now());

-- Drop strict document/recipient FKs if present so unknown/deleted target audit events still log safely
ALTER TABLE public.access_logs
    DROP CONSTRAINT IF EXISTS access_logs_document_id_fkey;

ALTER TABLE public.access_logs
    DROP CONSTRAINT IF EXISTS access_logs_recipient_id_fkey;

-- Ensure owner_id foreign key exists
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1
        FROM pg_constraint
        WHERE conname = 'access_logs_owner_id_fkey'
    ) THEN
        ALTER TABLE public.access_logs
            ADD CONSTRAINT access_logs_owner_id_fkey
            FOREIGN KEY (owner_id) REFERENCES public.users(id) ON DELETE SET NULL;
    END IF;
END
$$;

-- Indexes for common query patterns
CREATE INDEX IF NOT EXISTS ix_access_logs_owner_id ON public.access_logs (owner_id);
CREATE INDEX IF NOT EXISTS ix_access_logs_document_id ON public.access_logs (document_id);
CREATE INDEX IF NOT EXISTS ix_access_logs_recipient_id ON public.access_logs (recipient_id);
CREATE INDEX IF NOT EXISTS ix_access_logs_timestamp ON public.access_logs ("timestamp" DESC);

-- Enable Row Level Security (Supabase RLS)
ALTER TABLE public.access_logs ENABLE ROW LEVEL SECURITY;

-- Policy: Owners can only read access logs for their own records
DROP POLICY IF EXISTS access_logs_owner_select ON public.access_logs;
CREATE POLICY access_logs_owner_select
    ON public.access_logs
    FOR SELECT
    USING (
        owner_id = auth.uid()::text
        OR EXISTS (
            SELECT 1 FROM public.documents d
            WHERE d.id = access_logs.document_id
              AND d.owner_id = auth.uid()::text
        )
    );

-- Policy: Service/backend inserts are allowed when owner_id matches authenticated user or service_role
DROP POLICY IF EXISTS access_logs_owner_insert ON public.access_logs;
CREATE POLICY access_logs_owner_insert
    ON public.access_logs
    FOR INSERT
    WITH CHECK (
        auth.role() = 'service_role'
        OR owner_id = auth.uid()::text
    );
