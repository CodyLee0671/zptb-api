-- v25 FSA offline queue idempotency (also added lazily by the Worker)
ALTER TABLE fsa_deductions ADD COLUMN client_id TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS idx_fsa_deductions_client ON fsa_deductions(client_id) WHERE client_id IS NOT NULL AND client_id <> '';
