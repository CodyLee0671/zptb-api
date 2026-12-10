-- v16: FSA audit system （稽核系统）.
-- Factory employees by employee number + point deductions with
-- evidence photo keys (files/fsa/... in R2). Rules / seats / bonus
-- tiers live in settings (fsa_rules / fsa_seats / fsa_bonus) with
-- code defaults. The Worker also creates these tables lazily in
-- ensureAuxTables, so deploying code before running this migration
-- is safe.
CREATE TABLE IF NOT EXISTS fsa_employees (
  id TEXT PRIMARY KEY,
  emp_no TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL,
  team TEXT NOT NULL DEFAULT '',
  active INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS fsa_deductions (
  id TEXT PRIMARY KEY,
  employee_id TEXT,
  emp_no TEXT NOT NULL,
  employee_name TEXT NOT NULL DEFAULT '',
  team TEXT NOT NULL DEFAULT '',
  seat_no TEXT NOT NULL DEFAULT '',
  date TEXT NOT NULL,
  time TEXT NOT NULL,
  rule_id TEXT NOT NULL DEFAULT '',
  rule_zh TEXT NOT NULL DEFAULT '',
  rule_en TEXT NOT NULL DEFAULT '',
  points INTEGER NOT NULL,
  photos TEXT NOT NULL DEFAULT '[]',
  note TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active',
  appeal_status TEXT NOT NULL DEFAULT '',
  cancel_reason TEXT NOT NULL DEFAULT '',
  decided_by TEXT,
  decided_by_name TEXT NOT NULL DEFAULT '',
  decided_at INTEGER,
  created_by TEXT,
  created_by_name TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_fsa_deductions_date ON fsa_deductions(date, created_at);
CREATE INDEX IF NOT EXISTS idx_fsa_deductions_emp ON fsa_deductions(emp_no, date);
