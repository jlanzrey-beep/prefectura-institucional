CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE TABLE IF NOT EXISTS organizations (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  name TEXT NOT NULL,
  cct TEXT NOT NULL UNIQUE,
  active BOOLEAN NOT NULL DEFAULT TRUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS users (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  organization_id UUID REFERENCES organizations(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  email TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('global_admin','institution_admin','prefect')),
  active BOOLEAN NOT NULL DEFAULT TRUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  CHECK ((role = 'global_admin' AND organization_id IS NULL) OR (role <> 'global_admin' AND organization_id IS NOT NULL))
);
CREATE TABLE IF NOT EXISTS students (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  external_id TEXT NOT NULL,
  qr_id TEXT NOT NULL,
  full_name TEXT NOT NULL,
  group_name TEXT NOT NULL,
  birth_date DATE,
  tutor TEXT DEFAULT '', phone1 TEXT DEFAULT '', phone2 TEXT DEFAULT '', address TEXT DEFAULT '', notes TEXT DEFAULT '',
  active BOOLEAN NOT NULL DEFAULT TRUE,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE(organization_id, external_id),
  UNIQUE(organization_id, qr_id)
);
CREATE INDEX IF NOT EXISTS students_organization_group_idx ON students(organization_id, group_name);
CREATE TABLE IF NOT EXISTS movements (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  student_id UUID NOT NULL REFERENCES students(id) ON DELETE RESTRICT,
  idempotency_key TEXT NOT NULL,
  direction TEXT NOT NULL CHECK (direction IN ('Entrada','Salida','Sin registro de salida')),
  related_date DATE NOT NULL DEFAULT CURRENT_DATE,
  created_at TIMESTAMPTZ NOT NULL,
  author_id UUID NOT NULL REFERENCES users(id),
  UNIQUE(organization_id, idempotency_key)
);
CREATE INDEX IF NOT EXISTS movements_student_date_idx ON movements(organization_id, student_id, related_date, created_at DESC);
CREATE TABLE IF NOT EXISTS incidents (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  student_id UUID NOT NULL REFERENCES students(id) ON DELETE RESTRICT,
  idempotency_key TEXT NOT NULL,
  categories JSONB NOT NULL DEFAULT '[]'::jsonb,
  note TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','withdrawn','withdrawal_requested')),
  created_at TIMESTAMPTZ NOT NULL,
  author_id UUID NOT NULL REFERENCES users(id),
  withdrawn_by UUID REFERENCES users(id), withdrawn_at TIMESTAMPTZ,
  UNIQUE(organization_id, idempotency_key)
);
CREATE TABLE IF NOT EXISTS sync_receipts (
  organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  client_operation_id TEXT NOT NULL,
  result JSONB NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (organization_id, client_operation_id)
);
