-- Initial schema & seed data for 6-Team / 8-Booth real-time scoring app (PostgreSQL / Netlify Database)

CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS teams (
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  color TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS booths (
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  location TEXT NOT NULL,
  pin TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS match_records (
  id SERIAL PRIMARY KEY,
  booth_id INTEGER NOT NULL REFERENCES booths(id),
  team_a_id INTEGER NOT NULL REFERENCES teams(id),
  team_b_id INTEGER NOT NULL REFERENCES teams(id),
  winner_team_id INTEGER NULL REFERENCES teams(id),
  points INTEGER NOT NULL DEFAULT 1,
  is_deleted BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  deleted_at TIMESTAMPTZ NULL,
  deleted_by TEXT NULL
);

CREATE TABLE IF NOT EXISTS mission_records (
  id SERIAL PRIMARY KEY,
  booth_id INTEGER NOT NULL REFERENCES booths(id),
  team_id INTEGER NOT NULL REFERENCES teams(id),
  delta INTEGER NOT NULL,
  is_deleted BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  deleted_at TIMESTAMPTZ NULL,
  deleted_by TEXT NULL
);

CREATE TABLE IF NOT EXISTS final_scores (
  team_id INTEGER PRIMARY KEY REFERENCES teams(id),
  rank INTEGER NULL,
  points INTEGER NOT NULL DEFAULT 0,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS audit_logs (
  id SERIAL PRIMARY KEY,
  actor_type TEXT NOT NULL,
  actor_id INTEGER NULL,
  actor_name TEXT NOT NULL,
  action TEXT NOT NULL,
  target_type TEXT NOT NULL,
  target_id INTEGER NULL,
  summary TEXT NOT NULL,
  details JSONB NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_match_booth_active
  ON match_records (booth_id, is_deleted);

CREATE INDEX IF NOT EXISTS idx_mission_booth_team_active
  ON mission_records (booth_id, team_id, is_deleted);

CREATE INDEX IF NOT EXISTS idx_audit_id_desc
  ON audit_logs (id DESC);

-- Seed default settings
INSERT INTO settings (key, value) VALUES
  ('event_title', '6개 조 · 8개 부스 실시간 점수 집계'),
  ('admin_pin', '0000'),
  ('prelim_locked', '0'),
  ('blind_mode', '0'),
  ('winner_announced', '0'),
  ('final_points_preset', '5,4,3,2,1,0')
ON CONFLICT (key) DO NOTHING;

-- Seed 6 default teams
INSERT INTO teams (id, name, color) VALUES
  (1, '1조', '#EF4444'),
  (2, '2조', '#F97316'),
  (3, '3조', '#EAB308'),
  (4, '4조', '#22C55E'),
  (5, '5조', '#3B82F6'),
  (6, '6조', '#8B5CF6')
ON CONFLICT (id) DO NOTHING;

-- Seed 8 default booths
INSERT INTO booths (id, name, location, pin) VALUES
  (1, '1번 부스', '장소 1', '1001'),
  (2, '2번 부스', '장소 2', '1002'),
  (3, '3번 부스', '장소 3', '1003'),
  (4, '4번 부스', '장소 4', '1004'),
  (5, '5번 부스', '장소 5', '1005'),
  (6, '6번 부스', '장소 6', '1006'),
  (7, '7번 부스', '장소 7', '1007'),
  (8, '8번 부스', '장소 8', '1008')
ON CONFLICT (id) DO NOTHING;

-- Seed 6 final_scores rows
INSERT INTO final_scores (team_id, rank, points) VALUES
  (1, NULL, 0),
  (2, NULL, 0),
  (3, NULL, 0),
  (4, NULL, 0),
  (5, NULL, 0),
  (6, NULL, 0)
ON CONFLICT (team_id) DO NOTHING;
