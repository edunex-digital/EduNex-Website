import bcrypt from "bcryptjs";
import { pool } from "./db.js";

// Sab tables "ex_" se shuru hoti hain: purana demo data isme nahi aata, aur purani tables chhedi nahi jaati.
export async function ensureSchema() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS ex_schools (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      city TEXT NOT NULL DEFAULT '',
      code TEXT NOT NULL UNIQUE,
      monogram TEXT NOT NULL,
      color TEXT NOT NULL DEFAULT '#4f46e5',
      next_student INTEGER NOT NULL DEFAULT 101,
      next_teacher INTEGER NOT NULL DEFAULT 101,
      data JSONB NOT NULL DEFAULT '{}'::jsonb
    );
    CREATE TABLE IF NOT EXISTS ex_users (
      id SERIAL PRIMARY KEY,
      username TEXT NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL CHECK (role IN ('admin','school')),
      school_id TEXT REFERENCES ex_schools(id) ON DELETE CASCADE
    );
    CREATE TABLE IF NOT EXISTS ex_people (
      code TEXT PRIMARY KEY,
      school_id TEXT NOT NULL REFERENCES ex_schools(id) ON DELETE CASCADE,
      type TEXT NOT NULL CHECK (type IN ('student','teacher')),
      name TEXT NOT NULL,
      group_name TEXT NOT NULL DEFAULT '',
      phone TEXT NOT NULL DEFAULT ''
    );
    CREATE TABLE IF NOT EXISTS ex_attendance (
      id SERIAL PRIMARY KEY,
      code TEXT NOT NULL REFERENCES ex_people(code) ON DELETE CASCADE,
      school_id TEXT NOT NULL REFERENCES ex_schools(id) ON DELETE CASCADE,
      scan_date DATE NOT NULL,
      in_time TEXT,
      out_time TEXT,
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      UNIQUE (code, scan_date)
    );
  `);
  await pool.query(`
    ALTER TABLE ex_schools ADD COLUMN IF NOT EXISTS scanner_code TEXT UNIQUE;
    CREATE UNIQUE INDEX IF NOT EXISTS ex_schools_scanner_code_idx ON ex_schools (scanner_code);
  `);
}

export async function setAdmin(username, password) {
  const name = String(username || "").trim().toLowerCase();
  if (!name || String(password || "").length < 8) {
    throw new Error("Admin username chahiye aur password kam se kam 8 characters ka hona chahiye.");
  }
  const hash = await bcrypt.hash(String(password), 10);
  const taken = await pool.query("SELECT role FROM ex_users WHERE username = $1", [name]);
  if (taken.rows[0]?.role === "school") throw new Error("Ye username kisi school ka hai, doosra chuniye.");
  const admin = await pool.query("SELECT id FROM ex_users WHERE role = 'admin' ORDER BY id LIMIT 1");
  if (admin.rows.length) {
    await pool.query("UPDATE ex_users SET username = $1, password_hash = $2 WHERE id = $3", [name, hash, admin.rows[0].id]);
  } else {
    await pool.query("INSERT INTO ex_users (username, password_hash, role) VALUES ($1, $2, 'admin')", [name, hash]);
  }
  return name;
}
