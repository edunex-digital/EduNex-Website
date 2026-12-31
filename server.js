import "dotenv/config";
import express from "express";
import cors from "cors";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import crypto from "crypto";
import { pool } from "./db.js";
import { ensureSchema, setAdmin } from "./schema.js";

const app = express();
const PORT = process.env.PORT || 4000;
const { JWT_SECRET, SCANNER_KEY } = process.env;
if (!JWT_SECRET) throw new Error("JWT_SECRET is missing in environment variables");
if (!SCANNER_KEY) throw new Error("SCANNER_KEY is missing in environment variables");

const extraOrigins = (process.env.CORS_ORIGIN || "")
  .split(",")
  .map((s) => s.trim())
  .filter(Boolean);

const allowedOrigins = [
  ...extraOrigins,
  process.env.FRONTEND_ORIGIN,
  "https://edunex-website.netlify.app",
  "https://edunex-saas-qqi3.netlify.app",
  "https://edunex-saas.netlify.app",
  "http://localhost:5500",
  "http://127.0.0.1:5500",
].filter(Boolean);

const corsOptions = {
  origin: (origin, cb) => {
    if (!origin || allowedOrigins.includes(origin)) return cb(null, true);
    return cb(new Error("Not allowed by CORS"));
  },
  credentials: true,
  methods: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
  allowedHeaders: ["Content-Type", "Authorization", "x-scanner-key"],
};

app.use(cors(corsOptions));
app.options("*", cors(corsOptions));
app.use(express.json({ limit: "2mb" }));

// Names HTML mein dikhte hain, isliye markup wale characters hata dete hain.
const clean = (v) => String(v ?? "").replace(/'/g, "\u2019").replace(/[<>"`\\]/g, "").trim();
const deepClean = (v) =>
  typeof v === "string" ? clean(v)
    : Array.isArray(v) ? v.map(deepClean)
    : v && typeof v === "object" ? Object.fromEntries(Object.entries(v).map(([k, x]) => [clean(k), deepClean(x)]))
    : v;

const wrap = (fn) => (req, res) =>
  fn(req, res).catch((err) => {
    console.error(err);
    res.status(500).json({ error: "Server error, dobara koshish karein." });
  });

async function userFromToken(req) {
  const header = req.headers.authorization || "";
  if (!header.startsWith("Bearer ")) return null;
  let payload;
  try { payload = jwt.verify(header.slice(7), JWT_SECRET); } catch { return null; }
  const { rows } = await pool.query("SELECT id, username, role, school_id FROM ex_users WHERE id = $1", [payload.sub]);
  return rows[0] || null;
}

const auth = (role) => wrap(async (req, res) => {
  req.user = await userFromToken(req);
  if (!req.user) return res.status(401).json({ error: "Please login again" });
  if (role && req.user.role !== role) return res.status(403).json({ error: "Forbidden" });
  req.next();
});
const guard = (role) => (req, res, next) => { req.next = next; auth(role)(req, res); };
const canSee = (user, schoolId) => user.role === "admin" || user.school_id === schoolId;

const istDate = (d = new Date()) =>
  new Intl.DateTimeFormat("en-CA", { timeZone: "Asia/Kolkata", year: "numeric", month: "2-digit", day: "2-digit" }).format(d);
const istTime = (d = new Date()) =>
  new Intl.DateTimeFormat("en-GB", { timeZone: "Asia/Kolkata", hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false }).format(d);

app.get("/health", wrap(async (req, res) => {
  await pool.query("SELECT 1");
  res.json({ ok: true, db: "connected" });
}));

// ---------- Login ----------
const failures = new Map();
app.post("/api/auth/login", wrap(async (req, res) => {
  const username = String(req.body?.username || "").trim().toLowerCase();
  const password = String(req.body?.password || "");
  const f = failures.get(username);
  if (f && f.count >= 8 && Date.now() - f.at < 10 * 60 * 1000) {
    return res.status(429).json({ error: "Bahut galat koshish. 10 minute baad try karein." });
  }
  const { rows } = await pool.query("SELECT * FROM ex_users WHERE username = $1", [username]);
  if (!rows[0] || !(await bcrypt.compare(password, rows[0].password_hash))) {
    failures.set(username, { count: (f?.count || 0) + 1, at: Date.now() });
    return res.status(401).json({ error: "Galat username ya password" });
  }
  failures.delete(username);
  const token = jwt.sign({ sub: rows[0].id }, JWT_SECRET, { expiresIn: "12h" });
  res.json({ token, user: { username, role: rows[0].role, school_id: rows[0].school_id } });
}));

app.put("/api/account", guard(), wrap(async (req, res) => {
  const { currentPassword, username, newPassword } = req.body || {};
  const { rows } = await pool.query("SELECT password_hash FROM ex_users WHERE id = $1", [req.user.id]);
  if (!(await bcrypt.compare(String(currentPassword || ""), rows[0].password_hash))) {
    return res.status(400).json({ error: "Current password galat hai" });
  }
  const name = req.user.role === "admin" && username ? String(username).trim().toLowerCase() : req.user.username;
  if (newPassword && String(newPassword).length < 8) return res.status(400).json({ error: "Naya password kam se kam 8 characters" });
  const hash = newPassword ? await bcrypt.hash(String(newPassword), 10) : rows[0].password_hash;
  try {
    await pool.query("UPDATE ex_users SET username = $1, password_hash = $2 WHERE id = $3", [name, hash, req.user.id]);
  } catch (err) {
    if (err.code === "23505") return res.status(409).json({ error: "Ye username pehle se liya hua hai" });
    throw err;
  }
  res.json({ ok: true, username: name });
}));

// ---------- Schools ----------
async function loadSchools(user) {
  const where = user.role === "admin" ? "" : "WHERE s.id = $1";
  const params = user.role === "admin" ? [] : [user.school_id];
  const schools = await pool.query(
    `SELECT s.*, u.username FROM ex_schools s
     LEFT JOIN ex_users u ON u.school_id = s.id AND u.role = 'school' ${where} ORDER BY s.name`, params);
  const people = await pool.query(
    `SELECT * FROM ex_people ${user.role === "admin" ? "" : "WHERE school_id = $1"} ORDER BY code`, params);
  return schools.rows.map((s) => {
    const mine = people.rows.filter((p) => p.school_id === s.id);
    return {
      ...s.data,
      id: s.id, name: s.name, city: s.city, code: s.code, monogram: s.monogram, color: s.color, username: s.username, ...(user.role === "admin" ? { scannerCode: s.scanner_code || "" } : {}),
      students: mine.filter((p) => p.type === "student").map((p) => ({ id: p.code, name: p.name, className: p.group_name, phone: p.phone })),
      teachers: mine.filter((p) => p.type === "teacher").map((p) => ({ id: p.code, name: p.name, subject: p.group_name, phone: p.phone })),
    };
  });
}

app.get("/api/data", guard(), wrap(async (req, res) => {
  res.json({ user: req.user, schools: await loadSchools(req.user) });
}));

app.post("/api/schools", guard("admin"), wrap(async (req, res) => {
  const b = req.body || {};
  const name = clean(b.name);
  const code = String(b.code || "").toUpperCase().replace(/[^A-Z0-9]/g, "");
  const username = String(b.username || "").trim().toLowerCase();
  const password = String(b.password || "");
  if (!name || !username) return res.status(400).json({ error: "School name aur username zaroori hai" });
  if (code.length < 2 || code.length > 6) return res.status(400).json({ error: "School code 2 se 6 letters/numbers ka hona chahiye" });
  if (password.length < 6) return res.status(400).json({ error: "Password kam se kam 6 characters" });
  const color = /^#[0-9a-f]{6}$/i.test(b.color) ? b.color : "#4f46e5";
  const id = `sch-${Date.now()}`;
  const client = await pool.connect();
 try {
    await client.query("BEGIN");
    const monogram = clean(b.monogram).toUpperCase().slice(0, 3) || code;
    const city = clean(b.city);

    let scannerCode = "";
    for (let i = 0; i < 5; i++) {
      const candidate = generateScannerCode(code);
      try {
        await client.query(
          `INSERT INTO ex_schools (id, name, city, code, monogram, color, scanner_code)
           VALUES ($1, $2, $3, $4, $5, $6, $7)`,
          [id, name, city, code, monogram, color, candidate]
        );
        scannerCode = candidate;
        break;
      } catch (err) {
        if (err.code !== "23505" || i === 4) throw err;
      }
    }

    await client.query(
      "INSERT INTO ex_users (username, password_hash, role, school_id) VALUES ($1, $2, 'school', $3)",
      [username, await bcrypt.hash(password, 10), id]
    );
    await client.query("COMMIT");
    res.status(201).json({ ok: true, id, scannerCode });
  } catch (err) {
    await client.query("ROLLBACK");
    if (err.code === "23505") return res.status(409).json({ error: "Ye username ya school code pehle se hai" });
    throw err;
  } finally {
    client.release();
  }
}));
app.delete("/api/schools/:id", guard("admin"), wrap(async (req, res) => {
  const r = await pool.query("DELETE FROM ex_schools WHERE id = $1", [req.params.id]);
  if (!r.rowCount) return res.status(404).json({ error: "School not found" });
  res.json({ ok: true });
}));
app.post("/api/schools/:id/rotate-scanner-key", guard("admin"), wrap(async (req, res) => {
  const { rows } = await pool.query("SELECT id, code FROM ex_schools WHERE id = $1", [req.params.id]);
  if (!rows[0]) return res.status(404).json({ error: "School nahi mila" });

  let scannerCode = "";
  for (let i = 0; i < 5; i++) {
    const candidate = generateScannerCode(rows[0].code);
    try {
      await pool.query("UPDATE ex_schools SET scanner_code = $1 WHERE id = $2", [candidate, rows[0].id]);
      scannerCode = candidate;
      break;
    } catch (err) {
      if (err.code !== "23505" || i === 4) throw err;
    }
  }
  res.json({ ok: true, id: rows[0].id, scannerCode });
}));
app.put("/api/schools/:id/password", guard("admin"), wrap(async (req, res) => {
  const password = String(req.body?.password || "");
  if (password.length < 6) return res.status(400).json({ error: "Password kam se kam 6 characters" });
  const r = await pool.query("UPDATE ex_users SET password_hash = $1 WHERE school_id = $2 AND role = 'school'",
    [await bcrypt.hash(password, 10), req.params.id]);
  if (!r.rowCount) return res.status(404).json({ error: "School not found" });
  res.json({ ok: true });
}));

app.patch("/api/schools/:id/data", guard(), wrap(async (req, res) => {
  if (!canSee(req.user, req.params.id)) return res.status(403).json({ error: "Forbidden" });
  const allowed = req.user.role === "admin"
    ? ["classes", "timetableSettings", "timetable", "leaves", "substitutions", "fees"]
    : ["leaves", "substitutions", "fees"];
  const patch = Object.fromEntries(Object.entries(req.body || {}).filter(([k]) => allowed.includes(k)));
  await pool.query("UPDATE ex_schools SET data = data || $1::jsonb WHERE id = $2", [JSON.stringify(deepClean(patch)), req.params.id]);
  res.json({ ok: true });
}));

// ---------- Students & teachers (sirf company admin) ----------
app.post("/api/schools/:id/people", guard("admin"), wrap(async (req, res) => {
  const list = Array.isArray(req.body?.people) ? req.body.people : [];
  if (!list.length || list.length > 1000) return res.status(400).json({ error: "1 se 1000 entries bhejein" });
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const s = (await client.query("SELECT * FROM ex_schools WHERE id = $1 FOR UPDATE", [req.params.id])).rows[0];
    if (!s) { await client.query("ROLLBACK"); return res.status(404).json({ error: "School not found" }); }
    let nextStudent = s.next_student, nextTeacher = s.next_teacher;
    const added = [];
    for (const p of list) {
      const type = p.type === "teacher" ? "teacher" : "student";
      const name = clean(p.name);
      if (!name) continue;
      const code = type === "teacher" ? `${s.code}TCH-${nextTeacher++}` : `${s.code}STU-${nextStudent++}`;
      await client.query("INSERT INTO ex_people (code, school_id, type, name, group_name, phone) VALUES ($1,$2,$3,$4,$5,$6)",
        [code, s.id, type, name, clean(p.group), clean(p.phone)]);
      added.push(code);
    }
    await client.query("UPDATE ex_schools SET next_student = $1, next_teacher = $2 WHERE id = $3", [nextStudent, nextTeacher, s.id]);
    await client.query("COMMIT");
    res.status(201).json({ ok: true, added });
  } catch (err) {
    await client.query("ROLLBACK");
    throw err;
  } finally {
    client.release();
  }
}));

app.delete("/api/people/:code", guard("admin"), wrap(async (req, res) => {
  await pool.query("DELETE FROM ex_people WHERE code = $1", [req.params.code]);
  res.json({ ok: true });
}));

// ---------- Attendance ----------
const RECORDS = `SELECT a.code, p.name, p.type, p.group_name AS "group", s.name AS school,
    to_char(a.scan_date, 'YYYY-MM-DD') AS date, a.in_time, a.out_time
  FROM ex_attendance a JOIN ex_people p ON p.code = a.code JOIN ex_schools s ON s.id = a.school_id`;

// Scanner: ya to scanner key, ya logged-in admin/school.
async function scannerAccess(req) {
  const key = String(req.headers["x-scanner-key"] || "").trim();
  if (key) {
    if (key === SCANNER_KEY) return { role: "admin" };
    const { rows } = await pool.query(
      "SELECT id, name FROM ex_schools WHERE scanner_code = $1 LIMIT 1",
      [key]
    );
    if (rows[0]) {
      return { role: "school", school_id: rows[0].id, school_name: rows[0].name };
    }
    return null;
  }
  return userFromToken(req);
}
function generateScannerCode(schoolCode = "SCH") {
  const clean = String(schoolCode || "SCH").toUpperCase().replace(/[^A-Z0-9]/g, "").slice(0, 6) || "SCH";
  const rand = crypto.randomBytes(3).toString("hex").toUpperCase();
  return `${clean}-SCAN-${rand}`;
}

app.post("/api/attendance/scan", wrap(async (req, res) => {
  const who = await scannerAccess(req);
  if (!who) return res.status(401).json({ error: "Scanner key galat hai ya login nahi hai" });

  const code = String(req.body?.code || "").trim().toUpperCase();
  const mode = ["in", "out"].includes(req.body?.mode) ? req.body.mode : "auto";
  const person = (await pool.query(
    "SELECT p.*, s.name AS school FROM ex_people p JOIN ex_schools s ON s.id = p.school_id WHERE p.code = $1", [code])).rows[0];
  if (!person || !canSee(who, person.school_id)) return res.status(404).json({ error: `Code ${code.slice(0, 30)} register nahi hai` });

  const now = new Date(), date = istDate(now), time = istTime(now);
  const inserted = await pool.query(
    `INSERT INTO ex_attendance (code, school_id, scan_date, in_time, out_time) VALUES ($1,$2,$3,$4,$5)
     ON CONFLICT (code, scan_date) DO NOTHING RETURNING id`,
    [code, person.school_id, date, mode === "out" ? null : time, mode === "out" ? time : null]);

  let event = mode === "out" ? "OUT" : "IN";
  if (!inserted.rows.length) {
    const row = (await pool.query("SELECT *, EXTRACT(EPOCH FROM NOW() - updated_at) AS age FROM ex_attendance WHERE code = $1 AND scan_date = $2", [code, date])).rows[0];
    if (mode === "in") {
      if (row.in_time) event = "ALREADY";
      else await pool.query("UPDATE ex_attendance SET in_time = $1, updated_at = NOW() WHERE id = $2", [time, row.id]);
    } else if (mode === "auto" && Number(row.age) < 120) {
      event = "ALREADY"; // 2 minute ke andar dobara scan = galti se, OUT nahi lagana
    } else {
      event = "OUT";
      await pool.query("UPDATE ex_attendance SET out_time = $1, updated_at = NOW() WHERE id = $2", [time, row.id]);
    }
  }
  res.json({ ok: true, event, time, date, person: { code, name: person.name, type: person.type, group: person.group_name, school: person.school } });
}));

app.get("/api/scan/today", wrap(async (req, res) => {
  const who = await scannerAccess(req);
  if (!who) return res.status(401).json({ error: "Scanner key galat hai ya login nahi hai" });
  const mine = who.role === "admin" ? [] : [who.school_id];
  const { rows } = await pool.query(
    `${RECORDS} WHERE a.scan_date = $1 ${mine.length ? "AND a.school_id = $2" : ""} ORDER BY a.updated_at DESC`,
    [istDate(), ...mine]);
  res.json({ records: rows });
}));

app.get("/api/schools/:id/attendance", guard(), wrap(async (req, res) => {
  if (!canSee(req.user, req.params.id)) return res.status(403).json({ error: "Forbidden" });
  const ok = (d) => /^\d{4}-\d{2}-\d{2}$/.test(d || "") && !Number.isNaN(Date.parse(d));
  const from = ok(req.query.from) ? req.query.from : istDate();
  const to = ok(req.query.to) ? req.query.to : from;
  const { rows } = await pool.query(
    `${RECORDS} WHERE a.school_id = $1 AND a.scan_date BETWEEN $2 AND $3 ORDER BY a.scan_date, p.name`,
    [req.params.id, from, to]);
  res.json({ records: rows });
}));

// ---------- Educator view (bina login): sirf teachers aur timetable, students ka data nahi ----------
app.get("/api/public/educator/:code", wrap(async (req, res) => {
  const s = (await pool.query("SELECT * FROM ex_schools WHERE code = $1", [String(req.params.code).toUpperCase()])).rows[0];
  if (!s) return res.status(404).json({ error: "School code nahi mila" });
  const t = await pool.query("SELECT code, name, group_name FROM ex_people WHERE school_id = $1 AND type = 'teacher' ORDER BY name", [s.id]);
  const { classes, timetableSettings, timetable, leaves, substitutions } = s.data;
  res.json({ school: {
    id: s.id, name: s.name, city: s.city, classes, timetableSettings, timetable, leaves, substitutions,
    teachers: t.rows.map((x) => ({ id: x.code, name: x.name, subject: x.group_name })),
  } });
}));

async function start() {
  await ensureSchema();
  const admin = await pool.query("SELECT 1 FROM ex_users WHERE role = 'admin' LIMIT 1");
  if (!admin.rows.length) {
    const { ADMIN_USERNAME, ADMIN_PASSWORD } = process.env;
    if (ADMIN_USERNAME && ADMIN_PASSWORD) console.log(`Company admin created: ${await setAdmin(ADMIN_USERNAME, ADMIN_PASSWORD)}`);
    else console.warn("Company admin nahi hai. ADMIN_USERNAME aur ADMIN_PASSWORD env mein set karein.");
  }
  app.listen(PORT, () => console.log(`Edunex API running on port ${PORT}`));
}
start().catch((err) => { console.error("Startup failed:", err); process.exit(1); });
