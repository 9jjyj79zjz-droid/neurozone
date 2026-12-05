const express = require("express");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const { Pool } = require("pg");
const crypto = require("node:crypto");
const path = require("node:path");

const app = express();
const PORT = Number(process.env.PORT || 10000);
const DATABASE_URL = process.env.DATABASE_URL;
const OPENAI_API_KEY = process.env.OPENAI_API_KEY;
const OPENAI_MODEL = process.env.OPENAI_MODEL || "gpt-4o-mini";
const OPENAI_BASE_URL = (process.env.OPENAI_BASE_URL || "https://api.openai.com/v1").replace(/\/$/, "");
const SESSION_TTL_DAYS = 30;

const pool = DATABASE_URL ? new Pool({
  connectionString: DATABASE_URL,
  ssl: process.env.NODE_ENV === "production" ? { rejectUnauthorized: false } : undefined,
  max: 5,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 10000
}) : null;

app.disable("x-powered-by");
app.set("trust proxy", 1);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "1mb" }));
app.use("/api", rateLimit({ windowMs: 60_000, limit: 60, standardHeaders: "draft-8", legacyHeaders: false }));

const sha256 = value => crypto.createHash("sha256").update(value).digest("hex");
const randomToken = () => crypto.randomBytes(32).toString("base64url");
const cookieOptions = {
  httpOnly: true,
  secure: process.env.NODE_ENV === "production",
  sameSite: "lax",
  path: "/",
  maxAge: SESSION_TTL_DAYS * 24 * 60 * 60 * 1000
};

async function initDb() {
  if (!pool) return;
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id BIGSERIAL PRIMARY KEY,
      email TEXT NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS sessions (
      token_hash TEXT PRIMARY KEY,
      user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      expires_at TIMESTAMPTZ NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS sessions_user_id_idx ON sessions(user_id);
    CREATE TABLE IF NOT EXISTS messages (
      id BIGSERIAL PRIMARY KEY,
      user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      role TEXT NOT NULL CHECK (role IN ('user','assistant')),
      content TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS messages_user_created_idx ON messages(user_id, created_at);
  `);
}

function requireDb(req, res, next) {
  if (!pool) return res.status(503).json({ error: "DATABASE_URL не настроен. Подключи PostgreSQL в Render." });
  next();
}

async function currentUser(req) {
  const match = (req.headers.cookie || "").match(/(?:^|;\s*)nz_session=([^;]+)/);
  if (!match || !pool) return null;
  const token = decodeURIComponent(match[1]);
  const result = await pool.query(
    "SELECT u.id, u.email FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=$1 AND s.expires_at>NOW()",
    [sha256(token)]
  );
  return result.rows[0] || null;
}

async function attachUser(req, res, next) {
  try { req.user = await currentUser(req); next(); }
  catch (error) { next(error); }
}

async function createSession(userId, res) {
  const token = randomToken();
  const expires = new Date(Date.now() + SESSION_TTL_DAYS * 86400000);
  await pool.query("INSERT INTO sessions(token_hash,user_id,expires_at) VALUES($1,$2,$3)", [sha256(token), userId, expires]);
  res.cookie("nz_session", token, cookieOptions);
}

function hashPassword(password, salt = crypto.randomBytes(16).toString("hex")) {
  const hash = crypto.scryptSync(password, salt, 64).toString("hex");
  return salt + ":" + hash;
}
function verifyPassword(password, stored) {
  const [salt, expected] = String(stored).split(":");
  if (!salt || !expected) return false;
  const actual = Buffer.from(crypto.scryptSync(password, salt, 64).toString("hex"), "hex");
  const target = Buffer.from(expected, "hex");
  return actual.length === target.length && crypto.timingSafeEqual(actual, target);
}

app.get("/api/health", async (req, res) => {
  let database = "not_configured";
  if (pool) {
    try { await pool.query("SELECT 1"); database = "connected"; }
    catch { database = "unavailable"; }
  }
  res.json({ ok: true, service: "NEUROZONE", database, aiConfigured: Boolean(OPENAI_API_KEY) });
});

app.post("/api/auth/register", requireDb, async (req, res, next) => {
  try {
    const email = String(req.body.email || "").trim().toLowerCase();
    const password = String(req.body.password || "");
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return res.status(400).json({ error: "Проверь адрес электронной почты." });
    if (password.length < 10) return res.status(400).json({ error: "Пароль должен содержать минимум 10 символов." });
    const passwordHash = hashPassword(password);
    const result = await pool.query(
      "INSERT INTO users(email,password_hash) VALUES($1,$2) RETURNING id,email",
      [email, passwordHash]
    );
    await createSession(result.rows[0].id, res);
    res.status(201).json({ user: result.rows[0] });
  } catch (error) {
    if (error.code === "23505") return res.status(409).json({ error: "Аккаунт с такой почтой уже существует." });
    next(error);
  }
});

app.post("/api/auth/login", requireDb, async (req, res, next) => {
  try {
    const email = String(req.body.email || "").trim().toLowerCase();
    const password = String(req.body.password || "");
    const result = await pool.query("SELECT id,email,password_hash FROM users WHERE email=$1", [email]);
    const user = result.rows[0];
    if (!user || !verifyPassword(password, user.password_hash)) return res.status(401).json({ error: "Неверная почта или пароль." });
    await createSession(user.id, res);
    res.json({ user: { id: user.id, email: user.email } });
  } catch (error) { next(error); }
});

app.post("/api/auth/logout", requireDb, async (req, res, next) => {
  try {
    const match = (req.headers.cookie || "").match(/(?:^|;\s*)nz_session=([^;]+)/);
    if (match) await pool.query("DELETE FROM sessions WHERE token_hash=$1", [sha256(decodeURIComponent(match[1]))]);
    res.clearCookie("nz_session", { ...cookieOptions, maxAge: undefined });
    res.json({ ok: true });
  } catch (error) { next(error); }
});

app.get("/api/auth/me", requireDb, attachUser, (req, res) => res.json({ user: req.user || null }));

app.get("/api/chat/history", requireDb, attachUser, async (req, res, next) => {
  try {
    if (!req.user) return res.status(401).json({ error: "Войди в аккаунт, чтобы открыть историю." });
    const result = await pool.query(
      "SELECT role,content,created_at FROM messages WHERE user_id=$1 ORDER BY id DESC LIMIT 50",
      [req.user.id]
    );
    res.json({ messages: result.rows.reverse() });
  } catch (error) { next(error); }
});

async function askModel(messages, systemPrompt) {
  if (!OPENAI_API_KEY) {
    const error = new Error("AI_NOT_CONFIGURED");
    error.status = 503;
    throw error;
  }
  const response = await fetch(OPENAI_BASE_URL + "/chat/completions", {
    method: "POST",
    headers: {
      "Authorization": "Bearer " + OPENAI_API_KEY,
      "Content-Type": "application/json"
    },
    body: JSON.stringify({
      model: OPENAI_MODEL,
      messages: [{ role: "system", content: systemPrompt }, ...messages],
      temperature: 0.7
    }),
    signal: AbortSignal.timeout(60000)
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    const error = new Error(data.error?.message || "Провайдер AI вернул ошибку.");
    error.status = response.status === 429 ? 429 : 502;
    throw error;
  }
  return data.choices?.[0]?.message?.content?.trim() || "Модель вернула пустой ответ.";
}

app.post("/api/ai/chat", attachUser, async (req, res, next) => {
  try {
    const text = String(req.body.message || "").trim();
    if (!text || text.length > 4000) return res.status(400).json({ error: "Сообщение должно содержать от 1 до 4000 символов." });
    let conversation = [];
    if (req.user && pool) {
      const previous = await pool.query(
        "SELECT role,content FROM messages WHERE user_id=$1 ORDER BY id DESC LIMIT 20",
        [req.user.id]
      );
      conversation = previous.rows.reverse().map(row => ({ role: row.role, content: row.content }));
    }
    conversation.push({ role: "user", content: text });
    const answer = await askModel(conversation, "Ты NEUROZONE, полезный русскоязычный AI-помощник. Учитывай контекст предыдущих сообщений диалога. Отвечай ясно, конкретно и честно. Если не знаешь, скажи об этом.");
    if (req.user && pool) {
      await pool.query("INSERT INTO messages(user_id,role,content) VALUES($1,'user',$2),($1,'assistant',$3)", [req.user.id, text, answer]);
    }
    res.json({ answer, saved: Boolean(req.user) });
  } catch (error) { next(error); }
});

app.post("/api/ai/tool", async (req, res, next) => {
  try {
    const mode = String(req.body.mode || "");
    const input = String(req.body.input || "").trim();
    const extra = String(req.body.extra || "");
    if (!input || input.length > 8000) return res.status(400).json({ error: "Добавь текст длиной до 8000 символов." });
    const prompts = {
      ideas: "Ты продуктовый стратег. Разбери идею пользователя и верни конкретный план: аудитория, проблема, MVP, этапы, риски и метрики. Отвечай на русском.",
      polish: "Отредактируй текст: сделай его ясным, грамотным и естественным, сохранив смысл. Верни только итоговый текст.",
      short: "Сократи текст без потери главных мыслей. Верни только итоговый текст.",
      formal: "Перепиши текст в деловом и официальном стиле, сохранив факты. Верни только итоговый текст.",
      bullets: "Структурируй текст в понятный список пунктов. Верни только результат."
    };
    const prompt = prompts[mode];
    if (!prompt) return res.status(400).json({ error: "Неизвестный режим обработки." });
    const answer = await askModel([{ role: "user", content: input + (extra ? "\n\nРежим: " + extra : "") }], prompt);
    res.json({ answer });
  } catch (error) { next(error); }
});

app.use(express.static(path.join(__dirname, "public")));
app.use((req, res, next) => {
  if (req.path.startsWith("/api/")) return res.status(404).json({ error: "API endpoint не найден." });
  res.sendFile(path.join(__dirname, "public", "index.html"), error => { if (error) next(error); });
});

app.use((error, req, res, next) => {
  console.error("[NEUROZONE]", error.message);
  const status = error.status || 500;
  const message = error.message === "AI_NOT_CONFIGURED"
    ? "AI API пока не подключён. Добавь OPENAI_API_KEY в переменные окружения Render."
    : (status >= 500 ? "Внутренняя ошибка сервера. Попробуй позже." : error.message);
  res.status(status).json({ error: message });
});

initDb().then(() => {
  app.listen(PORT, "0.0.0.0", () => console.log("NEUROZONE listening on " + PORT));
}).catch(error => {
  console.error("Database initialization failed:", error.message);
  process.exit(1);
});
