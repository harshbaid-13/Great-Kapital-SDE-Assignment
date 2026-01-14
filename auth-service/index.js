require("dotenv").config();
const express = require("express");
const { Pool } = require("pg");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");

const app = express();
app.use(express.json());

const { PORT = 3001, AUTH_DATABASE_URL, JWT_SECRET } = process.env;

const pool = new Pool({
  connectionString: AUTH_DATABASE_URL,
});

async function initDb() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY,
      username TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      roles TEXT[] NOT NULL
    );
  `);
}

async function seedUser(username, password, roles) {
  const existing = await pool.query(
    "SELECT id FROM users WHERE username = $1",
    [username]
  );
  if (existing.rows.length > 0) return;
  const passwordHash = await bcrypt.hash(password, 10);
  await pool.query(
    "INSERT INTO users (username, password_hash, roles) VALUES ($1, $2, $3)",
    [username, passwordHash, roles]
  );
}

app.post("/api/auth/token", async (req, res) => {
  const { username, password } = req.body || {};
  if (!username || !password) {
    return res.status(400).json({ error: "username and password required" });
  }

  try {
    const result = await pool.query(
      "SELECT id, username, password_hash, roles FROM users WHERE username = $1",
      [username]
    );
    if (result.rows.length === 0) {
      return res.status(401).json({ error: "invalid credentials" });
    }

    const user = result.rows[0];
    const valid = await bcrypt.compare(password, user.password_hash);
    if (!valid) {
      return res.status(401).json({ error: "invalid credentials" });
    }

    const token = jwt.sign({ userId: user.id, roles: user.roles }, JWT_SECRET, {
      algorithm: "HS256",
      expiresIn: "1h",
    });

    return res.json({ token });
  } catch (err) {
    console.error("Error generating token", err);
    return res.status(500).json({ error: "internal error" });
  }
});

async function start() {
  if (!JWT_SECRET) {
    throw new Error("JWT_SECRET is required");
  }
  if (!AUTH_DATABASE_URL) {
    throw new Error("AUTH_DATABASE_URL is required");
  }

  await initDb();
  await seedUser("writer", "password123", ["message_writer"]);
  await seedUser("reader", "password123", ["message_reader"]);

  app.listen(PORT, () => {
    console.log(`Auth service running on port ${PORT}`);
  });
}

start().catch((err) => {
  console.error(err);
  process.exit(1);
});
