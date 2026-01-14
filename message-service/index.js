require('dotenv').config();
const express = require('express');
const axios = require('axios');
const jwt = require('jsonwebtoken');
const { Pool } = require('pg');

const app = express();
app.use(express.json());

const {
  PORT = 3003,
  MESSAGE_DATABASE_URL,
  JWT_SECRET,
  ENCRYPTION_SERVICE_URL = 'http://localhost:3002',
} = process.env;

const pool = new Pool({
  connectionString: MESSAGE_DATABASE_URL,
});

const ALLOWED_TYPES = ['AES', 'RSA'];

async function initDb() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS messages (
      id SERIAL PRIMARY KEY,
      original_message TEXT NOT NULL,
      encrypted_message TEXT NOT NULL,
      encryption_type TEXT NOT NULL
    );
  `);
}

function authenticateJWT(req, res, next) {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'missing token' });
  }
  const token = authHeader.slice('Bearer '.length);
  try {
    const payload = jwt.verify(token, JWT_SECRET, { algorithms: ['HS256'] });
    req.user = payload;
    return next();
  } catch (err) {
    return res.status(401).json({ error: 'invalid token' });
  }
}

function requireRole(role) {
  return (req, res, next) => {
    const roles = req.user?.roles || [];
    if (!roles.includes(role)) {
      return res.status(403).json({ error: 'forbidden' });
    }
    return next();
  };
}

app.post('/api/message', authenticateJWT, requireRole('message_writer'), async (req, res) => {
  const { message, encryptionType } = req.body || {};
  if (!message || typeof message !== 'string') {
    return res.status(400).json({ error: 'message is required' });
  }
  if (!ALLOWED_TYPES.includes(encryptionType)) {
    return res.status(400).json({ error: 'invalid encryptionType' });
  }

  try {
    const encryptResponse = await axios.post(
      `${ENCRYPTION_SERVICE_URL}/api/encrypt`,
      { message, encryptionType }
    );
    const { encryptedMessage } = encryptResponse.data;

    const insert = await pool.query(
      'INSERT INTO messages (original_message, encrypted_message, encryption_type) VALUES ($1, $2, $3) RETURNING id',
      [message, encryptedMessage, encryptionType]
    );
    const messageId = insert.rows[0].id;

    return res.json({ status: 'ok', encryptedMessage, messageId });
  } catch (err) {
    if (err.response && err.response.status) {
      return res.status(err.response.status).json(err.response.data);
    }
    console.error('Error handling POST /api/message', err);
    return res.status(500).json({ error: 'internal error' });
  }
});

app.get('/api/message/:id', authenticateJWT, requireRole('message_reader'), async (req, res) => {
  const { id } = req.params;
  try {
    const result = await pool.query('SELECT id, encrypted_message FROM messages WHERE id = $1', [id]);
    if (result.rows.length === 0) {
      return res.status(404).json({ error: 'message not found' });
    }
    const row = result.rows[0];
    return res.json({ messageId: row.id, encryptedMessage: row.encrypted_message });
  } catch (err) {
    console.error('Error handling GET /api/message/:id', err);
    return res.status(500).json({ error: 'internal error' });
  }
});

async function start() {
  if (!JWT_SECRET) {
    throw new Error('JWT_SECRET is required');
  }
  if (!MESSAGE_DATABASE_URL) {
    throw new Error('MESSAGE_DATABASE_URL is required');
  }

  await initDb();
  app.listen(PORT, () => {
    console.log(`Message service running on port ${PORT}`);
  });
}

start().catch((err) => {
  console.error(err);
  process.exit(1);
});
