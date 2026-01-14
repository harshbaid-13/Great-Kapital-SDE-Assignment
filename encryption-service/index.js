require('dotenv').config();
const express = require('express');
const crypto = require('crypto');

const app = express();
app.use(express.json());

const { PORT = 3002, AES_KEY } = process.env;

const rsaKeyPair = crypto.generateKeyPairSync('rsa', {
  modulusLength: 2048,
  publicKeyEncoding: { type: 'pkcs1', format: 'pem' },
  privateKeyEncoding: { type: 'pkcs1', format: 'pem' },
});

function encryptAES(message) {
  if (!AES_KEY) {
    throw new Error('AES_KEY is required for AES encryption');
  }
  const keyBuffer = Buffer.from(AES_KEY, 'hex');
  if (keyBuffer.length !== 32) {
    throw new Error('AES_KEY must be 32 bytes hex (64 hex chars)');
  }

  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', keyBuffer, iv);
  const ciphertext = Buffer.concat([cipher.update(message, 'utf8'), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return Buffer.concat([iv, authTag, ciphertext]).toString('base64');
}

function encryptRSA(message) {
  const buffer = Buffer.from(message, 'utf8');
  const ciphertext = crypto.publicEncrypt(
    {
      key: rsaKeyPair.publicKey,
      padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
      oaepHash: 'sha256',
    },
    buffer
  );
  return ciphertext.toString('base64');
}

app.post('/api/encrypt', (req, res) => {
  const { message, encryptionType } = req.body || {};

  if (!message || typeof message !== 'string') {
    return res.status(400).json({ error: 'message is required' });
  }
  if (!encryptionType || !['AES', 'RSA'].includes(encryptionType)) {
    return res.status(400).json({ error: 'invalid encryptionType' });
  }

  try {
    const encryptedMessage =
      encryptionType === 'AES' ? encryptAES(message) : encryptRSA(message);
    return res.json({ encryptedMessage });
  } catch (err) {
    console.error('Encryption error', err);
    return res.status(500).json({ error: 'encryption failed' });
  }
});

app.listen(PORT, () => {
  console.log(`Encryption service running on port ${PORT}`);
});
