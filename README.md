# Microservices for End-to-End Encryption of Messages

Three Express.js services implementing JWT auth, AES/RSA encryption, and message storage with RBAC.

## Services

- `auth-service` (port 3001): issues JWTs after validating users in Postgres.
- `encryption-service` (port 3002): encrypts messages via AES-256-GCM or RSA-OAEP (2048).
- `message-service` (port 3003): persists messages, calls encryption-service, enforces JWT + roles.

## Prerequisites

- Node.js
- PostgreSQL with two databases (or schemas): `auth_db`, `message_db`

## PostgreSQL Setup

### Install & Start (if haven't)

```bash
sudo apt update
sudo apt install -y postgresql postgresql-contrib

# Start service and enable on boot
sudo service postgresql start
sudo systemctl enable postgresql
```

### Create Roles and Databases

```bash
# Switch to postgres superuser
sudo -u postgres psql
```

Inside psql, run:

```sql
CREATE ROLE kapital WITH LOGIN PASSWORD 'GKpass';
ALTER ROLE kapital WITH CREATEDB;
CREATE DATABASE auth_db OWNER kapital;
CREATE DATABASE message_db OWNER kapital;
\q
```

### Reload PostgreSQL

```bash
sudo service postgresql reload
```

## Setup

1. Install dependencies in each service directory:

```
cd auth-service && npm install
cd ../encryption-service && npm install
cd ../message-service && npm install
```

2. Start services (separate terminals):

```
cd auth-service && npm start
cd encryption-service && npm start
cd message-service && npm start
```

## Environment Examples

`auth-service/.env`:

```
PORT=3001
AUTH_DATABASE_URL=postgres://kapital:password@localhost:5432/auth_db
JWT_SECRET=supersecretjwt
```

`encryption-service/.env`:

```
PORT=3002
AES_KEY=00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff
```

`message-service/.env`:

```
PORT=3003
MESSAGE_DATABASE_URL=postgres://kapital:password@localhost:5432/message_db
JWT_SECRET=supersecretjwt
ENCRYPTION_SERVICE_URL=http://localhost:3002
```

## Curl Examples

### 1) Login

```
curl -X POST http://localhost:3001/api/auth/token \
  -H "Content-Type: application/json" \
  -d '{"username":"writer","password":"password123"}'
```

### 2) Post message with AES

```
curl -X POST http://localhost:3003/api/message \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer $TOKEN" \
  -d '{"message":"hello","encryptionType":"AES"}'
```

### 3) Post message with RSA

```
curl -X POST http://localhost:3003/api/message \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer $TOKEN" \
  -d '{"message":"byee","encryptionType":"RSA"}'
```

### 4) Read message

```
curl -X GET http://localhost:3003/api/message/1 \
  -H "Authorization: Bearer $TOKEN"
```

### 5) Forbidden examples

- Using reader token to POST -> 403
- Missing JWT on any endpoint -> 401
- Invalid encryptionType -> 400

## Notes

- Auth service seeds users `writer/password123` (role `message_writer`) and `reader/password123` (role `message_reader`) on startup.
- AES uses AES-256-GCM with IV+authTag+ciphertext concatenated and base64 encoded.
- RSA uses RSA-OAEP with SHA-256; key pair generated at encryption-service startup.
