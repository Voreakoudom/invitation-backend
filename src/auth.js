const crypto = require('crypto');
const db = require('./db');

const SESSION_MS = 30 * 24 * 60 * 60 * 1000; // 30 days
const sha256 = value => crypto.createHash('sha256').update(value).digest('hex');

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  return `${salt}:${crypto.scryptSync(password, salt, 64).toString('hex')}`;
}

function verifyPassword(password, stored) {
  const [salt, hash] = stored.split(':');
  const expected = Buffer.from(hash, 'hex');
  const actual = crypto.scryptSync(password, salt, expected.length);
  return crypto.timingSafeEqual(actual, expected);
}

// Returns a random token for the browser. Only its hash is stored in the database.
function createSession(userId) {
  const token = crypto.randomBytes(32).toString('base64url');
  db.prepare('DELETE FROM sessions WHERE expires_at < ?').run(Date.now());
  db.prepare('INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)')
    .run(sha256(token), userId, Date.now() + SESSION_MS);
  return token;
}

function requireAuth(req, res, next) {
  const header = req.get('Authorization') || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : '';
  if (!token) return res.status(401).json({ error: 'Sign in required.' });

  const tokenHash = sha256(token);
  const user = db.prepare(`
    SELECT u.id, u.email FROM sessions s
    JOIN users u ON u.id = s.user_id
    WHERE s.token_hash = ? AND s.expires_at > ?`).get(tokenHash, Date.now());
  if (!user) return res.status(401).json({ error: 'Your session has ended. Sign in again.' });

  req.user = user;
  req.tokenHash = tokenHash;
  next();
}

module.exports = { hashPassword, verifyPassword, createSession, requireAuth };
