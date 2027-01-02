const crypto = require('crypto');
const express = require('express');
const db = require('./db');
const { hashPassword, verifyPassword, createSession, requireAuth } = require('./auth');

const app = express();
app.use(express.json({ limit: '1mb' })); // Template pictures are sent as text, so this needs more room.

// CORS: only the origins in CORS_ORIGIN (comma-separated) may call this API from a browser.
const allowedOrigins = (process.env.CORS_ORIGIN || 'http://localhost:5173')
  .split(',')
  .map(s => s.trim());

app.use((req, res, next) => {
  const origin = req.get('Origin');
  if (origin && allowedOrigins.includes(origin)) {
    res.set({
      'Access-Control-Allow-Origin': origin,
      'Access-Control-Allow-Headers': 'Content-Type, Authorization',
      'Access-Control-Allow-Methods': 'GET, POST, PATCH, DELETE, OPTIONS',
      Vary: 'Origin',
    });
  }
  if (req.method === 'OPTIONS') return res.sendStatus(204);
  next();
});

// Simple per-IP rate limit. It is kept in memory, so use a shared store if you run several servers.
const hits = new Map();
function rateLimit(max, windowMs) {
  return (req, res, next) => {
    const key = `${req.ip}|${req.path}`;
    const now = Date.now();
    const recent = (hits.get(key) || []).filter(t => now - t < windowMs);
    if (recent.length >= max) {
      return res.status(429).json({ error: 'Too many requests. Try again later.' });
    }
    recent.push(now);
    hits.set(key, recent);
    next();
  };
}

const EVENT_TYPES = ['wedding', 'birthday', 'party', 'religious', 'memorial'];
const LANGUAGES = ['en', 'km', 'both'];
const FIELDS = ['event_type', 'title', 'event_date', 'venue', 'message', 'language'];
const PUBLIC_FIELDS = 'slug, event_type, title, event_date, venue, message, language';

const text = (value, max) => (typeof value === 'string' ? value.trim().slice(0, max) : '');
const isEmail = value => value.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value);
const isDate = value => value === '' || /^\d{4}-\d{2}-\d{2}$/.test(value);

function validateInvitation(input) {
  const data = {
    event_type: input.event_type,
    title: text(input.title, 120),
    event_date: text(input.event_date, 10),
    venue: text(input.venue, 200),
    message: text(input.message, 1000),
    language: input.language || 'en',
  };
  if (!EVENT_TYPES.includes(data.event_type)) return { error: 'Choose a valid event type.' };
  if (!data.title) return { error: 'Title is required.' };
  if (!isDate(data.event_date)) return { error: 'Date must look like 2027-04-10.' };
  if (!LANGUAGES.includes(data.language)) return { error: 'Language must be en, km, or both.' };
  return { data };
}

function loadOwned(req, res, next) {
  const invitation = db
    .prepare('SELECT * FROM invitations WHERE id = ? AND user_id = ?')
    .get(Number(req.params.id), req.user.id);
  if (!invitation) return res.status(404).json({ error: 'Invitation not found.' });
  req.invitation = invitation;
  next();
}

// ---- Accounts ----

app.post('/api/auth/register', rateLimit(10, 15 * 60 * 1000), (req, res) => {
  const email = text(req.body.email, 254).toLowerCase();
  const password = typeof req.body.password === 'string' ? req.body.password : '';
  if (!isEmail(email)) return res.status(400).json({ error: 'Enter a valid email address.' });
  if (password.length < 8 || password.length > 200) {
    return res.status(400).json({ error: 'Password must be 8 to 200 characters.' });
  }
  try {
    const info = db
      .prepare('INSERT INTO users (email, password_hash) VALUES (?, ?)')
      .run(email, hashPassword(password));
    res.status(201).json({ token: createSession(info.lastInsertRowid), email });
  } catch (err) {
    if (String(err.message).includes('UNIQUE')) {
      return res.status(409).json({ error: 'An account with this email already exists.' });
    }
    throw err;
  }
});

app.post('/api/auth/login', rateLimit(10, 15 * 60 * 1000), (req, res) => {
  const email = text(req.body.email, 254).toLowerCase();
  const password = typeof req.body.password === 'string' ? req.body.password : '';
  const user = db.prepare('SELECT id, email, password_hash FROM users WHERE email = ?').get(email);
  if (!user || !verifyPassword(password, user.password_hash)) {
    return res.status(401).json({ error: 'Wrong email or password.' });
  }
  res.json({ token: createSession(user.id), email: user.email });
});

app.post('/api/auth/logout', requireAuth, (req, res) => {
  db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(req.tokenHash);
  res.status(204).end();
});

// ---- Owner: invitations ----

app.get('/api/invitations', requireAuth, (req, res) => {
  const rows = db
    .prepare('SELECT * FROM invitations WHERE user_id = ? ORDER BY created_at DESC')
    .all(req.user.id);
  res.json(rows);
});

app.post('/api/invitations', requireAuth, (req, res) => {
  const { data, error } = validateInvitation(req.body);
  if (error) return res.status(400).json({ error });

  const slug = crypto.randomBytes(6).toString('base64url');
  const info = db
    .prepare(`INSERT INTO invitations
      (user_id, slug, event_type, title, event_date, venue, message, language)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)`)
    .run(req.user.id, slug, data.event_type, data.title, data.event_date,
      data.venue, data.message, data.language);

  res.status(201).json(db.prepare('SELECT * FROM invitations WHERE id = ?').get(info.lastInsertRowid));
});

app.get('/api/invitations/:id', requireAuth, loadOwned, (req, res) => {
  res.json(req.invitation);
});

app.patch('/api/invitations/:id', requireAuth, loadOwned, (req, res) => {
  const merged = { ...req.invitation };
  for (const field of FIELDS) {
    if (field in req.body) merged[field] = req.body[field];
  }
  const { data, error } = validateInvitation(merged);
  if (error) return res.status(400).json({ error });

  const published = 'published' in req.body
    ? (req.body.published ? 1 : 0)
    : req.invitation.published;

  db.prepare(`UPDATE invitations SET
      event_type = ?, title = ?, event_date = ?, venue = ?,
      message = ?, language = ?, published = ?
      WHERE id = ?`)
    .run(data.event_type, data.title, data.event_date, data.venue,
      data.message, data.language, published, req.invitation.id);

  res.json(db.prepare('SELECT * FROM invitations WHERE id = ?').get(req.invitation.id));
});

app.delete('/api/invitations/:id', requireAuth, loadOwned, (req, res) => {
  db.prepare('DELETE FROM invitations WHERE id = ?').run(req.invitation.id);
  res.status(204).end();
});

app.get('/api/invitations/:id/rsvps', requireAuth, loadOwned, (req, res) => {
  const summary = db.prepare(`
    SELECT response, COUNT(*) AS replies, COALESCE(SUM(guests_count), 0) AS guests
    FROM rsvps WHERE invitation_id = ? GROUP BY response`).all(req.invitation.id);
  const replies = db.prepare(`
    SELECT guest_name, response, guests_count, created_at
    FROM rsvps WHERE invitation_id = ? ORDER BY guest_name`).all(req.invitation.id);
  res.json({ summary, replies });
});

// ---- Public: what guests see ----

app.get('/api/public/invitations/:slug', (req, res) => {
  const invitation = db
    .prepare(`SELECT ${PUBLIC_FIELDS} FROM invitations WHERE slug = ? AND published = 1`)
    .get(req.params.slug);
  if (!invitation) return res.status(404).json({ error: 'Invitation not found.' });
  res.json(invitation);
});

app.post('/api/public/invitations/:slug/rsvp', rateLimit(20, 10 * 60 * 1000), (req, res) => {
  const invitation = db
    .prepare('SELECT id FROM invitations WHERE slug = ? AND published = 1')
    .get(req.params.slug);
  if (!invitation) return res.status(404).json({ error: 'Invitation not found.' });

  const guestName = text(req.body.guest_name, 100);
  const response = req.body.response;
  if (!guestName) return res.status(400).json({ error: 'Enter your name.' });
  if (!['yes', 'no'].includes(response)) return res.status(400).json({ error: 'Choose yes or no.' });

  let guests = 0;
  if (response === 'yes') {
    guests = Number.isInteger(req.body.guests_count) ? req.body.guests_count : 1;
    if (guests < 1 || guests > 20) return res.status(400).json({ error: 'Guests must be between 1 and 20.' });
  }

  // A guest who replies again updates their earlier reply instead of adding a second one.
  db.prepare(`INSERT INTO rsvps (invitation_id, guest_name, response, guests_count)
      VALUES (?, ?, ?, ?)
      ON CONFLICT (invitation_id, guest_name) DO UPDATE SET
        response = excluded.response,
        guests_count = excluded.guests_count,
        created_at = datetime('now')`)
    .run(invitation.id, guestName, response, guests);

  res.json({ ok: true, message: 'Thank you. Your reply has been saved.' });
});

// ---- Templates ----

// Only accounts listed in the ADMIN_EMAILS setting (comma-separated) can add or delete templates.
function requireAdmin(req, res, next) {
  const admins = (process.env.ADMIN_EMAILS || '')
    .split(',')
    .map(e => e.trim().toLowerCase())
    .filter(Boolean);
  if (!admins.includes(req.user.email)) {
    return res.status(403).json({ error: 'This account cannot manage templates.' });
  }
  next();
}

const TEMPLATE_FIELDS = 'id, name, description, color, image, created_at';

app.get('/api/templates', (req, res) => {
  const rows = db
    .prepare(`SELECT ${TEMPLATE_FIELDS} FROM templates ORDER BY created_at DESC, id DESC`)
    .all();
  res.json(rows);
});

app.post('/api/templates', requireAuth, requireAdmin, (req, res) => {
  const name = text(req.body.name, 80);
  const description = text(req.body.description, 300);
  const color = typeof req.body.color === 'string' ? req.body.color : '';
  const image = typeof req.body.image === 'string' ? req.body.image : '';
  if (!name) return res.status(400).json({ error: 'Enter a template name.' });
  if (!/^#[0-9a-fA-F]{6}$/.test(color)) return res.status(400).json({ error: 'Choose a valid color.' });
  if (!image.startsWith('data:image/')) return res.status(400).json({ error: 'Add a picture.' });
  if (image.length > 700000) return res.status(413).json({ error: 'Picture is too large.' });

  const info = db
    .prepare('INSERT INTO templates (name, description, color, image) VALUES (?, ?, ?, ?)')
    .run(name, description, color, image);
  res.status(201).json(db.prepare(`SELECT ${TEMPLATE_FIELDS} FROM templates WHERE id = ?`).get(info.lastInsertRowid));
});

app.delete('/api/templates/:id', requireAuth, requireAdmin, (req, res) => {
  db.prepare('DELETE FROM templates WHERE id = ?').run(Number(req.params.id));
  res.status(204).end();
});

// ---- Errors ----

app.use((req, res) => res.status(404).json({ error: 'Not found.' }));

app.use((err, req, res, next) => {
  if (err.type === 'entity.parse.failed') return res.status(400).json({ error: 'Invalid JSON.' });
  if (err.type === 'entity.too.large') return res.status(413).json({ error: 'Request is too large.' });
  console.error(err);
  res.status(500).json({ error: 'Something went wrong.' });
});

const PORT = process.env.PORT || 3000;
if (require.main === module) {
  app.listen(PORT, () => console.log(`Invitation API running on http://localhost:${PORT}`));
}

module.exports = app;
