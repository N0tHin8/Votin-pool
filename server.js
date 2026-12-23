const express = require('express');
const http = require('node:http');
const path = require('node:path');
const crypto = require('node:crypto');
const session = require('express-session');
const { Server } = require('socket.io');
const os = require('node:os');
const {
  db,
  hashPasswordAsync,
  verifyPasswordAsync,
  generateHexToken
} = require('./db');

const app = express();
app.disable('x-powered-by');

const server = http.createServer(app);

// Same-origin WebSocket guard (prevents Cross-Site WebSocket Hijacking across LAN IPs)
function isSameOriginHost(origin, host) {
  if (!origin) return true; // allow non-browser local clients
  if (!host) return false;
  try {
    return new URL(origin).host === host;
  } catch (_) {
    return false;
  }
}

const io = new Server(server, {
  maxHttpBufferSize: 16 * 1024, // 16 KB cap (projector only consumes server broadcasts)
  allowRequest: (req, callback) => {
    const allowed = isSameOriginHost(req.headers.origin, req.headers.host);
    if (!allowed) {
      return callback('Origin not allowed', false);
    }
    return callback(null, true);
  }
});

const PORT = Number(process.env.PORT) || 3000;
const SESSION_TTL_MS = 24 * 60 * 60 * 1000; // 24 hours
const HEX_TOKEN_REGEX = /^[0-9A-F]{16}$/;
const HEX_COLOR_REGEX = /^#[0-9A-Fa-f]{6}$/;

// --------------------------------------------------------------------------
// Persistent SQLite Session Store (replaces leaking express-session MemoryStore)
// --------------------------------------------------------------------------
db.exec(`
  CREATE TABLE IF NOT EXISTS sessions (
    sid TEXT PRIMARY KEY,
    data TEXT NOT NULL,
    expires_at INTEGER NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);
`);

class SQLiteSessionStore extends session.Store {
  constructor(database) {
    super();
    this.db = database;
    this.getStmt = database.prepare('SELECT data, expires_at FROM sessions WHERE sid = ?');
    this.setStmt = database.prepare('INSERT OR REPLACE INTO sessions (sid, data, expires_at) VALUES (?, ?, ?)');
    this.destroyStmt = database.prepare('DELETE FROM sessions WHERE sid = ?');
    this.touchStmt = database.prepare('UPDATE sessions SET expires_at = ? WHERE sid = ?');
    this.pruneStmt = database.prepare('DELETE FROM sessions WHERE expires_at <= ?');
    this.allStmt = database.prepare('SELECT sid, data FROM sessions');

    this.pruneTimer = setInterval(() => {
      try {
        this.pruneStmt.run(Date.now());
      } catch (err) {
        console.error('Session prune error:', err.message);
      }
    }, 15 * 60 * 1000);
    this.pruneTimer.unref();
  }

  _computeExpiry(sess) {
    if (sess && sess.cookie && sess.cookie.expires) {
      const ts = new Date(sess.cookie.expires).getTime();
      if (Number.isFinite(ts)) return ts;
    }
    if (sess && sess.cookie && typeof sess.cookie.maxAge === 'number') {
      return Date.now() + sess.cookie.maxAge;
    }
    return Date.now() + SESSION_TTL_MS;
  }

  get(sid, cb) {
    try {
      const row = this.getStmt.get(sid);
      if (!row) return cb(null, null);
      if (row.expires_at <= Date.now()) {
        this.destroyStmt.run(sid);
        return cb(null, null);
      }
      return cb(null, JSON.parse(row.data));
    } catch (err) {
      return cb(err);
    }
  }

  set(sid, sess, cb) {
    try {
      this.setStmt.run(sid, JSON.stringify(sess), this._computeExpiry(sess));
      return cb && cb(null);
    } catch (err) {
      return cb && cb(err);
    }
  }

  destroy(sid, cb) {
    try {
      this.destroyStmt.run(sid);
      return cb && cb(null);
    } catch (err) {
      return cb && cb(err);
    }
  }

  touch(sid, sess, cb) {
    try {
      this.touchStmt.run(this._computeExpiry(sess), sid);
      return cb && cb(null);
    } catch (err) {
      return cb && cb(err);
    }
  }

  clearVoterSessions() {
    const rows = this.allStmt.all();
    for (const row of rows) {
      try {
        const parsed = JSON.parse(row.data);
        if (!parsed.userId) continue;
        if (parsed.adminId) {
          delete parsed.userId;
          delete parsed.username;
          this.setStmt.run(row.sid, JSON.stringify(parsed), this._computeExpiry(parsed));
        } else {
          this.destroyStmt.run(row.sid);
        }
      } catch (_) {
        this.destroyStmt.run(row.sid);
      }
    }
  }

  destroyOtherAdminSessions(adminId, currentSid) {
    const rows = this.allStmt.all();
    for (const row of rows) {
      if (row.sid === currentSid) continue;
      try {
        const parsed = JSON.parse(row.data);
        if (parsed.adminId === adminId) {
          this.destroyStmt.run(row.sid);
        }
      } catch (_) {
        this.destroyStmt.run(row.sid);
      }
    }
  }
}

const sessionStore = new SQLiteSessionStore(db);

// Never rely on a committed hardcoded secret (CWE-798)
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');
if (!process.env.SESSION_SECRET) {
  console.warn('[SECURITY] SESSION_SECRET not set; generated ephemeral CSPRNG secret for this boot.');
}

// --------------------------------------------------------------------------
// Lightweight Zero-Dependency Rate Limiter
// --------------------------------------------------------------------------
function createRateLimiter({ windowMs, max, message }) {
  const hits = new Map();
  const cleanup = setInterval(() => {
    const now = Date.now();
    for (const [key, entry] of hits) {
      if (entry.resetAt <= now) hits.delete(key);
    }
  }, windowMs);
  cleanup.unref();

  return (req, res, next) => {
    const key = req.ip || req.socket.remoteAddress || 'unknown';
    const now = Date.now();
    let entry = hits.get(key);
    if (!entry || entry.resetAt <= now) {
      entry = { count: 0, resetAt: now + windowMs };
      hits.set(key, entry);
    }
    entry.count += 1;
    if (entry.count > max) {
      const retryAfterSec = Math.ceil((entry.resetAt - now) / 1000);
      res.setHeader('Retry-After', String(retryAfterSec));
      return res.status(429).json({ message });
    }
    return next();
  };
}

const authLimiter = createRateLimiter({
  windowMs: 15 * 60 * 1000,
  max: 30,
  message: 'Too many authentication attempts. Please wait and try again.'
});

const registerLimiter = createRateLimiter({
  windowMs: 15 * 60 * 1000,
  max: 40,
  message: 'Too many registration requests from this address. Please wait.'
});

const activationLimiter = createRateLimiter({
  windowMs: 5 * 60 * 1000,
  max: 120,
  message: 'Too many activation attempts. Please slow down.'
});

// --------------------------------------------------------------------------
// Middleware Configuration
// --------------------------------------------------------------------------
// Defense-in-depth: disable request decompression (mitigates CVE-2026-111181)
app.use(express.json({ inflate: false, limit: '100kb' }));
app.use(express.urlencoded({ extended: true, inflate: false, limit: '100kb' }));

// Security + anti-caching headers middleware
app.use((req, res, next) => {
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, proxy-revalidate');
  res.setHeader('Pragma', 'no-cache');
  res.setHeader('Expires', '0');
  res.setHeader('Surrogate-Control', 'no-store');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'same-origin');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  next();
});

// Session middleware
const sessionMiddleware = session({
  name: 'connect.sid',
  secret: SESSION_SECRET,
  store: sessionStore,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: 'lax',
    secure: process.env.COOKIE_SECURE === 'true',
    maxAge: SESSION_TTL_MS
  }
});
app.use(sessionMiddleware);

// CSRF same-origin guard on state-changing API routes
app.use('/api', (req, res, next) => {
  if (!['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method)) return next();
  if (!isSameOriginHost(req.headers.origin, req.headers.host)) {
    return res.status(403).json({ message: 'Cross-origin request blocked.' });
  }
  return next();
});

// Serve static assets from public directory
app.use(express.static(path.join(__dirname, 'public'), {
  etag: false,
  lastModified: false,
  setHeaders: (res) => {
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate');
  }
}));

// Helpers
function regenerateSession(req) {
  return new Promise((resolve, reject) => {
    req.session.regenerate((err) => (err ? reject(err) : resolve()));
  });
}

function saveSession(req) {
  return new Promise((resolve, reject) => {
    req.session.save((err) => (err ? reject(err) : resolve()));
  });
}

function sanitizeColorHex(value) {
  if (typeof value === 'string' && HEX_COLOR_REGEX.test(value.trim())) {
    return value.trim().toUpperCase();
  }
  return null;
}

function parsePositiveInt(value) {
  const num = Number(value);
  return Number.isInteger(num) && num > 0 ? num : null;
}

// Route Guards (return 401 JSON for API endpoints, redirect for HTML pages)
function isApiRequest(req) {
  return req.originalUrl.startsWith('/api/');
}

function requireVoterAuth(req, res, next) {
  if (!req.session || !req.session.userId) {
    if (isApiRequest(req)) {
      return res.status(401).json({ message: 'Voter authentication required.' });
    }
    return res.redirect('/login');
  }
  return next();
}

function requireAdminAuth(req, res, next) {
  if (!req.session || !req.session.adminId) {
    if (isApiRequest(req)) {
      return res.status(401).json({ message: 'Administrator authentication required.' });
    }
    return res.redirect('/admin/login');
  }
  return next();
}

// --------------------------------------------------------------------------
// HTML Page Routes
// --------------------------------------------------------------------------
app.get('/', (req, res) => res.sendFile(path.join(__dirname, 'public', 'index.html')));
app.get('/register', (req, res) => res.sendFile(path.join(__dirname, 'public', 'register.html')));
app.get('/login', (req, res) => res.sendFile(path.join(__dirname, 'public', 'login.html')));
app.get('/voted-already', (req, res) => res.sendFile(path.join(__dirname, 'public', 'voted-already.html')));
app.get('/pending-activation', (req, res) => res.sendFile(path.join(__dirname, 'public', 'pending-activation.html')));
app.get('/admin/login', (req, res) => res.sendFile(path.join(__dirname, 'public', 'admin-login.html')));
app.get('/admin', requireAdminAuth, (req, res) => res.sendFile(path.join(__dirname, 'public', 'admin.html')));
app.get('/projector', (req, res) => res.sendFile(path.join(__dirname, 'public', 'projector.html')));

app.get('/vote', requireVoterAuth, (req, res) => {
  const user = db.prepare('SELECT status FROM users WHERE id = ?').get(req.session.userId);
  if (!user) {
    return req.session.destroy(() => {
      res.clearCookie('connect.sid');
      return res.redirect('/login');
    });
  }

  if (user.status === 'VOTED') {
    return res.redirect('/voted-already');
  }
  if (user.status === 'REGISTERED') {
    return res.redirect('/pending-activation');
  }
  return res.sendFile(path.join(__dirname, 'public', 'vote.html'));
});

// --------------------------------------------------------------------------
// Voter Authentication & API
// --------------------------------------------------------------------------

// Register User
app.post('/api/register', registerLimiter, async (req, res) => {
  const { username, password } = req.body || {};
  if (typeof username !== 'string' || typeof password !== 'string') {
    return res.status(400).json({ message: 'Username and password must be strings.' });
  }

  const cleanUsername = username.trim();
  if (cleanUsername.length < 3 || cleanUsername.length > 64) {
    return res.status(400).json({ message: 'Username must be between 3 and 64 characters.' });
  }
  if (/[\u0000-\u001F\u007F]/.test(cleanUsername)) {
    return res.status(400).json({ message: 'Username contains invalid control characters.' });
  }
  if (password.length < 4 || password.length > 128) {
    return res.status(400).json({ message: 'Password must be between 4 and 128 characters.' });
  }

  const existing = db.prepare('SELECT id FROM users WHERE username = ?').get(cleanUsername);
  if (existing) {
    return res.status(409).json({ message: 'Username is already registered.' });
  }

  try {
    const { hash, salt } = await hashPasswordAsync(password);
    const insert = db.prepare(`
      INSERT INTO users (username, password_hash, salt, hex_token, status)
      VALUES (?, ?, ?, ?, 'REGISTERED')
    `);

    let info = null;
    let hexToken = null;
    for (let attempt = 0; attempt < 5; attempt++) {
      hexToken = generateHexToken();
      try {
        info = insert.run(cleanUsername, hash, salt, hexToken);
        break;
      } catch (insertErr) {
        if (!String(insertErr.message).includes('hex_token')) {
          if (String(insertErr.message).includes('username')) {
            return res.status(409).json({ message: 'Username is already registered.' });
          }
          throw insertErr;
        }
      }
    }

    if (!info) {
      return res.status(500).json({ message: 'Unable to allocate unique token. Please retry.' });
    }

    await regenerateSession(req);
    req.session.userId = Number(info.lastInsertRowid);
    req.session.username = cleanUsername;
    await saveSession(req);

    return res.status(201).json({
      message: 'Account registered successfully.',
      hex_token: hexToken,
      username: cleanUsername
    });
  } catch (err) {
    console.error('Registration error:', err);
    return res.status(500).json({ message: 'Internal error generating voter credentials.' });
  }
});

// Voter Login
app.post('/api/login', authLimiter, async (req, res) => {
  const { username, password } = req.body || {};
  if (typeof username !== 'string' || typeof password !== 'string' || !username.trim() || !password) {
    return res.status(400).json({ message: 'Username and password required.' });
  }
  if (password.length > 128) {
    return res.status(401).json({ message: 'Invalid voter credentials.' });
  }

  try {
    const user = db.prepare('SELECT id, username, password_hash, salt, status FROM users WHERE username = ?').get(username.trim());
    const valid = user ? await verifyPasswordAsync(password, user.password_hash, user.salt) : false;
    if (!valid) {
      return res.status(401).json({ message: 'Invalid voter credentials.' });
    }

    await regenerateSession(req);
    req.session.userId = user.id;
    req.session.username = user.username;
    await saveSession(req);

    let redirect = '/vote';
    if (user.status === 'REGISTERED') {
      redirect = '/pending-activation';
    } else if (user.status === 'VOTED') {
      redirect = '/voted-already';
    }

    return res.json({ message: 'Authenticated successfully.', redirect });
  } catch (err) {
    console.error('Voter login error:', err);
    return res.status(500).json({ message: 'Authentication service error.' });
  }
});

// Voter Status Check
app.get('/api/user/status', (req, res) => {
  if (!req.session || !req.session.userId) {
    return res.status(401).json({ message: 'Unauthorized.' });
  }

  const user = db.prepare('SELECT id, username, hex_token, status FROM users WHERE id = ?').get(req.session.userId);
  if (!user) {
    return res.status(401).json({ message: 'User record not found.' });
  }

  return res.json(user);
});

// Voter Logout
app.post('/api/logout', (req, res) => {
  req.session.destroy(() => {
    res.clearCookie('connect.sid');
    return res.json({ message: 'Logged out successfully.' });
  });
});

// Get Candidate List
app.get('/api/candidates', (req, res) => {
  const candidates = db.prepare('SELECT id, name, role_title, party, bio, color_hex FROM candidates ORDER BY id ASC').all();
  return res.json(candidates);
});

// Cast Vote (Atomic Transaction & One-Time Guarantee)
app.post('/api/vote', requireVoterAuth, (req, res) => {
  const userId = req.session.userId;
  const candidateId = parsePositiveInt((req.body || {}).candidateId);

  if (!candidateId) {
    return res.status(400).json({ message: 'Valid candidate selection required.' });
  }

  try {
    db.exec('BEGIN IMMEDIATE;');

    const candidate = db.prepare('SELECT id FROM candidates WHERE id = ?').get(candidateId);
    if (!candidate) {
      db.exec('ROLLBACK;');
      return res.status(400).json({ message: 'Invalid candidate selection.' });
    }

    const voter = db.prepare('SELECT status FROM users WHERE id = ?').get(userId);
    if (!voter) {
      db.exec('ROLLBACK;');
      return res.status(404).json({ message: 'Voter account not found.' });
    }

    if (voter.status === 'VOTED') {
      db.exec('ROLLBACK;');
      return res.status(403).json({ message: 'Vote has already been cast for this account. Re-voting is strictly forbidden.' });
    }

    if (voter.status !== 'ACTIVATED') {
      db.exec('ROLLBACK;');
      return res.status(403).json({ message: 'Your token has not been verified/activated by the administrator yet.' });
    }

    // Atomic CAS on voter status
    const updateResult = db.prepare(`
      UPDATE users
      SET status = 'VOTED', voted_at = CURRENT_TIMESTAMP
      WHERE id = ? AND status = 'ACTIVATED'
    `).run(userId);

    if (updateResult.changes === 0) {
      db.exec('ROLLBACK;');
      return res.status(409).json({ message: 'Concurrent vote collision detected. Token already used.' });
    }

    // Anonymous ballot (zero relational link to userId)
    db.prepare('INSERT INTO votes (candidate_id) VALUES (?)').run(candidateId);

    db.exec('COMMIT;');

    broadcastTally();

    return res.json({ message: 'Ballot cast and committed successfully.' });
  } catch (err) {
    try { db.exec('ROLLBACK;'); } catch (_) {}
    console.error('Voting transaction failure:', err);
    return res.status(500).json({ message: 'Transaction failure recording ballot.' });
  }
});

// --------------------------------------------------------------------------
// Admin API
// --------------------------------------------------------------------------

// Admin Login
app.post('/api/admin/login', authLimiter, async (req, res) => {
  const { username, password } = req.body || {};
  if (typeof username !== 'string' || typeof password !== 'string' || !username.trim() || !password) {
    return res.status(400).json({ message: 'Credentials required.' });
  }
  if (password.length > 128) {
    return res.status(401).json({ message: 'Invalid administrator credentials.' });
  }

  try {
    const admin = db.prepare('SELECT id, username, password_hash, salt FROM admins WHERE username = ?').get(username.trim());
    const valid = admin ? await verifyPasswordAsync(password, admin.password_hash, admin.salt) : false;
    if (!valid) {
      return res.status(401).json({ message: 'Invalid administrator credentials.' });
    }

    await regenerateSession(req);
    req.session.adminId = admin.id;
    req.session.adminUsername = admin.username;
    await saveSession(req);

    return res.json({ message: 'Admin authenticated.' });
  } catch (err) {
    console.error('Admin login error:', err);
    return res.status(500).json({ message: 'Authentication service error.' });
  }
});

// Admin Logout
app.post('/api/admin/logout', (req, res) => {
  if (!req.session) {
    res.clearCookie('connect.sid');
    return res.json({ message: 'Admin logged out.' });
  }
  return req.session.destroy(() => {
    res.clearCookie('connect.sid');
    return res.json({ message: 'Admin logged out.' });
  });
});

// Admin Change Password
app.post('/api/admin/change-password', requireAdminAuth, async (req, res) => {
  const { currentPassword, newPassword } = req.body || {};
  if (typeof currentPassword !== 'string' || typeof newPassword !== 'string') {
    return res.status(400).json({ message: 'Current password and new password are required.' });
  }
  if (newPassword.length < 6 || newPassword.length > 128) {
    return res.status(400).json({ message: 'New password must be between 6 and 128 characters.' });
  }

  try {
    const admin = db.prepare('SELECT id, username, password_hash, salt FROM admins WHERE id = ?').get(req.session.adminId);
    const valid = admin ? await verifyPasswordAsync(currentPassword, admin.password_hash, admin.salt) : false;
    if (!valid) {
      return res.status(401).json({ message: 'Current password is incorrect.' });
    }

    const { hash, salt } = await hashPasswordAsync(newPassword);
    db.prepare('UPDATE admins SET password_hash = ?, salt = ? WHERE id = ?').run(hash, salt, admin.id);

    // Rotate current session ID and revoke any other active admin sessions
    await regenerateSession(req);
    req.session.adminId = admin.id;
    req.session.adminUsername = admin.username;
    await saveSession(req);
    sessionStore.destroyOtherAdminSessions(admin.id, req.sessionID);

    return res.json({ message: 'Admin password successfully updated.' });
  } catch (err) {
    console.error('Password change error:', err);
    return res.status(500).json({ message: 'Failed to update admin password.' });
  }
});

// List all voters for verification ledger
app.get('/api/admin/voters', requireAdminAuth, (req, res) => {
  const voters = db.prepare(`
    SELECT id, username, hex_token, status, created_at, activated_at, voted_at
    FROM users
    ORDER BY id DESC
  `).all();
  return res.json(voters);
});

// Reset election (preserves candidates and admin accounts; purges votes, voters, and voter sessions)
app.post('/api/admin/reset-election', requireAdminAuth, (req, res) => {
  try {
    db.exec('BEGIN IMMEDIATE;');
    db.exec('DELETE FROM votes;');
    db.exec('DELETE FROM users;');
    db.exec("DELETE FROM sqlite_sequence WHERE name IN ('votes', 'users');");
    db.exec('COMMIT;');

    sessionStore.clearVoterSessions();
    broadcastTally();

    return res.json({ message: 'All votes and registered voters successfully purged. Candidates preserved intact.' });
  } catch (err) {
    try { db.exec('ROLLBACK;'); } catch (_) {}
    console.error('Reset election failed:', err);
    return res.status(500).json({ message: 'Failed to reset election data.' });
  }
});

// Candidate Management (CRUD)
app.post('/api/admin/candidates', requireAdminAuth, (req, res) => {
  const { name, role_title, party, bio, color_hex } = req.body || {};
  if (typeof name !== 'string' || !name.trim() || name.trim().length > 120) {
    return res.status(400).json({ message: 'Candidate name (1-120 chars) is required.' });
  }

  const cleanColor = color_hex === undefined || color_hex === '' ? '#3B82F6' : sanitizeColorHex(color_hex);
  if (!cleanColor) {
    return res.status(400).json({ message: 'Theme color must be a valid 6-digit hex code (e.g. #3B82F6).' });
  }

  const cleanName = name.trim();
  const cleanRole = typeof role_title === 'string' && role_title.trim() ? role_title.trim().slice(0, 120) : 'Candidate';
  const cleanParty = typeof party === 'string' ? party.trim().slice(0, 120) : '';
  const cleanBio = typeof bio === 'string' ? bio.trim().slice(0, 500) : '';

  const insert = db.prepare(`
    INSERT INTO candidates (name, role_title, party, bio, color_hex)
    VALUES (?, ?, ?, ?, ?)
  `);
  const result = insert.run(cleanName, cleanRole, cleanParty, cleanBio, cleanColor);

  broadcastCatalog();
  broadcastTally();

  return res.status(201).json({
    message: 'Candidate added successfully.',
    id: Number(result.lastInsertRowid)
  });
});

app.put('/api/admin/candidates/:id', requireAdminAuth, (req, res) => {
  const candidateId = parsePositiveInt(req.params.id);
  if (!candidateId) {
    return res.status(400).json({ message: 'Invalid candidate ID.' });
  }

  const { name, role_title, party, bio, color_hex } = req.body || {};
  if (typeof name !== 'string' || !name.trim() || name.trim().length > 120) {
    return res.status(400).json({ message: 'Candidate name (1-120 chars) is required.' });
  }

  const cleanColor = color_hex === undefined || color_hex === '' ? '#3B82F6' : sanitizeColorHex(color_hex);
  if (!cleanColor) {
    return res.status(400).json({ message: 'Theme color must be a valid 6-digit hex code (e.g. #3B82F6).' });
  }

  const existing = db.prepare('SELECT id FROM candidates WHERE id = ?').get(candidateId);
  if (!existing) {
    return res.status(404).json({ message: 'Candidate not found.' });
  }

  db.prepare(`
    UPDATE candidates
    SET name = ?, role_title = ?, party = ?, bio = ?, color_hex = ?
    WHERE id = ?
  `).run(
    name.trim(),
    typeof role_title === 'string' ? role_title.trim().slice(0, 120) : '',
    typeof party === 'string' ? party.trim().slice(0, 120) : '',
    typeof bio === 'string' ? bio.trim().slice(0, 500) : '',
    cleanColor,
    candidateId
  );

  broadcastCatalog();
  broadcastTally();

  return res.json({ message: 'Candidate updated successfully.' });
});

app.delete('/api/admin/candidates/:id', requireAdminAuth, (req, res) => {
  const candidateId = parsePositiveInt(req.params.id);
  if (!candidateId) {
    return res.status(400).json({ message: 'Invalid candidate ID.' });
  }

  try {
    db.exec('BEGIN IMMEDIATE;');
    const voteCheck = db.prepare('SELECT COUNT(*) AS count FROM votes WHERE candidate_id = ?').get(candidateId);
    if (voteCheck.count > 0) {
      db.exec('ROLLBACK;');
      return res.status(409).json({
        message: `Cannot delete candidate: ${voteCheck.count} votes have already been cast for this candidate.`
      });
    }

    const result = db.prepare('DELETE FROM candidates WHERE id = ?').run(candidateId);
    if (result.changes === 0) {
      db.exec('ROLLBACK;');
      return res.status(404).json({ message: 'Candidate not found.' });
    }
    db.exec('COMMIT;');

    broadcastCatalog();
    broadcastTally();

    return res.json({ message: 'Candidate removed successfully.' });
  } catch (err) {
    try { db.exec('ROLLBACK;'); } catch (_) {}
    console.error('Delete candidate failed:', err);
    return res.status(500).json({ message: 'Failed to remove candidate.' });
  }
});

// Activate Token (never expose password_hash or salt in responses)
app.post('/api/admin/activate', requireAdminAuth, activationLimiter, (req, res) => {
  const { hex_token } = req.body || {};
  if (typeof hex_token !== 'string') {
    return res.status(400).json({ message: 'Hex token required.' });
  }

  const cleanToken = hex_token.trim().toUpperCase();
  if (!HEX_TOKEN_REGEX.test(cleanToken)) {
    return res.status(400).json({ message: 'Invalid token format. Expected 16 hexadecimal characters.' });
  }

  const voter = db.prepare('SELECT id, username, status FROM users WHERE hex_token = ?').get(cleanToken);
  if (!voter) {
    return res.status(404).json({ message: 'Token not found in registry.' });
  }

  if (voter.status === 'VOTED') {
    return res.status(400).json({ message: 'Cannot activate token: Voter has already completed voting.' });
  }

  if (voter.status === 'ACTIVATED') {
    return res.status(200).json({
      message: 'Token is already active and eligible.',
      user: { id: voter.id, username: voter.username, status: voter.status }
    });
  }

  db.prepare(`
    UPDATE users
    SET status = 'ACTIVATED', activated_at = CURRENT_TIMESTAMP
    WHERE hex_token = ? AND status = 'REGISTERED'
  `).run(cleanToken);

  const updatedVoter = db.prepare('SELECT id, username, status FROM users WHERE hex_token = ?').get(cleanToken);
  return res.json({
    message: `Token verified. Voting booth unlocked for ${updatedVoter.username}.`,
    user: updatedVoter
  });
});

// --------------------------------------------------------------------------
// Public Telemetry & Socket.io
// --------------------------------------------------------------------------

function getTallies() {
  const rows = db.prepare(`
    SELECT candidate_id, COUNT(*) AS count
    FROM votes
    GROUP BY candidate_id
  `).all();

  const tallies = {};
  for (const r of rows) {
    tallies[r.candidate_id] = r.count;
  }

  const totalEligible = db.prepare('SELECT COUNT(*) AS count FROM users').get().count;
  return { tallies, totalEligible };
}

function broadcastTally() {
  io.emit('tally_update', getTallies());
}

function broadcastCatalog() {
  const candidates = db.prepare('SELECT id, name, role_title, party, bio, color_hex FROM candidates ORDER BY id ASC').all();
  io.emit('catalog_update', candidates);
}

app.get('/api/tally', (req, res) => {
  return res.json(getTallies());
});

io.on('connection', (socket) => {
  socket.emit('tally_update', getTallies());
  const candidates = db.prepare('SELECT id, name, role_title, party, bio, color_hex FROM candidates ORDER BY id ASC').all();
  socket.emit('catalog_update', candidates);
});

// Central Error Handler (prevents stack trace leaks & malformed JSON crashes)
app.use((err, req, res, next) => {
  if (err && err.type === 'entity.parse.failed') {
    return res.status(400).json({ message: 'Malformed JSON request body.' });
  }
  if (err && err.type === 'entity.too.large') {
    return res.status(413).json({ message: 'Request payload too large.' });
  }
  if (err && err.type === 'encoding.unsupported') {
    return res.status(415).json({ message: 'Unsupported content encoding.' });
  }
  console.error('Unhandled server error:', err);
  if (res.headersSent) return next(err);
  return res.status(500).json({ message: 'Internal server error.' });
});

// Detect LAN IP addresses for clear display to the operator
function getLocalIpAddresses() {
  const interfaces = os.networkInterfaces();
  const addresses = [];
  for (const ifaceName of Object.keys(interfaces)) {
    for (const iface of interfaces[ifaceName]) {
      if (iface.family === 'IPv4' && !iface.internal) {
        addresses.push(iface.address);
      }
    }
  }
  return addresses;
}

server.listen(PORT, '0.0.0.0', () => {
  const ips = getLocalIpAddresses();
  console.log(`\n========================================================`);
  console.log(`Votin-pool LAN Token-Voting System Running`);
  console.log(`========================================================`);
  console.log(`Local Access:        http://localhost:${PORT}`);
  if (ips.length > 0) {
    ips.forEach(ip => {
      console.log(`LAN Voter Access:    http://${ip}:${PORT}`);
      console.log(`LAN Projector View:  http://${ip}:${PORT}/projector`);
      console.log(`LAN Admin Dashboard: http://${ip}:${PORT}/admin`);
    });
  }
  console.log(`Security Notice:     Admin credentials managed via README & Admin Console.`);
  console.log(`========================================================\n`);
});
