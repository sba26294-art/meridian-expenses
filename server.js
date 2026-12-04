/*
 * Meridian Expenses — staff expense portal (Express edition).
 *
 * Remediated edition for CCT PGDip Cybersecurity, Secure Programming and
 * Scripting, CA2 (Automated Security Testing Pipeline). Originally issued
 * as an intentionally vulnerable teaching artefact for CA1; every finding
 * from that assessment, plus three defects missed at the time, is fixed
 * below.
 */
const express = require('express');
const cookieParser = require('cookie-parser');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
// Vulnerable code introduced now fixed again (CWE-78)
const { exec } = require('child_process');
const path = require('path');
const Database = require('better-sqlite3');

const app = express();
const DB_PATH = process.env.APP_DB || path.join(__dirname, 'expenses.db');
const db = new Database(DB_PATH);

// CWE-798 / CWE-215: the secret was hardcoded AND leaked verbatim by a
// /debug/config route. There is no safe hardcoded default, so the app
// now refuses to start without one rather than falling back to a
// guessable value.
const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET) {
  throw new Error('JWT_SECRET environment variable is required.');
}

// CWE-915: an explicit allow-list, not a block-list. Blocking just
// "role" would still leave any other sensitive field open to the same
// attack and would need updating every time a new column is added.
const ALLOWED_PROFILE_FIELDS = ['name'];

app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));
app.use(express.urlencoded({ extended: true }));
app.use(express.json());
app.use(cookieParser());

const md5 = (s) => crypto.createHash('md5').update(s).digest('hex');

function currentUser(req) {
  const t = req.cookies.token;
  if (!t) return null;
  try {
    return jwt.verify(t, JWT_SECRET, { algorithms: ['HS256'] });
  } catch (e) {
    return null;
  }
}

// Written once, used everywhere, so a new route can't forget it
// (CWE-862 / CWE-863 were both "the check simply doesn't exist").
function requireAuth(req, res, next) {
  const u = currentUser(req);
  if (!u) return res.redirect('/login');
  req.user = u;
  next();
}

function requireRole(role) {
  return (req, res, next) => {
    const u = currentUser(req);
    if (!u) return res.redirect('/login');
    if (u.role !== role) return res.status(403).send('Forbidden');
    req.user = u;
    next();
  };
}

app.get('/', requireAuth, (req, res) => {
  const rows = db.prepare(
    'SELECT * FROM claims WHERE user_id = ? ORDER BY id DESC').all(req.user.uid);
  res.render('index', { claims: rows, user: req.user });
});

app.get('/login', (req, res) => res.render('login', { error: req.query.e || null }));

app.post('/login', (req, res) => {
  const { username, password } = req.body;
  // CWE-89: '?' placeholders mean the value is always treated as data to
  // compare, never as part of the query's logic, no matter what it contains.
  const row = db.prepare(
    'SELECT id, name, role FROM users WHERE username = ? AND password = ?')
    .get(username, md5(password || ''));
  if (!row) {
    const exists = db.prepare('SELECT 1 FROM users WHERE username = ?').get(username);
    return res.redirect('/login?e=' + encodeURIComponent(
      exists ? 'Wrong password.' : 'No such user.'));
  }
  const token = jwt.sign({ uid: row.id, name: row.name, role: row.role }, JWT_SECRET);
  res.cookie('token', token, { httpOnly: true }); // keeps the token out of reach of any XSS payload
  res.redirect('/');
});

app.get('/logout', (req, res) => { res.clearCookie('token'); res.redirect('/login'); });

//vulnerable code removed again and fixed
app.get('/claim/:id', requireAuth, (req, res) => {
  const row = db.prepare(
    'SELECT * FROM claims WHERE id = ? AND user_id = ?').get(req.params.id, req.user.uid);
  if (!row) return res.status(404).send('Not found');
  res.render('claim', { c: row });
});

app.post('/claim/new', requireAuth, (req, res) => {
  db.prepare(`INSERT INTO claims (user_id, merchant, amount, note, status)
              VALUES (?,?,?,?,'pending')`)
    .run(req.user.uid, req.body.merchant, req.body.amount, req.body.note);
  res.redirect('/');
});

//vulnerable code removed again for fixed code
app.get('/receipt', requireAuth, (req, res) => {
  const safeName = path.basename(req.query.f || '');
  res.sendFile(path.join(__dirname, 'receipts', safeName));
});

// Vulnerable code introduced now fixed again
app.get('/export', requireAuth, (req, res) => {
  const month = /^[0-9]{4}-[0-9]{2}$/.test(req.query.month || '') ? req.query.month : '2026-09';
  const out = path.join('/tmp', `expenses-${month}.csv`);
  execFile('sqlite3', [DB_PATH, '.mode csv', `.once ${out}`, 'SELECT * FROM claims'], (err) => {
    if (err) return res.status(500).send('Export failed');
    res.download(out);
  });
});

app.post('/profile', requireAuth, (req, res) => {
  const updates = Object.keys(req.body).filter((k) => ALLOWED_PROFILE_FIELDS.includes(k));
  if (updates.length === 0) return res.redirect('/');
  const setClause = updates.map((k) => `${k} = ?`).join(', ');
  // eslint-disable-next-line security/detect-object-injection -- `k` is filtered to ALLOWED_PROFILE_FIELDS above; it can only ever be 'name'. Reviewed 2026-12-03.
  const values = updates.map((k) => req.body[k]);
  db.prepare(`UPDATE users SET ${setClause} WHERE id = ?`).run(...values, req.user.uid);
  res.redirect('/');
});

app.get('/admin/users', requireRole('admin'), (req, res) => {
  const rows = db.prepare('SELECT id, username, name, role FROM users').all();
  res.render('admin', { users: rows });
});

app.get('/go', requireAuth, (req, res) => {
  // CWE-601: startsWith('/') alone still allows //evil.example — browsers
  // treat a double-slash prefix as a protocol-relative URL to another host.
  // Rejecting a second leading slash closes that gap.
  const next = req.query.next || '/';
  const safe = next.startsWith('/') && !next.startsWith('//') ? next : '/';
  res.redirect(safe);
});

// No /debug/config route. The "obvious" fix would be to gate it behind an
// admin check, but a diagnostic route that can leak a signing secret has
// no legitimate reason to exist in any environment — removing it entirely
// is the only fix that can't later be bypassed or re-exposed by mistake.

module.exports = app;

if (require.main === module) {
  app.listen(3000, '127.0.0.1', () =>
    console.log('Meridian Expenses (remediated) on http://127.0.0.1:3000'));
}