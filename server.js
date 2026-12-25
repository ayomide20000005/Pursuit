'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const PORT = 3000;
const HOST = '127.0.0.1';
const SESSION_COOKIE = 'pursuit_session';
const SESSION_TTL_SECONDS = 60 * 60 * 24 * 365; // 1 year
const PBKDF2_ITERATIONS = 100000;

const PUBLIC_DIR = path.join(__dirname, 'public');
const DATA_DIR = path.join(__dirname, 'data');
const APPS_FILE = path.join(DATA_DIR, 'applications.json');
const USERS_FILE = path.join(DATA_DIR, 'users.json');
const SESSIONS_FILE = path.join(DATA_DIR, 'sessions.json');

function ensureFile(filePath, defaultContent) {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
  if (!fs.existsSync(filePath)) {
    fs.writeFileSync(filePath, defaultContent, 'utf8');
  }
}

function readJsonFile(filePath, fallback) {
  ensureFile(filePath, JSON.stringify(fallback, null, 2) + '\n');
  try {
    return JSON.parse(fs.readFileSync(filePath, 'utf8'));
  } catch {
    return fallback;
  }
}

function writeJsonFile(filePath, value) {
  ensureFile(filePath, '[]\n');
  const tmpFile = `${filePath}.tmp`;
  fs.writeFileSync(tmpFile, JSON.stringify(value, null, 2) + '\n', 'utf8');
  fs.renameSync(tmpFile, filePath);
}

function parseCookies(cookieHeader) {
  const cookies = {};
  if (!cookieHeader) return cookies;
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    cookies[key] = decodeURIComponent(val);
  }
  return cookies;
}

function hashPassword(password, saltHex) {
  const salt = saltHex ? Buffer.from(saltHex, 'hex') : crypto.randomBytes(16);
  const hash = crypto.pbkdf2Sync(password, salt, PBKDF2_ITERATIONS, 32, 'sha256');
  return { salt: salt.toString('hex'), hash: hash.toString('hex') };
}

function verifyPassword(password, saltHex, expectedHashHex) {
  const { hash } = hashPassword(password, saltHex);
  const a = Buffer.from(hash, 'hex');
  const b = Buffer.from(expectedHashHex, 'hex');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function normalizeEmail(email) {
  return typeof email === 'string' ? email.trim().toLowerCase() : '';
}

function isValidEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

function displayNameFor(user) {
  if (user && typeof user.name === 'string' && user.name.trim()) {
    return user.name.trim();
  }
  if (user && typeof user.email === 'string' && user.email.includes('@')) {
    return user.email.split('@')[0];
  }
  return 'Member';
}

function getSession(req) {
  const cookies = parseCookies(req.headers.cookie);
  const token = cookies[SESSION_COOKIE];
  if (!token) return null;
  const sessions = readJsonFile(SESSIONS_FILE, {});
  const entry = sessions[token];
  if (!entry) return null;
  if (entry.expiresAt && Date.now() > entry.expiresAt) {
    delete sessions[token];
    writeJsonFile(SESSIONS_FILE, sessions);
    return null;
  }
  return { userId: entry.userId, name: entry.name, email: entry.email };
}

function createSessionCookie(user) {
  const token = crypto.randomBytes(32).toString('hex');
  const sessions = readJsonFile(SESSIONS_FILE, {});
  const expiresAt = Date.now() + SESSION_TTL_SECONDS * 1000;
  sessions[token] = {
    userId: user.id,
    name: displayNameFor(user),
    email: user.email,
    expiresAt,
  };
  writeJsonFile(SESSIONS_FILE, sessions);
  const expires = new Date(expiresAt).toUTCString();
  return `${SESSION_COOKIE}=${token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${SESSION_TTL_SECONDS}; Expires=${expires}`;
}

function sendJson(res, status, data, extraHeaders = {}) {
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    ...extraHeaders,
  });
  res.end(JSON.stringify(data));
}

function sendFile(res, filePath, contentType) {
  fs.readFile(filePath, (err, content) => {
    if (err) {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Not found');
      return;
    }
    res.writeHead(200, {
      'Content-Type': contentType,
      'Cache-Control': 'no-cache',
    });
    res.end(content);
  });
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let raw = '';
    req.on('data', (chunk) => {
      raw += chunk;
      if (raw.length > 64 * 1024) {
        reject(new Error('Payload too large'));
        req.destroy();
      }
    });
    req.on('end', () => {
      if (!raw) return resolve({});
      try {
        resolve(JSON.parse(raw));
      } catch {
        reject(new Error('Invalid JSON'));
      }
    });
    req.on('error', reject);
  });
}

function formatIsoDate(date) {
  const y = date.getFullYear();
  const m = String(date.getMonth() + 1).padStart(2, '0');
  const d = String(date.getDate()).padStart(2, '0');
  return `${y}-${m}-${d}`;
}

function toPublicEntry(app) {
  return { id: app.id, name: app.name, dateApplied: app.dateApplied };
}

async function handleRequest(req, res) {
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  const { pathname } = url;
  const method = req.method;

  // Static pages & assets
  if (method === 'GET' && (pathname === '/' || pathname.startsWith('/p/'))) {
    return sendFile(res, path.join(PUBLIC_DIR, 'index.html'), 'text/html; charset=utf-8');
  }
  if (method === 'GET' && pathname === '/dashboard') {
    return sendFile(res, path.join(PUBLIC_DIR, 'dashboard.html'), 'text/html; charset=utf-8');
  }
  if (method === 'GET' && pathname === '/styles.css') {
    return sendFile(res, path.join(PUBLIC_DIR, 'styles.css'), 'text/css; charset=utf-8');
  }

  // Auth endpoints
  if (method === 'GET' && pathname === '/api/auth/session') {
    const session = getSession(req);
    return sendJson(res, 200, { authenticated: Boolean(session), user: session });
  }

  if (method === 'POST' && pathname === '/api/auth/signup') {
    let body;
    try {
      body = await readJsonBody(req);
    } catch {
      return sendJson(res, 400, { error: 'Invalid request body' });
    }
    const name = typeof body.name === 'string' ? body.name.trim() : '';
    const email = normalizeEmail(body.email);
    const password = typeof body.password === 'string' ? body.password : '';
    if (!name) {
      return sendJson(res, 400, { error: 'Please enter your name' });
    }
    if (!isValidEmail(email)) {
      return sendJson(res, 400, { error: 'Please enter a valid email address' });
    }
    if (password.length < 6) {
      return sendJson(res, 400, { error: 'Password must be at least 6 characters' });
    }
    const users = readJsonFile(USERS_FILE, {});
    if (users[email]) {
      return sendJson(res, 409, { error: 'An account with this email already exists' });
    }
    const { salt, hash } = hashPassword(password);
    const user = {
      id: crypto.randomUUID(),
      name,
      email,
      salt,
      passwordHash: hash,
      createdAt: new Date().toISOString(),
    };
    users[email] = user;
    writeJsonFile(USERS_FILE, users);
    return sendJson(
      res,
      201,
      { authenticated: true, user: { userId: user.id, name: user.name, email: user.email } },
      { 'Set-Cookie': createSessionCookie(user) }
    );
  }

  if (method === 'POST' && pathname === '/api/auth/login') {
    let body;
    try {
      body = await readJsonBody(req);
    } catch {
      return sendJson(res, 400, { error: 'Invalid request body' });
    }
    const email = normalizeEmail(body.email);
    const password = typeof body.password === 'string' ? body.password : '';
    if (!email || !password) {
      return sendJson(res, 400, { error: 'Email and password are required' });
    }
    const users = readJsonFile(USERS_FILE, {});
    const user = users[email];
    if (!user || !verifyPassword(password, user.salt, user.passwordHash)) {
      return sendJson(res, 401, { error: 'Invalid email or password' });
    }
    return sendJson(
      res,
      200,
      {
        authenticated: true,
        user: { userId: user.id, name: displayNameFor(user), email: user.email },
      },
      { 'Set-Cookie': createSessionCookie(user) }
    );
  }

  if (method === 'POST' && pathname === '/api/auth/logout') {
    const cookies = parseCookies(req.headers.cookie);
    const token = cookies[SESSION_COOKIE];
    if (token) {
      const sessions = readJsonFile(SESSIONS_FILE, {});
      delete sessions[token];
      writeJsonFile(SESSIONS_FILE, sessions);
    }
    return sendJson(
      res,
      200,
      { authenticated: false, user: null },
      { 'Set-Cookie': `${SESSION_COOKIE}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0` }
    );
  }

  // Public summary: only each person's display name and total count
  if (method === 'GET' && pathname === '/api/public/summary') {
    const apps = readJsonFile(APPS_FILE, []);
    const counts = new Map();
    for (const app of apps) {
      if (!app.userId) continue;
      counts.set(app.userId, (counts.get(app.userId) || 0) + 1);
    }
    const users = readJsonFile(USERS_FILE, {});
    const people = Object.values(users).map((user) => ({
      name: displayNameFor(user),
      count: counts.get(user.id) || 0,
    }));
    people.sort((a, b) => b.count - a.count || a.name.localeCompare(b.name));
    return sendJson(res, 200, people);
  }

  // Public read of applications
  if (method === 'GET' && pathname === '/api/applications') {
    const userId = url.searchParams.get('user');
    const apps = readJsonFile(APPS_FILE, []);
    const filtered = userId ? apps.filter((item) => item.userId === userId) : apps;
    return sendJson(res, 200, filtered.map(toPublicEntry));
  }

  // Private read of logged-in user's own applications
  if (method === 'GET' && pathname === '/api/my/applications') {
    const session = getSession(req);
    if (!session) return sendJson(res, 401, { error: 'Unauthorized' });
    const apps = readJsonFile(APPS_FILE, []);
    return sendJson(
      res,
      200,
      apps.filter((item) => item.userId === session.userId).map(toPublicEntry)
    );
  }

  // Protected write endpoints
  if (method === 'POST' && pathname === '/api/applications') {
    const session = getSession(req);
    if (!session) return sendJson(res, 401, { error: 'Unauthorized' });
    let body;
    try {
      body = await readJsonBody(req);
    } catch {
      return sendJson(res, 400, { error: 'Invalid request body' });
    }
    const name = typeof body.name === 'string' ? body.name.trim() : '';
    if (!name) return sendJson(res, 400, { error: 'Programme name is required' });
    const apps = readJsonFile(APPS_FILE, []);
    const entry = {
      id: crypto.randomUUID(),
      userId: session.userId,
      name,
      dateApplied: formatIsoDate(new Date()),
    };
    apps.unshift(entry);
    writeJsonFile(APPS_FILE, apps);
    return sendJson(res, 201, toPublicEntry(entry));
  }

  const appMatch = pathname.match(/^\/api\/applications\/([^/]+)$/);
  if (appMatch) {
    const id = decodeURIComponent(appMatch[1]);

    if (method === 'PATCH') {
      const session = getSession(req);
      if (!session) return sendJson(res, 401, { error: 'Unauthorized' });
      let body;
      try {
        body = await readJsonBody(req);
      } catch {
        return sendJson(res, 400, { error: 'Invalid request body' });
      }
      const name = typeof body.name === 'string' ? body.name.trim() : '';
      if (!name) return sendJson(res, 400, { error: 'Programme name is required' });
      const apps = readJsonFile(APPS_FILE, []);
      const entry = apps.find((item) => item.id === id && item.userId === session.userId);
      if (!entry) return sendJson(res, 404, { error: 'Application not found' });
      entry.name = name;
      writeJsonFile(APPS_FILE, apps);
      return sendJson(res, 200, toPublicEntry(entry));
    }

    if (method === 'DELETE') {
      const session = getSession(req);
      if (!session) return sendJson(res, 401, { error: 'Unauthorized' });
      const apps = readJsonFile(APPS_FILE, []);
      const index = apps.findIndex((item) => item.id === id && item.userId === session.userId);
      if (index === -1) return sendJson(res, 404, { error: 'Application not found' });
      apps.splice(index, 1);
      writeJsonFile(APPS_FILE, apps);
      return sendJson(res, 200, { deleted: true });
    }
  }

  res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
  res.end('Not found');
}

ensureFile(APPS_FILE, '[]\n');
ensureFile(USERS_FILE, '{}\n');
ensureFile(SESSIONS_FILE, '{}\n');

const server = http.createServer((req, res) => {
  handleRequest(req, res).catch((err) => {
    console.error(err);
    if (!res.headersSent) {
      sendJson(res, 500, { error: 'Internal server error' });
    }
  });
});

server.listen(PORT, HOST, () => {
  console.log(`Pursuit running at http://${HOST}:${PORT}`);
});
