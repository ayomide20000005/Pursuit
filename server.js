'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const PORT = 3000;
const HOST = '127.0.0.1';
const PASSWORD = 'pursuit';
const SESSION_COOKIE = 'pursuit_session';

const PUBLIC_DIR = path.join(__dirname, 'public');
const DATA_DIR = path.join(__dirname, 'data');
const DATA_FILE = path.join(DATA_DIR, 'applications.json');

const sessions = new Set();

function ensureDataFile() {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
  if (!fs.existsSync(DATA_FILE)) {
    fs.writeFileSync(DATA_FILE, '[]\n', 'utf8');
  }
}

function readApplications() {
  ensureDataFile();
  try {
    const raw = fs.readFileSync(DATA_FILE, 'utf8');
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

function writeApplications(apps) {
  ensureDataFile();
  const tmpFile = `${DATA_FILE}.tmp`;
  fs.writeFileSync(tmpFile, JSON.stringify(apps, null, 2) + '\n', 'utf8');
  fs.renameSync(tmpFile, DATA_FILE);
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

function isAuthenticated(req) {
  const cookies = parseCookies(req.headers.cookie);
  const token = cookies[SESSION_COOKIE];
  return Boolean(token && sessions.has(token));
}

function verifyPassword(input) {
  if (typeof input !== 'string') return false;
  const a = Buffer.from(input, 'utf8');
  const b = Buffer.from(PASSWORD, 'utf8');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function sendJson(res, status, data, extraHeaders = {}) {
  const body = JSON.stringify(data);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    ...extraHeaders,
  });
  res.end(body);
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

async function handleRequest(req, res) {
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  const { pathname } = url;
  const method = req.method;

  // Static pages & assets
  if (method === 'GET' && pathname === '/') {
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
    return sendJson(res, 200, { authenticated: isAuthenticated(req) });
  }

  if (method === 'POST' && pathname === '/api/auth/login') {
    let body;
    try {
      body = await readJsonBody(req);
    } catch {
      return sendJson(res, 400, { error: 'Invalid request body' });
    }
    if (!verifyPassword(body.password)) {
      return sendJson(res, 401, { error: 'Incorrect password' });
    }
    const token = crypto.randomBytes(32).toString('hex');
    sessions.add(token);
    return sendJson(
      res,
      200,
      { authenticated: true },
      {
        'Set-Cookie': `${SESSION_COOKIE}=${token}; HttpOnly; SameSite=Lax; Path=/`,
      }
    );
  }

  if (method === 'POST' && pathname === '/api/auth/logout') {
    const cookies = parseCookies(req.headers.cookie);
    const token = cookies[SESSION_COOKIE];
    if (token) sessions.delete(token);
    return sendJson(
      res,
      200,
      { authenticated: false },
      {
        'Set-Cookie': `${SESSION_COOKIE}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0`,
      }
    );
  }

  // Public read of applications
  if (method === 'GET' && pathname === '/api/applications') {
    const apps = readApplications();
    return sendJson(res, 200, apps);
  }

  // Protected write endpoints
  if (method === 'POST' && pathname === '/api/applications') {
    if (!isAuthenticated(req)) {
      return sendJson(res, 401, { error: 'Unauthorized' });
    }
    let body;
    try {
      body = await readJsonBody(req);
    } catch {
      return sendJson(res, 400, { error: 'Invalid request body' });
    }
    const name = typeof body.name === 'string' ? body.name.trim() : '';
    if (!name) {
      return sendJson(res, 400, { error: 'Programme name is required' });
    }
    const apps = readApplications();
    const entry = {
      id: crypto.randomUUID(),
      name,
      dateApplied: formatIsoDate(new Date()),
    };
    apps.unshift(entry);
    writeApplications(apps);
    return sendJson(res, 201, entry);
  }

  const appMatch = pathname.match(/^\/api\/applications\/([^/]+)$/);
  if (appMatch) {
    const id = decodeURIComponent(appMatch[1]);

    if (method === 'PATCH') {
      if (!isAuthenticated(req)) {
        return sendJson(res, 401, { error: 'Unauthorized' });
      }
      let body;
      try {
        body = await readJsonBody(req);
      } catch {
        return sendJson(res, 400, { error: 'Invalid request body' });
      }
      const name = typeof body.name === 'string' ? body.name.trim() : '';
      if (!name) {
        return sendJson(res, 400, { error: 'Programme name is required' });
      }
      const apps = readApplications();
      const entry = apps.find((item) => item.id === id);
      if (!entry) {
        return sendJson(res, 404, { error: 'Application not found' });
      }
      entry.name = name;
      writeApplications(apps);
      return sendJson(res, 200, entry);
    }

    if (method === 'DELETE') {
      if (!isAuthenticated(req)) {
        return sendJson(res, 401, { error: 'Unauthorized' });
      }
      const apps = readApplications();
      const index = apps.findIndex((item) => item.id === id);
      if (index === -1) {
        return sendJson(res, 404, { error: 'Application not found' });
      }
      apps.splice(index, 1);
      writeApplications(apps);
      return sendJson(res, 200, { deleted: true });
    }
  }

  res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
  res.end('Not found');
}

ensureDataFile();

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
