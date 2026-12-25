const SESSION_COOKIE = 'pursuit_session';
const SESSION_TTL_SECONDS = 60 * 60 * 24 * 365; // 1 year
const APPLICATIONS_KEY = 'applications';
const PBKDF2_ITERATIONS = 100000;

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

function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

function hexToBytes(hex) {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

function constantTimeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

async function hashPassword(password, saltHex) {
  const enc = new TextEncoder();
  const salt = saltHex ? hexToBytes(saltHex) : crypto.getRandomValues(new Uint8Array(16));
  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    enc.encode(password),
    'PBKDF2',
    false,
    ['deriveBits']
  );
  const bits = await crypto.subtle.deriveBits(
    {
      name: 'PBKDF2',
      salt,
      iterations: PBKDF2_ITERATIONS,
      hash: 'SHA-256',
    },
    keyMaterial,
    256
  );
  return {
    salt: bytesToHex(salt),
    hash: bytesToHex(new Uint8Array(bits)),
  };
}

async function verifyPassword(password, saltHex, expectedHashHex) {
  const { hash } = await hashPassword(password, saltHex);
  return constantTimeEqual(hexToBytes(hash), hexToBytes(expectedHashHex));
}

function generateToken() {
  return bytesToHex(crypto.getRandomValues(new Uint8Array(32)));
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

function formatIsoDate(date) {
  const y = date.getUTCFullYear();
  const m = String(date.getUTCMonth() + 1).padStart(2, '0');
  const d = String(date.getUTCDate()).padStart(2, '0');
  return `${y}-${m}-${d}`;
}

function jsonResponse(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      ...extraHeaders,
    },
  });
}

async function getSession(request, env) {
  const cookies = parseCookies(request.headers.get('cookie'));
  const token = cookies[SESSION_COOKIE];
  if (!token) return null;
  const raw = await env.PURSUIT_DATA.get(`session:${token}`);
  if (!raw) return null;
  try {
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

async function createSessionCookie(env, user, secureFlag) {
  const token = generateToken();
  const payload = {
    userId: user.id,
    name: displayNameFor(user),
    email: user.email,
  };
  await env.PURSUIT_DATA.put(`session:${token}`, JSON.stringify(payload), {
    expirationTtl: SESSION_TTL_SECONDS,
  });
  const expires = new Date(Date.now() + SESSION_TTL_SECONDS * 1000).toUTCString();
  return `${SESSION_COOKIE}=${token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${SESSION_TTL_SECONDS}; Expires=${expires}${secureFlag}`;
}

async function readApplications(env) {
  const raw = await env.PURSUIT_DATA.get(APPLICATIONS_KEY);
  if (!raw) return [];
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

async function writeApplications(env, apps) {
  await env.PURSUIT_DATA.put(APPLICATIONS_KEY, JSON.stringify(apps));
}

function toPublicEntry(app) {
  return {
    id: app.id,
    name: app.name,
    dateApplied: app.dateApplied,
  };
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const { pathname } = url;
    const method = request.method;
    const isHttps = url.protocol === 'https:';
    const secureFlag = isHttps ? '; Secure' : '';

    // Per-user public page route -> serve index.html
    if (method === 'GET' && pathname.startsWith('/p/')) {
      const assetUrl = new URL('/index.html', url.origin);
      return env.ASSETS.fetch(new Request(assetUrl, request));
    }

    // Auth endpoints
    if (method === 'GET' && pathname === '/api/auth/session') {
      const session = await getSession(request, env);
      if (!session) return jsonResponse({ authenticated: false, user: null });
      return jsonResponse({ authenticated: true, user: session });
    }

    if (method === 'POST' && pathname === '/api/auth/signup') {
      let body;
      try {
        body = await request.json();
      } catch {
        return jsonResponse({ error: 'Invalid request body' }, 400);
      }

      const name = typeof body?.name === 'string' ? body.name.trim() : '';
      const email = normalizeEmail(body?.email);
      const password = typeof body?.password === 'string' ? body.password : '';

      if (!name) {
        return jsonResponse({ error: 'Please enter your name' }, 400);
      }
      if (!isValidEmail(email)) {
        return jsonResponse({ error: 'Please enter a valid email address' }, 400);
      }
      if (password.length < 6) {
        return jsonResponse({ error: 'Password must be at least 6 characters' }, 400);
      }

      const existing = await env.PURSUIT_DATA.get(`user:${email}`);
      if (existing) {
        return jsonResponse({ error: 'An account with this email already exists' }, 409);
      }

      const { salt, hash } = await hashPassword(password);
      const user = {
        id: crypto.randomUUID(),
        name,
        email,
        salt,
        passwordHash: hash,
        createdAt: new Date().toISOString(),
      };
      await env.PURSUIT_DATA.put(`user:${email}`, JSON.stringify(user));

      const cookie = await createSessionCookie(env, user, secureFlag);
      return jsonResponse(
        {
          authenticated: true,
          user: { userId: user.id, name: user.name, email: user.email },
        },
        201,
        { 'Set-Cookie': cookie }
      );
    }

    if (method === 'POST' && pathname === '/api/auth/login') {
      let body;
      try {
        body = await request.json();
      } catch {
        return jsonResponse({ error: 'Invalid request body' }, 400);
      }

      const email = normalizeEmail(body?.email);
      const password = typeof body?.password === 'string' ? body.password : '';

      if (!email || !password) {
        return jsonResponse({ error: 'Email and password are required' }, 400);
      }

      const rawUser = await env.PURSUIT_DATA.get(`user:${email}`);
      if (!rawUser) {
        return jsonResponse({ error: 'Invalid email or password' }, 401);
      }

      const user = JSON.parse(rawUser);
      const valid = await verifyPassword(password, user.salt, user.passwordHash);
      if (!valid) {
        return jsonResponse({ error: 'Invalid email or password' }, 401);
      }

      const cookie = await createSessionCookie(env, user, secureFlag);
      return jsonResponse(
        {
          authenticated: true,
          user: { userId: user.id, name: displayNameFor(user), email: user.email },
        },
        200,
        { 'Set-Cookie': cookie }
      );
    }

    if (method === 'POST' && pathname === '/api/auth/logout') {
      const cookies = parseCookies(request.headers.get('cookie'));
      const token = cookies[SESSION_COOKIE];
      if (token) {
        await env.PURSUIT_DATA.delete(`session:${token}`);
      }
      return jsonResponse({ authenticated: false, user: null }, 200, {
        'Set-Cookie': `${SESSION_COOKIE}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0${secureFlag}`,
      });
    }

    // Public summary: only each person's display name and total count (no programme names)
    if (method === 'GET' && pathname === '/api/public/summary') {
      const apps = await readApplications(env);
      const counts = new Map();
      for (const app of apps) {
        if (!app.userId) continue;
        counts.set(app.userId, (counts.get(app.userId) || 0) + 1);
      }

      const listed = await env.PURSUIT_DATA.list({ prefix: 'user:' });
      const people = [];
      for (const key of listed.keys) {
        const raw = await env.PURSUIT_DATA.get(key.name);
        if (!raw) continue;
        try {
          const user = JSON.parse(raw);
          people.push({
            name: displayNameFor(user),
            count: counts.get(user.id) || 0,
          });
        } catch {
          // ignore malformed entry
        }
      }

      people.sort((a, b) => b.count - a.count || a.name.localeCompare(b.name));
      return jsonResponse(people);
    }

    // Public read of a specific user's applications (for /p/<userId>)
    if (method === 'GET' && pathname === '/api/applications') {
      const userId = url.searchParams.get('user');
      const apps = await readApplications(env);
      const filtered = userId ? apps.filter((item) => item.userId === userId) : apps;
      return jsonResponse(filtered.map(toPublicEntry));
    }

    // Private read of logged-in user's own applications
    if (method === 'GET' && pathname === '/api/my/applications') {
      const session = await getSession(request, env);
      if (!session) {
        return jsonResponse({ error: 'Unauthorized' }, 401);
      }
      const apps = await readApplications(env);
      const mine = apps.filter((item) => item.userId === session.userId);
      return jsonResponse(mine.map(toPublicEntry));
    }

    // Protected write endpoints
    if (method === 'POST' && pathname === '/api/applications') {
      const session = await getSession(request, env);
      if (!session) {
        return jsonResponse({ error: 'Unauthorized' }, 401);
      }
      let body;
      try {
        body = await request.json();
      } catch {
        return jsonResponse({ error: 'Invalid request body' }, 400);
      }
      const name = typeof body?.name === 'string' ? body.name.trim() : '';
      if (!name) {
        return jsonResponse({ error: 'Programme name is required' }, 400);
      }
      const apps = await readApplications(env);
      const entry = {
        id: crypto.randomUUID(),
        userId: session.userId,
        name,
        dateApplied: formatIsoDate(new Date()),
      };
      apps.unshift(entry);
      await writeApplications(env, apps);
      return jsonResponse(toPublicEntry(entry), 201);
    }

    const appMatch = pathname.match(/^\/api\/applications\/([^/]+)$/);
    if (appMatch) {
      const id = decodeURIComponent(appMatch[1]);

      if (method === 'PATCH') {
        const session = await getSession(request, env);
        if (!session) {
          return jsonResponse({ error: 'Unauthorized' }, 401);
        }
        let body;
        try {
          body = await request.json();
        } catch {
          return jsonResponse({ error: 'Invalid request body' }, 400);
        }
        const name = typeof body?.name === 'string' ? body.name.trim() : '';
        if (!name) {
          return jsonResponse({ error: 'Programme name is required' }, 400);
        }
        const apps = await readApplications(env);
        const entry = apps.find((item) => item.id === id && item.userId === session.userId);
        if (!entry) {
          return jsonResponse({ error: 'Application not found' }, 404);
        }
        entry.name = name;
        await writeApplications(env, apps);
        return jsonResponse(toPublicEntry(entry));
      }

      if (method === 'DELETE') {
        const session = await getSession(request, env);
        if (!session) {
          return jsonResponse({ error: 'Unauthorized' }, 401);
        }
        const apps = await readApplications(env);
        const index = apps.findIndex((item) => item.id === id && item.userId === session.userId);
        if (index === -1) {
          return jsonResponse({ error: 'Application not found' }, 404);
        }
        apps.splice(index, 1);
        await writeApplications(env, apps);
        return jsonResponse({ deleted: true });
      }
    }

    if (pathname.startsWith('/api/')) {
      return jsonResponse({ error: 'Not found' }, 404);
    }

    return env.ASSETS.fetch(request);
  },
};
