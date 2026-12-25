const PASSWORD = 'pursuit';
const SESSION_COOKIE = 'pursuit_session';
const SESSION_TTL_SECONDS = 60 * 60 * 24 * 7; // 7 days
const APPLICATIONS_KEY = 'applications';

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

function verifyPassword(input) {
  if (typeof input !== 'string') return false;
  const enc = new TextEncoder();
  const a = enc.encode(input);
  const b = enc.encode(PASSWORD);
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

function generateToken() {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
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

async function isAuthenticated(request, env) {
  const cookies = parseCookies(request.headers.get('cookie'));
  const token = cookies[SESSION_COOKIE];
  if (!token) return false;
  const active = await env.PURSUIT_DATA.get(`session:${token}`);
  return active === '1';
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

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const { pathname } = url;
    const method = request.method;
    const isHttps = url.protocol === 'https:';
    const secureFlag = isHttps ? '; Secure' : '';

    // Auth endpoints
    if (method === 'GET' && pathname === '/api/auth/session') {
      const authenticated = await isAuthenticated(request, env);
      return jsonResponse({ authenticated });
    }

    if (method === 'POST' && pathname === '/api/auth/login') {
      let body;
      try {
        body = await request.json();
      } catch {
        return jsonResponse({ error: 'Invalid request body' }, 400);
      }
      if (!verifyPassword(body?.password)) {
        return jsonResponse({ error: 'Incorrect password' }, 401);
      }
      const token = generateToken();
      await env.PURSUIT_DATA.put(`session:${token}`, '1', {
        expirationTtl: SESSION_TTL_SECONDS,
      });
      return jsonResponse({ authenticated: true }, 200, {
        'Set-Cookie': `${SESSION_COOKIE}=${token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${SESSION_TTL_SECONDS}${secureFlag}`,
      });
    }

    if (method === 'POST' && pathname === '/api/auth/logout') {
      const cookies = parseCookies(request.headers.get('cookie'));
      const token = cookies[SESSION_COOKIE];
      if (token) {
        await env.PURSUIT_DATA.delete(`session:${token}`);
      }
      return jsonResponse({ authenticated: false }, 200, {
        'Set-Cookie': `${SESSION_COOKIE}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0${secureFlag}`,
      });
    }

    // Public read of applications
    if (method === 'GET' && pathname === '/api/applications') {
      const apps = await readApplications(env);
      return jsonResponse(apps);
    }

    // Protected write endpoints
    if (method === 'POST' && pathname === '/api/applications') {
      if (!(await isAuthenticated(request, env))) {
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
        name,
        dateApplied: formatIsoDate(new Date()),
      };
      apps.unshift(entry);
      await writeApplications(env, apps);
      return jsonResponse(entry, 201);
    }

    const appMatch = pathname.match(/^\/api\/applications\/([^/]+)$/);
    if (appMatch) {
      const id = decodeURIComponent(appMatch[1]);

      if (method === 'PATCH') {
        if (!(await isAuthenticated(request, env))) {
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
        const entry = apps.find((item) => item.id === id);
        if (!entry) {
          return jsonResponse({ error: 'Application not found' }, 404);
        }
        entry.name = name;
        await writeApplications(env, apps);
        return jsonResponse(entry);
      }

      if (method === 'DELETE') {
        if (!(await isAuthenticated(request, env))) {
          return jsonResponse({ error: 'Unauthorized' }, 401);
        }
        const apps = await readApplications(env);
        const index = apps.findIndex((item) => item.id === id);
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
