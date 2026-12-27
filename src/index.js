export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    // Hanya layani path /izin-ip
    if (url.pathname !== '/izin-ip' && url.pathname !== '/izin-ip/') {
      return jsonResp({ ok: false, error: 'not found' }, 404);
    }

    // Hanya izinkan GET
    if (request.method !== 'GET') {
      return jsonResp({ ok: false, error: 'method not allowed' }, 405);
    }

    // ---- Auth (opsional) ----
    if (env.API_PASSWORD) {
      if (!checkAuth(request, url, env.API_PASSWORD)) {
        return new Response(
          JSON.stringify({ ok: false, error: 'unauthorized' }),
          {
            status: 401,
            headers: {
              'Content-Type': 'application/json',
              'WWW-Authenticate': 'Basic realm="izin-ip", charset="UTF-8"',
              'Cache-Control': 'no-store'
            }
          }
        );
      }
    }

    // ---- Mode spesifik user ----
    const userParam = url.searchParams.get('user');
    if (userParam) {
      const username = userParam.toLowerCase().trim();
      if (!username) {
        return jsonResp({ ok: false, error: 'parameter user kosong' }, 400);
      }

      const data = await env.IZIN_KV.get(`user:${username}`, { type: 'json' });
      if (!data) {
        return jsonResp({ ok: false, error: 'user not found', username }, 404);
      }
      return jsonResp({ ok: true, data });
    }

    // ---- Mode list semua ----
    const keys = [];
    let cursor = null;
    for (;;) {
      const opts = { prefix: 'user:', limit: 1000 };
      if (cursor) opts.cursor = cursor;
      const res = await env.IZIN_KV.list(opts);
      keys.push(...res.keys);
      if (res.list_complete) break;
      cursor = res.cursor;
    }

    const values = await Promise.all(
      keys.map((k) => env.IZIN_KV.get(k.name, { type: 'json' }))
    );
    const data = values.filter(Boolean);

    // Urutkan berdasarkan exp_date naik (paling cepat expired di atas)
    data.sort((a, b) => (a.exp_date || '').localeCompare(b.exp_date || ''));

    return jsonResp({ ok: true, count: data.length, data });
  }
};

function checkAuth(request, url, password) {
  // 1) Query param ?password=xxx  (praktis untuk curl/API)
  const qp = url.searchParams.get('password');
  if (qp && timingSafeEqual(qp, password)) return true;

  // 2) Basic Auth header (untuk browser)
  const auth = request.headers.get('Authorization') || '';
  if (auth.startsWith('Basic ')) {
    try {
      const decoded = atob(auth.slice(6));
      const idx = decoded.indexOf(':');
      const pass = idx >= 0 ? decoded.slice(idx + 1) : '';
      return timingSafeEqual(pass, password);
    } catch {
      return false;
    }
  }
  return false;
}

// Perbandingan waktu-konstan sederhana (mitigasi timing attack)
function timingSafeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

function jsonResp(data, status = 200) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff'
    }
  });
}
