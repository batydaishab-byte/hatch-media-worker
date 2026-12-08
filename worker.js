
const ACTIONS = {
  PRODUCT_IMAGE: {
    prefix: 'products',
    max: 1572864,
    types: ['image/webp', 'image/jpeg', 'image/jpg', 'image/png'],
    admin: false
  },
  PRODUCT_THUMBNAIL: {
    prefix: 'thumbnails',
    max: 153600,
    types: ['image/webp', 'image/jpeg', 'image/jpg', 'image/png'],
    admin: false
  },
  USER_AVATAR: {
    prefix: 'avatars',
    max: 1572864,
    types: ['image/webp', 'image/jpeg', 'image/jpg', 'image/png'],
    admin: false
  },
  BUSINESS_LOGO: {
    prefix: 'business-logos',
    max: 1572864,
    types: ['image/webp', 'image/jpeg', 'image/jpg', 'image/png'],
    admin: false
  },
  SPONSORED_AD_IMAGE: {
    prefix: 'sponsored/images',
    max: 2097152,
    types: ['image/webp', 'image/jpeg', 'image/jpg', 'image/png'],
    admin: true
  },
  SPONSORED_AD_VIDEO: {
    prefix: 'sponsored/videos',
    max: 15728640,
    types: ['video/mp4', 'video/webm'],
    admin: true,
    video: true
  }
};

let certCache = null;
let certCacheUntil = 0;

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store'
    }
  });
}

function b64url(bytes) {
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s)
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
}

function fromB64url(s) {
  const normalized = s.replace(/-/g, '+').replace(/_/g, '/');
  const raw = atob(
    normalized + '='.repeat((4 - normalized.length % 4) % 4)
  );
  return Uint8Array.from(raw, c => c.charCodeAt(0));
}

function readTlv(bytes, offset) {
  if (offset >= bytes.length) {
    throw new Error('Invalid certificate');
  }

  const tag = bytes[offset];
  let p = offset + 1;
  let len = bytes[p++];

  if (len & 0x80) {
    const count = len & 0x7f;
    if (!count || count > 4) {
      throw new Error('Invalid DER length');
    }

    len = 0;
    for (let i = 0; i < count; i++) {
      len = len * 256 + bytes[p++];
    }
  }

  const end = p + len;
  if (end > bytes.length) {
    throw new Error('Invalid DER bounds');
  }

  return {
    tag,
    start: offset,
    contentStart: p,
    end,
    next: end
  };
}

function certSpki(pem) {
  const body = pem.replace(
    /-----BEGIN CERTIFICATE-----|-----END CERTIFICATE-----|\s/g,
    ''
  );

  const der = Uint8Array.from(atob(body), c => c.charCodeAt(0));
  const outer = readTlv(der, 0);
  const tbs = readTlv(der, outer.contentStart);

  let p = tbs.contentStart;
  const item = readTlv(der, p);

  if (item.tag === 0xa0) {
    p = item.next;
  }

  for (let i = 0; i < 5; i++) {
    p = readTlv(der, p).next;
  }

  const spki = readTlv(der, p);
  return der.slice(spki.start, spki.end);
}

async function getFirebaseCerts() {
  const now = Date.now();

  if (certCache && now < certCacheUntil) {
    return certCache;
  }

  const res = await fetch(
    'https://www.googleapis.com/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com'
  );

  if (!res.ok) {
    throw new Error('Could not fetch Firebase signing certificates');
  }

  const data = await res.json();
  const cc = res.headers.get('cache-control') || '';
  const m = cc.match(/max-age=(\d+)/i);

  certCacheUntil =
    now + Math.max(60, Math.min(m ? Number(m[1]) : 3600, 21600)) * 1000;

  certCache = data;
  return data;
}

async function verifyFirebaseToken(token, projectId) {
  const parts = token.split('.');

  if (parts.length !== 3) {
    throw new Error('Invalid bearer token');
  }

  const header = JSON.parse(
    new TextDecoder().decode(fromB64url(parts[0]))
  );

  const claims = JSON.parse(
    new TextDecoder().decode(fromB64url(parts[1]))
  );

  if (header.alg !== 'RS256' || !header.kid) {
    throw new Error('Unsupported token signature');
  }

  const issuer = `https://securetoken.google.com/${projectId}`;
  const now = Math.floor(Date.now() / 1000);

  if (
    claims.aud !== projectId ||
    claims.iss !== issuer ||
    typeof claims.sub !== 'string' ||
    !claims.sub ||
    claims.sub.length > 128 ||
    !claims.exp ||
    claims.exp <= now ||
    !claims.iat ||
    claims.iat > now + 300 ||
    !claims.auth_time ||
    claims.auth_time > now + 300
  ) {
    throw new Error('Invalid or expired Firebase token');
  }

  const certs = await getFirebaseCerts();
  const pem = certs[header.kid];

  if (!pem) {
    certCache = null;
    throw new Error('Unknown Firebase signing key');
  }

  const spki = certSpki(pem);

  const key = await crypto.subtle.importKey(
    'spki',
    spki,
    {
      name: 'RSASSA-PKCS1-v1_5',
      hash: 'SHA-256'
    },
    false,
    ['verify']
  );

  const signed = new TextEncoder().encode(
    `${parts[0]}.${parts[1]}`
  );

  const valid = await crypto.subtle.verify(
    'RSASSA-PKCS1-v1_5',
    key,
    fromB64url(parts[2]),
    signed
  );

  if (!valid) {
    throw new Error('Invalid Firebase token signature');
  }

  return claims;
}

async function requireUser(request, env) {
  const auth = request.headers.get('authorization') || '';
  const match = auth.match(/^Bearer\s+(.+)$/i);

  if (!match) {
    throw Object.assign(
      new Error('Missing Firebase bearer token'),
      { status: 401 }
    );
  }

  try {
    return await verifyFirebaseToken(
      match[1],
      env.FIREBASE_PROJECT_ID || 'rare-lambda-l7cdj'
    );
  } catch (e) {
    throw Object.assign(
      new Error(e.message || 'Unauthorized'),
      { status: 401 }
    );
  }
}

async function hmacKey(secret, usages) {
  return crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    usages
  );
}

async function makeTicket(payload, secret) {
  const body = b64url(
    new TextEncoder().encode(JSON.stringify(payload))
  );

  const sig = await crypto.subtle.sign(
    'HMAC',
    await hmacKey(secret, ['sign']),
    new TextEncoder().encode(body)
  );

  return `${body}.${b64url(new Uint8Array(sig))}`;
}

async function readTicket(ticket, secret) {
  const parts = ticket.split('.');

  if (parts.length !== 2) {
    throw new Error('Invalid upload ticket');
  }

  const valid = await crypto.subtle.verify(
    'HMAC',
    await hmacKey(secret, ['verify']),
    fromB64url(parts[1]),
    new TextEncoder().encode(parts[0])
  );

  if (!valid) {
    throw new Error('Invalid upload ticket signature');
  }

  const data = JSON.parse(
    new TextDecoder().decode(fromB64url(parts[0]))
  );

  if (!data.exp || data.exp < Math.floor(Date.now() / 1000)) {
    throw new Error('Upload ticket expired');
  }

  return data;
}

function extension(type) {
  return {
    'image/webp': 'webp',
    'image/jpeg': 'jpg',
    'image/jpg': 'jpg',
    'image/png': 'png',
    'video/mp4': 'mp4',
    'video/webm': 'webm'
  }[type];
}

function safeKey(key) {
  return (
    typeof key === 'string' &&
    key.length <= 512 &&
    !key.startsWith('/') &&
    !key.includes('..') &&
    !key.includes('\\') &&
    /^[a-zA-Z0-9/_-]+\.[a-z0-9]+$/.test(key)
  );
}

async function presign(request, env, url) {
  const claims = await requireUser(request, env);

  let body;

  try {
    body = await request.json();
  } catch {
    return json({ error: 'Invalid JSON body' }, 400);
  }

  if (!body || typeof body !== 'object') {
    return json({ error: 'Invalid request body' }, 400);
  }

  if (body.provider !== 'cloudflare_r2') {
    return json({ error: 'Unsupported provider' }, 400);
  }

  const policy = ACTIONS[body.action];

  if (!policy) {
    return json({ error: 'Unsupported upload action' }, 400);
  }

  if (
    policy.admin &&
    !(claims.admin === true && claims.email_verified === true)
  ) {
    return json({ error: 'Admin approval required' }, 403);
  }

  const type = String(body.mediaType || '').toLowerCase();
  const size = Number(body.byteSize);
  const duration = Number(body.durationMs || 0);

  if (!policy.types.includes(type)) {
    return json({ error: 'Unsupported media type' }, 400);
  }

  if (
    !Number.isSafeInteger(size) ||
    size < 1 ||
    size > policy.max
  ) {
    return json({ error: 'File size exceeds policy' }, 413);
  }

  if (
    policy.video
      ? (!Number.isInteger(duration) || duration < 1 || duration > 30000)
      : duration !== 0
  ) {
    return json({ error: 'Invalid media duration' }, 400);
  }

  if (body.visibility !== 'public_cdn') {
    return json(
      { error: 'Unsupported visibility for this upload action' },
      400
    );
  }

  if (!env.HATCH_MEDIA_PUBLIC || !env.UPLOAD_SIGNING_SECRET) {
    return json(
      { error: 'Worker storage or signing secret is not configured' },
      500
    );
  }

  const uid = claims.sub;
  const uidSegment = b64url(new TextEncoder().encode(uid));

  const key =
    `${policy.prefix}/${uidSegment}/${crypto.randomUUID()}.${extension(type)}`;

  const ticket = await makeTicket(
    {
      key,
      uid,
      action: body.action,
      type,
      size,
      exp: Math.floor(Date.now() / 1000) + 300
    },
    env.UPLOAD_SIGNING_SECRET
  );

  const base = url.origin;

  return json({
    provider: 'cloudflare_r2',
    uploadUrl: `${base}/media/upload?ticket=${encodeURIComponent(ticket)}`,
    publicUrl: `${base}/media/public/${key}`,
    objectKey: key,
    contentType: type,
    requiredHeaders: {}
  });
}

async function upload(request, env, url) {
  if (request.method !== 'PUT') {
    return json({ error: 'Method not allowed' }, 405);
  }

  if (!env.HATCH_MEDIA_PUBLIC || !env.UPLOAD_SIGNING_SECRET) {
    return json(
      { error: 'Storage or signing secret is not configured' },
      500
    );
  }

  let ticket;

  try {
    ticket = await readTicket(
      url.searchParams.get('ticket') || '',
      env.UPLOAD_SIGNING_SECRET
    );
  } catch (e) {
    return json({ error: e.message }, 401);
  }

  if (!safeKey(ticket.key) || !ACTIONS[ticket.action]) {
    return json({ error: 'Invalid upload ticket data' }, 400);
  }

  const contentType = (
    request.headers.get('content-type') || ''
  ).split(';')[0].trim().toLowerCase();

  if (contentType !== ticket.type) {
    return json({ error: 'Content-Type mismatch' }, 400);
  }

  const declared = request.headers.get('content-length');

  if (declared && Number(declared) !== ticket.size) {
    return json({ error: 'Content-Length mismatch' }, 400);
  }

  const bytes = await request.arrayBuffer();

  if (
    bytes.byteLength !== ticket.size ||
    bytes.byteLength > ACTIONS[ticket.action].max
  ) {
    return json({ error: 'Uploaded size mismatch' }, 413);
  }

  await env.HATCH_MEDIA_PUBLIC.put(ticket.key, bytes, {
    httpMetadata: {
      contentType: ticket.type,
      cacheControl: 'public, max-age=31536000, immutable'
    },
    customMetadata: {
      ownerUid: ticket.uid,
      action: ticket.action
    }
  });

  return new Response(null, { status: 204 });
}

async function servePublic(request, env, url) {
  if (request.method !== 'GET' && request.method !== 'HEAD') {
    return json({ error: 'Method not allowed' }, 405);
  }

  const raw = url.pathname.slice('/media/public/'.length);

  let key;

  try {
    key = decodeURIComponent(raw);
  } catch {
    return json({ error: 'Invalid object key' }, 400);
  }

  if (!safeKey(key)) {
    return json({ error: 'Invalid object key' }, 400);
  }

  const object = await env.HATCH_MEDIA_PUBLIC.get(key);

  if (!object) {
    return json({ error: 'Media not found' }, 404);
  }

  const headers = new Headers();

  object.writeHttpMetadata(headers);

  headers.set(
    'cache-control',
    'public, max-age=31536000, immutable'
  );
  headers.set('etag', object.httpEtag);
  headers.set('x-content-type-options', 'nosniff');

  if (request.method === 'HEAD') {
    return new Response(null, { headers });
  }

  return new Response(object.body, { headers });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    try {
      if (url.pathname === '/health' && request.method === 'GET') {
        return json({
          status: 'ok',
          provider: 'cloudflare_r2',
          projectId: env.FIREBASE_PROJECT_ID || 'rare-lambda-l7cdj'
        });
      }

      if (
        url.pathname === '/media/presign-upload' &&
        request.method === 'POST'
      ) {
        return await presign(request, env, url);
      }

      if (url.pathname === '/media/upload') {
        return await upload(request, env, url);
      }

      if (url.pathname.startsWith('/media/public/')) {
        return await servePublic(request, env, url);
      }

      return json({ error: 'Not found' }, 404);
    } catch (e) {
      return json(
        { error: e.message || 'Internal server error' },
        e.status || 500
      );
    }
  }
};

