const FIREBASE_JWK_URL =
  'https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com';

let cachedJwks = null;
let cachedJwksExpiresAt = 0;

export function base64UrlToUint8Array(base64Url) {
  const padded = base64Url
    .replace(/-/g, '+')
    .replace(/_/g, '/')
    .padEnd(Math.ceil(base64Url.length / 4) * 4, '=');
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export function uint8ArrayToBase64Url(bytes) {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function decodeJwtPart(part) {
  const bytes = base64UrlToUint8Array(part);
  const jsonStr = new TextDecoder().decode(bytes);
  return JSON.parse(jsonStr);
}

function parseMaxAge(cacheControl) {
  if (!cacheControl) return 300;
  const match = cacheControl.match(/max-age=(\d+)/i);
  if (!match) return 300;
  const seconds = Number(match[1]);
  return Number.isFinite(seconds) && seconds > 0 ? seconds : 300;
}

async function fetchFirebaseJwks(forceRefresh = false) {
  const now = Date.now();
  if (!forceRefresh && cachedJwks && now < cachedJwksExpiresAt) {
    return cachedJwks;
  }

  const res = await fetch(FIREBASE_JWK_URL);
  if (!res.ok) {
    throw new Error('Failed to fetch Firebase public keys');
  }

  const data = await res.json();
  if (!data || !Array.isArray(data.keys)) {
    throw new Error('Invalid Firebase JWK response');
  }

  const maxAge = parseMaxAge(res.headers.get('cache-control'));
  cachedJwks = data.keys;
  cachedJwksExpiresAt = now + maxAge * 1000;
  return cachedJwks;
}

export class AuthError extends Error {
  constructor(message, code = 'UNAUTHORIZED', status = 401) {
    super(message);
    this.name = 'AuthError';
    this.code = code;
    this.status = status;
  }
}

/**
 * Verifies a Firebase ID Token (RS256) using Web Crypto API.
 * Optionally accepts custom jwkProvider and nowSeconds for isolated unit testing.
 */
export async function verifyFirebaseIdToken(token, projectId, options = {}) {
  if (!token || typeof token !== 'string') {
    throw new AuthError('Missing authentication token', 'MISSING_TOKEN', 401);
  }
  if (!projectId || typeof projectId !== 'string') {
    throw new AuthError('Authentication verifier is not configured', 'SERVER_CONFIG_ERROR', 503);
  }

  const parts = token.split('.');
  if (parts.length !== 3) {
    throw new AuthError('Invalid authentication token format', 'INVALID_TOKEN', 401);
  }

  let header;
  let payload;
  try {
    header = decodeJwtPart(parts[0]);
    payload = decodeJwtPart(parts[1]);
  } catch {
    throw new AuthError('Malformed authentication token', 'INVALID_TOKEN', 401);
  }

  if (header.alg !== 'RS256' || !header.kid || typeof header.kid !== 'string') {
    throw new AuthError('Unsupported token signature algorithm', 'INVALID_TOKEN', 401);
  }

  const jwkProvider = options.jwkProvider || fetchFirebaseJwks;
  let keys = await jwkProvider(false);
  let jwk = keys.find((k) => k.kid === header.kid);

  if (!jwk && !options.jwkProvider) {
    keys = await jwkProvider(true);
    jwk = keys.find((k) => k.kid === header.kid);
  }

  if (!jwk) {
    throw new AuthError('Token signing key not found', 'INVALID_TOKEN', 401);
  }

  let cryptoKey;
  try {
    cryptoKey = await crypto.subtle.importKey(
      'jwk',
      jwk,
      { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
      false,
      ['verify']
    );
  } catch {
    throw new AuthError('Unable to verify token key', 'INVALID_TOKEN', 401);
  }

  const signingInput = new TextEncoder().encode(`${parts[0]}.${parts[1]}`);
  let signature;
  try {
    signature = base64UrlToUint8Array(parts[2]);
  } catch {
    throw new AuthError('Invalid token signature encoding', 'INVALID_TOKEN', 401);
  }

  const verified = await crypto.subtle.verify(
    'RSASSA-PKCS1-v1_5',
    cryptoKey,
    signature,
    signingInput
  );

  if (!verified) {
    throw new AuthError('Invalid token signature', 'INVALID_TOKEN', 401);
  }

  const now =
    typeof options.nowSeconds === 'number'
      ? options.nowSeconds
      : Math.floor(Date.now() / 1000);
  const expectedIssuer = `https://securetoken.google.com/${projectId}`;

  if (payload.aud !== projectId) {
    throw new AuthError('Invalid token audience', 'INVALID_TOKEN', 401);
  }
  if (payload.iss !== expectedIssuer) {
    throw new AuthError('Invalid token issuer', 'INVALID_TOKEN', 401);
  }
  if (typeof payload.sub !== 'string' || !payload.sub.trim() || payload.sub.length > 128) {
    throw new AuthError('Invalid token subject', 'INVALID_TOKEN', 401);
  }
  if (typeof payload.exp !== 'number' || payload.exp <= now) {
    throw new AuthError('Authentication token has expired', 'TOKEN_EXPIRED', 401);
  }
  if (typeof payload.iat !== 'number' || payload.iat > now + 60) {
    throw new AuthError('Invalid token issued-at time', 'INVALID_TOKEN', 401);
  }
  if (typeof payload.auth_time !== 'number' || payload.auth_time > now + 60) {
    throw new AuthError('Invalid token auth time', 'INVALID_TOKEN', 401);
  }

  return {
    uid: payload.sub,
    email: typeof payload.email === 'string' ? payload.email : null,
    name: typeof payload.name === 'string' ? payload.name : null,
    emailVerified: payload.email_verified === true,
    signInProvider:
      payload.firebase && typeof payload.firebase.sign_in_provider === 'string'
        ? payload.firebase.sign_in_provider
        : null,
  };
}
