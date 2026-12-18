import express from 'express';
import path from 'path';
import { fileURLToPath } from 'url';
import { handleGiftcodeRequest } from './api/lib/giftcode-service.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const PORT = Number(process.env.PORT) || 3000;

const BLOCKED_STATIC_PATHS = [
  '/server.js',
  '/package.json',
  '/package-lock.json',
  '/wrangler.toml',
  '/firestore.rules',
  '/.assetsignore',
  '/.env',
  '/.env.example',
];

app.use((req, res, next) => {
  const lower = req.path.toLowerCase();
  if (
    BLOCKED_STATIC_PATHS.includes(lower) ||
    lower.startsWith('/api/lib/') ||
    lower === '/api/worker.js' ||
    lower.startsWith('/functions/') ||
    lower.startsWith('/tests/')
  ) {
    return res.status(404).send('Not found');
  }
  next();
});

// Mount /api/giftcode/* routes using the shared Cloudflare Worker handler
app.use('/api/giftcode', express.raw({ type: '*/*', limit: '64kb' }), async (req, res) => {
  try {
    const protocol = req.headers['x-forwarded-proto'] || req.protocol || 'http';
    const host = req.headers['x-forwarded-host'] || req.get('host') || `localhost:${PORT}`;
    const fullUrl = `${protocol}://${host}${req.originalUrl}`;

    const headers = new Headers();
    for (const [k, v] of Object.entries(req.headers)) {
      if (typeof v === 'string') headers.set(k, v);
      else if (Array.isArray(v)) headers.set(k, v.join(', '));
    }
    if (!headers.has('x-forwarded-for') && req.ip) {
      headers.set('x-forwarded-for', req.ip);
    }

    const hasBody = req.method !== 'GET' && req.method !== 'HEAD';
    const webRequest = new Request(fullUrl, {
      method: req.method,
      headers,
      body: hasBody && Buffer.isBuffer(req.body) && req.body.length > 0 ? req.body : undefined,
    });

    const env = {
      FIREBASE_PROJECT_ID: process.env.FIREBASE_PROJECT_ID || 'beos-34c67',
      FIREBASE_CLIENT_EMAIL: process.env.FIREBASE_CLIENT_EMAIL || '',
      FIREBASE_PRIVATE_KEY: process.env.FIREBASE_PRIVATE_KEY || '',
      FIREBASE_SERVICE_ACCOUNT: process.env.FIREBASE_SERVICE_ACCOUNT || '',
      ADMIN_UID: process.env.ADMIN_UID || '',
    };

    const webResponse = await handleGiftcodeRequest(webRequest, env);
    res.status(webResponse.status);
    webResponse.headers.forEach((value, key) => {
      res.setHeader(key, value);
    });
    const buf = Buffer.from(await webResponse.arrayBuffer());
    res.send(buf);
  } catch (err) {
    console.error('API proxy error:', err);
    res.status(500).json({ ok: false, code: 'INTERNAL_ERROR', error: 'Internal server error' });
  }
});

app.use(express.static(__dirname, { extensions: ['html'] }));

app.listen(PORT, '0.0.0.0', () => {
  console.log(`Server running on http://0.0.0.0:${PORT}`);
});
