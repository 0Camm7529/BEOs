import { handleGiftcodeRequest } from './lib/giftcode-service.js';

const BLOCKED_STATIC_PREFIXES = [
  '/api/',
  '/functions/',
  '/tests/',
  '/wrangler.toml',
  '/firestore.rules',
  '/server.js',
  '/package.json',
  '/package-lock.json',
  '/.env',
  '/.assetsignore',
];

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const pathname = url.pathname;

    if (pathname.startsWith('/api/giftcode')) {
      return handleGiftcodeRequest(request, env);
    }

    const lowerPath = pathname.toLowerCase();
    if (BLOCKED_STATIC_PREFIXES.some((prefix) => lowerPath === prefix || lowerPath.startsWith(prefix))) {
      return new Response('Not found', { status: 404 });
    }

    if (env.ASSETS) {
      return env.ASSETS.fetch(request);
    }

    return new Response('Not found', { status: 404 });
  },
};
