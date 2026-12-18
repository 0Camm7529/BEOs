import test from 'node:test';
import assert from 'node:assert/strict';
import { uint8ArrayToBase64Url } from '../api/lib/firebase-auth.js';
import { handleGiftcodeRequest, hashGiftcode } from '../api/lib/giftcode-service.js';
import { StoreError } from '../api/lib/firestore.js';
import { RateLimiter } from '../api/lib/rate-limit.js';

const PROJECT_ID = 'beos-34c67';
const ADMIN_UID = 'admin-uid-001';
const USER_A_UID = 'user-uid-aaa';
const USER_B_UID = 'user-uid-bbb';

// Ephemeral RSA-2048 keypair for real RS256 Firebase ID token verification tests
const rsaPair = await crypto.subtle.generateKey(
  {
    name: 'RSASSA-PKCS1-v1_5',
    modulusLength: 2048,
    publicExponent: new Uint8Array([1, 0, 1]),
    hash: 'SHA-256',
  },
  true,
  ['sign', 'verify']
);

const publicJwk = await crypto.subtle.exportKey('jwk', rsaPair.publicKey);
publicJwk.kid = 'test-key-1';
publicJwk.alg = 'RS256';
publicJwk.use = 'sig';

const jwkProvider = async () => [publicJwk];

async function signTestIdToken({ uid, email = `${uid}@beosstudio.app`, expOffsetSec = 3600, aud = PROJECT_ID }) {
  const nowSec = Math.floor(Date.now() / 1000);
  const header = uint8ArrayToBase64Url(
    new TextEncoder().encode(JSON.stringify({ alg: 'RS256', kid: 'test-key-1', typ: 'JWT' }))
  );
  const payload = uint8ArrayToBase64Url(
    new TextEncoder().encode(
      JSON.stringify({
        iss: `https://securetoken.google.com/${PROJECT_ID}`,
        aud,
        auth_time: nowSec - 10,
        user_id: uid,
        sub: uid,
        iat: nowSec - 10,
        exp: nowSec + expOffsetSec,
        email,
      })
    )
  );
  const signingInput = `${header}.${payload}`;
  const sig = new Uint8Array(
    await crypto.subtle.sign(
      'RSASSA-PKCS1-v1_5',
      rsaPair.privateKey,
      new TextEncoder().encode(signingInput)
    )
  );
  return `${signingInput}.${uint8ArrayToBase64Url(sig)}`;
}

/**
 * Atomic in-memory transactional store mirroring FirestoreRestStore semantics
 * (serializes transactions via a promise mutex and enforces exists/uniqueness checks).
 */
class AtomicInMemoryStore {
  constructor() {
    this.users = new Map();
    this.giftcodes = new Map();
    this.redemptions = new Map();
    this.txChain = Promise.resolve();
  }

  runExclusive(fn) {
    const next = this.txChain.then(fn, fn);
    this.txChain = next.catch(() => {});
    return next;
  }

  async getUserCoins(uid) {
    return this.users.get(uid)?.coins ?? 0;
  }

  async createGiftcode(codeId, data) {
    if (this.giftcodes.has(codeId)) {
      throw new StoreError('Giftcode already exists', 'CODE_ALREADY_EXISTS', 409);
    }
    const doc = { id: codeId, ...structuredClone(data) };
    this.giftcodes.set(codeId, doc);
    return structuredClone(doc);
  }

  async getGiftcode(codeId) {
    const doc = this.giftcodes.get(codeId);
    return doc ? structuredClone(doc) : null;
  }

  async updateGiftcode(codeId, patchData) {
    const doc = this.giftcodes.get(codeId);
    if (!doc) throw new StoreError('Giftcode not found', 'CODE_NOT_FOUND', 404);
    const updated = { ...doc, ...structuredClone(patchData) };
    this.giftcodes.set(codeId, updated);
    return structuredClone(updated);
  }

  async listGiftcodes() {
    return Array.from(this.giftcodes.values()).map((d) => structuredClone(d));
  }

  async listRedemptions() {
    return Array.from(this.redemptions.values()).map((d) => structuredClone(d));
  }

  async redeemGiftcodeTransaction({ codeId, normalizedCode, uid, userEmail, nowMs }) {
    // Yield microtask before locking to expose race conditions if serialization were missing
    await Promise.resolve();
    return this.runExclusive(async () => {
      const giftcode = this.giftcodes.get(codeId);
      if (!giftcode) {
        throw new StoreError('Giftcode không tồn tại.', 'CODE_NOT_FOUND', 404);
      }
      if (giftcode.active !== true) {
        throw new StoreError('Giftcode hiện đang bị khóa hoặc vô hiệu hóa.', 'CODE_DISABLED', 400);
      }
      if (giftcode.expiresAt && Date.parse(giftcode.expiresAt) <= nowMs) {
        throw new StoreError('Giftcode đã hết hạn sử dụng.', 'CODE_EXPIRED', 400);
      }
      if (giftcode.type === 'personal' && giftcode.targetUid !== uid) {
        throw new StoreError('Giftcode này chỉ dành riêng cho tài khoản khác.', 'CODE_NOT_FOR_USER', 403);
      }
      const redemptionId = `${codeId}_${uid}`;
      if (this.redemptions.has(redemptionId)) {
        throw new StoreError('Bạn đã sử dụng Giftcode này rồi.', 'ALREADY_REDEEMED', 409);
      }
      const maxUses = giftcode.type === 'personal' ? 1 : giftcode.maxUses;
      if (maxUses !== null && maxUses !== undefined && giftcode.usedCount >= maxUses) {
        throw new StoreError('Giftcode đã hết lượt sử dụng.', 'CODE_EXHAUSTED', 400);
      }

      const existingUser = this.users.get(uid) || { coins: 0, displayName: 'Tester' };
      const previousCoins = Number(existingUser.coins) || 0;
      const newCoins = previousCoins + giftcode.reward;
      const nowIso = new Date(nowMs).toISOString();

      giftcode.usedCount += 1;
      giftcode.updatedAt = nowIso;

      this.redemptions.set(redemptionId, {
        id: redemptionId,
        codeId,
        code: giftcode.code || normalizedCode,
        type: giftcode.type,
        uid,
        userEmail,
        reward: giftcode.reward,
        redeemedAt: nowIso,
      });

      this.users.set(uid, {
        ...existingUser,
        coins: newCoins,
        updatedAt: nowIso,
      });

      return {
        reward: giftcode.reward,
        coins: newCoins,
        previousCoins,
        code: giftcode.code || normalizedCode,
        type: giftcode.type,
        redeemedAt: nowIso,
      };
    });
  }

  async spendCoinsForExamTransaction({ uid, cost = 5, nowMs = Date.now() }) {
    await Promise.resolve();
    return this.runExclusive(async () => {
      const existingUser = this.users.get(uid);
      const currentCoins = existingUser ? Number(existingUser.coins) || 0 : 0;
      if (!existingUser || currentCoins < cost) {
        throw new StoreError(
          `Bạn cần ít nhất ${cost} coins để vào làm bài (hiện có ${currentCoins} coins).`,
          'INSUFFICIENT_COINS',
          400
        );
      }

      const newCoins = currentCoins - cost;
      const nowIso = new Date(nowMs).toISOString();
      this.users.set(uid, {
        ...existingUser,
        coins: newCoins,
        updatedAt: nowIso,
      });

      return {
        fee: cost,
        coins: newCoins,
        previousCoins: currentCoins,
        updatedAt: nowIso,
      };
    });
  }
}

function createHarness() {
  const store = new AtomicInMemoryStore();
  // Seed existing user A with 50 coins and profile data to verify preservation
  store.users.set(USER_A_UID, { coins: 50, nickname: 'BeoPlayerA' });
  const rateLimiter = new RateLimiter();
  const env = {
    FIREBASE_PROJECT_ID: PROJECT_ID,
    ADMIN_UID,
  };

  async function callApi(path, { method = 'GET', token = null, body = null, ip = '127.0.0.1', nowMs } = {}) {
    const headers = { 'x-forwarded-for': ip };
    if (token) headers['Authorization'] = `Bearer ${token}`;
    if (body !== null) headers['Content-Type'] = 'application/json';

    const req = new Request(`https://beos.example${path}`, {
      method,
      headers,
      body: body !== null ? JSON.stringify(body) : undefined,
    });

    const res = await handleGiftcodeRequest(req, env, {
      store,
      jwkProvider,
      rateLimiter,
      nowMs,
    });
    const data = await res.json();
    return { status: res.status, data };
  }

  return { store, callApi, rateLimiter };
}

test('1. Unauthenticated requests are rejected with 401', async () => {
  const { callApi } = createHarness();
  const r1 = await callApi('/api/giftcode/redeem', { method: 'POST', body: { code: 'WELCOME' } });
  assert.equal(r1.status, 401);
  assert.equal(r1.data.code, 'MISSING_TOKEN');

  const r2 = await callApi('/api/giftcode/list', { method: 'GET' });
  assert.equal(r2.status, 401);

  const expiredToken = await signTestIdToken({ uid: USER_A_UID, expOffsetSec: -60 });
  const r3 = await callApi('/api/giftcode/redeem', {
    method: 'POST',
    token: expiredToken,
    body: { code: 'WELCOME' },
  });
  assert.equal(r3.status, 401);
  assert.equal(r3.data.code, 'TOKEN_EXPIRED');
});

test('2. Regular user cannot call admin endpoints (403 FORBIDDEN)', async () => {
  const { callApi } = createHarness();
  const userToken = await signTestIdToken({ uid: USER_A_UID });

  for (const [method, path, body] of [
    ['POST', '/api/giftcode/create', { code: 'HACK', type: 'shared', reward: 999 }],
    ['GET', '/api/giftcode/list', null],
    ['POST', '/api/giftcode/update', { codeId: 'abc', reward: 999 }],
    ['POST', '/api/giftcode/disable', { codeId: 'abc' }],
    ['GET', '/api/giftcode/history', null],
  ]) {
    const res = await callApi(path, { method, token: userToken, body });
    assert.equal(res.status, 403, `${method} ${path} must reject non-admin`);
    assert.equal(res.data.code, 'FORBIDDEN');
  }
});

test('3. Valid shared giftcode redemption updates Coins accurately & blocks re-redemption', async () => {
  const { store, callApi } = createHarness();
  const adminToken = await signTestIdToken({ uid: ADMIN_UID });
  const userAToken = await signTestIdToken({ uid: USER_A_UID });

  const createRes = await callApi('/api/giftcode/create', {
    method: 'POST',
    token: adminToken,
    body: { code: ' beos2026 ', type: 'shared', reward: 150, maxUses: 5 },
  });
  assert.equal(createRes.status, 201);
  assert.equal(createRes.data.giftcode.code, 'BEOS2026');

  // Check coins before
  assert.equal(await store.getUserCoins(USER_A_UID), 50);

  // Redeem with lowercase & whitespace (normalization check)
  const redeemRes = await callApi('/api/giftcode/redeem', {
    method: 'POST',
    token: userAToken,
    body: { code: '  beos2026  ' },
  });
  assert.equal(redeemRes.status, 200);
  assert.equal(redeemRes.data.ok, true);
  assert.equal(redeemRes.data.reward, 150);
  assert.equal(redeemRes.data.coins, 200);

  // Verify existing profile field preserved & coins updated
  assert.equal(store.users.get(USER_A_UID).coins, 200);
  assert.equal(store.users.get(USER_A_UID).nickname, 'BeoPlayerA');

  // Re-redeem same code by same user -> 409 ALREADY_REDEEMED
  const dupRes = await callApi('/api/giftcode/redeem', {
    method: 'POST',
    token: userAToken,
    body: { code: 'BEOS2026' },
  });
  assert.equal(dupRes.status, 409);
  assert.equal(dupRes.data.code, 'ALREADY_REDEEMED');
  assert.equal(await store.getUserCoins(USER_A_UID), 200);
});

test('4. Non-existent, expired, locked/re-opened giftcodes behave properly', async () => {
  const { callApi } = createHarness();
  const adminToken = await signTestIdToken({ uid: ADMIN_UID });
  const userToken = await signTestIdToken({ uid: USER_A_UID });

  // Non-existent
  const missingRes = await callApi('/api/giftcode/redeem', {
    method: 'POST',
    token: userToken,
    body: { code: 'NO_SUCH_CODE' },
  });
  assert.equal(missingRes.status, 404);
  assert.equal(missingRes.data.code, 'CODE_NOT_FOUND');

  // Expired
  await callApi('/api/giftcode/create', {
    method: 'POST',
    token: adminToken,
    body: {
      code: 'EXPIRED1',
      type: 'shared',
      reward: 100,
      expiresAt: new Date(Date.now() - 60_000).toISOString(),
    },
  });
  const expRes = await callApi('/api/giftcode/redeem', {
    method: 'POST',
    token: userToken,
    body: { code: 'EXPIRED1' },
  });
  assert.equal(expRes.status, 400);
  assert.equal(expRes.data.code, 'CODE_EXPIRED');

  // Locked via disable & unlocked via update
  const cLocked = await callApi('/api/giftcode/create', {
    method: 'POST',
    token: adminToken,
    body: { code: 'LOCKME', type: 'shared', reward: 75, active: true },
  });
  const codeId = cLocked.data.giftcode.id;

  const disRes = await callApi('/api/giftcode/disable', {
    method: 'POST',
    token: adminToken,
    body: { codeId },
  });
  assert.equal(disRes.status, 200);
  assert.equal(disRes.data.giftcode.status, 'locked');

  const lockedRedeem = await callApi('/api/giftcode/redeem', {
    method: 'POST',
    token: userToken,
    body: { code: 'LOCKME' },
  });
  assert.equal(lockedRedeem.status, 400);
  assert.equal(lockedRedeem.data.code, 'CODE_DISABLED');

  // Re-open via update
  await callApi('/api/giftcode/update', {
    method: 'POST',
    token: adminToken,
    body: { codeId, active: true },
  });
  const unlockedRedeem = await callApi('/api/giftcode/redeem', {
    method: 'POST',
    token: userToken,
    body: { code: 'LOCKME' },
  });
  assert.equal(unlockedRedeem.status, 200);
  assert.equal(unlockedRedeem.data.coins, 125);
});

test('5. Personal giftcode allows only targetUid and blocks other users', async () => {
  const { store, callApi } = createHarness();
  const adminToken = await signTestIdToken({ uid: ADMIN_UID });
  const userAToken = await signTestIdToken({ uid: USER_A_UID });
  const userBToken = await signTestIdToken({ uid: USER_B_UID });

  await callApi('/api/giftcode/create', {
    method: 'POST',
    token: adminToken,
    body: {
      code: 'VIP-FOR-B',
      type: 'personal',
      targetUid: USER_B_UID,
      reward: 300,
    },
  });

  // User A attempts to redeem User B's personal code
  const wrongUserRes = await callApi('/api/giftcode/redeem', {
    method: 'POST',
    token: userAToken,
    body: { code: 'VIP-FOR-B' },
  });
  assert.equal(wrongUserRes.status, 403);
  assert.equal(wrongUserRes.data.code, 'CODE_NOT_FOR_USER');
  assert.equal(await store.getUserCoins(USER_A_UID), 50);

  // User B redeems successfully (even starting with no prior users/{uid} doc)
  const rightUserRes = await callApi('/api/giftcode/redeem', {
    method: 'POST',
    token: userBToken,
    body: { code: 'VIP-FOR-B' },
  });
  assert.equal(rightUserRes.status, 200);
  assert.equal(rightUserRes.data.coins, 300);
  assert.equal(await store.getUserCoins(USER_B_UID), 300);
});

test('6. Max uses limit & concurrent redemption race protection', async () => {
  const { store, callApi } = createHarness();
  const adminToken = await signTestIdToken({ uid: ADMIN_UID });
  const userAToken = await signTestIdToken({ uid: USER_A_UID });

  await callApi('/api/giftcode/create', {
    method: 'POST',
    token: adminToken,
    body: { code: 'RACE-SAME-USER', type: 'shared', reward: 100, maxUses: 10 },
  });

  // Same user sends 5 concurrent requests simultaneously
  const sameUserAttempts = await Promise.all(
    Array.from({ length: 5 }, (_, idx) =>
      callApi('/api/giftcode/redeem', {
        method: 'POST',
        token: userAToken,
        body: { code: 'RACE-SAME-USER' },
        ip: `10.0.0.${idx + 1}`,
      })
    )
  );
  const sameSuccesses = sameUserAttempts.filter((r) => r.status === 200);
  assert.equal(sameSuccesses.length, 1, 'Only 1 concurrent redemption by same user may succeed');
  assert.equal(await store.getUserCoins(USER_A_UID), 150);

  // 5 different users concurrently race for a shared code with maxUses: 2
  await callApi('/api/giftcode/create', {
    method: 'POST',
    token: adminToken,
    body: { code: 'LIMITED-2', type: 'shared', reward: 40, maxUses: 2 },
  });

  const userTokens = await Promise.all(
    ['u1', 'u2', 'u3', 'u4', 'u5'].map((uid) => signTestIdToken({ uid }))
  );

  const multiAttempts = await Promise.all(
    userTokens.map((tok, idx) =>
      callApi('/api/giftcode/redeem', {
        method: 'POST',
        token: tok,
        body: { code: 'LIMITED-2' },
        ip: `10.0.1.${idx + 1}`,
      })
    )
  );

  const multiSuccesses = multiAttempts.filter((r) => r.status === 200);
  const multiExhausted = multiAttempts.filter((r) => r.data.code === 'CODE_EXHAUSTED');
  assert.equal(multiSuccesses.length, 2, 'Exactly 2 users should succeed for maxUses=2');
  assert.equal(multiExhausted.length, 3, 'Remaining 3 users should get CODE_EXHAUSTED');

  const codeHash = await hashGiftcode('LIMITED-2');
  assert.equal(store.giftcodes.get(codeHash).usedCount, 2);

  // Verify admin list stats & history
  const listRes = await callApi('/api/giftcode/list', { token: adminToken });
  assert.equal(listRes.status, 200);
  assert.equal(listRes.data.stats.totalCodes, 2);
  assert.equal(listRes.data.stats.totalRedemptions, 3);
  assert.equal(listRes.data.stats.totalCoinsDistributed, 180);

  const histRes = await callApi('/api/giftcode/history', { token: adminToken });
  assert.equal(histRes.status, 200);
  assert.equal(histRes.data.history.length, 3);
});

test('7. Rate limiting blocks excessive redeem attempts (429 RATE_LIMITED)', async () => {
  const { callApi } = createHarness();
  const userToken = await signTestIdToken({ uid: USER_A_UID });
  const nowMs = Date.now();

  for (let i = 0; i < 10; i++) {
    const res = await callApi('/api/giftcode/redeem', {
      method: 'POST',
      token: userToken,
      body: { code: `BAD_${i}` },
      nowMs,
    });
    assert.equal(res.status, 404);
  }

  const blocked = await callApi('/api/giftcode/redeem', {
    method: 'POST',
    token: userToken,
    body: { code: 'BAD_11' },
    nowMs,
  });
  assert.equal(blocked.status, 429);
  assert.equal(blocked.data.code, 'RATE_LIMITED');
});

test('8. /api/giftcode/me identifies Admin vs regular user accurately', async () => {
  const { callApi } = createHarness();
  const adminToken = await signTestIdToken({ uid: ADMIN_UID });
  const userToken = await signTestIdToken({ uid: USER_A_UID });

  const adminMe = await callApi('/api/giftcode/me', { token: adminToken });
  assert.equal(adminMe.status, 200);
  assert.equal(adminMe.data.isAdmin, true);

  const userMe = await callApi('/api/giftcode/me', { token: userToken });
  assert.equal(userMe.status, 200);
  assert.equal(userMe.data.isAdmin, false);
});

test('9. /api/giftcode/enter-exam deducts 5 coins atomically and blocks insufficient/concurrent double-spend', async () => {
  const { store, callApi } = createHarness();
  // Set USER_A_UID balance to exactly 5 coins
  store.users.set(USER_A_UID, { coins: 5, nickname: 'BeoPlayerA' });
  const userAToken = await signTestIdToken({ uid: USER_A_UID });
  const userBToken = await signTestIdToken({ uid: USER_B_UID });

  // User B has 0 coins -> rejected
  const insufficientRes = await callApi('/api/giftcode/enter-exam', {
    method: 'POST',
    token: userBToken,
    body: { subject: 'tinhoc_hk1' },
  });
  assert.equal(insufficientRes.status, 400);
  assert.equal(insufficientRes.data.code, 'INSUFFICIENT_COINS');

  // Invalid subject -> 400
  const invalidSubRes = await callApi('/api/giftcode/enter-exam', {
    method: 'POST',
    token: userAToken,
    body: { subject: 'invalid_subject' },
  });
  assert.equal(invalidSubRes.status, 400);
  assert.equal(invalidSubRes.data.code, 'INVALID_SUBJECT');

  // Two concurrent attempts when USER_A_UID has exactly 5 coins -> only 1 succeeds
  const [r1, r2] = await Promise.all([
    callApi('/api/giftcode/enter-exam', {
      method: 'POST',
      token: userAToken,
      body: { subject: 'lichsu_hk1' },
      ip: '10.0.2.1',
    }),
    callApi('/api/giftcode/enter-exam', {
      method: 'POST',
      token: userAToken,
      body: { subject: 'tinhoc_hk1' },
      ip: '10.0.2.2',
    }),
  ]);

  const successes = [r1, r2].filter((r) => r.status === 200);
  const failures = [r1, r2].filter((r) => r.data.code === 'INSUFFICIENT_COINS');
  assert.equal(successes.length, 1);
  assert.equal(failures.length, 1);
  assert.equal(successes[0].data.fee, 5);
  assert.equal(successes[0].data.coins, 0);
  assert.equal(await store.getUserCoins(USER_A_UID), 0);
  assert.equal(store.users.get(USER_A_UID).nickname, 'BeoPlayerA');
});
