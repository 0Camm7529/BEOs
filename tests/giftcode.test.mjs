import test from 'node:test';
import assert from 'node:assert/strict';
import { uint8ArrayToBase64Url } from '../api/lib/firebase-auth.js';
import { handleGiftcodeRequest, hashGiftcode } from '../api/lib/giftcode-service.js';
import {
  StoreError,
  DEFAULT_STARTER_COINS,
  MAX_STARTER_GRANTS_PER_IP_24H,
  STARTER_IP_WINDOW_MS,
  DAY_MS,
  VIP_PLANS,
  resolveVipState,
} from '../api/lib/firestore.js';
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
    this.starterGuards = new Map();
    this.examTickets = new Map();
    this.vipExchanges = new Map();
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

  async ensureUserInitialized({
    uid,
    userEmail = null,
    ipHash = null,
    deviceHash = null,
    nowMs = Date.now(),
    starterCoins = DEFAULT_STARTER_COINS,
    maxPerIpWindow = MAX_STARTER_GRANTS_PER_IP_24H,
    ipWindowMs = STARTER_IP_WINDOW_MS,
  }) {
    await Promise.resolve();
    return this.runExclusive(async () => {
      const existing = this.users.get(uid);
      if (existing) {
        return {
          coins: Number.isFinite(Number(existing.coins)) ? Number(existing.coins) : 0,
          vipUntil: typeof existing.vipUntil === 'string' ? existing.vipUntil : null,
          created: false,
          starterBonusGranted: false,
          starterBonusReason: null,
        };
      }

      const ipKey = ipHash ? `ip_${ipHash}` : null;
      const devKey = deviceHash ? `dev_${deviceHash}` : null;
      const ipGuard = ipKey ? this.starterGuards.get(ipKey) : null;
      const devGuard = devKey ? this.starterGuards.get(devKey) : null;

      let grantCoins = starterCoins;
      let starterBonusGranted = true;
      let starterBonusReason = null;

      if (devGuard) {
        grantCoins = 0;
        starterBonusGranted = false;
        starterBonusReason = 'DEVICE_ALREADY_CLAIMED';
      }

      let nextIpCount = 1;
      let nextIpWindowStartMs = nowMs;
      if (ipGuard) {
        if (nowMs - ipGuard.windowStartMs < ipWindowMs) {
          nextIpWindowStartMs = ipGuard.windowStartMs;
          if (ipGuard.count >= maxPerIpWindow && starterBonusGranted) {
            grantCoins = 0;
            starterBonusGranted = false;
            starterBonusReason = 'IP_QUOTA_REACHED';
          }
          nextIpCount = starterBonusGranted ? ipGuard.count + 1 : ipGuard.count;
        }
      }

      const nowIso = new Date(nowMs).toISOString();
      this.users.set(uid, {
        coins: grantCoins,
        starterCoins: grantCoins,
        starterCoinsGranted: starterBonusGranted,
        starterBonusReason,
        email: userEmail || null,
        createdAt: nowIso,
        updatedAt: nowIso,
      });

      if (starterBonusGranted) {
        if (ipKey) {
          this.starterGuards.set(ipKey, {
            count: nextIpCount,
            windowStartMs: nextIpWindowStartMs,
            lastUid: uid,
            updatedAt: nowIso,
          });
        }
        if (devKey && !devGuard) {
          this.starterGuards.set(devKey, {
            claimedByUid: uid,
            claimedAt: nowIso,
          });
        }
      }

      return {
        coins: grantCoins,
        vipUntil: null,
        created: true,
        starterBonusGranted,
        starterBonusReason,
      };
    });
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

      const existingUser = this.users.get(uid);
      const previousCoins = existingUser ? Number(existingUser.coins) || 0 : 0;
      const existingVip = resolveVipState(existingUser?.vipUntil, nowMs);
      const nowIso = new Date(nowMs).toISOString();
      const rewardType = giftcode.rewardType === 'vip' ? 'vip' : 'coins';

      if (rewardType === 'vip') {
        const vipDays = Math.floor(Number(giftcode.vipDays) || 0);
        if (vipDays < 1 || vipDays > 365) {
          throw new StoreError('Giftcode VIP không hợp lệ.', 'INVALID_VIP_DAYS', 400);
        }
        const baseMs = existingVip.isVip ? Date.parse(existingVip.vipUntil) : nowMs;
        const newVipUntil = new Date(baseMs + vipDays * DAY_MS).toISOString();

        giftcode.usedCount += 1;
        giftcode.updatedAt = nowIso;

        this.redemptions.set(redemptionId, {
          id: redemptionId,
          codeId,
          code: giftcode.code || normalizedCode,
          type: giftcode.type,
          rewardType: 'vip',
          vipDays,
          reward: 0,
          previousVipUntil: existingVip.vipUntil,
          newVipUntil,
          uid,
          userEmail,
          redeemedAt: nowIso,
        });

        this.users.set(uid, {
          ...(existingUser || { coins: 0, starterCoins: 0, starterCoinsGranted: false }),
          coins: previousCoins,
          vipUntil: newVipUntil,
          updatedAt: nowIso,
        });

        return {
          rewardType: 'vip',
          vipDays,
          reward: 0,
          coins: previousCoins,
          previousCoins,
          vipUntil: newVipUntil,
          isVip: true,
          code: giftcode.code || normalizedCode,
          type: giftcode.type,
          redeemedAt: nowIso,
        };
      }

      const newCoins = previousCoins + giftcode.reward;

      giftcode.usedCount += 1;
      giftcode.updatedAt = nowIso;

      this.redemptions.set(redemptionId, {
        id: redemptionId,
        codeId,
        code: giftcode.code || normalizedCode,
        type: giftcode.type,
        rewardType: 'coins',
        vipDays: null,
        uid,
        userEmail,
        reward: giftcode.reward,
        redeemedAt: nowIso,
      });

      this.users.set(uid, {
        ...(existingUser || { starterCoins: 0, starterCoinsGranted: false }),
        coins: newCoins,
        updatedAt: nowIso,
      });

      return {
        rewardType: 'coins',
        vipDays: null,
        reward: giftcode.reward,
        coins: newCoins,
        previousCoins,
        vipUntil: existingVip.vipUntil,
        isVip: existingVip.isVip,
        code: giftcode.code || normalizedCode,
        type: giftcode.type,
        redeemedAt: nowIso,
      };
    });
  }

  async spendCoinsForExamTransaction({ uid, subject, cost = 5, nowMs = Date.now() }) {
    await Promise.resolve();
    return this.runExclusive(async () => {
      const existingUser = this.users.get(uid);
      const currentCoins = existingUser ? Number(existingUser.coins) || 0 : 0;
      const nowIso = new Date(nowMs).toISOString();
      const existingVip = resolveVipState(existingUser?.vipUntil, nowMs);

      if (existingVip.isVip) {
        return {
          fee: 0,
          coins: currentCoins,
          previousCoins: currentCoins,
          ticketId: null,
          status: 'vip_free',
          isVip: true,
          reused: false,
          updatedAt: nowIso,
        };
      }

      const existingTicketId =
        existingUser && typeof existingUser.pendingExamTicketId === 'string' && existingUser.pendingExamTicketId.trim()
          ? existingUser.pendingExamTicketId.trim()
          : null;

      if (existingTicketId && existingUser) {
        const oldTicket = this.examTickets.get(existingTicketId);
        if (oldTicket && oldTicket.uid === uid && oldTicket.status === 'pending') {
          if (oldTicket.subject !== subject) {
            oldTicket.subject = subject;
            oldTicket.updatedAt = nowIso;
            existingUser.pendingExamSubject = subject;
            existingUser.updatedAt = nowIso;
          }
          return {
            fee: Number(oldTicket.fee) || cost,
            coins: currentCoins,
            previousCoins: currentCoins,
            ticketId: existingTicketId,
            status: 'pending',
            reused: true,
            updatedAt: nowIso,
          };
        }
      }

      if (!existingUser || currentCoins < cost) {
        throw new StoreError(
          `Bạn cần ít nhất ${cost} coins để vào làm bài (hiện có ${currentCoins} coins).`,
          'INSUFFICIENT_COINS',
          400
        );
      }

      const newCoins = currentCoins - cost;
      const ticketId = crypto.randomUUID().replace(/-/g, '');
      this.examTickets.set(ticketId, {
        ticketId,
        uid,
        subject,
        fee: cost,
        status: 'pending',
        createdAt: nowIso,
        updatedAt: nowIso,
        startedAt: null,
        refundedAt: null,
      });
      this.users.set(uid, {
        ...existingUser,
        coins: newCoins,
        pendingExamTicketId: ticketId,
        pendingExamSubject: subject,
        updatedAt: nowIso,
      });

      return {
        fee: cost,
        coins: newCoins,
        previousCoins: currentCoins,
        ticketId,
        status: 'pending',
        reused: false,
        updatedAt: nowIso,
      };
    });
  }

  async startExamTransaction({ uid, subject, ticketId = null, cost = 5, nowMs = Date.now() }) {
    await Promise.resolve();
    return this.runExclusive(async () => {
      const existingUser = this.users.get(uid);
      const currentCoins = existingUser ? Number(existingUser.coins) || 0 : 0;
      const nowIso = new Date(nowMs).toISOString();
      const existingVip = resolveVipState(existingUser?.vipUntil, nowMs);

      const resolvedTicketId =
        (typeof ticketId === 'string' && ticketId.trim()) ||
        (existingUser && typeof existingUser.pendingExamTicketId === 'string' && existingUser.pendingExamTicketId.trim()) ||
        null;

      if (resolvedTicketId && existingUser) {
        const ticket = this.examTickets.get(resolvedTicketId);
        if (ticket) {
          if (ticket.uid !== uid) {
            throw new StoreError('Vé làm bài không hợp lệ.', 'FORBIDDEN', 403);
          }
          if (ticket.status === 'pending') {
            ticket.subject = subject;
            ticket.status = 'started';
            ticket.startedAt = nowIso;
            ticket.updatedAt = nowIso;
            if (existingVip.isVip) ticket.fee = 0;
            existingUser.pendingExamTicketId = null;
            existingUser.pendingExamSubject = null;
            existingUser.updatedAt = nowIso;
            return {
              ticketId: resolvedTicketId,
              subject,
              coins: currentCoins,
              fee: 0,
              status: existingVip.isVip ? 'vip_free' : 'started',
              isVip: existingVip.isVip,
              startedAt: nowIso,
            };
          }
        }
      }

      if (existingVip.isVip) {
        return {
          ticketId: null,
          subject,
          coins: currentCoins,
          fee: 0,
          status: 'vip_free',
          isVip: true,
          startedAt: nowIso,
        };
      }

      if (!existingUser || currentCoins < cost) {
        throw new StoreError(
          `Bạn cần ít nhất ${cost} coins để vào làm bài (hiện có ${currentCoins} coins).`,
          'INSUFFICIENT_COINS',
          400
        );
      }

      const newCoins = currentCoins - cost;
      const newTicketId = crypto.randomUUID().replace(/-/g, '');
      this.examTickets.set(newTicketId, {
        ticketId: newTicketId,
        uid,
        subject,
        fee: cost,
        status: 'started',
        createdAt: nowIso,
        updatedAt: nowIso,
        startedAt: nowIso,
        refundedAt: null,
      });
      this.users.set(uid, {
        ...existingUser,
        coins: newCoins,
        pendingExamTicketId: null,
        pendingExamSubject: null,
        updatedAt: nowIso,
      });

      return {
        ticketId: newTicketId,
        subject,
        coins: newCoins,
        fee: cost,
        status: 'started',
        startedAt: nowIso,
      };
    });
  }

  async refundExamTransaction({ uid, ticketId = null, nowMs = Date.now(), silentIfNone = false }) {
    await Promise.resolve();
    return this.runExclusive(async () => {
      const existingUser = this.users.get(uid);
      if (!existingUser) {
        if (silentIfNone) return { refunded: false, refundedCoins: 0, coins: 0 };
        throw new StoreError('Không tìm thấy lượt cần hoàn coins.', 'TICKET_NOT_FOUND', 404);
      }
      const currentCoins = Number(existingUser.coins) || 0;
      const resolvedTicketId =
        (typeof ticketId === 'string' && ticketId.trim()) ||
        (typeof existingUser.pendingExamTicketId === 'string' && existingUser.pendingExamTicketId.trim()) ||
        null;

      if (!resolvedTicketId) {
        if (silentIfNone) return { refunded: false, refundedCoins: 0, coins: currentCoins };
        throw new StoreError('Không có lượt vào làm bài nào đang chờ hoàn.', 'NO_PENDING_TICKET', 404);
      }

      const ticket = this.examTickets.get(resolvedTicketId);
      if (!ticket) {
        if (silentIfNone) return { refunded: false, refundedCoins: 0, coins: currentCoins };
        throw new StoreError('Không tìm thấy vé làm bài.', 'TICKET_NOT_FOUND', 404);
      }
      if (ticket.uid !== uid) {
        throw new StoreError('Bạn không có quyền hoàn lượt này.', 'FORBIDDEN', 403);
      }
      if (ticket.status === 'started') {
        if (silentIfNone) return { refunded: false, refundedCoins: 0, coins: currentCoins };
        throw new StoreError('Bạn đã bắt đầu làm bài nên không thể hoàn coins.', 'EXAM_ALREADY_STARTED', 400);
      }
      if (ticket.status !== 'pending') {
        if (silentIfNone) return { refunded: false, refundedCoins: 0, coins: currentCoins };
        throw new StoreError('Lượt này đã được hoàn coins trước đó.', 'TICKET_ALREADY_REFUNDED', 400);
      }

      const refundAmount = Math.max(0, Math.floor(Number(ticket.fee) || 0));
      const newCoins = currentCoins + refundAmount;
      const nowIso = new Date(nowMs).toISOString();

      ticket.status = 'refunded';
      ticket.refundedAt = nowIso;
      ticket.updatedAt = nowIso;

      const updatedUser = {
        ...existingUser,
        coins: newCoins,
        updatedAt: nowIso,
      };
      if (existingUser.pendingExamTicketId === resolvedTicketId) {
        updatedUser.pendingExamTicketId = null;
        updatedUser.pendingExamSubject = null;
      }
      this.users.set(uid, updatedUser);

      return {
        refunded: true,
        refundedCoins: refundAmount,
        coins: newCoins,
        previousCoins: currentCoins,
        ticketId: resolvedTicketId,
        refundedAt: nowIso,
      };
    });
  }

  async exchangeCoinsForVipTransaction({ uid, planId, nowMs = Date.now() }) {
    const plan = Object.prototype.hasOwnProperty.call(VIP_PLANS, planId) ? VIP_PLANS[planId] : null;
    if (!plan) {
      throw new StoreError('Gói VIP không hợp lệ.', 'INVALID_VIP_PLAN', 400);
    }
    await Promise.resolve();
    return this.runExclusive(async () => {
      const existingUser = this.users.get(uid);
      const currentCoins = existingUser ? Number(existingUser.coins) || 0 : 0;
      if (!existingUser || currentCoins < plan.cost) {
        throw new StoreError(
          `Bạn cần ${plan.cost.toLocaleString('vi-VN')} coins để đổi ${plan.label} (hiện có ${currentCoins.toLocaleString('vi-VN')} coins).`,
          'INSUFFICIENT_COINS',
          400
        );
      }

      const existingVip = resolveVipState(existingUser.vipUntil, nowMs);
      const baseMs = existingVip.isVip ? Date.parse(existingVip.vipUntil) : nowMs;
      const newVipUntil = new Date(baseMs + plan.days * DAY_MS).toISOString();
      const newCoins = currentCoins - plan.cost;
      const nowIso = new Date(nowMs).toISOString();
      const exchangeId = crypto.randomUUID().replace(/-/g, '');

      this.users.set(uid, {
        ...existingUser,
        coins: newCoins,
        vipUntil: newVipUntil,
        updatedAt: nowIso,
      });
      this.vipExchanges.set(exchangeId, {
        exchangeId,
        uid,
        planId: plan.id,
        days: plan.days,
        cost: plan.cost,
        previousVipUntil: existingVip.vipUntil,
        newVipUntil,
        exchangedAt: nowIso,
      });

      return {
        exchangeId,
        plan: { id: plan.id, days: plan.days, cost: plan.cost, label: plan.label },
        coins: newCoins,
        previousCoins: currentCoins,
        vipUntil: newVipUntil,
        isVip: true,
        exchangedAt: nowIso,
      };
    });
  }

  async cancelVipTransaction({ uid, nowMs = Date.now() }) {
    await Promise.resolve();
    return this.runExclusive(async () => {
      const existingUser = this.users.get(uid);
      const currentCoins = existingUser ? Number(existingUser.coins) || 0 : 0;
      const existingVip = resolveVipState(existingUser?.vipUntil, nowMs);

      if (!existingUser || !existingVip.isVip) {
        throw new StoreError('Tài khoản hiện không có VIP đang hoạt động.', 'NO_ACTIVE_VIP', 400);
      }

      const nowIso = new Date(nowMs).toISOString();
      const cancelId = crypto.randomUUID().replace(/-/g, '');

      this.users.set(uid, {
        ...existingUser,
        coins: currentCoins,
        vipUntil: null,
        updatedAt: nowIso,
      });

      this.vipExchanges.set(cancelId, {
        exchangeId: cancelId,
        type: 'cancel',
        uid,
        previousVipUntil: existingVip.vipUntil,
        newVipUntil: null,
        refundedCoins: 0,
        cancelledAt: nowIso,
      });

      return {
        cancelId,
        coins: currentCoins,
        previousVipUntil: existingVip.vipUntil,
        vipUntil: null,
        isVip: false,
        refundedCoins: 0,
        cancelledAt: nowIso,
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

  async function callApi(path, { method = 'GET', token = null, body = null, ip = '127.0.0.1', deviceId = null, nowMs } = {}) {
    const headers = { 'x-forwarded-for': ip };
    if (token) headers['Authorization'] = `Bearer ${token}`;
    if (deviceId) headers['X-Device-Id'] = deviceId;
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

  // User B redeems directly without initializing starter bonus first -> receives exact 300 reward (no guard bypass)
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
  // Set USER_A_UID balance to exactly 5 coins and USER_B_UID to 0 coins
  store.users.set(USER_A_UID, { coins: 5, nickname: 'BeoPlayerA' });
  store.users.set(USER_B_UID, { coins: 0, nickname: 'BeoPlayerB' });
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

  // Two concurrent /enter-exam attempts when USER_A_UID has exactly 5 coins:
  // both return 200 because the second reuses/swaps the single pending ticket,
  // and ONLY 5 coins are deducted in total (never double-charged).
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

  assert.equal(r1.status, 200);
  assert.equal(r2.status, 200);
  assert.equal(r1.data.ticketId, r2.data.ticketId);
  assert.equal([r1, r2].filter((r) => r.data.reused === false).length, 1);
  assert.equal([r1, r2].filter((r) => r.data.reused === true).length, 1);
  assert.equal(await store.getUserCoins(USER_A_UID), 0);
  assert.equal(store.users.get(USER_A_UID).nickname, 'BeoPlayerA');

  // Lock the ticket via /start-exam (no extra charge), then verify concurrent direct /start-exam blocks double-spend
  const lockRes = await callApi('/api/giftcode/start-exam', {
    method: 'POST',
    token: userAToken,
    body: { subject: 'tinhoc_hk1', ticketId: r1.data.ticketId },
  });
  assert.equal(lockRes.status, 200);
  assert.equal(lockRes.data.fee, 0);

  store.users.set(USER_B_UID, { coins: 5, nickname: 'BeoPlayerB' });
  const [s1, s2] = await Promise.all([
    callApi('/api/giftcode/start-exam', {
      method: 'POST',
      token: userBToken,
      body: { subject: 'tinhoc_hk1' },
      ip: '10.0.2.3',
    }),
    callApi('/api/giftcode/start-exam', {
      method: 'POST',
      token: userBToken,
      body: { subject: 'lichsu_hk1' },
      ip: '10.0.2.4',
    }),
  ]);
  assert.equal([s1, s2].filter((r) => r.status === 200).length, 1);
  assert.equal([s1, s2].filter((r) => r.data.code === 'INSUFFICIENT_COINS').length, 1);
  assert.equal(await store.getUserCoins(USER_B_UID), 0);
});

test('10. Brand-new users receive 25 starter coins exactly once (race-safe & no re-grant at 0 coins)', async () => {
  const { store, callApi } = createHarness();
  const brandNewUid = 'brand-new-user-999';
  const newToken = await signTestIdToken({ uid: brandNewUid });

  // Simulate concurrent initializations right after registration (/me + /balance)
  const [meRes, balRes1, balRes2] = await Promise.all([
    callApi('/api/giftcode/me', { token: newToken, ip: '10.0.3.1', deviceId: 'device-uuid-0000-1111' }),
    callApi('/api/giftcode/balance', { token: newToken, ip: '10.0.3.1', deviceId: 'device-uuid-0000-1111' }),
    callApi('/api/giftcode/balance', { token: newToken, ip: '10.0.3.1', deviceId: 'device-uuid-0000-1111' }),
  ]);

  assert.equal(meRes.status, 200);
  assert.equal(balRes1.status, 200);
  assert.equal(balRes2.status, 200);
  assert.equal(meRes.data.coins, 25);
  assert.equal(balRes1.data.coins, 25);
  assert.equal(balRes2.data.coins, 25);

  const createdCount = [meRes, balRes1, balRes2].filter((r) => r.data.starterBonusGranted === true).length;
  assert.equal(createdCount, 1, 'Only 1 initialization request may report starterBonusGranted=true');
  assert.equal(await store.getUserCoins(brandNewUid), 25);

  // Spend all 25 coins (5 started exam sessions * 5 coins) down to 0
  for (let i = 0; i < 5; i++) {
    const enterRes = await callApi('/api/giftcode/enter-exam', {
      method: 'POST',
      token: newToken,
      body: { subject: 'tinhoc_hk1' },
      ip: `10.0.4.${i + 1}`,
    });
    assert.equal(enterRes.status, 200);
    assert.equal(enterRes.data.coins, 25 - (i + 1) * 5);

    const startRes = await callApi('/api/giftcode/start-exam', {
      method: 'POST',
      token: newToken,
      body: { subject: 'tinhoc_hk1', ticketId: enterRes.data.ticketId },
      ip: `10.0.4.${i + 1}`,
    });
    assert.equal(startRes.status, 200);
    assert.equal(startRes.data.status, 'started');
    assert.equal(startRes.data.fee, 0);
  }
  assert.equal(await store.getUserCoins(brandNewUid), 0);

  // Re-checking /me or /balance when at 0 coins must NOT re-grant 25 coins
  const afterZeroMe = await callApi('/api/giftcode/me', {
    token: newToken,
    ip: '10.0.3.1',
    deviceId: 'device-uuid-0000-1111',
  });
  assert.equal(afterZeroMe.status, 200);
  assert.equal(afterZeroMe.data.coins, 0);
  assert.equal(afterZeroMe.data.starterBonusGranted, false);
});

test('11. Anti-farming guards block same-device and >2/24h IP starter coin claims', async () => {
  const { store, callApi } = createHarness();
  const baseMs = Date.now();
  const sharedIp = '203.0.113.50';

  const t1 = await signTestIdToken({ uid: 'alt-user-1' });
  const t2 = await signTestIdToken({ uid: 'alt-user-2' });
  const t3 = await signTestIdToken({ uid: 'alt-user-3' });
  const t4 = await signTestIdToken({ uid: 'alt-user-4' });
  const tBypass = await signTestIdToken({ uid: 'alt-user-bypass' });

  // Direct /enter-exam on fresh uninitialized account cannot bypass starter guards
  const bypassRes = await callApi('/api/giftcode/enter-exam', {
    method: 'POST',
    token: tBypass,
    body: { subject: 'tinhoc_hk1' },
    ip: sharedIp,
    nowMs: baseMs,
  });
  assert.equal(bypassRes.status, 400);
  assert.equal(bypassRes.data.code, 'INSUFFICIENT_COINS');

  // Account 1 on device-A gets 25 coins
  const r1 = await callApi('/api/giftcode/balance', {
    token: t1,
    ip: sharedIp,
    deviceId: 'device-alpha-1111-aaaa',
    nowMs: baseMs,
  });
  assert.equal(r1.status, 200);
  assert.equal(r1.data.coins, 25);
  assert.equal(r1.data.starterBonusGranted, true);

  // Account 2 on SAME device-A (even from a DIFFERENT IP) gets 0 coins
  const r2SameDevice = await callApi('/api/giftcode/balance', {
    token: t2,
    ip: '198.51.100.77',
    deviceId: 'device-alpha-1111-aaaa',
    nowMs: baseMs + 1000,
  });
  assert.equal(r2SameDevice.status, 200);
  assert.equal(r2SameDevice.data.coins, 0);
  assert.equal(r2SameDevice.data.starterBonusGranted, false);
  assert.equal(r2SameDevice.data.starterBonusReason, 'DEVICE_ALREADY_CLAIMED');

  // Account 3 on device-B from SAME shared IP gets 25 coins (2nd grant within 24h on that IP)
  const r3 = await callApi('/api/giftcode/balance', {
    token: t3,
    ip: sharedIp,
    deviceId: 'device-bravo-2222-bbbb',
    nowMs: baseMs + 2000,
  });
  assert.equal(r3.status, 200);
  assert.equal(r3.data.coins, 25);
  assert.equal(r3.data.starterBonusGranted, true);

  // Account 4 on device-C (Incognito/new device) from SAME shared IP within 24h gets 0 coins
  const r4Quota = await callApi('/api/giftcode/balance', {
    token: t4,
    ip: sharedIp,
    deviceId: 'device-charlie-3333-cccc',
    nowMs: baseMs + 3000,
  });
  assert.equal(r4Quota.status, 200);
  assert.equal(r4Quota.data.coins, 0);
  assert.equal(r4Quota.data.starterBonusGranted, false);
  assert.equal(r4Quota.data.starterBonusReason, 'IP_QUOTA_REACHED');

  // After 24h window resets, a brand-new user on a new device from that IP can receive 25 coins again
  const t5 = await signTestIdToken({
    uid: 'alt-user-5',
    expOffsetSec: Math.floor(STARTER_IP_WINDOW_MS / 1000) + 3600,
  });
  const r5NextDay = await callApi('/api/giftcode/balance', {
    token: t5,
    ip: sharedIp,
    deviceId: 'device-delta-4444-dddd',
    nowMs: baseMs + STARTER_IP_WINDOW_MS + 1000,
  });
  assert.equal(r5NextDay.status, 200);
  assert.equal(r5NextDay.data.coins, 25);
  assert.equal(r5NextDay.data.starterBonusGranted, true);

  // Existing account 1 keeps its real balance and is never overwritten
  assert.equal(await store.getUserCoins('alt-user-1'), 25);
});

test('12. Exam ticket reuse, subject swap, manual/auto refund, start lock, and cross-user isolation', async () => {
  const { store, callApi } = createHarness();
  store.users.set(USER_A_UID, { coins: 25, nickname: 'BeoPlayerA' });
  store.users.set(USER_B_UID, { coins: 10, nickname: 'BeoPlayerB' });
  const userAToken = await signTestIdToken({ uid: USER_A_UID });
  const userBToken = await signTestIdToken({ uid: USER_B_UID });

  // 1. Enter Tin học HK1 -> deducts 5 coins, creates pending ticket
  const enter1 = await callApi('/api/giftcode/enter-exam', {
    method: 'POST',
    token: userAToken,
    body: { subject: 'tinhoc_hk1' },
  });
  assert.equal(enter1.status, 200);
  assert.equal(enter1.data.coins, 20);
  assert.equal(enter1.data.reused, false);
  const ticket1 = enter1.data.ticketId;
  assert.ok(ticket1);

  // 2. Re-entering same subject reuses ticket without double-charging
  const enterSame = await callApi('/api/giftcode/enter-exam', {
    method: 'POST',
    token: userAToken,
    body: { subject: 'tinhoc_hk1' },
  });
  assert.equal(enterSame.status, 200);
  assert.equal(enterSame.data.reused, true);
  assert.equal(enterSame.data.ticketId, ticket1);
  assert.equal(enterSame.data.coins, 20);

  // 3. Swapping to Lịch sử HK1 updates pending ticket without double-charging
  const enterSwap = await callApi('/api/giftcode/enter-exam', {
    method: 'POST',
    token: userAToken,
    body: { subject: 'lichsu_hk1' },
  });
  assert.equal(enterSwap.status, 200);
  assert.equal(enterSwap.data.reused, true);
  assert.equal(enterSwap.data.ticketId, ticket1);
  assert.equal(enterSwap.data.coins, 20);

  // 4. Cross-user refund is blocked with 403 FORBIDDEN
  const crossRefund = await callApi('/api/giftcode/refund-exam', {
    method: 'POST',
    token: userBToken,
    body: { ticketId: ticket1 },
  });
  assert.equal(crossRefund.status, 403);
  assert.equal(crossRefund.data.code, 'FORBIDDEN');
  assert.equal(await store.getUserCoins(USER_A_UID), 20);
  assert.equal(await store.getUserCoins(USER_B_UID), 10);

  // 5. Exiting before starting refunds exact 5 coins
  const refund1 = await callApi('/api/giftcode/refund-exam', {
    method: 'POST',
    token: userAToken,
    body: { ticketId: ticket1 },
  });
  assert.equal(refund1.status, 200);
  assert.equal(refund1.data.refunded, true);
  assert.equal(refund1.data.refundedCoins, 5);
  assert.equal(refund1.data.coins, 25);

  // 6. Double-refunding the same ticket is rejected
  const dupRefund = await callApi('/api/giftcode/refund-exam', {
    method: 'POST',
    token: userAToken,
    body: { ticketId: ticket1 },
  });
  assert.equal(dupRefund.status, 400);
  assert.equal(dupRefund.data.code, 'TICKET_ALREADY_REFUNDED');
  assert.equal(await store.getUserCoins(USER_A_UID), 25);

  // 7. Enter -> Start locks ticket so refund is blocked
  const enter2 = await callApi('/api/giftcode/enter-exam', {
    method: 'POST',
    token: userAToken,
    body: { subject: 'tinhoc_hk1' },
  });
  assert.equal(enter2.data.coins, 20);
  const start2 = await callApi('/api/giftcode/start-exam', {
    method: 'POST',
    token: userAToken,
    body: { subject: 'tinhoc_hk1', ticketId: enter2.data.ticketId },
  });
  assert.equal(start2.status, 200);
  assert.equal(start2.data.status, 'started');
  assert.equal(start2.data.fee, 0);

  const refundAfterStart = await callApi('/api/giftcode/refund-exam', {
    method: 'POST',
    token: userAToken,
    body: { ticketId: enter2.data.ticketId },
  });
  assert.equal(refundAfterStart.status, 400);
  assert.equal(refundAfterStart.data.code, 'EXAM_ALREADY_STARTED');
  assert.equal(await store.getUserCoins(USER_A_UID), 20);

  // 8. /api/giftcode/me?refundPending=1 auto-refunds leftover pending ticket when returning Home
  const enter3 = await callApi('/api/giftcode/enter-exam', {
    method: 'POST',
    token: userAToken,
    body: { subject: 'lichsu_hk1' },
  });
  assert.equal(enter3.data.coins, 15);
  const meAutoRefund = await callApi('/api/giftcode/me?refundPending=1', {
    token: userAToken,
  });
  assert.equal(meAutoRefund.status, 200);
  assert.equal(meAutoRefund.data.refundedCoins, 5);
  assert.equal(meAutoRefund.data.coins, 20);

  // Calling /me?refundPending=1 again yields 0 refunded
  const meAgain = await callApi('/api/giftcode/me?refundPending=1', {
    token: userAToken,
  });
  assert.equal(meAgain.status, 200);
  assert.equal(meAgain.data.refundedCoins, 0);
  assert.equal(meAgain.data.coins, 20);
});

test('13. Comma-separated ADMIN_UID supports multiple admins with exact-match checks', async () => {
  const store = new AtomicInMemoryStore();
  const rateLimiter = new RateLimiter();
  const admin2Uid = 'admin-uid-002';
  const multiEnv = {
    FIREBASE_PROJECT_ID: PROJECT_ID,
    ADMIN_UID: ` ${ADMIN_UID}, "${admin2Uid}" , `,
  };

  async function callMulti(path, { method = 'GET', token = null } = {}) {
    const req = new Request(`https://beos.example${path}`, {
      method,
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    const res = await handleGiftcodeRequest(req, multiEnv, { store, jwkProvider, rateLimiter });
    return { status: res.status, data: await res.json() };
  }

  const admin1Token = await signTestIdToken({ uid: ADMIN_UID });
  const admin2Token = await signTestIdToken({ uid: admin2Uid });
  const fakeSubstringToken = await signTestIdToken({ uid: `${ADMIN_UID}-fake` });
  const userToken = await signTestIdToken({ uid: USER_A_UID });

  const me1 = await callMulti('/api/giftcode/me', { token: admin1Token });
  const me2 = await callMulti('/api/giftcode/me', { token: admin2Token });
  const meFake = await callMulti('/api/giftcode/me', { token: fakeSubstringToken });
  const meUser = await callMulti('/api/giftcode/me', { token: userToken });

  assert.equal(me1.data.isAdmin, true);
  assert.equal(me2.data.isAdmin, true);
  assert.equal(meFake.data.isAdmin, false);
  assert.equal(meUser.data.isAdmin, false);

  assert.equal((await callMulti('/api/giftcode/list', { token: admin1Token })).status, 200);
  assert.equal((await callMulti('/api/giftcode/list', { token: admin2Token })).status, 200);
  assert.equal((await callMulti('/api/giftcode/list', { token: fakeSubstringToken })).status, 403);
  assert.equal((await callMulti('/api/giftcode/list', { token: userToken })).status, 403);
});

test('14. VIP coin exchange deducts exact rebalanced prices (250/500/900), stacks days, resolves STUDENT/VIP/TEACHER roles & blocks tampering', async () => {
  const { store, callApi } = createHarness();
  const baseMs = Date.now();
  store.users.set(USER_A_UID, { coins: 1650, nickname: 'BeoVipTester' });
  store.users.set(ADMIN_UID, { coins: 500, nickname: 'BeoTeacher' });
  store.users.set(USER_B_UID, { coins: 249, nickname: 'BeoAlmost' });

  const userAToken = await signTestIdToken({ uid: USER_A_UID });
  const userBToken = await signTestIdToken({ uid: USER_B_UID });
  const adminToken = await signTestIdToken({ uid: ADMIN_UID });

  // Initial account roles
  assert.equal((await callApi('/api/giftcode/me', { token: userAToken, nowMs: baseMs })).data.accountRole, 'STUDENT');
  assert.equal((await callApi('/api/giftcode/me', { token: adminToken, nowMs: baseMs })).data.accountRole, 'TEACHER');

  // Unauthenticated exchange rejected
  const unauthRes = await callApi('/api/giftcode/exchange-vip', { method: 'POST', body: { planId: 'vip_3d' }, nowMs: baseMs });
  assert.equal(unauthRes.status, 401);

  // Invalid plan rejected
  const invalidRes = await callApi('/api/giftcode/exchange-vip', { method: 'POST', token: userAToken, body: { planId: 'vip_999d' }, nowMs: baseMs });
  assert.equal(invalidRes.status, 400);
  assert.equal(invalidRes.data.code, 'INVALID_VIP_PLAN');

  // Insufficient coins rejected (249 < 250)
  const lowRes = await callApi('/api/giftcode/exchange-vip', { method: 'POST', token: userBToken, body: { planId: 'vip_3d' }, nowMs: baseMs });
  assert.equal(lowRes.status, 400);
  assert.equal(lowRes.data.code, 'INSUFFICIENT_COINS');
  assert.equal(await store.getUserCoins(USER_B_UID), 249);

  // Forged cost/days ignored -> server charges exact 250 coins and grants 3 days
  const ex3 = await callApi('/api/giftcode/exchange-vip', {
    method: 'POST',
    token: userAToken,
    body: { planId: 'vip_3d', cost: 1, days: 365 },
    nowMs: baseMs,
  });
  assert.equal(ex3.status, 200);
  assert.equal(ex3.data.coins, 1400);
  assert.equal(ex3.data.isVip, true);
  assert.equal(ex3.data.accountRole, 'VIP');
  assert.equal(Date.parse(ex3.data.vipUntil), baseMs + 3 * DAY_MS);

  // Stack 7 days (500 coins) -> total 10 days from baseMs
  const ex7 = await callApi('/api/giftcode/exchange-vip', {
    method: 'POST',
    token: userAToken,
    body: { planId: 'vip_7d' },
    nowMs: baseMs + 1000,
  });
  assert.equal(ex7.status, 200);
  assert.equal(ex7.data.coins, 900);
  assert.equal(Date.parse(ex7.data.vipUntil), baseMs + 10 * DAY_MS);

  // Concurrent double-spend of 900 coins (vip_15d): only 1 may succeed
  const [c1, c2] = await Promise.all([
    callApi('/api/giftcode/exchange-vip', { method: 'POST', token: userAToken, body: { planId: 'vip_15d' }, ip: '10.0.5.1', nowMs: baseMs + 2000 }),
    callApi('/api/giftcode/exchange-vip', { method: 'POST', token: userAToken, body: { planId: 'vip_15d' }, ip: '10.0.5.2', nowMs: baseMs + 2000 }),
  ]);
  assert.equal([c1, c2].filter((r) => r.status === 200).length, 1);
  assert.equal([c1, c2].filter((r) => r.data.code === 'INSUFFICIENT_COINS').length, 1);
  assert.equal(await store.getUserCoins(USER_A_UID), 0);
  const ok15 = [c1, c2].find((r) => r.status === 200);
  assert.equal(Date.parse(ok15.data.vipUntil), baseMs + 25 * DAY_MS);
  assert.equal(store.vipExchanges.size, 3);

  // Verify /me returns VIP before expiry and STUDENT after expiry
  const futureToken = await signTestIdToken({ uid: USER_A_UID, expOffsetSec: 30 * 24 * 3600 });
  const meActive = await callApi('/api/giftcode/me', { token: futureToken, nowMs: baseMs + 24 * DAY_MS });
  assert.equal(meActive.status, 200);
  assert.equal(meActive.data.isVip, true);
  assert.equal(meActive.data.accountRole, 'VIP');

  const meExpired = await callApi('/api/giftcode/me', { token: futureToken, nowMs: baseMs + 26 * DAY_MS });
  assert.equal(meExpired.status, 200);
  assert.equal(meExpired.data.isVip, false);
  assert.equal(meExpired.data.accountRole, 'STUDENT');

  // Admin stays TEACHER even after exchanging VIP
  const adminEx = await callApi('/api/giftcode/exchange-vip', {
    method: 'POST',
    token: adminToken,
    body: { planId: 'vip_7d' },
    nowMs: baseMs,
  });
  assert.equal(adminEx.status, 200);
  assert.equal(adminEx.data.coins, 0);
  assert.equal(adminEx.data.isVip, true);
  assert.equal(adminEx.data.accountRole, 'TEACHER');
});

test('15. VIP giftcodes grant & stack VIP days, track stats, and exempt active VIP users from exam coin fees', async () => {
  const { store, callApi } = createHarness();
  const baseMs = Date.now();
  store.users.set(USER_A_UID, { coins: 0, nickname: 'BeoZeroCoins' });
  store.users.set(USER_B_UID, { coins: 15, nickname: 'BeoUserB' });

  const adminToken = await signTestIdToken({ uid: ADMIN_UID });
  const userAToken = await signTestIdToken({ uid: USER_A_UID, expOffsetSec: 20 * 24 * 3600 });
  const userBToken = await signTestIdToken({ uid: USER_B_UID });

  // Invalid VIP days rejected on create
  const badVip = await callApi('/api/giftcode/create', {
    method: 'POST',
    token: adminToken,
    body: { code: 'BADVIP', type: 'shared', rewardType: 'vip', vipDays: 400 },
    nowMs: baseMs,
  });
  assert.equal(badVip.status, 400);
  assert.equal(badVip.data.code, 'INVALID_VIP_DAYS');

  // Create shared VIP giftcode (3 days) & personal VIP giftcode (7 days for User A)
  const sharedVip = await callApi('/api/giftcode/create', {
    method: 'POST',
    token: adminToken,
    body: { code: 'VIP3FREE', type: 'shared', rewardType: 'vip', vipDays: 3, maxUses: 5 },
    nowMs: baseMs,
  });
  assert.equal(sharedVip.status, 201);
  assert.equal(sharedVip.data.giftcode.rewardType, 'vip');
  assert.equal(sharedVip.data.giftcode.vipDays, 3);
  assert.equal(sharedVip.data.giftcode.reward, 0);

  const personalVip = await callApi('/api/giftcode/create', {
    method: 'POST',
    token: adminToken,
    body: { code: 'VIP7ONLYA', type: 'personal', targetUid: USER_A_UID, rewardType: 'vip', vipDays: 7 },
    nowMs: baseMs,
  });
  assert.equal(personalVip.status, 201);

  // User B cannot redeem User A's personal VIP giftcode
  const wrongPersonal = await callApi('/api/giftcode/redeem', {
    method: 'POST',
    token: userBToken,
    body: { code: 'VIP7ONLYA' },
    nowMs: baseMs,
  });
  assert.equal(wrongPersonal.status, 403);
  assert.equal(wrongPersonal.data.code, 'CODE_NOT_FOR_USER');

  // User A (0 coins) redeems shared VIP 3d -> role becomes VIP, coins remain 0
  const r1 = await callApi('/api/giftcode/redeem', {
    method: 'POST',
    token: userAToken,
    body: { code: 'vip3free' },
    nowMs: baseMs,
  });
  assert.equal(r1.status, 200);
  assert.equal(r1.data.rewardType, 'vip');
  assert.equal(r1.data.vipDays, 3);
  assert.equal(r1.data.coins, 0);
  assert.equal(r1.data.isVip, true);
  assert.equal(r1.data.accountRole, 'VIP');
  assert.equal(Date.parse(r1.data.vipUntil), baseMs + 3 * DAY_MS);

  // User A redeems personal VIP 7d -> stacks to 10 days
  const r2 = await callApi('/api/giftcode/redeem', {
    method: 'POST',
    token: userAToken,
    body: { code: 'VIP7ONLYA' },
    nowMs: baseMs + 1000,
  });
  assert.equal(r2.status, 200);
  assert.equal(r2.data.vipDays, 7);
  assert.equal(Date.parse(r2.data.vipUntil), baseMs + 10 * DAY_MS);

  // Admin can update VIP days on a VIP giftcode
  const updRes = await callApi('/api/giftcode/update', {
    method: 'POST',
    token: adminToken,
    body: { codeId: sharedVip.data.giftcode.id, vipDays: 5 },
    nowMs: baseMs + 1500,
  });
  assert.equal(updRes.status, 200);
  assert.equal(updRes.data.giftcode.vipDays, 5);

  // Check admin stats count totalVipDaysDistributed accurately (3 + 7 = 10) and coins distributed = 0
  const listRes = await callApi('/api/giftcode/list', { token: adminToken, nowMs: baseMs + 2000 });
  assert.equal(listRes.status, 200);
  assert.equal(listRes.data.stats.totalVipDaysDistributed, 10);
  assert.equal(listRes.data.stats.totalCoinsDistributed, 0);

  // Active VIP user with 0 coins enters and starts exams completely FREE (no ticket, fee: 0)
  const enterFree = await callApi('/api/giftcode/enter-exam', {
    method: 'POST',
    token: userAToken,
    body: { subject: 'tinhoc_hk1' },
    nowMs: baseMs + 5000,
  });
  assert.equal(enterFree.status, 200);
  assert.equal(enterFree.data.fee, 0);
  assert.equal(enterFree.data.coins, 0);
  assert.equal(enterFree.data.ticketId, null);
  assert.equal(enterFree.data.status, 'vip_free');
  assert.equal(enterFree.data.isVip, true);

  const startFree = await callApi('/api/giftcode/start-exam', {
    method: 'POST',
    token: userAToken,
    body: { subject: 'lichsu_hk1' },
    nowMs: baseMs + 6000,
  });
  assert.equal(startFree.status, 200);
  assert.equal(startFree.data.fee, 0);
  assert.equal(startFree.data.coins, 0);
  assert.equal(startFree.data.status, 'vip_free');

  // After VIP expires, 0-coin user must pay again -> INSUFFICIENT_COINS
  const enterExpired = await callApi('/api/giftcode/enter-exam', {
    method: 'POST',
    token: userAToken,
    body: { subject: 'tinhoc_hk1' },
    nowMs: baseMs + 11 * DAY_MS,
  });
  assert.equal(enterExpired.status, 400);
  assert.equal(enterExpired.data.code, 'INSUFFICIENT_COINS');

  // Stale pending ticket acquired before VIP cannot be refunded after starting as VIP
  const preVipEnter = await callApi('/api/giftcode/enter-exam', {
    method: 'POST',
    token: userBToken,
    body: { subject: 'tinhoc_hk1' },
    nowMs: baseMs,
  });
  assert.equal(preVipEnter.data.coins, 10);
  const bRedeemVip = await callApi('/api/giftcode/redeem', {
    method: 'POST',
    token: userBToken,
    body: { code: 'VIP3FREE' },
    nowMs: baseMs + 1000,
  });
  assert.equal(bRedeemVip.status, 200);
  assert.equal(bRedeemVip.data.vipDays, 5); // reflects admin update
  const bStart = await callApi('/api/giftcode/start-exam', {
    method: 'POST',
    token: userBToken,
    body: { subject: 'tinhoc_hk1', ticketId: preVipEnter.data.ticketId },
    nowMs: baseMs + 2000,
  });
  assert.equal(bStart.status, 200);
  assert.equal(bStart.data.fee, 0);
  const bRefund = await callApi('/api/giftcode/refund-exam', {
    method: 'POST',
    token: userBToken,
    body: { ticketId: preVipEnter.data.ticketId },
    nowMs: baseMs + 3000,
  });
  assert.equal(bRefund.status, 400);
  assert.equal(bRefund.data.code, 'EXAM_ALREADY_STARTED');
  assert.equal(await store.getUserCoins(USER_B_UID), 10);
});

test('16. 1-day VIP plan (100 coins) & /api/giftcode/cancel-vip remove VIP atomically with NO coin refund', async () => {
  const { store, callApi } = createHarness();
  const baseMs = Date.now();
  store.users.set(USER_A_UID, { coins: 120, nickname: 'BeoOneDay' });
  store.users.set(ADMIN_UID, { coins: 100, nickname: 'BeoTeacher' });

  const userAToken = await signTestIdToken({ uid: USER_A_UID });
  const adminToken = await signTestIdToken({ uid: ADMIN_UID });

  // Unauthenticated cancel rejected
  const unauthCancel = await callApi('/api/giftcode/cancel-vip', { method: 'POST', nowMs: baseMs });
  assert.equal(unauthCancel.status, 401);

  // Cancel without active VIP rejected
  const noVipRes = await callApi('/api/giftcode/cancel-vip', { method: 'POST', token: userAToken, nowMs: baseMs });
  assert.equal(noVipRes.status, 400);
  assert.equal(noVipRes.data.code, 'NO_ACTIVE_VIP');

  // Exchange 1-day VIP (100 coins) -> 20 coins remaining, 1 day VIP
  const ex1d = await callApi('/api/giftcode/exchange-vip', {
    method: 'POST',
    token: userAToken,
    body: { planId: 'vip_1d' },
    nowMs: baseMs,
  });
  assert.equal(ex1d.status, 200);
  assert.equal(ex1d.data.plan.cost, 100);
  assert.equal(ex1d.data.plan.days, 1);
  assert.equal(ex1d.data.coins, 20);
  assert.equal(ex1d.data.isVip, true);
  assert.equal(ex1d.data.accountRole, 'VIP');
  assert.equal(Date.parse(ex1d.data.vipUntil), baseMs + DAY_MS);

  // Cancel VIP -> clears vipUntil, refundedCoins = 0, coins stay 20, role reverts to STUDENT
  const cancelRes = await callApi('/api/giftcode/cancel-vip', {
    method: 'POST',
    token: userAToken,
    body: { refundCoins: 9999 },
    nowMs: baseMs + 5000,
  });
  assert.equal(cancelRes.status, 200);
  assert.equal(cancelRes.data.ok, true);
  assert.equal(cancelRes.data.isVip, false);
  assert.equal(cancelRes.data.vipUntil, null);
  assert.equal(cancelRes.data.refundedCoins, 0);
  assert.equal(cancelRes.data.coins, 20);
  assert.equal(cancelRes.data.accountRole, 'STUDENT');
  assert.equal(await store.getUserCoins(USER_A_UID), 20);
  assert.equal(store.users.get(USER_A_UID).vipUntil, null);

  // Log entry recorded in vipExchanges with type='cancel' and refundedCoins=0
  const cancelLogs = Array.from(store.vipExchanges.values()).filter((e) => e.type === 'cancel');
  assert.equal(cancelLogs.length, 1);
  assert.equal(cancelLogs[0].refundedCoins, 0);

  // Second cancel rejected
  const cancelAgain = await callApi('/api/giftcode/cancel-vip', {
    method: 'POST',
    token: userAToken,
    nowMs: baseMs + 6000,
  });
  assert.equal(cancelAgain.status, 400);
  assert.equal(cancelAgain.data.code, 'NO_ACTIVE_VIP');

  // Subsequent exam entry charges 5 coins again (20 -> 15)
  const enterAfterCancel = await callApi('/api/giftcode/enter-exam', {
    method: 'POST',
    token: userAToken,
    body: { subject: 'tinhoc_hk1' },
    nowMs: baseMs + 7000,
  });
  assert.equal(enterAfterCancel.status, 200);
  assert.equal(enterAfterCancel.data.fee, 5);
  assert.equal(enterAfterCancel.data.coins, 15);

  // Admin stays TEACHER after exchanging and cancelling VIP
  await callApi('/api/giftcode/exchange-vip', {
    method: 'POST',
    token: adminToken,
    body: { planId: 'vip_1d' },
    nowMs: baseMs,
  });
  const adminCancel = await callApi('/api/giftcode/cancel-vip', {
    method: 'POST',
    token: adminToken,
    nowMs: baseMs + 1000,
  });
  assert.equal(adminCancel.status, 200);
  assert.equal(adminCancel.data.isVip, false);
  assert.equal(adminCancel.data.accountRole, 'TEACHER');
  assert.equal(await store.getUserCoins(ADMIN_UID), 0);
});
