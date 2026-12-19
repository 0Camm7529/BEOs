import { verifyFirebaseIdToken, AuthError } from './firebase-auth.js';
import {
  FirestoreRestStore,
  StoreError,
  VIP_PLANS,
  resolveVipState,
  resolveAccountRole,
} from './firestore.js';
import { defaultRateLimiter } from './rate-limit.js';

const CODE_REGEX = /^[A-Z0-9_-]{3,32}$/;

export function normalizeGiftcode(raw) {
  return String(raw || '').trim().toUpperCase();
}

export async function hashGiftcode(normalizedCode) {
  const bytes = new TextEncoder().encode(normalizedCode);
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function getCorsHeaders(request) {
  const origin = request.headers.get('origin');
  const reqUrl = new URL(request.url);
  const headers = {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
  };

  // Only allow same-origin requests (never wildcard '*' on authenticated endpoints)
  if (origin && origin === reqUrl.origin) {
    headers['Access-Control-Allow-Origin'] = origin;
    headers['Vary'] = 'Origin';
    headers['Access-Control-Allow-Headers'] = 'Authorization, Content-Type, X-Device-Id';
    headers['Access-Control-Allow-Methods'] = 'GET, POST, OPTIONS';
  }
  return headers;
}

function jsonResponse(request, status, payload, extraHeaders = {}) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: {
      ...getCorsHeaders(request),
      ...extraHeaders,
    },
  });
}

const DEVICE_ID_REGEX = /^[a-zA-Z0-9_-]{16,64}$/;

function getClientIp(request) {
  const cfIp = request.headers.get('cf-connecting-ip');
  if (cfIp) return cfIp.trim();
  const fwd = request.headers.get('x-forwarded-for');
  if (fwd) return fwd.split(',')[0].trim();
  return 'unknown';
}

function getDeviceId(request) {
  const raw = (request.headers.get('x-device-id') || '').trim();
  return DEVICE_ID_REGEX.test(raw) ? raw : null;
}

async function hashGuardKey(value) {
  if (!value) return null;
  const bytes = new TextEncoder().encode(`beos_guard:${value}`);
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('')
    .slice(0, 32);
}

function extractBearerToken(request) {
  const authHeader = request.headers.get('authorization') || '';
  if (!authHeader.startsWith('Bearer ')) return null;
  return authHeader.slice(7).trim();
}

async function readJsonBody(request) {
  try {
    const text = await request.text();
    if (!text) return {};
    const parsed = JSON.parse(text);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

function computeStatus(codeDoc, nowMs) {
  if (codeDoc.active !== true) return 'locked';
  if (codeDoc.expiresAt) {
    const expMs = Date.parse(codeDoc.expiresAt);
    if (Number.isFinite(expMs) && expMs <= nowMs) return 'expired';
  }
  const used = Number(codeDoc.usedCount) || 0;
  const maxUses =
    codeDoc.type === 'personal'
      ? 1
      : codeDoc.maxUses === null || codeDoc.maxUses === undefined
        ? null
        : Number(codeDoc.maxUses);
  if (maxUses !== null && used >= maxUses) return 'exhausted';
  return 'active';
}

function parseOptionalExpiresAt(raw) {
  if (raw === null || raw === undefined || raw === '') return null;
  if (typeof raw !== 'string') return undefined;
  const ms = Date.parse(raw);
  if (!Number.isFinite(ms)) return undefined;
  return new Date(ms).toISOString();
}

function stripQuotes(val) {
  return String(val || '').trim().replace(/^["']+|["']+$/g, '').trim();
}

function getStore(env, options) {
  if (options.store) return options.store;

  let clientEmail = stripQuotes(env.FIREBASE_CLIENT_EMAIL);
  let privateKey = String(env.FIREBASE_PRIVATE_KEY || '').trim();
  let projectId = stripQuotes(env.FIREBASE_PROJECT_ID) || 'beos-34c67';

  if ((!clientEmail || !privateKey) && env.FIREBASE_SERVICE_ACCOUNT) {
    try {
      const parsed =
        typeof env.FIREBASE_SERVICE_ACCOUNT === 'string'
          ? JSON.parse(env.FIREBASE_SERVICE_ACCOUNT)
          : env.FIREBASE_SERVICE_ACCOUNT;
      if (parsed && typeof parsed === 'object') {
        clientEmail = clientEmail || stripQuotes(parsed.client_email);
        privateKey = privateKey || String(parsed.private_key || '').trim();
        projectId = stripQuotes(parsed.project_id) || projectId;
      }
    } catch {
      // Invalid JSON will fall through to clear configuration error
    }
  }

  return new FirestoreRestStore({
    projectId,
    clientEmail,
    privateKey,
  });
}

function getAdminUidSet(env) {
  const combined = [env.ADMIN_UID, env.ADMIN_UIDS]
    .filter((v) => typeof v === 'string')
    .map((v) => stripQuotes(v))
    .filter(Boolean)
    .join(',');

  const set = new Set();
  for (const part of combined.split(',')) {
    const uid = stripQuotes(part);
    if (uid) set.add(uid);
  }
  return set;
}

function assertAdmin(user, env) {
  const adminUids = getAdminUidSet(env);
  if (adminUids.size === 0) {
    throw new AuthError('Chưa cấu hình biến ADMIN_UID trên máy chủ.', 'ADMIN_NOT_CONFIGURED', 503);
  }
  if (!adminUids.has(user.uid)) {
    throw new AuthError('Bạn không có quyền truy cập chức năng quản trị.', 'FORBIDDEN', 403);
  }
}

/**
 * Main Web-standard HTTP handler for /api/giftcode/* routes.
 * Shared across Cloudflare Workers and local Node.js Express server.
 */
export async function handleGiftcodeRequest(request, env = {}, options = {}) {
  const url = new URL(request.url);
  const pathname = url.pathname.replace(/\/+$/, '');
  const method = request.method.toUpperCase();

  if (method === 'OPTIONS') {
    return new Response(null, { status: 204, headers: getCorsHeaders(request) });
  }

  const rateLimiter = options.rateLimiter || defaultRateLimiter;
  const nowMs = typeof options.nowMs === 'number' ? options.nowMs : Date.now();
  const projectId = env.FIREBASE_PROJECT_ID || 'beos-34c67';
  const ip = getClientIp(request);

  // Enforce IP-level rate limit early
  const ipCheck = rateLimiter.check(`ip:${ip}`, 60, 60_000, nowMs);
  if (!ipCheck.allowed) {
    return jsonResponse(
      request,
      429,
      { ok: false, code: 'RATE_LIMITED', error: 'Bạn gửi yêu cầu quá nhanh, vui lòng thử lại sau.' },
      { 'Retry-After': String(ipCheck.retryAfterSec) }
    );
  }

  try {
    // 1. Authenticate user via Firebase ID Token
    const idToken = extractBearerToken(request);
    const user = await verifyFirebaseIdToken(idToken, projectId, {
      jwkProvider: options.jwkProvider,
      nowSeconds: typeof options.nowMs === 'number' ? Math.floor(options.nowMs / 1000) : undefined,
    });

    const store = getStore(env, options);

    // --- POST /api/giftcode/redeem ---
    if (pathname === '/api/giftcode/redeem' && method === 'POST') {
      const uidRate = rateLimiter.check(`redeem:uid:${user.uid}`, 10, 60_000, nowMs);
      if (!uidRate.allowed) {
        return jsonResponse(
          request,
          429,
          { ok: false, code: 'RATE_LIMITED', error: 'Bạn thử nhập mã quá nhiều lần, vui lòng đợi ít phút.' },
          { 'Retry-After': String(uidRate.retryAfterSec) }
        );
      }

      const body = await readJsonBody(request);
      if (!body) {
        return jsonResponse(request, 400, { ok: false, code: 'INVALID_BODY', error: 'Dữ liệu gửi lên không hợp lệ.' });
      }

      const normalizedCode = normalizeGiftcode(body.code);
      if (!CODE_REGEX.test(normalizedCode)) {
        return jsonResponse(request, 400, {
          ok: false,
          code: 'INVALID_CODE_FORMAT',
          error: 'Mã Giftcode chỉ gồm chữ, số, dấu gạch ngang hoặc gạch dưới (3–32 ký tự).',
        });
      }

      const codeId = await hashGiftcode(normalizedCode);
      const result = await store.redeemGiftcodeTransaction({
        codeId,
        normalizedCode,
        uid: user.uid,
        userEmail: user.email,
        nowMs,
      });
      const isAdmin = getAdminUidSet(env).has(user.uid);
      const isVip = Boolean(result.isVip);
      const accountRole = resolveAccountRole({ isAdmin, isVip });

      return jsonResponse(request, 200, {
        ok: true,
        ...result,
        isAdmin,
        isVip,
        accountRole,
      });
    }

    // --- GET /api/giftcode/balance --- (initializes 25 starter coins for eligible new users and returns current balance)
    if (pathname === '/api/giftcode/balance' && method === 'GET') {
      const ipHash = ip !== 'unknown' ? await hashGuardKey(ip) : null;
      const deviceId = getDeviceId(request);
      const deviceHash = deviceId ? await hashGuardKey(deviceId) : null;
      const init = await store.ensureUserInitialized({
        uid: user.uid,
        userEmail: user.email,
        ipHash,
        deviceHash,
        nowMs,
      });
      const vipState = resolveVipState(init.vipUntil, nowMs);
      return jsonResponse(request, 200, {
        ok: true,
        coins: init.coins,
        vipUntil: vipState.vipUntil,
        isVip: vipState.isVip,
        starterBonusGranted: Boolean(init.starterBonusGranted),
        starterBonusReason: init.starterBonusReason || null,
      });
    }

    // --- GET /api/giftcode/me --- (returns verified uid, Admin/VIP/role metadata, initialized balance, and optional pending refund)
    if (pathname === '/api/giftcode/me' && method === 'GET') {
      const adminUids = getAdminUidSet(env);
      const isAdmin = adminUids.has(user.uid);
      const ipHash = ip !== 'unknown' ? await hashGuardKey(ip) : null;
      const deviceId = getDeviceId(request);
      const deviceHash = deviceId ? await hashGuardKey(deviceId) : null;
      const init = await store.ensureUserInitialized({
        uid: user.uid,
        userEmail: user.email,
        ipHash,
        deviceHash,
        nowMs,
      });

      let coins = init.coins;
      let refundedCoins = 0;
      if (url.searchParams.get('refundPending') === '1') {
        const refundRes = await store.refundExamTransaction({
          uid: user.uid,
          nowMs,
          silentIfNone: true,
        });
        if (refundRes.refunded) {
          coins = refundRes.coins;
          refundedCoins = refundRes.refundedCoins;
        }
      }

      const vipState = resolveVipState(init.vipUntil, nowMs);
      const accountRole = resolveAccountRole({ isAdmin, isVip: vipState.isVip });

      return jsonResponse(request, 200, {
        ok: true,
        uid: user.uid,
        isAdmin,
        isVip: vipState.isVip,
        vipUntil: vipState.vipUntil,
        accountRole,
        coins,
        refundedCoins,
        starterBonusGranted: Boolean(init.starterBonusGranted),
        starterBonusReason: init.starterBonusReason || null,
      });
    }

    // --- POST /api/giftcode/exchange-vip --- (atomically deducts coins for a server-defined VIP package)
    if (pathname === '/api/giftcode/exchange-vip' && method === 'POST') {
      const uidRate = rateLimiter.check(`vip:uid:${user.uid}`, 10, 60_000, nowMs);
      if (!uidRate.allowed) {
        return jsonResponse(
          request,
          429,
          { ok: false, code: 'RATE_LIMITED', error: 'Bạn thao tác quá nhanh, vui lòng thử lại sau.' },
          { 'Retry-After': String(uidRate.retryAfterSec) }
        );
      }

      const body = await readJsonBody(request);
      if (!body || typeof body.planId !== 'string' || !Object.prototype.hasOwnProperty.call(VIP_PLANS, body.planId.trim())) {
        return jsonResponse(request, 400, {
          ok: false,
          code: 'INVALID_VIP_PLAN',
          error: 'Gói VIP không hợp lệ.',
        });
      }

      const planId = body.planId.trim();
      const result = await store.exchangeCoinsForVipTransaction({
        uid: user.uid,
        planId,
        nowMs,
      });
      const isAdmin = getAdminUidSet(env).has(user.uid);
      const accountRole = resolveAccountRole({ isAdmin, isVip: true });

      return jsonResponse(request, 200, {
        ok: true,
        ...result,
        isAdmin,
        accountRole,
      });
    }

    // --- POST /api/giftcode/cancel-vip --- (atomically removes active VIP without refunding coins)
    if (pathname === '/api/giftcode/cancel-vip' && method === 'POST') {
      const uidRate = rateLimiter.check(`vip-cancel:uid:${user.uid}`, 10, 60_000, nowMs);
      if (!uidRate.allowed) {
        return jsonResponse(
          request,
          429,
          { ok: false, code: 'RATE_LIMITED', error: 'Bạn thao tác quá nhanh, vui lòng thử lại sau.' },
          { 'Retry-After': String(uidRate.retryAfterSec) }
        );
      }

      const result = await store.cancelVipTransaction({
        uid: user.uid,
        nowMs,
      });
      const isAdmin = getAdminUidSet(env).has(user.uid);
      const accountRole = resolveAccountRole({ isAdmin, isVip: false });

      return jsonResponse(request, 200, {
        ok: true,
        ...result,
        isAdmin,
        accountRole,
      });
    }

    // --- POST /api/giftcode/enter-exam --- (atomically deducts 5 coins and creates a refundable pending ticket)
    if (pathname === '/api/giftcode/enter-exam' && method === 'POST') {
      const uidRate = rateLimiter.check(`exam:uid:${user.uid}`, 20, 60_000, nowMs);
      if (!uidRate.allowed) {
        return jsonResponse(
          request,
          429,
          { ok: false, code: 'RATE_LIMITED', error: 'Bạn thao tác quá nhanh, vui lòng thử lại sau.' },
          { 'Retry-After': String(uidRate.retryAfterSec) }
        );
      }

      const body = await readJsonBody(request);
      const allowedSubjects = new Set(['tinhoc_hk1', 'lichsu_hk1']);
      if (!body || typeof body.subject !== 'string' || !allowedSubjects.has(body.subject)) {
        return jsonResponse(request, 400, {
          ok: false,
          code: 'INVALID_SUBJECT',
          error: 'Môn ôn tập không hợp lệ.',
        });
      }

      const result = await store.spendCoinsForExamTransaction({
        uid: user.uid,
        subject: body.subject,
        cost: 5,
        nowMs,
      });

      return jsonResponse(request, 200, {
        ok: true,
        subject: body.subject,
        ...result,
      });
    }

    // --- POST /api/giftcode/start-exam --- (locks pending ticket as started, or deducts 5 coins if direct entry)
    if (pathname === '/api/giftcode/start-exam' && method === 'POST') {
      const uidRate = rateLimiter.check(`exam-start:uid:${user.uid}`, 20, 60_000, nowMs);
      if (!uidRate.allowed) {
        return jsonResponse(
          request,
          429,
          { ok: false, code: 'RATE_LIMITED', error: 'Bạn thao tác quá nhanh, vui lòng thử lại sau.' },
          { 'Retry-After': String(uidRate.retryAfterSec) }
        );
      }

      const body = await readJsonBody(request);
      const allowedSubjects = new Set(['tinhoc_hk1', 'lichsu_hk1']);
      if (!body || typeof body.subject !== 'string' || !allowedSubjects.has(body.subject)) {
        return jsonResponse(request, 400, {
          ok: false,
          code: 'INVALID_SUBJECT',
          error: 'Môn ôn tập không hợp lệ.',
        });
      }

      const ticketId =
        typeof body.ticketId === 'string' && /^[a-zA-Z0-9_-]{8,64}$/.test(body.ticketId.trim())
          ? body.ticketId.trim()
          : null;

      const result = await store.startExamTransaction({
        uid: user.uid,
        subject: body.subject,
        ticketId,
        cost: 5,
        nowMs,
      });

      return jsonResponse(request, 200, {
        ok: true,
        ...result,
      });
    }

    // --- POST /api/giftcode/refund-exam --- (refunds 5 coins if user exits exam menu before starting)
    if (pathname === '/api/giftcode/refund-exam' && method === 'POST') {
      const uidRate = rateLimiter.check(`exam-refund:uid:${user.uid}`, 20, 60_000, nowMs);
      if (!uidRate.allowed) {
        return jsonResponse(
          request,
          429,
          { ok: false, code: 'RATE_LIMITED', error: 'Bạn thao tác quá nhanh, vui lòng thử lại sau.' },
          { 'Retry-After': String(uidRate.retryAfterSec) }
        );
      }

      const body = await readJsonBody(request);
      const ticketId =
        body && typeof body.ticketId === 'string' && /^[a-zA-Z0-9_-]{8,64}$/.test(body.ticketId.trim())
          ? body.ticketId.trim()
          : null;

      const result = await store.refundExamTransaction({
        uid: user.uid,
        ticketId,
        nowMs,
        silentIfNone: Boolean(body && body.silent === true),
      });

      return jsonResponse(request, 200, {
        ok: true,
        ...result,
      });
    }

    // All endpoints below require server-verified Admin UID
    assertAdmin(user, env);

    // --- POST /api/giftcode/create ---
    if (pathname === '/api/giftcode/create' && method === 'POST') {
      const body = await readJsonBody(request);
      if (!body) {
        return jsonResponse(request, 400, { ok: false, code: 'INVALID_BODY', error: 'Dữ liệu gửi lên không hợp lệ.' });
      }

      const normalizedCode = normalizeGiftcode(body.code);
      if (!CODE_REGEX.test(normalizedCode)) {
        return jsonResponse(request, 400, {
          ok: false,
          code: 'INVALID_CODE_FORMAT',
          error: 'Mã Giftcode phải có 3–32 ký tự (A-Z, 0-9, -, _).',
        });
      }

      const type = body.type === 'personal' ? 'personal' : body.type === 'shared' ? 'shared' : null;
      if (!type) {
        return jsonResponse(request, 400, { ok: false, code: 'INVALID_TYPE', error: 'Loại Giftcode không hợp lệ.' });
      }

      const rewardType =
        body.rewardType === undefined || body.rewardType === 'coins'
          ? 'coins'
          : body.rewardType === 'vip'
            ? 'vip'
            : null;
      if (!rewardType) {
        return jsonResponse(request, 400, {
          ok: false,
          code: 'INVALID_REWARD_TYPE',
          error: 'Loại phần thưởng Giftcode không hợp lệ.',
        });
      }

      let reward = 0;
      let vipDays = null;

      if (rewardType === 'vip') {
        const parsedDays = Number(body.vipDays);
        if (!Number.isInteger(parsedDays) || parsedDays < 1 || parsedDays > 365) {
          return jsonResponse(request, 400, {
            ok: false,
            code: 'INVALID_VIP_DAYS',
            error: 'Số ngày VIP phải là số nguyên từ 1 đến 365.',
          });
        }
        vipDays = parsedDays;
      } else {
        const parsedReward = Number(body.reward);
        if (!Number.isInteger(parsedReward) || parsedReward < 1 || parsedReward > 1_000_000) {
          return jsonResponse(request, 400, {
            ok: false,
            code: 'INVALID_REWARD',
            error: 'Số Coins thưởng phải là số nguyên từ 1 đến 1.000.000.',
          });
        }
        reward = parsedReward;
      }

      let targetUid = null;
      let maxUses = null;

      if (type === 'personal') {
        targetUid = typeof body.targetUid === 'string' ? body.targetUid.trim() : '';
        if (!targetUid || targetUid.length > 128) {
          return jsonResponse(request, 400, {
            ok: false,
            code: 'INVALID_TARGET_UID',
            error: 'Giftcode cá nhân bắt buộc phải có Firebase UID người nhận.',
          });
        }
        maxUses = 1;
      } else {
        if (body.maxUses !== null && body.maxUses !== undefined && body.maxUses !== '') {
          const parsedMax = Number(body.maxUses);
          if (!Number.isInteger(parsedMax) || parsedMax < 1 || parsedMax > 1_000_000) {
            return jsonResponse(request, 400, {
              ok: false,
              code: 'INVALID_MAX_USES',
              error: 'Số lượt sử dụng tối đa phải là số nguyên dương.',
            });
          }
          maxUses = parsedMax;
        }
      }

      const expiresAt = parseOptionalExpiresAt(body.expiresAt);
      if (expiresAt === undefined) {
        return jsonResponse(request, 400, {
          ok: false,
          code: 'INVALID_EXPIRES_AT',
          error: 'Thời hạn hết hạn không hợp lệ.',
        });
      }

      const active = body.active === undefined ? true : Boolean(body.active);
      const note = typeof body.note === 'string' ? body.note.trim().slice(0, 200) : '';
      const codeId = await hashGiftcode(normalizedCode);
      const nowIso = new Date(nowMs).toISOString();

      const created = await store.createGiftcode(codeId, {
        codeHash: codeId,
        code: normalizedCode,
        type,
        rewardType,
        reward,
        vipDays,
        targetUid,
        maxUses,
        usedCount: 0,
        expiresAt,
        active,
        note,
        createdAt: nowIso,
        updatedAt: nowIso,
        createdBy: user.uid,
      });

      return jsonResponse(request, 201, {
        ok: true,
        giftcode: { ...created, status: computeStatus(created, nowMs) },
      });
    }

    // --- GET /api/giftcode/list ---
    if (pathname === '/api/giftcode/list' && method === 'GET') {
      const search = (url.searchParams.get('search') || '').trim().toUpperCase();
      const typeFilter = url.searchParams.get('type') || 'all';
      const statusFilter = url.searchParams.get('status') || 'all';

      const [codes, redemptions] = await Promise.all([
        store.listGiftcodes(),
        store.listRedemptions(),
      ]);

      const enriched = codes
        .map((c) => ({
          ...c,
          status: computeStatus(c, nowMs),
        }))
        .sort((a, b) => Date.parse(b.createdAt || 0) - Date.parse(a.createdAt || 0));

      const stats = {
        totalCodes: enriched.length,
        activeCodes: enriched.filter((c) => c.status === 'active').length,
        totalRedemptions: redemptions.length,
        totalCoinsDistributed: redemptions.reduce(
          (sum, r) => sum + (r.rewardType === 'vip' ? 0 : (Number.isFinite(Number(r.reward)) ? Number(r.reward) : 0)),
          0
        ),
        totalVipDaysDistributed: redemptions.reduce(
          (sum, r) => sum + (r.rewardType === 'vip' && Number.isFinite(Number(r.vipDays)) ? Number(r.vipDays) : 0),
          0
        ),
      };

      const filtered = enriched.filter((c) => {
        if (typeFilter !== 'all' && c.type !== typeFilter) return false;
        if (statusFilter !== 'all' && c.status !== statusFilter) return false;
        if (search) {
          const codeMatch = String(c.code || '').toUpperCase().includes(search);
          const uidMatch = String(c.targetUid || '').toUpperCase().includes(search);
          const noteMatch = String(c.note || '').toUpperCase().includes(search);
          if (!codeMatch && !uidMatch && !noteMatch) return false;
        }
        return true;
      });

      return jsonResponse(request, 200, {
        ok: true,
        stats,
        giftcodes: filtered,
      });
    }

    // --- POST /api/giftcode/update ---
    if (pathname === '/api/giftcode/update' && method === 'POST') {
      const body = await readJsonBody(request);
      if (!body || typeof body.codeId !== 'string' || !body.codeId.trim()) {
        return jsonResponse(request, 400, { ok: false, code: 'INVALID_BODY', error: 'Thiếu mã định danh Giftcode.' });
      }

      const codeId = body.codeId.trim();
      const existing = await store.getGiftcode(codeId);
      if (!existing) {
        return jsonResponse(request, 404, { ok: false, code: 'CODE_NOT_FOUND', error: 'Không tìm thấy Giftcode.' });
      }

      const patch = { updatedAt: new Date(nowMs).toISOString() };
      const existingRewardType = existing.rewardType === 'vip' ? 'vip' : 'coins';

      if (existingRewardType === 'vip') {
        if (body.vipDays !== undefined) {
          const parsedDays = Number(body.vipDays);
          if (!Number.isInteger(parsedDays) || parsedDays < 1 || parsedDays > 365) {
            return jsonResponse(request, 400, {
              ok: false,
              code: 'INVALID_VIP_DAYS',
              error: 'Số ngày VIP phải là số nguyên từ 1 đến 365.',
            });
          }
          patch.vipDays = parsedDays;
        }
      } else if (body.reward !== undefined) {
        const reward = Number(body.reward);
        if (!Number.isInteger(reward) || reward < 1 || reward > 1_000_000) {
          return jsonResponse(request, 400, {
            ok: false,
            code: 'INVALID_REWARD',
            error: 'Số Coins thưởng phải là số nguyên từ 1 đến 1.000.000.',
          });
        }
        patch.reward = reward;
      }

      if (body.maxUses !== undefined && existing.type !== 'personal') {
        if (body.maxUses === null || body.maxUses === '') {
          patch.maxUses = null;
        } else {
          const parsedMax = Number(body.maxUses);
          if (!Number.isInteger(parsedMax) || parsedMax < 1 || parsedMax > 1_000_000) {
            return jsonResponse(request, 400, {
              ok: false,
              code: 'INVALID_MAX_USES',
              error: 'Số lượt sử dụng tối đa phải là số nguyên dương.',
            });
          }
          if (parsedMax < (Number(existing.usedCount) || 0)) {
            return jsonResponse(request, 400, {
              ok: false,
              code: 'INVALID_MAX_USES',
              error: 'Số lượt tối đa không thể nhỏ hơn số lượt đã sử dụng.',
            });
          }
          patch.maxUses = parsedMax;
        }
      }

      if (body.expiresAt !== undefined) {
        const expiresAt = parseOptionalExpiresAt(body.expiresAt);
        if (expiresAt === undefined) {
          return jsonResponse(request, 400, {
            ok: false,
            code: 'INVALID_EXPIRES_AT',
            error: 'Thời hạn hết hạn không hợp lệ.',
          });
        }
        patch.expiresAt = expiresAt;
      }

      if (body.active !== undefined) {
        patch.active = Boolean(body.active);
      }

      if (body.targetUid !== undefined && existing.type === 'personal') {
        const targetUid = typeof body.targetUid === 'string' ? body.targetUid.trim() : '';
        if (!targetUid || targetUid.length > 128) {
          return jsonResponse(request, 400, {
            ok: false,
            code: 'INVALID_TARGET_UID',
            error: 'UID người nhận không hợp lệ.',
          });
        }
        patch.targetUid = targetUid;
      }

      if (body.note !== undefined) {
        patch.note = typeof body.note === 'string' ? body.note.trim().slice(0, 200) : '';
      }

      const updated = await store.updateGiftcode(codeId, patch);
      return jsonResponse(request, 200, {
        ok: true,
        giftcode: { ...updated, status: computeStatus(updated, nowMs) },
      });
    }

    // --- POST /api/giftcode/disable ---
    if (pathname === '/api/giftcode/disable' && method === 'POST') {
      const body = await readJsonBody(request);
      if (!body || typeof body.codeId !== 'string' || !body.codeId.trim()) {
        return jsonResponse(request, 400, { ok: false, code: 'INVALID_BODY', error: 'Thiếu mã định danh Giftcode.' });
      }

      const active = body.active === true ? true : false;
      const updated = await store.updateGiftcode(body.codeId.trim(), {
        active,
        updatedAt: new Date(nowMs).toISOString(),
      });

      return jsonResponse(request, 200, {
        ok: true,
        giftcode: { ...updated, status: computeStatus(updated, nowMs) },
      });
    }

    // --- GET /api/giftcode/history ---
    if (pathname === '/api/giftcode/history' && method === 'GET') {
      const codeIdFilter = (url.searchParams.get('codeId') || '').trim();
      const uidFilter = (url.searchParams.get('uid') || '').trim();
      const limitParam = Number(url.searchParams.get('limit') || 100);
      const limit = Number.isInteger(limitParam) && limitParam > 0 ? Math.min(limitParam, 500) : 100;

      const redemptions = await store.listRedemptions();
      const filtered = redemptions
        .filter((r) => {
          if (codeIdFilter && r.codeId !== codeIdFilter) return false;
          if (uidFilter && r.uid !== uidFilter) return false;
          return true;
        })
        .sort((a, b) => Date.parse(b.redeemedAt || 0) - Date.parse(a.redeemedAt || 0))
        .slice(0, limit);

      return jsonResponse(request, 200, {
        ok: true,
        history: filtered,
      });
    }

    return jsonResponse(request, 404, { ok: false, code: 'NOT_FOUND', error: 'Endpoint không tồn tại.' });
  } catch (err) {
    if (err instanceof AuthError || err instanceof StoreError) {
      return jsonResponse(request, err.status, {
        ok: false,
        code: err.code,
        error: err.message,
      });
    }
    return jsonResponse(request, 500, {
      ok: false,
      code: 'INTERNAL_ERROR',
      error: 'Có lỗi xảy ra, vui lòng thử lại sau.',
    });
  }
}
