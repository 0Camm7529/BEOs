import { base64UrlToUint8Array, uint8ArrayToBase64Url } from './firebase-auth.js';

const GOOGLE_TOKEN_URL = 'https://oauth2.googleapis.com/token';
const FIRESTORE_SCOPE = 'https://www.googleapis.com/auth/datastore';
export const DEFAULT_STARTER_COINS = 25;
export const MAX_STARTER_GRANTS_PER_IP_24H = 2;
export const STARTER_IP_WINDOW_MS = 24 * 60 * 60 * 1000;
export const DAY_MS = 24 * 60 * 60 * 1000;

export const VIP_PLANS = Object.freeze({
  vip_1d: Object.freeze({ id: 'vip_1d', days: 1, cost: 100, label: 'VIP 1 ngày' }),
  vip_3d: Object.freeze({ id: 'vip_3d', days: 3, cost: 250, label: 'VIP 3 ngày' }),
  vip_7d: Object.freeze({ id: 'vip_7d', days: 7, cost: 500, label: 'VIP 7 ngày' }),
  vip_15d: Object.freeze({ id: 'vip_15d', days: 15, cost: 900, label: 'VIP 15 ngày' }),
});

export function resolveVipState(rawVipUntil, nowMs = Date.now()) {
  if (typeof rawVipUntil !== 'string' || !rawVipUntil.trim()) {
    return { vipUntil: null, isVip: false };
  }
  const expMs = Date.parse(rawVipUntil);
  if (!Number.isFinite(expMs)) {
    return { vipUntil: null, isVip: false };
  }
  return {
    vipUntil: new Date(expMs).toISOString(),
    isVip: expMs > nowMs,
  };
}

export function resolveAccountRole({ isAdmin = false, isVip = false } = {}) {
  if (isAdmin) return 'TEACHER';
  if (isVip) return 'VIP';
  return 'STUDENT';
}

export class StoreError extends Error {
  constructor(message, code = 'STORE_ERROR', status = 500) {
    super(message);
    this.name = 'StoreError';
    this.code = code;
    this.status = status;
  }
}

// --- Firestore REST value encoding/decoding ---

export function toFirestoreValue(val) {
  if (val === null || val === undefined) {
    return { nullValue: null };
  }
  if (val instanceof Date) {
    return { timestampValue: val.toISOString() };
  }
  if (typeof val === 'boolean') {
    return { booleanValue: val };
  }
  if (typeof val === 'number') {
    if (Number.isInteger(val)) {
      return { integerValue: String(val) };
    }
    return { doubleValue: val };
  }
  if (typeof val === 'string') {
    return { stringValue: val };
  }
  if (Array.isArray(val)) {
    return { arrayValue: { values: val.map((item) => toFirestoreValue(item)) } };
  }
  if (typeof val === 'object') {
    return { mapValue: { fields: toFirestoreFields(val) } };
  }
  return { stringValue: String(val) };
}

export function toFirestoreFields(obj) {
  const fields = {};
  for (const [k, v] of Object.entries(obj)) {
    if (v !== undefined) {
      fields[k] = toFirestoreValue(v);
    }
  }
  return fields;
}

export function fromFirestoreValue(val) {
  if (!val || typeof val !== 'object') return null;
  if ('nullValue' in val) return null;
  if ('booleanValue' in val) return Boolean(val.booleanValue);
  if ('integerValue' in val) return Number(val.integerValue);
  if ('doubleValue' in val) return Number(val.doubleValue);
  if ('timestampValue' in val) return val.timestampValue;
  if ('stringValue' in val) return val.stringValue;
  if ('arrayValue' in val) {
    const arr = val.arrayValue?.values || [];
    return arr.map((item) => fromFirestoreValue(item));
  }
  if ('mapValue' in val) {
    return fromFirestoreFields(val.mapValue?.fields || {});
  }
  return null;
}

export function fromFirestoreFields(fields = {}) {
  const result = {};
  for (const [k, v] of Object.entries(fields)) {
    result[k] = fromFirestoreValue(v);
  }
  return result;
}

function extractDocId(name) {
  const parts = String(name || '').split('/');
  return parts[parts.length - 1] || '';
}

function pemToArrayBuffer(pem) {
  const normalized = String(pem || '')
    .trim()
    .replace(/^["']+|["']+$/g, '')
    .replace(/\\r\\n/g, '\n')
    .replace(/\\n/g, '\n')
    .replace(/-----BEGIN PRIVATE KEY-----/g, '')
    .replace(/-----END PRIVATE KEY-----/g, '')
    .replace(/\s+/g, '');
  const binary = atob(normalized);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes.buffer;
}

// Cached OAuth2 access token keyed by clientEmail
const tokenCache = new Map();

async function getServiceAccountAccessToken(clientEmail, privateKeyPem) {
  if (!clientEmail || !privateKeyPem) {
    const missing = [];
    if (!clientEmail) missing.push('FIREBASE_CLIENT_EMAIL');
    if (!privateKeyPem) missing.push('FIREBASE_PRIVATE_KEY');
    throw new StoreError(
      `Thiếu Secret trên máy chủ: ${missing.join(', ')} (hoặc FIREBASE_SERVICE_ACCOUNT).`,
      'SERVER_CONFIG_ERROR',
      503
    );
  }

  const cached = tokenCache.get(clientEmail);
  const nowSec = Math.floor(Date.now() / 1000);
  if (cached && nowSec < cached.expiresAtSec - 300) {
    return cached.accessToken;
  }

  const header = uint8ArrayToBase64Url(
    new TextEncoder().encode(JSON.stringify({ alg: 'RS256', typ: 'JWT' }))
  );
  const payload = uint8ArrayToBase64Url(
    new TextEncoder().encode(
      JSON.stringify({
        iss: clientEmail,
        sub: clientEmail,
        aud: GOOGLE_TOKEN_URL,
        scope: FIRESTORE_SCOPE,
        iat: nowSec,
        exp: nowSec + 3600,
      })
    )
  );

  const signingInput = `${header}.${payload}`;
  let privateKey;
  try {
    privateKey = await crypto.subtle.importKey(
      'pkcs8',
      pemToArrayBuffer(privateKeyPem),
      { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
      false,
      ['sign']
    );
  } catch {
    throw new StoreError('Invalid server service account key configuration', 'SERVER_CONFIG_ERROR', 503);
  }

  const signature = new Uint8Array(
    await crypto.subtle.sign(
      'RSASSA-PKCS1-v1_5',
      privateKey,
      new TextEncoder().encode(signingInput)
    )
  );

  const assertion = `${signingInput}.${uint8ArrayToBase64Url(signature)}`;
  const body = new URLSearchParams({
    grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
    assertion,
  });

  const res = await fetch(GOOGLE_TOKEN_URL, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: body.toString(),
  });

  if (!res.ok) {
    const errBody = await res.json().catch(() => ({}));
    const oauthErr = typeof errBody.error === 'string' ? errBody.error : `HTTP_${res.status}`;
    throw new StoreError(
      `Không thể xác thực Service Account với Firestore (${oauthErr}).`,
      'FIRESTORE_AUTH_ERROR',
      502
    );
  }

  const data = await res.json();
  const expiresIn = Number(data.expires_in) || 3600;
  tokenCache.set(clientEmail, {
    accessToken: data.access_token,
    expiresAtSec: nowSec + expiresIn,
  });

  return data.access_token;
}

/**
 * Firestore REST API client supporting atomic readWrite transactions.
 */
export class FirestoreRestStore {
  constructor({ projectId, clientEmail, privateKey }) {
    this.projectId = projectId;
    this.clientEmail = clientEmail;
    this.privateKey = privateKey;
    this.docRoot = `projects/${projectId}/databases/(default)/documents`;
    this.baseUrl = `https://firestore.googleapis.com/v1/${this.docRoot}`;
  }

  async request(path, options = {}) {
    const token = await getServiceAccountAccessToken(this.clientEmail, this.privateKey);
    const res = await fetch(`${this.baseUrl}${path}`, {
      ...options,
      headers: {
        Authorization: `Bearer ${token}`,
        'Content-Type': 'application/json',
        ...(options.headers || {}),
      },
    });
    return res;
  }

  docName(collection, id) {
    return `${this.docRoot}/${collection}/${id}`;
  }

  async getUserCoins(uid) {
    const res = await this.request(`/users/${encodeURIComponent(uid)}`, { method: 'GET' });
    if (res.status === 404) return 0;
    if (!res.ok) throw new StoreError('Unable to read user balance', 'FIRESTORE_ERROR', 502);
    const doc = await res.json();
    const data = fromFirestoreFields(doc.fields);
    return Number.isFinite(Number(data.coins)) ? Number(data.coins) : 0;
  }

  /**
   * Atomically initializes users/{uid} on first access.
   * Grants DEFAULT_STARTER_COINS (25) only when both:
   * - the user document does not exist yet
   * - the device has not already claimed starter coins (if deviceHash is provided)
   * - the IP has not exceeded MAX_STARTER_GRANTS_PER_IP_24H in the last 24h (if ipHash is provided)
   * Otherwise initializes the user doc with 0 coins so future checks do not re-evaluate or double-grant.
   */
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
    const maxAttempts = 3;
    const userName = this.docName('users', uid);
    const ipGuardName = ipHash ? this.docName('starter_coin_guards', `ip_${ipHash}`) : null;
    const deviceGuardName = deviceHash ? this.docName('starter_coin_guards', `dev_${deviceHash}`) : null;

    for (let attempt = 1; attempt <= maxAttempts; attempt++) {
      const beginRes = await this.request(':beginTransaction', {
        method: 'POST',
        body: JSON.stringify({ options: { readWrite: {} } }),
      });
      if (!beginRes.ok) {
        throw new StoreError('Unable to start initialization transaction', 'FIRESTORE_ERROR', 502);
      }
      const { transaction } = await beginRes.json();

      try {
        const docNames = [userName];
        if (ipGuardName) docNames.push(ipGuardName);
        if (deviceGuardName) docNames.push(deviceGuardName);

        const batchRes = await this.request(':batchGet', {
          method: 'POST',
          body: JSON.stringify({
            documents: docNames,
            transaction,
          }),
        });
        if (!batchRes.ok) {
          throw new StoreError('Unable to read user balance', 'FIRESTORE_ERROR', 502);
        }

        const batchItems = await batchRes.json();
        const foundMap = new Map();
        for (const item of batchItems) {
          if (item.found) foundMap.set(item.found.name, item.found);
        }

        const existingUserDoc = foundMap.get(userName);
        if (existingUserDoc) {
          await this.rollback(transaction);
          const data = fromFirestoreFields(existingUserDoc.fields);
          return {
            coins: Number.isFinite(Number(data.coins)) ? Number(data.coins) : 0,
            vipUntil: typeof data.vipUntil === 'string' ? data.vipUntil : null,
            created: false,
            starterBonusGranted: false,
            starterBonusReason: null,
          };
        }

        const ipGuardDoc = ipGuardName ? foundMap.get(ipGuardName) : null;
        const deviceGuardDoc = deviceGuardName ? foundMap.get(deviceGuardName) : null;

        let grantCoins = starterCoins;
        let starterBonusGranted = true;
        let starterBonusReason = null;

        if (deviceGuardDoc) {
          grantCoins = 0;
          starterBonusGranted = false;
          starterBonusReason = 'DEVICE_ALREADY_CLAIMED';
        }

        let nextIpCount = 1;
        let nextIpWindowStartMs = nowMs;
        if (ipGuardDoc) {
          const ipData = fromFirestoreFields(ipGuardDoc.fields);
          const prevWindowStart = Number(ipData.windowStartMs) || 0;
          const prevCount = Number(ipData.count) || 0;
          if (nowMs - prevWindowStart < ipWindowMs) {
            nextIpWindowStartMs = prevWindowStart;
            if (prevCount >= maxPerIpWindow && starterBonusGranted) {
              grantCoins = 0;
              starterBonusGranted = false;
              starterBonusReason = 'IP_QUOTA_REACHED';
            }
            nextIpCount = starterBonusGranted ? prevCount + 1 : prevCount;
          }
        }

        const nowIso = new Date(nowMs).toISOString();
        const writes = [
          {
            update: {
              name: userName,
              fields: toFirestoreFields({
                coins: grantCoins,
                starterCoins: grantCoins,
                starterCoinsGranted: starterBonusGranted,
                starterBonusReason,
                email: userEmail || null,
                createdAt: nowIso,
                updatedAt: nowIso,
              }),
            },
            currentDocument: { exists: false },
          },
        ];

        if (starterBonusGranted) {
          if (ipGuardName) {
            writes.push({
              update: {
                name: ipGuardName,
                fields: toFirestoreFields({
                  count: nextIpCount,
                  windowStartMs: nextIpWindowStartMs,
                  lastUid: uid,
                  updatedAt: nowIso,
                }),
              },
              currentDocument: ipGuardDoc
                ? { updateTime: ipGuardDoc.updateTime }
                : { exists: false },
            });
          }

          if (deviceGuardName && !deviceGuardDoc) {
            writes.push({
              update: {
                name: deviceGuardName,
                fields: toFirestoreFields({
                  claimedByUid: uid,
                  claimedAt: nowIso,
                }),
              },
              currentDocument: { exists: false },
            });
          }
        }

        const commitRes = await this.request(':commit', {
          method: 'POST',
          body: JSON.stringify({ transaction, writes }),
        });

        if (commitRes.ok) {
          return {
            coins: grantCoins,
            vipUntil: null,
            created: true,
            starterBonusGranted,
            starterBonusReason,
          };
        }

        if (commitRes.status === 409 || commitRes.status === 412) {
          if (attempt < maxAttempts) continue;
        }

        throw new StoreError('Unable to initialize user coins', 'FIRESTORE_ERROR', 502);
      } catch (err) {
        if (err instanceof StoreError) throw err;
        await this.rollback(transaction).catch(() => {});
        throw new StoreError('Unable to initialize user coins', 'FIRESTORE_ERROR', 502);
      }
    }

    throw new StoreError('Unable to initialize user coins', 'CONCURRENT_CONFLICT', 409);
  }

  async createGiftcode(codeId, data) {
    const res = await this.request(':commit', {
      method: 'POST',
      body: JSON.stringify({
        writes: [
          {
            update: {
              name: this.docName('giftcodes', codeId),
              fields: toFirestoreFields(data),
            },
            currentDocument: { exists: false },
          },
        ],
      }),
    });

    if (res.status === 409 || res.status === 412) {
      throw new StoreError('Giftcode already exists', 'CODE_ALREADY_EXISTS', 409);
    }
    if (!res.ok) {
      throw new StoreError('Failed to create giftcode', 'FIRESTORE_ERROR', 502);
    }
    return { id: codeId, ...data };
  }

  async getGiftcode(codeId) {
    const res = await this.request(`/giftcodes/${encodeURIComponent(codeId)}`, { method: 'GET' });
    if (res.status === 404) return null;
    if (!res.ok) throw new StoreError('Failed to read giftcode', 'FIRESTORE_ERROR', 502);
    const doc = await res.json();
    return { id: extractDocId(doc.name), ...fromFirestoreFields(doc.fields) };
  }

  async updateGiftcode(codeId, patchData) {
    const fieldPaths = Object.keys(patchData);
    const params = new URLSearchParams();
    params.append('currentDocument.exists', 'true');
    for (const field of fieldPaths) {
      params.append('updateMask.fieldPaths', field);
    }

    const res = await this.request(`/giftcodes/${encodeURIComponent(codeId)}?${params.toString()}`, {
      method: 'PATCH',
      body: JSON.stringify({
        fields: toFirestoreFields(patchData),
      }),
    });

    if (res.status === 404) {
      throw new StoreError('Giftcode not found', 'CODE_NOT_FOUND', 404);
    }
    if (!res.ok) {
      throw new StoreError('Failed to update giftcode', 'FIRESTORE_ERROR', 502);
    }
    const doc = await res.json();
    return { id: extractDocId(doc.name), ...fromFirestoreFields(doc.fields) };
  }

  async listGiftcodes() {
    return this.listAllCollection('giftcodes');
  }

  async listRedemptions() {
    return this.listAllCollection('giftcode_redemptions');
  }

  async listAllCollection(collectionName) {
    const docs = [];
    let pageToken = null;

    do {
      const qs = new URLSearchParams({ pageSize: '300' });
      if (pageToken) qs.set('pageToken', pageToken);
      const res = await this.request(`/${collectionName}?${qs.toString()}`, { method: 'GET' });
      if (res.status === 404) break;
      if (!res.ok) {
        throw new StoreError(`Không đọc được dữ liệu ${collectionName} (HTTP ${res.status}).`, 'FIRESTORE_ERROR', 502);
      }
      const data = await res.json();
      if (Array.isArray(data.documents)) {
        for (const doc of data.documents) {
          docs.push({ id: extractDocId(doc.name), ...fromFirestoreFields(doc.fields) });
        }
      }
      pageToken = data.nextPageToken || null;
    } while (pageToken);

    return docs;
  }

  /**
   * Executes an atomic Firestore readWrite transaction to validate and redeem a giftcode.
   * Retries on optimistic concurrency contention (409 ABORTED) up to 2 times for shared codes.
   */
  async redeemGiftcodeTransaction({ codeId, normalizedCode, uid, userEmail, nowMs }) {
    const maxAttempts = 3;

    for (let attempt = 1; attempt <= maxAttempts; attempt++) {
      const beginRes = await this.request(':beginTransaction', {
        method: 'POST',
        body: JSON.stringify({ options: { readWrite: {} } }),
      });
      if (!beginRes.ok) {
        throw new StoreError('Unable to start redemption transaction', 'FIRESTORE_ERROR', 502);
      }
      const { transaction } = await beginRes.json();

      const giftcodeName = this.docName('giftcodes', codeId);
      const redemptionId = `${codeId}_${uid}`;
      const redemptionName = this.docName('giftcode_redemptions', redemptionId);
      const userName = this.docName('users', uid);

      try {
        const batchRes = await this.request(':batchGet', {
          method: 'POST',
          body: JSON.stringify({
            documents: [giftcodeName, redemptionName, userName],
            transaction,
          }),
        });

        if (!batchRes.ok) {
          throw new StoreError('Unable to read giftcode state', 'FIRESTORE_ERROR', 502);
        }

        const batchItems = await batchRes.json();
        const foundMap = new Map();
        for (const item of batchItems) {
          if (item.found) {
            foundMap.set(item.found.name, item.found);
          }
        }

        const giftcodeDoc = foundMap.get(giftcodeName);
        if (!giftcodeDoc) {
          await this.rollback(transaction);
          throw new StoreError('Giftcode không tồn tại.', 'CODE_NOT_FOUND', 404);
        }

        const giftcode = fromFirestoreFields(giftcodeDoc.fields);

        if (giftcode.active !== true) {
          await this.rollback(transaction);
          throw new StoreError('Giftcode hiện đang bị khóa hoặc vô hiệu hóa.', 'CODE_DISABLED', 400);
        }

        if (giftcode.expiresAt) {
          const expMs = Date.parse(giftcode.expiresAt);
          if (Number.isFinite(expMs) && expMs <= nowMs) {
            await this.rollback(transaction);
            throw new StoreError('Giftcode đã hết hạn sử dụng.', 'CODE_EXPIRED', 400);
          }
        }

        if (giftcode.type === 'personal' && giftcode.targetUid !== uid) {
          await this.rollback(transaction);
          throw new StoreError('Giftcode này chỉ dành riêng cho tài khoản khác.', 'CODE_NOT_FOR_USER', 403);
        }

        const redemptionDoc = foundMap.get(redemptionName);
        if (redemptionDoc) {
          await this.rollback(transaction);
          throw new StoreError('Bạn đã sử dụng Giftcode này rồi.', 'ALREADY_REDEEMED', 409);
        }

        const usedCount = Number(giftcode.usedCount) || 0;
        const maxUses =
          giftcode.type === 'personal'
            ? 1
            : giftcode.maxUses === null || giftcode.maxUses === undefined
              ? null
              : Number(giftcode.maxUses);

        if (maxUses !== null && usedCount >= maxUses) {
          await this.rollback(transaction);
          throw new StoreError('Giftcode đã hết lượt sử dụng.', 'CODE_EXHAUSTED', 400);
        }

        const rewardType = giftcode.rewardType === 'vip' ? 'vip' : 'coins';
        const userDoc = foundMap.get(userName);
        const userData = userDoc ? fromFirestoreFields(userDoc.fields) : {};
        const currentCoins = Number.isFinite(Number(userData.coins)) ? Number(userData.coins) : 0;
        const existingVip = resolveVipState(userData.vipUntil, nowMs);
        const nowIso = new Date(nowMs).toISOString();

        if (rewardType === 'vip') {
          const vipDays = Math.floor(Number(giftcode.vipDays) || 0);
          if (vipDays < 1 || vipDays > 365) {
            await this.rollback(transaction);
            throw new StoreError('Giftcode VIP không hợp lệ.', 'INVALID_VIP_DAYS', 400);
          }

          const baseMs = existingVip.isVip ? Date.parse(existingVip.vipUntil) : nowMs;
          const newVipUntil = new Date(baseMs + vipDays * DAY_MS).toISOString();

          const userWrite = userDoc
            ? {
                update: {
                  name: userName,
                  fields: toFirestoreFields({ vipUntil: newVipUntil, updatedAt: nowIso }),
                },
                updateMask: { fieldPaths: ['vipUntil', 'updatedAt'] },
                currentDocument: { updateTime: userDoc.updateTime },
              }
            : {
                update: {
                  name: userName,
                  fields: toFirestoreFields({
                    coins: 0,
                    vipUntil: newVipUntil,
                    starterCoins: 0,
                    starterCoinsGranted: false,
                    email: userEmail || null,
                    createdAt: nowIso,
                    updatedAt: nowIso,
                  }),
                },
                currentDocument: { exists: false },
              };

          const commitRes = await this.request(':commit', {
            method: 'POST',
            body: JSON.stringify({
              transaction,
              writes: [
                {
                  update: {
                    name: giftcodeName,
                    fields: toFirestoreFields({
                      usedCount: usedCount + 1,
                      updatedAt: nowIso,
                    }),
                  },
                  updateMask: { fieldPaths: ['usedCount', 'updatedAt'] },
                  currentDocument: { updateTime: giftcodeDoc.updateTime },
                },
                {
                  update: {
                    name: redemptionName,
                    fields: toFirestoreFields({
                      codeId,
                      code: giftcode.code || normalizedCode,
                      type: giftcode.type,
                      rewardType: 'vip',
                      vipDays,
                      reward: 0,
                      previousVipUntil: existingVip.vipUntil,
                      newVipUntil,
                      uid,
                      userEmail: userEmail || null,
                      redeemedAt: nowIso,
                    }),
                  },
                  currentDocument: { exists: false },
                },
                userWrite,
              ],
            }),
          });

          if (commitRes.ok) {
            return {
              rewardType: 'vip',
              vipDays,
              reward: 0,
              coins: currentCoins,
              previousCoins: currentCoins,
              vipUntil: newVipUntil,
              isVip: true,
              code: giftcode.code || normalizedCode,
              type: giftcode.type,
              redeemedAt: nowIso,
            };
          }

          if (commitRes.status === 409 || commitRes.status === 412) {
            if (attempt < maxAttempts) {
              continue;
            }
            throw new StoreError(
              'Giao dịch đang bận hoặc mã vừa được đổi, vui lòng thử lại.',
              'CONCURRENT_CONFLICT',
              409
            );
          }

          throw new StoreError('Không thể hoàn tất giao dịch đổi mã VIP.', 'FIRESTORE_ERROR', 502);
        }

        const reward = Math.max(0, Math.floor(Number(giftcode.reward) || 0));
        if (reward <= 0) {
          await this.rollback(transaction);
          throw new StoreError('Giftcode không hợp lệ.', 'INVALID_REWARD', 400);
        }

        const newCoins = currentCoins + reward;

        const userWrite = userDoc
          ? {
              update: {
                name: userName,
                fields: toFirestoreFields({ coins: newCoins, updatedAt: nowIso }),
              },
              updateMask: { fieldPaths: ['coins', 'updatedAt'] },
              currentDocument: { updateTime: userDoc.updateTime },
            }
          : {
              update: {
                name: userName,
                fields: toFirestoreFields({
                  coins: newCoins,
                  starterCoins: 0,
                  starterCoinsGranted: false,
                  email: userEmail || null,
                  createdAt: nowIso,
                  updatedAt: nowIso,
                }),
              },
              currentDocument: { exists: false },
            };

        const commitRes = await this.request(':commit', {
          method: 'POST',
          body: JSON.stringify({
            transaction,
            writes: [
              {
                update: {
                  name: giftcodeName,
                  fields: toFirestoreFields({
                    usedCount: usedCount + 1,
                    updatedAt: nowIso,
                  }),
                },
                updateMask: { fieldPaths: ['usedCount', 'updatedAt'] },
                currentDocument: { updateTime: giftcodeDoc.updateTime },
              },
              {
                update: {
                  name: redemptionName,
                  fields: toFirestoreFields({
                    codeId,
                    code: giftcode.code || normalizedCode,
                    type: giftcode.type,
                    rewardType: 'coins',
                    vipDays: null,
                    uid,
                    userEmail: userEmail || null,
                    reward,
                    redeemedAt: nowIso,
                  }),
                },
                currentDocument: { exists: false },
              },
              userWrite,
            ],
          }),
        });

        if (commitRes.ok) {
          return {
            rewardType: 'coins',
            vipDays: null,
            reward,
            coins: newCoins,
            previousCoins: currentCoins,
            vipUntil: existingVip.vipUntil,
            isVip: existingVip.isVip,
            code: giftcode.code || normalizedCode,
            type: giftcode.type,
            redeemedAt: nowIso,
          };
        }

        if (commitRes.status === 409 || commitRes.status === 412) {
          // Contention (concurrent request) — retry if attempts remain
          if (attempt < maxAttempts) {
            continue;
          }
          throw new StoreError(
            'Giao dịch đang bận hoặc mã vừa được đổi, vui lòng thử lại.',
            'CONCURRENT_CONFLICT',
            409
          );
        }

        throw new StoreError('Không thể hoàn tất giao dịch đổi mã.', 'FIRESTORE_ERROR', 502);
      } catch (err) {
        if (err instanceof StoreError) throw err;
        await this.rollback(transaction).catch(() => {});
        throw new StoreError('Lỗi hệ thống khi xử lý đổi mã.', 'FIRESTORE_ERROR', 502);
      }
    }

    throw new StoreError('Không thể hoàn tất giao dịch đổi mã.', 'CONCURRENT_CONFLICT', 409);
  }

  /**
   * Atomically deducts a fixed coin fee (5 coins) and creates a pending exam ticket inside a readWrite transaction.
   * - If the user already has a pending ticket for the SAME subject, reuses it without double-charging.
   * - If the user has a pending ticket for a DIFFERENT subject, swaps it cleanly without double-charging.
   */
  async spendCoinsForExamTransaction({ uid, subject, cost = 5, nowMs = Date.now() }) {
    const maxAttempts = 3;

    for (let attempt = 1; attempt <= maxAttempts; attempt++) {
      const beginRes = await this.request(':beginTransaction', {
        method: 'POST',
        body: JSON.stringify({ options: { readWrite: {} } }),
      });
      if (!beginRes.ok) {
        throw new StoreError('Không thể bắt đầu giao dịch trừ coins.', 'FIRESTORE_ERROR', 502);
      }
      const { transaction } = await beginRes.json();
      const userName = this.docName('users', uid);

      try {
        const userBatchRes = await this.request(':batchGet', {
          method: 'POST',
          body: JSON.stringify({
            documents: [userName],
            transaction,
          }),
        });

        if (!userBatchRes.ok) {
          throw new StoreError('Không thể đọc số dư coins.', 'FIRESTORE_ERROR', 502);
        }

        const userItems = await userBatchRes.json();
        const userDoc = userItems.find((item) => item.found && item.found.name === userName)?.found;
        const userData = userDoc ? fromFirestoreFields(userDoc.fields) : {};
        const currentCoins = Number.isFinite(Number(userData.coins)) ? Number(userData.coins) : 0;
        const nowIso = new Date(nowMs).toISOString();
        const existingVip = resolveVipState(userData.vipUntil, nowMs);

        // Active VIP users enter exams without coin deduction
        if (existingVip.isVip) {
          await this.rollback(transaction);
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

        // Check if user already holds a pending ticket that can be reused/swapped
        const existingTicketId =
          typeof userData.pendingExamTicketId === 'string' && userData.pendingExamTicketId.trim()
            ? userData.pendingExamTicketId.trim()
            : null;

        if (existingTicketId && userDoc) {
          const oldTicketName = this.docName('exam_tickets', existingTicketId);
          const ticketBatchRes = await this.request(':batchGet', {
            method: 'POST',
            body: JSON.stringify({
              documents: [oldTicketName],
              transaction,
            }),
          });
          if (ticketBatchRes.ok) {
            const ticketItems = await ticketBatchRes.json();
            const oldTicketDoc = ticketItems.find(
              (item) => item.found && item.found.name === oldTicketName
            )?.found;
            if (oldTicketDoc) {
              const oldTicket = fromFirestoreFields(oldTicketDoc.fields);
              if (oldTicket.uid === uid && oldTicket.status === 'pending') {
                if (oldTicket.subject === subject) {
                  await this.rollback(transaction);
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
                // Swap subject on the existing pending ticket without charging again
                const swapCommit = await this.request(':commit', {
                  method: 'POST',
                  body: JSON.stringify({
                    transaction,
                    writes: [
                      {
                        update: {
                          name: oldTicketName,
                          fields: toFirestoreFields({ subject, updatedAt: nowIso }),
                        },
                        updateMask: { fieldPaths: ['subject', 'updatedAt'] },
                        currentDocument: { updateTime: oldTicketDoc.updateTime },
                      },
                      {
                        update: {
                          name: userName,
                          fields: toFirestoreFields({
                            pendingExamSubject: subject,
                            updatedAt: nowIso,
                          }),
                        },
                        updateMask: { fieldPaths: ['pendingExamSubject', 'updatedAt'] },
                        currentDocument: { updateTime: userDoc.updateTime },
                      },
                    ],
                  }),
                });
                if (swapCommit.ok) {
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
                if (swapCommit.status === 409 || swapCommit.status === 412) {
                  if (attempt < maxAttempts) continue;
                }
                throw new StoreError('Không thể cập nhật lượt vào làm bài.', 'FIRESTORE_ERROR', 502);
              }
            }
          }
        }

        if (!userDoc || currentCoins < cost) {
          await this.rollback(transaction);
          throw new StoreError(
            `Bạn cần ít nhất ${cost} coins để vào làm bài (hiện có ${currentCoins} coins).`,
            'INSUFFICIENT_COINS',
            400
          );
        }

        const newCoins = currentCoins - cost;
        const ticketId = crypto.randomUUID().replace(/-/g, '');
        const ticketName = this.docName('exam_tickets', ticketId);

        const commitRes = await this.request(':commit', {
          method: 'POST',
          body: JSON.stringify({
            transaction,
            writes: [
              {
                update: {
                  name: userName,
                  fields: toFirestoreFields({
                    coins: newCoins,
                    pendingExamTicketId: ticketId,
                    pendingExamSubject: subject,
                    updatedAt: nowIso,
                  }),
                },
                updateMask: {
                  fieldPaths: ['coins', 'pendingExamTicketId', 'pendingExamSubject', 'updatedAt'],
                },
                currentDocument: { updateTime: userDoc.updateTime },
              },
              {
                update: {
                  name: ticketName,
                  fields: toFirestoreFields({
                    ticketId,
                    uid,
                    subject,
                    fee: cost,
                    status: 'pending',
                    createdAt: nowIso,
                    updatedAt: nowIso,
                    startedAt: null,
                    refundedAt: null,
                  }),
                },
                currentDocument: { exists: false },
              },
            ],
          }),
        });

        if (commitRes.ok) {
          return {
            fee: cost,
            coins: newCoins,
            previousCoins: currentCoins,
            ticketId,
            status: 'pending',
            reused: false,
            updatedAt: nowIso,
          };
        }

        if (commitRes.status === 409 || commitRes.status === 412) {
          if (attempt < maxAttempts) continue;
          throw new StoreError('Giao dịch đang bận, vui lòng thử lại.', 'CONCURRENT_CONFLICT', 409);
        }

        throw new StoreError('Không thể cập nhật số dư coins.', 'FIRESTORE_ERROR', 502);
      } catch (err) {
        if (err instanceof StoreError) throw err;
        await this.rollback(transaction).catch(() => {});
        throw new StoreError('Lỗi hệ thống khi trừ coins làm bài.', 'FIRESTORE_ERROR', 502);
      }
    }

    throw new StoreError('Không thể hoàn tất giao dịch trừ coins.', 'CONCURRENT_CONFLICT', 409);
  }

  /**
   * Locks a pending exam ticket as 'started' (non-refundable) right when user clicks "Bắt đầu làm bài".
   * If user bypassed Home (no pending ticket), deducts 5 coins immediately and creates a 'started' ticket.
   */
  async startExamTransaction({ uid, subject, ticketId = null, cost = 5, nowMs = Date.now() }) {
    const maxAttempts = 3;

    for (let attempt = 1; attempt <= maxAttempts; attempt++) {
      const beginRes = await this.request(':beginTransaction', {
        method: 'POST',
        body: JSON.stringify({ options: { readWrite: {} } }),
      });
      if (!beginRes.ok) {
        throw new StoreError('Không thể bắt đầu phiên làm bài.', 'FIRESTORE_ERROR', 502);
      }
      const { transaction } = await beginRes.json();
      const userName = this.docName('users', uid);

      try {
        const userBatchRes = await this.request(':batchGet', {
          method: 'POST',
          body: JSON.stringify({ documents: [userName], transaction }),
        });
        if (!userBatchRes.ok) {
          throw new StoreError('Không thể đọc thông tin tài khoản.', 'FIRESTORE_ERROR', 502);
        }
        const userItems = await userBatchRes.json();
        const userDoc = userItems.find((item) => item.found && item.found.name === userName)?.found;
        const userData = userDoc ? fromFirestoreFields(userDoc.fields) : {};
        const currentCoins = Number.isFinite(Number(userData.coins)) ? Number(userData.coins) : 0;
        const nowIso = new Date(nowMs).toISOString();
        const existingVip = resolveVipState(userData.vipUntil, nowMs);

        const resolvedTicketId =
          (typeof ticketId === 'string' && ticketId.trim()) ||
          (typeof userData.pendingExamTicketId === 'string' && userData.pendingExamTicketId.trim()) ||
          null;

        if (resolvedTicketId && userDoc) {
          const ticketName = this.docName('exam_tickets', resolvedTicketId);
          const ticketBatchRes = await this.request(':batchGet', {
            method: 'POST',
            body: JSON.stringify({ documents: [ticketName], transaction }),
          });
          if (ticketBatchRes.ok) {
            const ticketItems = await ticketBatchRes.json();
            const ticketDoc = ticketItems.find(
              (item) => item.found && item.found.name === ticketName
            )?.found;
            if (ticketDoc) {
              const ticket = fromFirestoreFields(ticketDoc.fields);
              if (ticket.uid !== uid) {
                await this.rollback(transaction);
                throw new StoreError('Vé làm bài không hợp lệ.', 'FORBIDDEN', 403);
              }
              if (ticket.status === 'pending') {
                const commitRes = await this.request(':commit', {
                  method: 'POST',
                  body: JSON.stringify({
                    transaction,
                    writes: [
                      {
                        update: {
                          name: ticketName,
                          fields: toFirestoreFields({
                            subject,
                            status: 'started',
                            startedAt: nowIso,
                            updatedAt: nowIso,
                            ...(existingVip.isVip ? { fee: 0 } : {}),
                          }),
                        },
                        updateMask: {
                          fieldPaths: existingVip.isVip
                            ? ['subject', 'status', 'startedAt', 'updatedAt', 'fee']
                            : ['subject', 'status', 'startedAt', 'updatedAt'],
                        },
                        currentDocument: { updateTime: ticketDoc.updateTime },
                      },
                      {
                        update: {
                          name: userName,
                          fields: toFirestoreFields({
                            pendingExamTicketId: null,
                            pendingExamSubject: null,
                            updatedAt: nowIso,
                          }),
                        },
                        updateMask: {
                          fieldPaths: ['pendingExamTicketId', 'pendingExamSubject', 'updatedAt'],
                        },
                        currentDocument: { updateTime: userDoc.updateTime },
                      },
                    ],
                  }),
                });
                if (commitRes.ok) {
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
                if (commitRes.status === 409 || commitRes.status === 412) {
                  if (attempt < maxAttempts) continue;
                  throw new StoreError('Giao dịch đang bận, vui lòng thử lại.', 'CONCURRENT_CONFLICT', 409);
                }
                throw new StoreError('Không thể xác nhận bắt đầu làm bài.', 'FIRESTORE_ERROR', 502);
              }
            }
          }
        }

        // Active VIP users start exams directly without charging coins
        if (existingVip.isVip) {
          await this.rollback(transaction);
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

        // No pending ticket found (e.g. direct URL visit) -> charge 5 coins now and start immediately
        if (!userDoc || currentCoins < cost) {
          await this.rollback(transaction);
          throw new StoreError(
            `Bạn cần ít nhất ${cost} coins để vào làm bài (hiện có ${currentCoins} coins).`,
            'INSUFFICIENT_COINS',
            400
          );
        }

        const newCoins = currentCoins - cost;
        const newTicketId = crypto.randomUUID().replace(/-/g, '');
        const newTicketName = this.docName('exam_tickets', newTicketId);

        const commitRes = await this.request(':commit', {
          method: 'POST',
          body: JSON.stringify({
            transaction,
            writes: [
              {
                update: {
                  name: userName,
                  fields: toFirestoreFields({
                    coins: newCoins,
                    pendingExamTicketId: null,
                    pendingExamSubject: null,
                    updatedAt: nowIso,
                  }),
                },
                updateMask: {
                  fieldPaths: ['coins', 'pendingExamTicketId', 'pendingExamSubject', 'updatedAt'],
                },
                currentDocument: { updateTime: userDoc.updateTime },
              },
              {
                update: {
                  name: newTicketName,
                  fields: toFirestoreFields({
                    ticketId: newTicketId,
                    uid,
                    subject,
                    fee: cost,
                    status: 'started',
                    createdAt: nowIso,
                    updatedAt: nowIso,
                    startedAt: nowIso,
                    refundedAt: null,
                  }),
                },
                currentDocument: { exists: false },
              },
            ],
          }),
        });

        if (commitRes.ok) {
          return {
            ticketId: newTicketId,
            subject,
            coins: newCoins,
            fee: cost,
            status: 'started',
            startedAt: nowIso,
          };
        }

        if (commitRes.status === 409 || commitRes.status === 412) {
          if (attempt < maxAttempts) continue;
          throw new StoreError('Giao dịch đang bận, vui lòng thử lại.', 'CONCURRENT_CONFLICT', 409);
        }

        throw new StoreError('Không thể bắt đầu làm bài.', 'FIRESTORE_ERROR', 502);
      } catch (err) {
        if (err instanceof StoreError) throw err;
        await this.rollback(transaction).catch(() => {});
        throw new StoreError('Lỗi hệ thống khi bắt đầu làm bài.', 'FIRESTORE_ERROR', 502);
      }
    }

    throw new StoreError('Không thể bắt đầu làm bài.', 'CONCURRENT_CONFLICT', 409);
  }

  /**
   * Atomically refunds a 'pending' exam ticket back to users/{uid}.coins.
   * Rejects already started or refunded tickets so coins can never be double-refunded or abused.
   */
  async refundExamTransaction({ uid, ticketId = null, nowMs = Date.now(), silentIfNone = false }) {
    const maxAttempts = 3;

    for (let attempt = 1; attempt <= maxAttempts; attempt++) {
      const beginRes = await this.request(':beginTransaction', {
        method: 'POST',
        body: JSON.stringify({ options: { readWrite: {} } }),
      });
      if (!beginRes.ok) {
        throw new StoreError('Không thể bắt đầu hoàn coins.', 'FIRESTORE_ERROR', 502);
      }
      const { transaction } = await beginRes.json();
      const userName = this.docName('users', uid);

      try {
        const userBatchRes = await this.request(':batchGet', {
          method: 'POST',
          body: JSON.stringify({ documents: [userName], transaction }),
        });
        if (!userBatchRes.ok) {
          throw new StoreError('Không thể đọc số dư coins.', 'FIRESTORE_ERROR', 502);
        }
        const userItems = await userBatchRes.json();
        const userDoc = userItems.find((item) => item.found && item.found.name === userName)?.found;
        if (!userDoc) {
          await this.rollback(transaction);
          if (silentIfNone) return { refunded: false, refundedCoins: 0, coins: 0 };
          throw new StoreError('Không tìm thấy lượt cần hoàn coins.', 'TICKET_NOT_FOUND', 404);
        }

        const userData = fromFirestoreFields(userDoc.fields);
        const currentCoins = Number.isFinite(Number(userData.coins)) ? Number(userData.coins) : 0;
        const resolvedTicketId =
          (typeof ticketId === 'string' && ticketId.trim()) ||
          (typeof userData.pendingExamTicketId === 'string' && userData.pendingExamTicketId.trim()) ||
          null;

        if (!resolvedTicketId) {
          await this.rollback(transaction);
          if (silentIfNone) return { refunded: false, refundedCoins: 0, coins: currentCoins };
          throw new StoreError('Không có lượt vào làm bài nào đang chờ hoàn.', 'NO_PENDING_TICKET', 404);
        }

        const ticketName = this.docName('exam_tickets', resolvedTicketId);
        const ticketBatchRes = await this.request(':batchGet', {
          method: 'POST',
          body: JSON.stringify({ documents: [ticketName], transaction }),
        });
        if (!ticketBatchRes.ok) {
          throw new StoreError('Không thể đọc thông tin lượt làm bài.', 'FIRESTORE_ERROR', 502);
        }
        const ticketItems = await ticketBatchRes.json();
        const ticketDoc = ticketItems.find(
          (item) => item.found && item.found.name === ticketName
        )?.found;
        if (!ticketDoc) {
          await this.rollback(transaction);
          if (silentIfNone) return { refunded: false, refundedCoins: 0, coins: currentCoins };
          throw new StoreError('Không tìm thấy vé làm bài.', 'TICKET_NOT_FOUND', 404);
        }

        const ticket = fromFirestoreFields(ticketDoc.fields);
        if (ticket.uid !== uid) {
          await this.rollback(transaction);
          throw new StoreError('Bạn không có quyền hoàn lượt này.', 'FORBIDDEN', 403);
        }

        if (ticket.status === 'started') {
          await this.rollback(transaction);
          if (silentIfNone) return { refunded: false, refundedCoins: 0, coins: currentCoins };
          throw new StoreError('Bạn đã bắt đầu làm bài nên không thể hoàn coins.', 'EXAM_ALREADY_STARTED', 400);
        }

        if (ticket.status !== 'pending') {
          await this.rollback(transaction);
          if (silentIfNone) return { refunded: false, refundedCoins: 0, coins: currentCoins };
          throw new StoreError('Lượt này đã được hoàn coins trước đó.', 'TICKET_ALREADY_REFUNDED', 400);
        }

        const refundAmount = Math.max(0, Math.floor(Number(ticket.fee) || 0));
        const newCoins = currentCoins + refundAmount;
        const nowIso = new Date(nowMs).toISOString();

        const userUpdateFields = {
          coins: newCoins,
          updatedAt: nowIso,
        };
        const userMask = ['coins', 'updatedAt'];
        if (userData.pendingExamTicketId === resolvedTicketId) {
          userUpdateFields.pendingExamTicketId = null;
          userUpdateFields.pendingExamSubject = null;
          userMask.push('pendingExamTicketId', 'pendingExamSubject');
        }

        const commitRes = await this.request(':commit', {
          method: 'POST',
          body: JSON.stringify({
            transaction,
            writes: [
              {
                update: {
                  name: ticketName,
                  fields: toFirestoreFields({
                    status: 'refunded',
                    refundedAt: nowIso,
                    updatedAt: nowIso,
                  }),
                },
                updateMask: { fieldPaths: ['status', 'refundedAt', 'updatedAt'] },
                currentDocument: { updateTime: ticketDoc.updateTime },
              },
              {
                update: {
                  name: userName,
                  fields: toFirestoreFields(userUpdateFields),
                },
                updateMask: { fieldPaths: userMask },
                currentDocument: { updateTime: userDoc.updateTime },
              },
            ],
          }),
        });

        if (commitRes.ok) {
          return {
            refunded: true,
            refundedCoins: refundAmount,
            coins: newCoins,
            previousCoins: currentCoins,
            ticketId: resolvedTicketId,
            refundedAt: nowIso,
          };
        }

        if (commitRes.status === 409 || commitRes.status === 412) {
          if (attempt < maxAttempts) continue;
          throw new StoreError('Giao dịch đang bận, vui lòng thử lại.', 'CONCURRENT_CONFLICT', 409);
        }

        throw new StoreError('Không thể hoàn tất hoàn coins.', 'FIRESTORE_ERROR', 502);
      } catch (err) {
        if (err instanceof StoreError) throw err;
        await this.rollback(transaction).catch(() => {});
        throw new StoreError('Lỗi hệ thống khi hoàn coins.', 'FIRESTORE_ERROR', 502);
      }
    }

    throw new StoreError('Không thể hoàn tất hoàn coins.', 'CONCURRENT_CONFLICT', 409);
  }

  /**
   * Atomically deducts coins for a server-defined VIP plan and extends users/{uid}.vipUntil.
   * Stacks onto existing active vipUntil if still in the future; otherwise starts from nowMs.
   */
  async exchangeCoinsForVipTransaction({ uid, planId, nowMs = Date.now() }) {
    const plan = Object.prototype.hasOwnProperty.call(VIP_PLANS, planId) ? VIP_PLANS[planId] : null;
    if (!plan) {
      throw new StoreError('Gói VIP không hợp lệ.', 'INVALID_VIP_PLAN', 400);
    }

    const maxAttempts = 3;
    for (let attempt = 1; attempt <= maxAttempts; attempt++) {
      const beginRes = await this.request(':beginTransaction', {
        method: 'POST',
        body: JSON.stringify({ options: { readWrite: {} } }),
      });
      if (!beginRes.ok) {
        throw new StoreError('Không thể bắt đầu giao dịch đổi VIP.', 'FIRESTORE_ERROR', 502);
      }
      const { transaction } = await beginRes.json();
      const userName = this.docName('users', uid);

      try {
        const userBatchRes = await this.request(':batchGet', {
          method: 'POST',
          body: JSON.stringify({ documents: [userName], transaction }),
        });
        if (!userBatchRes.ok) {
          throw new StoreError('Không thể đọc số dư coins.', 'FIRESTORE_ERROR', 502);
        }

        const userItems = await userBatchRes.json();
        const userDoc = userItems.find((item) => item.found && item.found.name === userName)?.found;
        const userData = userDoc ? fromFirestoreFields(userDoc.fields) : {};
        const currentCoins = Number.isFinite(Number(userData.coins)) ? Number(userData.coins) : 0;

        if (!userDoc || currentCoins < plan.cost) {
          await this.rollback(transaction);
          throw new StoreError(
            `Bạn cần ${plan.cost.toLocaleString('vi-VN')} coins để đổi ${plan.label} (hiện có ${currentCoins.toLocaleString('vi-VN')} coins).`,
            'INSUFFICIENT_COINS',
            400
          );
        }

        const existingVip = resolveVipState(userData.vipUntil, nowMs);
        const baseMs = existingVip.isVip ? Date.parse(existingVip.vipUntil) : nowMs;
        const newVipUntil = new Date(baseMs + plan.days * DAY_MS).toISOString();
        const newCoins = currentCoins - plan.cost;
        const nowIso = new Date(nowMs).toISOString();
        const exchangeId = crypto.randomUUID().replace(/-/g, '');
        const exchangeName = this.docName('vip_exchanges', exchangeId);

        const commitRes = await this.request(':commit', {
          method: 'POST',
          body: JSON.stringify({
            transaction,
            writes: [
              {
                update: {
                  name: userName,
                  fields: toFirestoreFields({
                    coins: newCoins,
                    vipUntil: newVipUntil,
                    updatedAt: nowIso,
                  }),
                },
                updateMask: { fieldPaths: ['coins', 'vipUntil', 'updatedAt'] },
                currentDocument: { updateTime: userDoc.updateTime },
              },
              {
                update: {
                  name: exchangeName,
                  fields: toFirestoreFields({
                    exchangeId,
                    uid,
                    planId: plan.id,
                    days: plan.days,
                    cost: plan.cost,
                    previousVipUntil: existingVip.vipUntil,
                    newVipUntil,
                    exchangedAt: nowIso,
                  }),
                },
                currentDocument: { exists: false },
              },
            ],
          }),
        });

        if (commitRes.ok) {
          return {
            exchangeId,
            plan: {
              id: plan.id,
              days: plan.days,
              cost: plan.cost,
              label: plan.label,
            },
            coins: newCoins,
            previousCoins: currentCoins,
            vipUntil: newVipUntil,
            isVip: true,
            exchangedAt: nowIso,
          };
        }

        if (commitRes.status === 409 || commitRes.status === 412) {
          if (attempt < maxAttempts) continue;
          throw new StoreError('Giao dịch đang bận, vui lòng thử lại.', 'CONCURRENT_CONFLICT', 409);
        }

        throw new StoreError('Không thể hoàn tất đổi VIP.', 'FIRESTORE_ERROR', 502);
      } catch (err) {
        if (err instanceof StoreError) throw err;
        await this.rollback(transaction).catch(() => {});
        throw new StoreError('Lỗi hệ thống khi đổi VIP.', 'FIRESTORE_ERROR', 502);
      }
    }

    throw new StoreError('Không thể hoàn tất đổi VIP.', 'CONCURRENT_CONFLICT', 409);
  }

  /**
   * Atomically clears users/{uid}.vipUntil without refunding coins.
   * Logs the cancellation in vip_exchanges for audit history.
   */
  async cancelVipTransaction({ uid, nowMs = Date.now() }) {
    const maxAttempts = 3;
    for (let attempt = 1; attempt <= maxAttempts; attempt++) {
      const beginRes = await this.request(':beginTransaction', {
        method: 'POST',
        body: JSON.stringify({ options: { readWrite: {} } }),
      });
      if (!beginRes.ok) {
        throw new StoreError('Không thể bắt đầu giao dịch xóa VIP.', 'FIRESTORE_ERROR', 502);
      }
      const { transaction } = await beginRes.json();
      const userName = this.docName('users', uid);

      try {
        const userBatchRes = await this.request(':batchGet', {
          method: 'POST',
          body: JSON.stringify({ documents: [userName], transaction }),
        });
        if (!userBatchRes.ok) {
          throw new StoreError('Không thể đọc thông tin tài khoản.', 'FIRESTORE_ERROR', 502);
        }

        const userItems = await userBatchRes.json();
        const userDoc = userItems.find((item) => item.found && item.found.name === userName)?.found;
        const userData = userDoc ? fromFirestoreFields(userDoc.fields) : {};
        const currentCoins = Number.isFinite(Number(userData.coins)) ? Number(userData.coins) : 0;
        const existingVip = resolveVipState(userData.vipUntil, nowMs);

        if (!userDoc || !existingVip.isVip) {
          await this.rollback(transaction);
          throw new StoreError('Tài khoản hiện không có VIP đang hoạt động.', 'NO_ACTIVE_VIP', 400);
        }

        const nowIso = new Date(nowMs).toISOString();
        const cancelId = crypto.randomUUID().replace(/-/g, '');
        const cancelName = this.docName('vip_exchanges', cancelId);

        const commitRes = await this.request(':commit', {
          method: 'POST',
          body: JSON.stringify({
            transaction,
            writes: [
              {
                update: {
                  name: userName,
                  fields: toFirestoreFields({
                    vipUntil: null,
                    updatedAt: nowIso,
                  }),
                },
                updateMask: { fieldPaths: ['vipUntil', 'updatedAt'] },
                currentDocument: { updateTime: userDoc.updateTime },
              },
              {
                update: {
                  name: cancelName,
                  fields: toFirestoreFields({
                    exchangeId: cancelId,
                    uid,
                    type: 'cancel',
                    planId: null,
                    days: 0,
                    cost: 0,
                    refundedCoins: 0,
                    previousVipUntil: existingVip.vipUntil,
                    newVipUntil: null,
                    exchangedAt: nowIso,
                  }),
                },
                currentDocument: { exists: false },
              },
            ],
          }),
        });

        if (commitRes.ok) {
          return {
            cancelId,
            coins: currentCoins,
            previousVipUntil: existingVip.vipUntil,
            vipUntil: null,
            isVip: false,
            refundedCoins: 0,
            cancelledAt: nowIso,
          };
        }

        if (commitRes.status === 409 || commitRes.status === 412) {
          if (attempt < maxAttempts) continue;
          throw new StoreError('Giao dịch đang bận, vui lòng thử lại.', 'CONCURRENT_CONFLICT', 409);
        }

        throw new StoreError('Không thể hoàn tất xóa VIP.', 'FIRESTORE_ERROR', 502);
      } catch (err) {
        if (err instanceof StoreError) throw err;
        await this.rollback(transaction).catch(() => {});
        throw new StoreError('Lỗi hệ thống khi xóa VIP.', 'FIRESTORE_ERROR', 502);
      }
    }

    throw new StoreError('Không thể hoàn tất xóa VIP.', 'CONCURRENT_CONFLICT', 409);
  }

  async rollback(transaction) {
    if (!transaction) return;
    await this.request(':rollback', {
      method: 'POST',
      body: JSON.stringify({ transaction }),
    }).catch(() => {});
  }
}
