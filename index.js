'use strict';

/**
 * OMNIFY SOLUTIONS API
 * Vercel + Express + Firebase Admin SDK
 *
 * IMPORTANT SECURITY MODEL
 * - User/admin identity is verified from a Firebase ID token in Authorization: Bearer <token>.
 * - Admin access is granted only to emails listed in Vercel env ADMIN_EMAILS.
 * - Never accept uid/adminId/price/role from the browser as proof of identity or authority.
 * - Number and FBVerse key prices are read from Firestore by the server, never trusted from client input.
 */

const crypto = require('node:crypto');
const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const { rateLimit } = require('express-rate-limit');
// Firebase Admin SDK v14 uses the modular server APIs.
const { getApps, initializeApp, cert } = require('firebase-admin/app');
const { getAuth } = require('firebase-admin/auth');
const { getFirestore } = require('firebase-admin/firestore');

// -----------------------------------------------------------------------------
// Environment + Firebase bootstrap
// -----------------------------------------------------------------------------

const requiredAdminEnv = [
  'FIREBASE_PROJECT_ID',
  'FIREBASE_CLIENT_EMAIL',
  'FIREBASE_PRIVATE_KEY'
];

const missingAdminEnv = requiredAdminEnv.filter(
  (key) => !String(process.env[key] || '').trim()
);
const webApiKey = String(
  process.env.FIREBASE_WEB_API_KEY || process.env.FIREBASE_API_KEY || ''
).trim();
const webApiKeyConfigured = Boolean(webApiKey);

function firebaseWebApiKey() {
  return webApiKey;
}

function normalizePrivateKey(value) {
  let key = String(value || '').trim();

  // Some Vercel setups store the PEM value with surrounding quotes.
  if ((key.startsWith('"') && key.endsWith('"')) ||
      (key.startsWith("'") && key.endsWith("'"))) {
    key = key.slice(1, -1).trim();
  }

  // Convert escaped newlines from Vercel's single-line environment value.
  key = key.replace(/\\n/g, '\n').replace(/\\r/g, '').replace(/\r\n/g, '\n').trim();

  if (!key.includes('-----BEGIN PRIVATE KEY-----') ||
      !key.includes('-----END PRIVATE KEY-----')) {
    throw new Error('FIREBASE_PRIVATE_KEY must contain a complete service-account PEM private key.');
  }

  return key;
}

let firebaseReady = false;
let firebaseInitError = null;
let db = null;
let auth = null;

if (missingAdminEnv.length === 0) {
  try {
    const projectId = String(process.env.FIREBASE_PROJECT_ID).trim();
    const clientEmail = String(process.env.FIREBASE_CLIENT_EMAIL).trim();
    const privateKey = normalizePrivateKey(process.env.FIREBASE_PRIVATE_KEY);

    // Reuse the default app on Vercel warm starts; otherwise initialize it.
    const existingDefaultApp = getApps().find((item) => item.name === '[DEFAULT]');
    const firebaseApp = existingDefaultApp || initializeApp({
      credential: cert({ projectId, clientEmail, privateKey })
    });

    db = getFirestore(firebaseApp);
    auth = getAuth(firebaseApp);
    firebaseReady = Boolean(db && auth);

    if (firebaseReady) console.log('Firebase Admin SDK initialized successfully.');
  } catch (error) {
    firebaseInitError = error.code || error.message || 'Unknown Firebase initialization error';
    // Never log the service-account key or credential object.
    console.error('Firebase initialization failed:', firebaseInitError);
  }
} else {
  console.error('Missing required Vercel environment variables:', missingAdminEnv.join(', '));
}

const missingEnvironmentVariables = [
  ...missingAdminEnv,
  ...(!webApiKeyConfigured ? ['FIREBASE_WEB_API_KEY (or FIREBASE_API_KEY)'] : [])
];

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1);

const allowedOrigins = (process.env.FRONTEND_ORIGINS || process.env.FRONTEND_ORIGIN || '')
  .split(',')
  .map((origin) => origin.trim().replace(/\/+$/, '').toLowerCase())
  .filter(Boolean);

app.use(helmet({ contentSecurityPolicy: false }));
app.use(cors({
  origin(origin, callback) {
    // Requests without Origin (health checks, server-to-server tools) are allowed.
    if (!origin) return callback(null, true);
    const normalizedOrigin = String(origin).replace(/\/+$/, '').toLowerCase();
    if (allowedOrigins.length > 0 && allowedOrigins.includes(normalizedOrigin)) {
      return callback(null, true);
    }
    return callback(new Error('Origin not allowed'));
  },
  methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization', 'Idempotency-Key'],
  maxAge: 86400,
  optionsSuccessStatus: 204
}));
app.use(express.json({ limit: '1mb' }));
app.use(express.urlencoded({ extended: false, limit: '1mb' }));

const authRateLimit = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 12,
  standardHeaders: 'draft-8',
  legacyHeaders: false,
  message: { success: false, message: 'Too many attempts. Please try again later.' }
});

const response = (res, status, success, data = null, message = '') =>
  res.status(status).json({ success, data, message, timestamp: new Date().toISOString() });

const fail = (res, status, message) => response(res, status, false, null, message);

function requireFirebase(req, res, next) {
  if (!firebaseReady || !db || !auth) {
    return fail(res, 503, 'Backend is not configured. Check Firebase environment variables in Vercel.');
  }
  return next();
}

function requireFirebaseWebApiKey(req, res, next) {
  if (!webApiKeyConfigured) {
    return fail(res, 503, 'Firebase Web API key is missing. Add FIREBASE_WEB_API_KEY or FIREBASE_API_KEY in Vercel.');
  }
  return next();
}

function validEmail(value) {
  return typeof value === 'string' && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value.trim());
}

function normaliseCategory(value) {
  const category = String(value || '').trim().toLowerCase();
  if (['verification', 'physical', 'id-verification', 'id_verification'].includes(category)) return 'verification';
  if (['creation', 'virtual', 'id-creation', 'id_creation'].includes(category)) return 'creation';
  return null;
}

function toMoney(value) {
  const amount = Number(value);
  if (!Number.isFinite(amount) || amount < 0 || amount > 100000000) return null;
  return Math.round((amount + Number.EPSILON) * 100) / 100;
}

function getBalance(userData = {}) {
  const value = userData.balance ?? userData.credits ?? 0; // credits supports existing accounts
  const balance = Number(value);
  return Number.isFinite(balance) && balance >= 0 ? balance : 0;
}

function sha256(value) {
  return crypto.createHash('sha256').update(String(value)).digest('hex');
}

function adminEmails() {
  const raw = `${process.env.ADMIN_EMAILS || ''},${process.env.ADMIN_EMAIL || ''}`;
  return new Set(raw.split(',').map((email) => email.trim().toLowerCase()).filter(Boolean));
}

function safeUser(userData, uid) {
  return {
    uid,
    email: userData.email || '',
    fullName: userData.fullName || '',
    balance: getBalance(userData),
    credits: getBalance(userData),
    status: userData.status || 'active',
    createdAt: userData.createdAt || null
  };
}

// -----------------------------------------------------------------------------
// Authentication + authorization middleware
// -----------------------------------------------------------------------------

async function requireAuth(req, res, next) {
  try {
    const header = req.headers.authorization || '';
    const match = header.match(/^Bearer\s+(.+)$/i);
    if (!match) return fail(res, 401, 'Login required. Missing bearer token.');

    const decoded = await auth.verifyIdToken(match[1], true);
    if (!decoded.uid || !decoded.email) return fail(res, 401, 'Invalid login token.');

    req.authUser = decoded;
    return next();
  } catch (error) {
    const code = error.code || '';
    if (code.includes('user-disabled') || code.includes('id-token-revoked')) {
      return fail(res, 403, 'This account is disabled. Contact support.');
    }
    return fail(res, 401, 'Your session has expired. Please log in again.');
  }
}

function requireAdmin(req, res, next) {
  const allowed = adminEmails();
  if (allowed.size === 0) {
    return fail(res, 503, 'Admin access is not configured. Add ADMIN_EMAILS in Vercel.');
  }
  const email = String(req.authUser?.email || '').toLowerCase();
  if (!email || !allowed.has(email)) return fail(res, 403, 'Admin access required.');
  return next();
}

const userAuth = [requireFirebase, requireAuth];
const adminAuth = [requireFirebase, requireAuth, requireAdmin];

async function firebasePasswordSignIn(email, password) {
  const apiKey = firebaseWebApiKey();
  const endpoint = `https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key=${encodeURIComponent(apiKey)}`;
  const result = await fetch(endpoint, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email, password, returnSecureToken: true })
  });
  const payload = await result.json().catch(() => ({}));
  if (!result.ok) {
    const code = payload?.error?.message || '';
    const message = ['EMAIL_NOT_FOUND', 'INVALID_PASSWORD', 'INVALID_LOGIN_CREDENTIALS', 'USER_DISABLED'].includes(code)
      ? 'Invalid email or password.'
      : 'Unable to sign in. Please try again.';
    const error = new Error(message);
    error.status = code === 'USER_DISABLED' ? 403 : 401;
    throw error;
  }
  return payload;
}

function addMonths(date, months) {
  const result = new Date(date);
  const originalDay = result.getDate();
  const targetMonth = result.getMonth() + months;
  const targetYear = result.getFullYear() + Math.floor(targetMonth / 12);
  const normalizedMonth = ((targetMonth % 12) + 12) % 12;
  const lastDayOfTargetMonth = new Date(targetYear, normalizedMonth + 1, 0).getDate();

  result.setDate(1);
  result.setFullYear(targetYear, normalizedMonth, 1);
  result.setDate(Math.min(originalDay, lastDayOfTargetMonth));
  return result;
}

function getNumberInputItems(body) {
  let incoming = body.numbers;
  if (typeof body.rawText === 'string') incoming = body.rawText.split(/\r?\n/).filter((line) => line.trim());
  if (!Array.isArray(incoming)) return [];

  return incoming.map((item) => {
    if (typeof item === 'string') {
      const [phoneNumber, ...apiParts] = item.split('|');
      return { phoneNumber: String(phoneNumber || '').trim(), apiUrl: apiParts.join('|').trim() };
    }
    return {
      phoneNumber: String(item?.phoneNumber || item?.number || '').trim(),
      apiUrl: String(item?.apiUrl || item?.api || '').trim()
    };
  }).filter((item) => item.phoneNumber && item.apiUrl);
}

function validHttpUrl(value) {
  try {
    const url = new URL(value);
    return url.protocol === 'https:' || url.protocol === 'http:';
  } catch {
    return false;
  }
}

// -----------------------------------------------------------------------------
// Basic + health routes
// -----------------------------------------------------------------------------

app.get('/', (req, res) => response(res, 200, true, {
  name: 'Omnify Solutions API',
  version: '2.1.0',
  status: firebaseReady ? 'ready' : 'setup-required',
  health: '/api/health'
}, 'Omnify Solutions API is running.'));

app.get('/api/health', (req, res) => {
  const healthy = firebaseReady && webApiKeyConfigured;
  const message = healthy
    ? 'API is healthy.'
    : missingAdminEnv.length
      ? 'Firebase service-account environment variables are missing.'
      : !firebaseReady
        ? 'Firebase Admin SDK initialization failed. Check Vercel runtime logs and service-account credentials.'
        : 'Firebase Admin is ready, but the Firebase Web API key is missing.';

  return response(res, healthy ? 200 : 503, healthy, {
    service: 'omnify-api',
    firebase: firebaseReady,
    webApiKeyConfigured,
    environmentConfigured: missingEnvironmentVariables.length === 0,
    missingVariables: missingEnvironmentVariables
  }, message);
});

// -----------------------------------------------------------------------------
// Authentication routes
// -----------------------------------------------------------------------------

// These endpoints are API actions and must be called with POST (the website does this).
app.get('/api/auth/signup', (req, res) => {
  res.set('Allow', 'POST');
  return fail(res, 405, 'Use the signup form; this endpoint requires a POST request.');
});
app.get('/api/auth/login', (req, res) => {
  res.set('Allow', 'POST');
  return fail(res, 405, 'Use the login form; this endpoint requires a POST request.');
});

app.post('/api/auth/signup', authRateLimit, requireFirebase, requireFirebaseWebApiKey, async (req, res) => {
  let createdUid = null;
  try {
    const email = String(req.body.email || '').trim().toLowerCase();
    const password = String(req.body.password || '');
    const fullName = String(req.body.fullName || req.body.name || '').trim().slice(0, 80);

    if (!validEmail(email)) return fail(res, 400, 'Enter a valid email address.');
    if (adminEmails().has(email)) return fail(res, 403, 'Admin accounts must be created directly in Firebase Authentication.');
    if (password.length < 8 || password.length > 128) return fail(res, 400, 'Password must be 8 to 128 characters.');
    if (!fullName) return fail(res, 400, 'Full name is required.');

    const userRecord = await auth.createUser({ email, password, displayName: fullName, emailVerified: false });
    createdUid = userRecord.uid;
    const now = new Date().toISOString();

    await db.collection('users').doc(createdUid).set({
      uid: createdUid,
      email,
      fullName,
      balance: 0,
      credits: 0, // compatibility with the previous Omnify database schema
      status: 'active',
      role: 'user',
      createdAt: now,
      updatedAt: now
    });

    const session = await firebasePasswordSignIn(email, password);
    return response(res, 201, true, {
      uid: createdUid,
      email,
      fullName,
      idToken: session.idToken,
      refreshToken: session.refreshToken,
      expiresIn: session.expiresIn
    }, 'Account created successfully.');
  } catch (error) {
    if (createdUid) {
      await auth.deleteUser(createdUid).catch(() => {});
      await db.collection('users').doc(createdUid).delete().catch(() => {});
    }
    if (error.code === 'auth/email-already-exists') return fail(res, 409, 'An account with this email already exists.');
    console.error('Signup error:', error.code || error.message);
    return fail(res, error.status || 500, error.status ? error.message : 'Unable to create account. Please try again.');
  }
});

app.post('/api/auth/login', authRateLimit, requireFirebase, requireFirebaseWebApiKey, async (req, res) => {
  try {
    const email = String(req.body.email || '').trim().toLowerCase();
    const password = String(req.body.password || '');
    if (!validEmail(email) || !password) return fail(res, 400, 'Email and password are required.');

    const session = await firebasePasswordSignIn(email, password);
    const userRef = db.collection('users').doc(session.localId);
    const userDoc = await userRef.get();
    let userData;
    if (!userDoc.exists) {
      const record = await auth.getUser(session.localId);
      const now = new Date().toISOString();
      userData = {
        uid: session.localId,
        email: record.email || email,
        fullName: record.displayName || email.split('@')[0],
        balance: 0,
        credits: 0,
        role: 'user',
        status: 'active',
        createdAt: now,
        updatedAt: now
      };
      await userRef.set(userData);
    } else {
      userData = userDoc.data();
      if ((userData.status || 'active') === 'blocked') {
        await auth.updateUser(session.localId, { disabled: true }).catch(() => {});
        return fail(res, 403, 'This account is blocked. Contact support.');
      }
    }

    const profile = safeUser(userData, session.localId);
    return response(res, 200, true, {
      ...profile,
      idToken: session.idToken,
      refreshToken: session.refreshToken,
      expiresIn: session.expiresIn,
      isAdmin: adminEmails().has(email)
    }, 'Login successful.');
  } catch (error) {
    return fail(res, error.status || 401, error.status ? error.message : 'Invalid email or password.');
  }
});

app.post('/api/auth/refresh', requireFirebase, requireFirebaseWebApiKey, async (req, res) => {
  try {
    const refreshToken = String(req.body.refreshToken || '');
    if (!refreshToken) return fail(res, 400, 'Refresh token is required.');
    const endpoint = `https://securetoken.googleapis.com/v1/token?key=${encodeURIComponent(firebaseWebApiKey())}`;
    const result = await fetch(endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ grant_type: 'refresh_token', refresh_token: refreshToken })
    });
    const payload = await result.json().catch(() => ({}));
    if (!result.ok) return fail(res, 401, 'Session expired. Please log in again.');
    return response(res, 200, true, {
      idToken: payload.id_token,
      refreshToken: payload.refresh_token,
      expiresIn: payload.expires_in,
      uid: payload.user_id
    }, 'Session refreshed.');
  } catch (error) {
    console.error('Token refresh error:', error.code || error.message);
    return fail(res, 500, 'Unable to refresh session.');
  }
});

app.get('/api/me', ...userAuth, async (req, res) => {
  try {
    const snap = await db.collection('users').doc(req.authUser.uid).get();
    if (!snap.exists) return fail(res, 404, 'User profile not found.');
    const data = snap.data();
    if ((data.status || 'active') !== 'active') return fail(res, 403, 'This account is not active.');
    return response(res, 200, true, { ...safeUser(data, snap.id), isAdmin: adminEmails().has(String(req.authUser.email).toLowerCase()) });
  } catch (error) {
    console.error('Profile read error:', error.code || error.message);
    return fail(res, 500, 'Unable to load account profile.');
  }
});

// -----------------------------------------------------------------------------
// Number inventory + secure purchase routes
// -----------------------------------------------------------------------------

app.get('/api/numbers/inventory', ...userAuth, async (req, res) => {
  try {
    const categories = ['verification', 'creation'];
    const pricingSnap = await db.collection('settings').doc('numberPricing').get();
    const pricing = pricingSnap.exists ? pricingSnap.data() : {};
    const result = {};
    for (const category of categories) {
      const baseQuery = db.collection('numbers').where('category', '==', category).where('status', '==', 'available');
      const countSnap = await baseQuery.count().get();
      const configuredPrice = Number(pricing?.[category]);
      result[category] = {
        available: countSnap.data().count,
        startingPrice: Number.isFinite(configuredPrice) && configuredPrice >= 0 ? configuredPrice : null
      };
    }
    return response(res, 200, true, result);
  } catch (error) {
    console.error('Inventory read error:', error.code || error.message);
    return fail(res, 500, 'Unable to load number inventory.');
  }
});

app.post('/api/numbers/purchase', ...userAuth, async (req, res) => {
  try {
    const category = normaliseCategory(req.body.category);
    const quantity = Number.parseInt(req.body.quantity, 10);
    if (!category) return fail(res, 400, 'Choose a valid number category.');
    if (!Number.isInteger(quantity) || quantity < 1 || quantity > 100) return fail(res, 400, 'Quantity must be between 1 and 100.');

    const uid = req.authUser.uid;
    const requestId = String(req.get('Idempotency-Key') || req.body.requestId || '').trim();
    if (requestId.length < 8 || requestId.length > 100) return fail(res, 400, 'A unique requestId is required for each purchase.');
    const userRef = db.collection('users').doc(uid);
    const orderId = sha256(`${uid}:numbers:${requestId}`).slice(0, 40);
    const orderRef = db.collection('orders').doc(orderId);
    const now = new Date().toISOString();

    const order = await db.runTransaction(async (transaction) => {
      const availableQuery = db.collection('numbers')
        .where('category', '==', category)
        .where('status', '==', 'available')
        .limit(quantity);
      const priorOrderSnap = await transaction.get(orderRef);
      if (priorOrderSnap.exists) {
        const prior = priorOrderSnap.data();
        return { ...prior, orderId: orderRef.id, newBalance: prior.balanceAfterPurchase, replayed: true };
      }
      const [userSnap, numberSnap] = await Promise.all([
        transaction.get(userRef),
        transaction.get(availableQuery)
      ]);

      if (!userSnap.exists) throw Object.assign(new Error('User profile not found.'), { httpStatus: 404 });
      const userData = userSnap.data();
      if ((userData.status || 'active') !== 'active') throw Object.assign(new Error('This account is not active.'), { httpStatus: 403 });
      if (numberSnap.size < quantity) throw Object.assign(new Error('Not enough numbers are currently available.'), { httpStatus: 409 });

      const items = numberSnap.docs.map((doc) => {
        const number = doc.data();
        const unitPrice = toMoney(number.price);
        if (unitPrice === null || !number.phoneNumber || !number.apiUrl) {
          throw Object.assign(new Error('Inventory item is missing valid number, API or price data.'), { httpStatus: 503 });
        }
        return {
          numberId: doc.id,
          phoneNumber: number.phoneNumber,
          apiUrl: number.apiUrl,
          category,
          price: unitPrice
        };
      });
      const total = Math.round(items.reduce((sum, item) => sum + item.price, 0) * 100) / 100;
      const balance = getBalance(userData);
      if (balance < total) throw Object.assign(new Error('Insufficient balance. Please deposit funds.'), { httpStatus: 402 });

      numberSnap.docs.forEach((doc) => transaction.update(doc.ref, {
        status: 'sold', soldTo: uid, soldToEmail: req.authUser.email, soldAt: now, orderId: orderRef.id
      }));

      transaction.update(userRef, {
        balance: Math.round((balance - total) * 100) / 100,
        credits: Math.round((balance - total) * 100) / 100,
        updatedAt: now
      });

      const orderData = {
        userId: uid,
        email: req.authUser.email,
        type: 'numbers',
        category,
        quantity,
        totalAmount: total,
        items,
        createdAt: now,
        status: 'completed',
        balanceAfterPurchase: Math.round((balance - total) * 100) / 100
      };
      transaction.set(orderRef, orderData);
      return { ...orderData, orderId: orderRef.id, newBalance: orderData.balanceAfterPurchase };
    });

    return response(res, 201, true, order, 'Purchase completed successfully.');
  } catch (error) {
    if (error.httpStatus) return fail(res, error.httpStatus, error.message);
    console.error('Number purchase error:', error.code || error.message);
    return fail(res, 500, 'Unable to complete purchase. Please try again.');
  }
});

// -----------------------------------------------------------------------------
// Orders (the user only sees their own order records)
// -----------------------------------------------------------------------------

app.get('/api/orders', ...userAuth, async (req, res) => {
  try {
    const limit = Math.max(1, Math.min(Number.parseInt(req.query.limit, 10) || 30, 100));
    const [snapshot, userSnap] = await Promise.all([
      db.collection('orders').where('userId', '==', req.authUser.uid).limit(limit).get(),
      db.collection('users').doc(req.authUser.uid).get()
    ]);
    const orders = snapshot.docs.map((doc) => ({ orderId: doc.id, ...doc.data() }));

    // Backward compatibility: the previous Omnify backend kept number purchases
    // inside users/{uid}.purchasedNumbersData rather than the orders collection.
    const legacyItems = userSnap.exists && Array.isArray(userSnap.data().purchasedNumbersData)
      ? userSnap.data().purchasedNumbersData
      : [];
    if (legacyItems.length) {
      const items = legacyItems.map((item) => ({
        numberId: item.originalId || '',
        phoneNumber: item.phoneNumber || '',
        apiUrl: item.apiUrl || '',
        price: toMoney(item.price) ?? 0,
        category: item.category || 'legacy'
      }));
      const createdAt = legacyItems.map((item) => item.purchasedAt || '').sort().at(-1) || '';
      orders.push({
        orderId: `legacy-${req.authUser.uid}`,
        type: 'numbers',
        category: 'legacy',
        quantity: items.length,
        totalAmount: Math.round(items.reduce((sum, item) => sum + item.price, 0) * 100) / 100,
        items,
        createdAt,
        status: 'completed',
        legacy: true
      });
    }

    orders.sort((a, b) => String(b.createdAt || '').localeCompare(String(a.createdAt || '')));
    return response(res, 200, true, orders.slice(0, limit));
  } catch (error) {
    console.error('Orders read error:', error.code || error.message);
    return fail(res, 500, 'Unable to load orders.');
  }
});

app.get('/api/orders/:orderId', ...userAuth, async (req, res) => {
  try {
    const snap = await db.collection('orders').doc(req.params.orderId).get();
    if (!snap.exists) return fail(res, 404, 'Order not found.');
    const data = snap.data();
    if (data.userId !== req.authUser.uid) return fail(res, 403, 'You cannot view this order.');
    return response(res, 200, true, { orderId: snap.id, ...data });
  } catch (error) {
    console.error('Order detail error:', error.code || error.message);
    return fail(res, 500, 'Unable to load order details.');
  }
});

// -----------------------------------------------------------------------------
// FBVerse Bot catalogue, purchase + user's assigned keys
// -----------------------------------------------------------------------------

const BOT_CATALOG_PATH = ['settings', 'botCatalog'];
const defaultBotCatalog = {
  downloadUrl: '',
  plans: [1, 2, 3, 6, 12].map((months) => ({ months, price: 0, enabled: false }))
};

app.get('/api/bot/catalog', ...userAuth, async (req, res) => {
  try {
    const snap = await db.collection(BOT_CATALOG_PATH[0]).doc(BOT_CATALOG_PATH[1]).get();
    const catalog = snap.exists ? snap.data() : defaultBotCatalog;
    const plans = Array.isArray(catalog.plans) ? catalog.plans : defaultBotCatalog.plans;
    return response(res, 200, true, {
      downloadUrl: validHttpUrl(catalog.downloadUrl) ? catalog.downloadUrl : '',
      plans: plans.filter((plan) => plan.enabled && [1, 2, 3, 6, 12].includes(Number(plan.months)))
        .map((plan) => ({ months: Number(plan.months), price: toMoney(plan.price) ?? 0 }))
        .sort((a, b) => a.months - b.months)
    });
  } catch (error) {
    console.error('Bot catalogue read error:', error.code || error.message);
    return fail(res, 500, 'Unable to load FBVerse Bot plans.');
  }
});

app.post('/api/bot/purchase', ...userAuth, async (req, res) => {
  try {
    const months = Number.parseInt(req.body.months, 10);
    if (![1, 2, 3, 6, 12].includes(months)) return fail(res, 400, 'Choose a valid subscription duration.');

    const uid = req.authUser.uid;
    const requestId = String(req.get('Idempotency-Key') || req.body.requestId || '').trim();
    if (requestId.length < 8 || requestId.length > 100) return fail(res, 400, 'A unique requestId is required for each purchase.');
    const userRef = db.collection('users').doc(uid);
    const catalogRef = db.collection(BOT_CATALOG_PATH[0]).doc(BOT_CATALOG_PATH[1]);
    const keyQuery = db.collection('botKeys').where('months', '==', months).where('status', '==', 'available').limit(1);
    const orderId = sha256(`${uid}:bot:${requestId}`).slice(0, 40);
    const orderRef = db.collection('orders').doc(orderId);
    const nowDate = new Date();
    const now = nowDate.toISOString();

    const purchase = await db.runTransaction(async (transaction) => {
      const priorOrderSnap = await transaction.get(orderRef);
      if (priorOrderSnap.exists) {
        const prior = priorOrderSnap.data();
        return { ...prior, orderId: orderRef.id, newBalance: prior.balanceAfterPurchase, replayed: true };
      }
      const [userSnap, catalogSnap, keySnap] = await Promise.all([
        transaction.get(userRef), transaction.get(catalogRef), transaction.get(keyQuery)
      ]);
      if (!userSnap.exists) throw Object.assign(new Error('User profile not found.'), { httpStatus: 404 });
      if (!catalogSnap.exists) throw Object.assign(new Error('FBVerse Bot plans are not configured.'), { httpStatus: 503 });
      if (keySnap.empty) throw Object.assign(new Error('This plan is currently out of stock.'), { httpStatus: 409 });

      const catalog = catalogSnap.data();
      const plan = (catalog.plans || []).find((item) => Number(item.months) === months && item.enabled);
      if (!plan) throw Object.assign(new Error('This plan is currently unavailable.'), { httpStatus: 404 });
      const price = toMoney(plan.price);
      if (price === null) throw Object.assign(new Error('Plan price is not configured.'), { httpStatus: 503 });

      const userData = userSnap.data();
      if ((userData.status || 'active') !== 'active') throw Object.assign(new Error('This account is not active.'), { httpStatus: 403 });
      const balance = getBalance(userData);
      if (balance < price) throw Object.assign(new Error('Insufficient balance. Please deposit funds.'), { httpStatus: 402 });

      const keyDoc = keySnap.docs[0];
      const keyData = keyDoc.data();
      const expiresAt = addMonths(nowDate, months).toISOString();
      transaction.update(keyDoc.ref, {
        status: 'sold', assignedTo: uid, assignedToEmail: req.authUser.email,
        purchasedAt: now, expiresAt, orderId: orderRef.id
      });

      const newBalance = Math.round((balance - price) * 100) / 100;
      transaction.update(userRef, { balance: newBalance, credits: newBalance, updatedAt: now });
      const orderData = {
        userId: uid,
        email: req.authUser.email,
        type: 'fbverse-key',
        months,
        quantity: 1,
        totalAmount: price,
        items: [{ key: keyData.key, months, purchasedAt: now, expiresAt }],
        createdAt: now,
        status: 'completed',
        balanceAfterPurchase: newBalance
      };
      transaction.set(orderRef, orderData);
      return { ...orderData, orderId: orderRef.id, newBalance };
    });

    return response(res, 201, true, purchase, 'FBVerse Bot key purchased successfully.');
  } catch (error) {
    if (error.httpStatus) return fail(res, error.httpStatus, error.message);
    console.error('Bot purchase error:', error.code || error.message);
    return fail(res, 500, 'Unable to purchase FBVerse Bot key.');
  }
});

app.get('/api/bot/my-keys', ...userAuth, async (req, res) => {
  try {
    const snapshot = await db.collection('botKeys').where('assignedTo', '==', req.authUser.uid).limit(100).get();
    const keys = snapshot.docs.map((doc) => {
      const data = doc.data();
      return { id: doc.id, key: data.key, months: data.months, purchasedAt: data.purchasedAt, expiresAt: data.expiresAt };
    }).sort((a, b) => String(b.purchasedAt || '').localeCompare(String(a.purchasedAt || '')));
    return response(res, 200, true, keys);
  } catch (error) {
    console.error('User bot keys error:', error.code || error.message);
    return fail(res, 500, 'Unable to load your FBVerse Bot keys.');
  }
});

// -----------------------------------------------------------------------------
// Online tools
// -----------------------------------------------------------------------------

app.get('/api/tools', ...userAuth, async (req, res) => {
  try {
    const snapshot = await db.collection('tools').where('active', '==', true).limit(100).get();
    const tools = snapshot.docs.map((doc) => ({ id: doc.id, ...doc.data() }));
    tools.sort((a, b) => String(a.name || '').localeCompare(String(b.name || '')));
    return response(res, 200, true, tools);
  } catch (error) {
    console.error('Tools read error:', error.code || error.message);
    return fail(res, 500, 'Unable to load online tools.');
  }
});

// -----------------------------------------------------------------------------
// Admin dashboard + number management
// -----------------------------------------------------------------------------

app.get('/api/admin/stats', ...adminAuth, async (req, res) => {
  try {
    const [users, availableNumbers, soldNumbers, availableKeys, soldKeys, activeTools] = await Promise.all([
      db.collection('users').count().get(),
      db.collection('numbers').where('status', '==', 'available').count().get(),
      db.collection('numbers').where('status', '==', 'sold').count().get(),
      db.collection('botKeys').where('status', '==', 'available').count().get(),
      db.collection('botKeys').where('status', '==', 'sold').count().get(),
      db.collection('tools').where('active', '==', true).count().get()
    ]);
    return response(res, 200, true, {
      totalUsers: users.data().count,
      availableNumbers: availableNumbers.data().count,
      soldNumbers: soldNumbers.data().count,
      availableBotKeys: availableKeys.data().count,
      soldBotKeys: soldKeys.data().count,
      activeTools: activeTools.data().count
    });
  } catch (error) {
    console.error('Admin stats error:', error.code || error.message);
    return fail(res, 500, 'Unable to load dashboard statistics.');
  }
});

app.get('/api/admin/numbers', ...adminAuth, async (req, res) => {
  try {
    const limit = Math.max(1, Math.min(Number.parseInt(req.query.limit, 10) || 100, 400));
    const category = req.query.category ? normaliseCategory(req.query.category) : null;
    const status = ['available', 'sold'].includes(String(req.query.status || '')) ? String(req.query.status) : null;
    let query = db.collection('numbers');
    if (category) query = query.where('category', '==', category);
    if (status) query = query.where('status', '==', status);
    const snapshot = await query.limit(limit).get();
    const numbers = snapshot.docs.map((doc) => ({ id: doc.id, ...doc.data() }));
    numbers.sort((a, b) => String(b.createdAt || '').localeCompare(String(a.createdAt || '')));
    return response(res, 200, true, numbers);
  } catch (error) {
    console.error('Admin numbers read error:', error.code || error.message);
    return fail(res, 500, 'Unable to load numbers.');
  }
});

app.post('/api/admin/numbers/upload', ...adminAuth, async (req, res) => {
  try {
    const category = normaliseCategory(req.body.category);
    const price = toMoney(req.body.price);
    const type = String(req.body.type || 'SMS & Call').trim().slice(0, 40);
    const items = getNumberInputItems(req.body);
    if (!category) return fail(res, 400, 'Select verification or creation category.');
    if (price === null) return fail(res, 400, 'A valid number price is required.');
    if (!items.length) return fail(res, 400, 'Add numbers in Number|API format, one per line.');
    if (items.length > 400) return fail(res, 400, 'Upload a maximum of 400 numbers per request.');

    const unique = new Map();
    for (const item of items) unique.set(item.phoneNumber, item);
    const prepared = [...unique.values()].map((item) => ({
      ...item,
      id: sha256(`${category}:${item.phoneNumber}`),
      price,
      type,
      category,
      status: 'available',
      createdAt: new Date().toISOString(),
      addedBy: req.authUser.uid
    }));

    const refs = prepared.map((item) => db.collection('numbers').doc(item.id));
    const existingDocs = refs.length ? await db.getAll(...refs) : [];
    const existingIds = new Set(existingDocs.filter((doc) => doc.exists).map((doc) => doc.id));
    const batch = db.batch();
    let added = 0;
    prepared.forEach((item) => {
      if (existingIds.has(item.id)) return;
      const { id, ...data } = item;
      batch.create(db.collection('numbers').doc(id), data);
      added += 1;
    });
    if (added) await batch.commit();
    await db.collection('settings').doc('numberPricing').set({
      [category]: price,
      updatedAt: new Date().toISOString(),
      updatedBy: req.authUser.uid
    }, { merge: true });
    return response(res, 201, true, { received: items.length, added, skippedDuplicates: items.length - added }, 'Number upload processed.');
  } catch (error) {
    console.error('Number upload error:', error.code || error.message);
    return fail(res, 500, 'Unable to upload numbers.');
  }
});

app.post('/api/admin/numbers/delete', ...adminAuth, async (req, res) => {
  try {
    const ids = Array.isArray(req.body.ids) ? [...new Set(req.body.ids.map(String))] : [];
    if (!ids.length || ids.length > 400) return fail(res, 400, 'Select between 1 and 400 number records.');
    const batch = db.batch();
    ids.forEach((id) => batch.delete(db.collection('numbers').doc(id)));
    await batch.commit();
    return response(res, 200, true, { deleted: ids.length }, 'Selected numbers deleted.');
  } catch (error) {
    console.error('Delete selected numbers error:', error.code || error.message);
    return fail(res, 500, 'Unable to delete selected numbers.');
  }
});

app.post('/api/admin/numbers/delete-sold', ...adminAuth, async (req, res) => {
  try {
    const snapshot = await db.collection('numbers').where('status', '==', 'sold').limit(401).get();
    if (snapshot.empty) return response(res, 200, true, { deleted: 0, moreRemaining: false }, 'No sold numbers to delete.');
    const batch = db.batch();
    snapshot.docs.slice(0, 400).forEach((doc) => batch.delete(doc.ref));
    await batch.commit();
    return response(res, 200, true, { deleted: Math.min(snapshot.size, 400), moreRemaining: snapshot.size > 400 }, 'Sold numbers cleanup batch completed.');
  } catch (error) {
    console.error('Delete sold numbers error:', error.code || error.message);
    return fail(res, 500, 'Unable to delete sold numbers.');
  }
});

// -----------------------------------------------------------------------------
// Admin user management + balance
// -----------------------------------------------------------------------------

app.get('/api/admin/users', ...adminAuth, async (req, res) => {
  try {
    const limit = Math.max(1, Math.min(Number.parseInt(req.query.limit, 10) || 50, 100));
    const snapshot = await db.collection('users').limit(limit).get();
    const users = snapshot.docs.map((doc) => {
      const data = doc.data();
      return {
        uid: doc.id, email: data.email || '', fullName: data.fullName || '',
        balance: getBalance(data), status: data.status || 'active',
        role: data.role || 'user', createdAt: data.createdAt || null
      };
    });
    users.sort((a, b) => String(b.createdAt || '').localeCompare(String(a.createdAt || '')));
    return response(res, 200, true, users);
  } catch (error) {
    console.error('Admin user list error:', error.code || error.message);
    return fail(res, 500, 'Unable to load users.');
  }
});

app.get('/api/admin/users/search', ...adminAuth, async (req, res) => {
  try {
    const email = String(req.query.email || '').trim().toLowerCase();
    if (!validEmail(email)) return fail(res, 400, 'Enter a valid email address.');
    const snapshot = await db.collection('users').where('email', '==', email).limit(1).get();
    if (snapshot.empty) return fail(res, 404, 'User not found.');
    const doc = snapshot.docs[0];
    return response(res, 200, true, {
      uid: doc.id, email: doc.data().email, fullName: doc.data().fullName || '',
      balance: getBalance(doc.data()), status: doc.data().status || 'active', role: doc.data().role || 'user'
    });
  } catch (error) {
    console.error('Admin user search error:', error.code || error.message);
    return fail(res, 500, 'Unable to search user.');
  }
});

app.post('/api/admin/users/balance', ...adminAuth, async (req, res) => {
  try {
    const email = String(req.body.email || '').trim().toLowerCase();
    const uid = String(req.body.uid || '').trim();
    const mode = String(req.body.mode || 'add').toLowerCase();
    const amount = toMoney(req.body.amount);
    if ((!uid && !validEmail(email)) || !['add', 'subtract', 'set'].includes(mode) || amount === null) {
      return fail(res, 400, 'Provide a user email/UID, valid amount and add/subtract/set mode.');
    }
    const userRef = uid
      ? db.collection('users').doc(uid)
      : (await db.collection('users').where('email', '==', email).limit(1).get()).docs[0]?.ref;
    if (!userRef) return fail(res, 404, 'User not found.');

    let newBalance = 0;
    await db.runTransaction(async (transaction) => {
      const snap = await transaction.get(userRef);
      if (!snap.exists) throw Object.assign(new Error('User not found.'), { httpStatus: 404 });
      const current = getBalance(snap.data());
      if (mode === 'add') newBalance = Math.round((current + amount) * 100) / 100;
      if (mode === 'subtract') newBalance = Math.round((current - amount) * 100) / 100;
      if (mode === 'set') newBalance = amount;
      if (newBalance < 0) throw Object.assign(new Error('Balance cannot be negative.'), { httpStatus: 400 });
      transaction.update(userRef, { balance: newBalance, credits: newBalance, updatedAt: new Date().toISOString() });
    });
    return response(res, 200, true, { uid: userRef.id, balance: newBalance }, 'User balance updated.');
  } catch (error) {
    if (error.httpStatus) return fail(res, error.httpStatus, error.message);
    console.error('Balance update error:', error.code || error.message);
    return fail(res, 500, 'Unable to update user balance.');
  }
});

app.post('/api/admin/users/status', ...adminAuth, async (req, res) => {
  try {
    const uid = String(req.body.uid || '').trim();
    const blocked = req.body.blocked === true;
    if (!uid) return fail(res, 400, 'User UID is required.');
    if (uid === req.authUser.uid) return fail(res, 400, 'You cannot block your own admin account.');

    const userRef = db.collection('users').doc(uid);
    const userSnap = await userRef.get();
    if (!userSnap.exists) return fail(res, 404, 'User not found.');
    const targetEmail = String(userSnap.data().email || '').toLowerCase();
    if (adminEmails().has(targetEmail)) return fail(res, 400, 'Configured admin accounts cannot be blocked here.');
    await auth.updateUser(uid, { disabled: blocked });
    if (blocked) await auth.revokeRefreshTokens(uid);
    await userRef.update({ status: blocked ? 'blocked' : 'active', updatedAt: new Date().toISOString() });
    return response(res, 200, true, { uid, status: blocked ? 'blocked' : 'active' }, blocked ? 'User blocked.' : 'User unblocked.');
  } catch (error) {
    console.error('User status update error:', error.code || error.message);
    return fail(res, 500, 'Unable to update user status.');
  }
});

app.delete('/api/admin/users/:uid', ...adminAuth, async (req, res) => {
  try {
    const uid = String(req.params.uid || '').trim();
    if (!uid || uid === req.authUser.uid) return fail(res, 400, 'Invalid user UID.');
    const userRef = db.collection('users').doc(uid);
    const userSnap = await userRef.get();
    if (!userSnap.exists) return fail(res, 404, 'User not found.');
    if (adminEmails().has(String(userSnap.data().email || '').toLowerCase())) {
      return fail(res, 400, 'Configured admin accounts cannot be deleted here.');
    }
    await auth.deleteUser(uid);
    await userRef.delete();
    return response(res, 200, true, { uid }, 'User account deleted. Historical orders are retained for records.');
  } catch (error) {
    console.error('Delete user error:', error.code || error.message);
    return fail(res, 500, 'Unable to delete user.');
  }
});

// -----------------------------------------------------------------------------
// Admin FBVerse management
// -----------------------------------------------------------------------------

app.get('/api/admin/bot/catalog', ...adminAuth, async (req, res) => {
  try {
    const snap = await db.collection('settings').doc('botCatalog').get();
    const catalog = snap.exists ? snap.data() : defaultBotCatalog;
    return response(res, 200, true, {
      downloadUrl: validHttpUrl(catalog.downloadUrl) ? catalog.downloadUrl : '',
      plans: Array.isArray(catalog.plans) ? catalog.plans : defaultBotCatalog.plans
    });
  } catch (error) {
    console.error('Admin bot catalogue read error:', error.code || error.message);
    return fail(res, 500, 'Unable to load FBVerse Bot settings.');
  }
});

app.put('/api/admin/bot/catalog', ...adminAuth, async (req, res) => {
  try {
    const plansInput = Array.isArray(req.body.plans) ? req.body.plans : [];
    const downloadUrl = String(req.body.downloadUrl || '').trim();
    if (downloadUrl && !validHttpUrl(downloadUrl)) return fail(res, 400, 'Download link must be a valid HTTP/HTTPS URL.');
    const plans = [];
    for (const months of [1, 2, 3, 6, 12]) {
      const input = plansInput.find((item) => Number(item.months) === months);
      if (!input) {
        plans.push({ months, price: 0, enabled: false });
        continue;
      }
      const price = toMoney(input.price);
      if (price === null) return fail(res, 400, `Invalid price for ${months}-month plan.`);
      plans.push({ months, price, enabled: input.enabled === true });
    }
    await db.collection('settings').doc('botCatalog').set({
      downloadUrl,
      plans,
      updatedAt: new Date().toISOString(),
      updatedBy: req.authUser.uid
    }, { merge: true });
    return response(res, 200, true, { downloadUrl, plans }, 'FBVerse catalogue saved.');
  } catch (error) {
    console.error('Save bot catalogue error:', error.code || error.message);
    return fail(res, 500, 'Unable to save FBVerse Bot settings.');
  }
});

app.post('/api/admin/bot/keys/upload', ...adminAuth, async (req, res) => {
  try {
    const months = Number.parseInt(req.body.months, 10);
    const rawKeys = Array.isArray(req.body.keys)
      ? req.body.keys.map((key) => String(key).trim()).filter(Boolean)
      : String(req.body.rawText || '').split(/\r?\n/).map((key) => key.trim()).filter(Boolean);
    if (![1, 2, 3, 6, 12].includes(months)) return fail(res, 400, 'Choose a valid key duration.');
    if (!rawKeys.length || rawKeys.length > 400) return fail(res, 400, 'Add between 1 and 400 keys.');

    const uniqueKeys = [...new Set(rawKeys)];
    const refs = uniqueKeys.map((key) => db.collection('botKeys').doc(sha256(key)));
    const existing = await db.getAll(...refs);
    const exists = new Set(existing.filter((doc) => doc.exists).map((doc) => doc.id));
    const batch = db.batch();
    let added = 0;
    uniqueKeys.forEach((key) => {
      const id = sha256(key);
      if (exists.has(id)) return;
      batch.create(db.collection('botKeys').doc(id), {
        key, months, status: 'available', createdAt: new Date().toISOString(), addedBy: req.authUser.uid
      });
      added += 1;
    });
    if (added) await batch.commit();
    return response(res, 201, true, { received: rawKeys.length, added, skippedDuplicates: rawKeys.length - added }, 'FBVerse keys uploaded.');
  } catch (error) {
    console.error('Bot keys upload error:', error.code || error.message);
    return fail(res, 500, 'Unable to upload FBVerse Bot keys.');
  }
});

app.get('/api/admin/bot/keys', ...adminAuth, async (req, res) => {
  try {
    const status = ['available', 'sold'].includes(String(req.query.status || '')) ? String(req.query.status) : 'available';
    const snapshot = await db.collection('botKeys').where('status', '==', status).limit(200).get();
    const keys = snapshot.docs.map((doc) => ({ id: doc.id, ...doc.data() }));
    return response(res, 200, true, keys);
  } catch (error) {
    console.error('Admin bot keys error:', error.code || error.message);
    return fail(res, 500, 'Unable to load FBVerse Bot keys.');
  }
});

// -----------------------------------------------------------------------------
// Admin online tools CRUD
// -----------------------------------------------------------------------------

app.get('/api/admin/tools', ...adminAuth, async (req, res) => {
  try {
    const snapshot = await db.collection('tools').limit(200).get();
    const tools = snapshot.docs.map((doc) => ({ id: doc.id, ...doc.data() }));
    tools.sort((a, b) => String(a.name || '').localeCompare(String(b.name || '')));
    return response(res, 200, true, tools);
  } catch (error) {
    console.error('Admin tools read error:', error.code || error.message);
    return fail(res, 500, 'Unable to load tools.');
  }
});

app.post('/api/admin/tools', ...adminAuth, async (req, res) => {
  try {
    const name = String(req.body.name || '').trim().slice(0, 80);
    const logoUrl = String(req.body.logoUrl || '').trim();
    const price = toMoney(req.body.price);
    const active = req.body.active !== false;
    if (!name || price === null) return fail(res, 400, 'Tool name and valid price are required.');
    if (logoUrl && !validHttpUrl(logoUrl)) return fail(res, 400, 'Tool logo must be a valid HTTP/HTTPS URL.');
    const ref = db.collection('tools').doc();
    const data = { name, logoUrl, price, active, createdAt: new Date().toISOString(), createdBy: req.authUser.uid };
    await ref.set(data);
    return response(res, 201, true, { id: ref.id, ...data }, 'Tool created.');
  } catch (error) {
    console.error('Create tool error:', error.code || error.message);
    return fail(res, 500, 'Unable to create tool.');
  }
});

app.patch('/api/admin/tools/:toolId', ...adminAuth, async (req, res) => {
  try {
    const allowed = {};
    if (req.body.name !== undefined) allowed.name = String(req.body.name).trim().slice(0, 80);
    if (req.body.logoUrl !== undefined) {
      const logoUrl = String(req.body.logoUrl || '').trim();
      if (logoUrl && !validHttpUrl(logoUrl)) return fail(res, 400, 'Tool logo must be a valid HTTP/HTTPS URL.');
      allowed.logoUrl = logoUrl;
    }
    if (req.body.price !== undefined) {
      const price = toMoney(req.body.price);
      if (price === null) return fail(res, 400, 'Invalid tool price.');
      allowed.price = price;
    }
    if (req.body.active !== undefined) allowed.active = req.body.active === true;
    if (!Object.keys(allowed).length) return fail(res, 400, 'No valid changes supplied.');
    allowed.updatedAt = new Date().toISOString();
    await db.collection('tools').doc(req.params.toolId).update(allowed);
    return response(res, 200, true, { id: req.params.toolId, ...allowed }, 'Tool updated.');
  } catch (error) {
    console.error('Update tool error:', error.code || error.message);
    return fail(res, 500, 'Unable to update tool.');
  }
});

app.delete('/api/admin/tools/:toolId', ...adminAuth, async (req, res) => {
  try {
    await db.collection('tools').doc(req.params.toolId).delete();
    return response(res, 200, true, { id: req.params.toolId }, 'Tool deleted.');
  } catch (error) {
    console.error('Delete tool error:', error.code || error.message);
    return fail(res, 500, 'Unable to delete tool.');
  }
});

// -----------------------------------------------------------------------------
// 404 + final error handler
// -----------------------------------------------------------------------------

app.use('/api', (req, res) => fail(res, 404, `Route ${req.method} ${req.path} not found.`));

app.use((error, req, res, next) => {
  if (error && error.message === 'Origin not allowed') return fail(res, 403, 'This website origin is not allowed.');
  if (error && error.type === 'entity.too.large') return fail(res, 413, 'Request body is too large.');
  if (error && error.type === 'entity.parse.failed') return fail(res, 400, 'Invalid JSON request body.');
  console.error('Unhandled API error:', error?.code || error?.message || 'Unknown error');
  return fail(res, 500, 'Internal server error.');
});

// Firebase Admin SDK v14 modular API + Vercel Node runtime.
// Vercel Node runtime expects the Express app to be exported.
// The same file can also be started locally with `npm start`.
if (require.main === module) {
  const port = Number(process.env.PORT || 3000);
  app.listen(port, () => console.log(`Omnify Solutions API listening on port ${port}`));
}

module.exports = app;
