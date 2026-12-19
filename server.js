require('dotenv').config();

const crypto = require('node:crypto');
const path = require('node:path');
const express = require('express');
const helmet = require('helmet');
const { rateLimit } = require('express-rate-limit');
const QRCode = require('qrcode');
const { promisify } = require('node:util');
const { db, isoNow } = require('./db');

const app = express();
const PORT = Number(process.env.PORT || 3000);
const NODE_ENV = process.env.NODE_ENV || 'development';
const COOKIE_NAME = 'cc_session';
const SESSION_TTL_MS = 14 * 24 * 60 * 60 * 1000;
const scryptAsync = promisify(crypto.scrypt);
const publicDirectory = path.join(__dirname, 'public');

app.disable('x-powered-by');
app.set('trust proxy', NODE_ENV === 'production' ? 1 : false);
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'"],
      styleSrc: ["'self'"],
      imgSrc: ["'self'", 'data:', 'https:'],
      connectSrc: ["'self'"],
      objectSrc: ["'none'"],
      baseUri: ["'self'"],
      formAction: ["'self'"],
      frameAncestors: NODE_ENV === 'production' ? ["'self'"] : ['https:'],
      upgradeInsecureRequests: NODE_ENV === 'production' ? [] : null
    }
  },
  frameguard: false,
  crossOriginEmbedderPolicy: false,
  crossOriginResourcePolicy: false
}));
app.use(express.json({ limit: '256kb', strict: true }));
app.use('/api', (req, res, next) => {
  res.set('Cache-Control', 'no-store');
  next();
});

const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 10, standardHeaders: 'draft-7', legacyHeaders: false, message: { error: 'Too many attempts. Please wait a little and try again.' } });
const publicActionLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 30, standardHeaders: 'draft-7', legacyHeaders: false, message: { error: 'Too many requests. Please try again later.' } });

function isWriteMethod(method) {
  return !['GET', 'HEAD', 'OPTIONS'].includes(method.toUpperCase());
}

app.use('/api', (req, res, next) => {
  if (!isWriteMethod(req.method)) return next();
  const origin = req.get('origin');
  if (!origin) return next(); // Non-browser clients may omit Origin; browser cookie requests are also SameSite=Lax.
  const forwardedHost = req.get('x-forwarded-host');
  const host = (forwardedHost || req.get('host') || '').split(',')[0].trim();
  const forwardedProto = req.get('x-forwarded-proto');
  const protocol = (forwardedProto || req.protocol || 'http').split(',')[0].trim();
  try {
    if (new URL(origin).origin !== `${protocol}://${host}`) {
      return res.status(403).json({ error: 'Cross-origin request blocked.' });
    }
  } catch {
    return res.status(403).json({ error: 'Invalid request origin.' });
  }
  next();
});

function text(value, max = 200) {
  return typeof value === 'string' ? value.trim().slice(0, max) : '';
}

function normalizeEmail(value) {
  return text(value, 254).toLowerCase();
}

function normalizePhone(value) {
  return String(value || '').replace(/\D/g, '').slice(0, 15);
}

function safeEqualString(left, right) {
  const a = Buffer.from(String(left || ''), 'utf8');
  const b = Buffer.from(String(right || ''), 'utf8');
  if (a.length !== b.length || a.length === 0) return false;
  return crypto.timingSafeEqual(a, b);
}

async function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const derived = await scryptAsync(password, salt, 64);
  return `scrypt$${salt.toString('hex')}$${Buffer.from(derived).toString('hex')}`;
}

async function verifyPassword(password, encoded) {
  if (typeof encoded !== 'string') return false;
  const [scheme, saltHex, hashHex] = encoded.split('$');
  if (scheme !== 'scrypt' || !saltHex || !hashHex) return false;
  try {
    const expected = Buffer.from(hashHex, 'hex');
    const actual = Buffer.from(await scryptAsync(password, Buffer.from(saltHex, 'hex'), expected.length));
    return expected.length === actual.length && crypto.timingSafeEqual(expected, actual);
  } catch {
    return false;
  }
}

function safeImageUrl(value) {
  const candidate = text(value, 1000);
  if (!candidate) return '';
  try {
    const parsed = new URL(candidate);
    return parsed.protocol === 'https:' ? parsed.href : '';
  } catch {
    return '';
  }
}

function slugify(value) {
  return text(value, 100).normalize('NFKD').replace(/[\u0300-\u036f]/g, '')
    .toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 48) || 'cafe';
}

function cookieToken(req) {
  const raw = req.headers.cookie || '';
  const pair = raw.split(';').map(part => part.trim()).find(part => part.startsWith(`${COOKIE_NAME}=`));
  if (!pair) return '';
  try {
    const token = decodeURIComponent(pair.slice(COOKIE_NAME.length + 1));
    return /^[a-f0-9]{64}$/.test(token) ? token : '';
  } catch {
    return '';
  }
}

function tokenDigest(token) {
  return crypto.createHash('sha256').update(token).digest('hex');
}

function setSessionCookie(res, token) {
  res.cookie(COOKIE_NAME, token, {
    httpOnly: true,
    secure: NODE_ENV === 'production',
    sameSite: 'lax',
    path: '/',
    maxAge: SESSION_TTL_MS
  });
}

function clearSessionCookie(res) {
  res.clearCookie(COOKIE_NAME, {
    httpOnly: true,
    secure: NODE_ENV === 'production',
    sameSite: 'lax',
    path: '/'
  });
}

function createSession(role, userId, res) {
  const token = crypto.randomBytes(32).toString('hex');
  const now = Date.now();
  db.prepare('INSERT INTO auth_sessions (token_hash, role, user_id, created_at, expires_at) VALUES (?, ?, ?, ?, ?)')
    .run(tokenDigest(token), role, userId || null, isoNow(), now + SESSION_TTL_MS);
  setSessionCookie(res, token);
}

function loadSession(req) {
  if (req.authSession !== undefined) return req.authSession;
  const token = cookieToken(req);
  if (!token) {
    req.authSession = null;
    return null;
  }
  const row = db.prepare(`SELECT s.role, s.user_id, s.expires_at, u.name, u.email, u.phone
    FROM auth_sessions s LEFT JOIN users u ON u.id = s.user_id
    WHERE s.token_hash = ?`).get(tokenDigest(token));
  if (!row || row.expires_at <= Date.now()) {
    if (row) db.prepare('DELETE FROM auth_sessions WHERE token_hash = ?').run(tokenDigest(token));
    req.authSession = null;
    return null;
  }
  if (row.role === 'owner' && !row.user_id) {
    req.authSession = null;
    return null;
  }
  req.authSession = { role: row.role, userId: row.user_id, name: row.name || '', email: row.email || '', phone: row.phone || '' };
  return req.authSession;
}

function requireOwner(req, res, next) {
  const session = loadSession(req);
  if (!session || session.role !== 'owner') return res.status(401).json({ error: 'Please sign in with a shop owner account.' });
  const cafe = db.prepare('SELECT * FROM cafes WHERE owner_id = ?').get(session.userId);
  if (!cafe) return res.status(403).json({ error: 'No cafe is connected to this owner account.' });
  req.owner = { session, cafe };
  next();
}

function requireAdmin(req, res, next) {
  const session = loadSession(req);
  if (!session || session.role !== 'admin') return res.status(401).json({ error: 'Administrator sign-in required.' });
  next();
}

function ownerCafeSummary(cafe) {
  return {
    id: cafe.id,
    name: cafe.name,
    city: cafe.city,
    address: cafe.address,
    phone: cafe.phone,
    description: cafe.description,
    coverUrl: cafe.cover_url,
    hours: cafe.hours,
    serviceChargePct: Number(cafe.service_charge_pct),
    isOpen: Boolean(cafe.is_open),
    status: cafe.status,
    reviewNote: cafe.review_note || '',
    isDemo: Boolean(cafe.is_demo),
    createdAt: cafe.created_at,
    updatedAt: cafe.updated_at
  };
}

function publicCafeSummary(cafe, rating, reviewCount) {
  return {
    id: cafe.id,
    name: cafe.name,
    city: cafe.city,
    address: cafe.address,
    phone: cafe.phone,
    description: cafe.description,
    coverUrl: cafe.cover_url,
    hours: cafe.hours,
    serviceChargePct: Number(cafe.service_charge_pct),
    isOpen: Boolean(cafe.is_open),
    isDemo: Boolean(cafe.is_demo),
    rating: Number(rating || 0),
    reviewCount: Number(reviewCount || 0)
  };
}

function getPublicCafeById(id) {
  const cafe = db.prepare(`SELECT c.*, AVG(r.rating) AS rating, COUNT(r.id) AS review_count
    FROM cafes c LEFT JOIN reviews r ON r.cafe_id = c.id
    WHERE c.id = ? AND c.status = 'approved'
    GROUP BY c.id`).get(id);
  return cafe || null;
}

function getMenu(cafeId) {
  return db.prepare(`SELECT id, cafe_id, name, category, description, price, photo_url, in_stock, created_at, updated_at
    FROM menu_items WHERE cafe_id = ? ORDER BY sort_order ASC, created_at DESC`).all(cafeId).map(item => ({
    id: item.id,
    cafeId: item.cafe_id,
    name: item.name,
    category: item.category,
    description: item.description,
    price: item.price,
    photoUrl: item.photo_url,
    inStock: Boolean(item.in_stock),
    createdAt: item.created_at,
    updatedAt: item.updated_at
  }));
}

function getTables(cafeId) {
  return db.prepare('SELECT id, cafe_id, code, zone, note, created_at FROM cafe_tables WHERE cafe_id = ? ORDER BY code ASC').all(cafeId).map(table => ({
    id: table.id,
    cafeId: table.cafe_id,
    code: table.code,
    zone: table.zone,
    note: table.note,
    createdAt: table.created_at
  }));
}

function getReviews(cafeId) {
  return db.prepare('SELECT id, author, rating, highlight, comment, created_at FROM reviews WHERE cafe_id = ? ORDER BY created_at DESC LIMIT 100')
    .all(cafeId).map(review => ({
      id: review.id,
      author: review.author,
      rating: review.rating,
      highlight: review.highlight,
      comment: review.comment,
      createdAt: review.created_at
    }));
}

function getOrders(cafeId) {
  const orders = db.prepare(`SELECT id, order_number, table_code, customer_name, customer_phone, notes, subtotal,
    service_charge_pct, service_charge, total, channel, status, created_at
    FROM orders WHERE cafe_id = ? ORDER BY created_at DESC LIMIT 200`).all(cafeId);
  if (!orders.length) return [];
  const items = db.prepare(`SELECT oi.order_id, oi.item_name, oi.unit_price, oi.quantity
    FROM order_items oi JOIN orders o ON o.id = oi.order_id
    WHERE o.cafe_id = ? ORDER BY oi.rowid ASC`).all(cafeId);
  const grouped = new Map();
  for (const item of items) {
    if (!grouped.has(item.order_id)) grouped.set(item.order_id, []);
    grouped.get(item.order_id).push({ name: item.item_name, price: item.unit_price, quantity: item.quantity });
  }
  return orders.map(order => ({
    id: order.id,
    orderNumber: order.order_number,
    tableCode: order.table_code,
    customerName: order.customer_name,
    customerPhone: order.customer_phone,
    notes: order.notes,
    items: grouped.get(order.id) || [],
    subtotal: order.subtotal,
    serviceChargePct: Number(order.service_charge_pct),
    serviceCharge: order.service_charge,
    total: order.total,
    channel: order.channel,
    status: order.status,
    createdAt: order.created_at
  }));
}

function getCustomers(cafeId) {
  return db.prepare(`SELECT customer_name AS name, customer_phone AS phone, COUNT(*) AS ordersCount,
    SUM(total) AS totalSpend, MAX(created_at) AS lastOrderAt
    FROM orders WHERE cafe_id = ? AND customer_phone <> ''
    GROUP BY customer_phone ORDER BY lastOrderAt DESC LIMIT 500`).all(cafeId).map(customer => ({
    name: customer.name,
    phone: customer.phone,
    ordersCount: Number(customer.ordersCount),
    totalSpend: Number(customer.totalSpend),
    lastOrderAt: customer.lastOrderAt
  }));
}

function getOwnerPortal(owner) {
  return {
    user: { id: owner.session.userId, name: owner.session.name, email: owner.session.email, phone: owner.session.phone },
    cafe: ownerCafeSummary(owner.cafe),
    menu: getMenu(owner.cafe.id),
    tables: getTables(owner.cafe.id),
    orders: getOrders(owner.cafe.id),
    reviews: getReviews(owner.cafe.id),
    customers: getCustomers(owner.cafe.id)
  };
}

function validateMenuInput(body) {
  const name = text(body.name, 100);
  const category = text(body.category, 50) || 'Menu';
  const description = text(body.description, 600);
  const price = Number(body.price);
  const photoUrl = safeImageUrl(body.photoUrl);
  if (name.length < 2) return { error: 'Item name must be at least 2 characters.' };
  if (!Number.isInteger(price) || price < 0 || price > 1000000) return { error: 'Enter a valid price in LKR.' };
  if (body.photoUrl && !photoUrl) return { error: 'Photo must be a valid HTTPS image URL.' };
  return { value: { name, category, description, price, photoUrl } };
}

function createCafeSlug(name) {
  const base = slugify(name);
  let slug;
  do {
    slug = `${base}-${crypto.randomBytes(3).toString('hex')}`;
  } while (db.prepare('SELECT 1 FROM cafes WHERE id = ?').get(slug));
  return slug;
}

app.get('/healthz', (req, res) => res.json({ ok: true, service: 'ceyloncafe-lk' }));

app.get('/api/cafes', (req, res) => {
  const q = text(req.query.q, 100).toLowerCase();
  const city = text(req.query.city, 80);
  const rows = db.prepare(`SELECT c.*, AVG(r.rating) AS rating, COUNT(r.id) AS review_count
    FROM cafes c LEFT JOIN reviews r ON r.cafe_id = c.id
    WHERE c.status = 'approved'
      AND (? = '' OR lower(c.city) = lower(?))
      AND (? = '' OR lower(c.name || ' ' || c.city || ' ' || c.address || ' ' || c.description) LIKE ?)
    GROUP BY c.id
    ORDER BY c.is_demo DESC, c.name COLLATE NOCASE ASC`).all(city, city, q, `%${q}%`);
  res.json({ cafes: rows.map(row => publicCafeSummary(row, row.rating, row.review_count)) });
});

app.get('/api/cafes/:id', (req, res) => {
  const cafe = getPublicCafeById(text(req.params.id, 100));
  if (!cafe) return res.status(404).json({ error: 'Cafe not found or not yet approved.' });
  res.json({
    cafe: publicCafeSummary(cafe, cafe.rating, cafe.review_count),
    menu: getMenu(cafe.id),
    tables: getTables(cafe.id),
    reviews: getReviews(cafe.id)
  });
});

app.post('/api/cafes/:id/orders', publicActionLimiter, (req, res) => {
  const cafeId = text(req.params.id, 100);
  const cafe = db.prepare("SELECT * FROM cafes WHERE id = ? AND status = 'approved'").get(cafeId);
  if (!cafe) return res.status(404).json({ error: 'Cafe not found or not available.' });
  if (!cafe.is_open) return res.status(409).json({ error: 'This cafe is currently marked as closed.' });

  const rawItems = Array.isArray(req.body.items) ? req.body.items : [];
  if (rawItems.length < 1 || rawItems.length > 30) return res.status(400).json({ error: 'Your cart is empty or contains too many lines.' });
  const tableCode = text(req.body.tableCode, 16);
  if (tableCode && !db.prepare('SELECT 1 FROM cafe_tables WHERE cafe_id = ? AND code = ?').get(cafeId, tableCode)) {
    return res.status(400).json({ error: 'Please choose a valid table for this cafe.' });
  }

  const quantities = new Map();
  for (const line of rawItems) {
    const menuItemId = text(line && line.menuItemId, 80);
    const quantity = Number(line && line.quantity);
    if (!menuItemId || !Number.isInteger(quantity) || quantity < 1 || quantity > 20) {
      return res.status(400).json({ error: 'Check the quantities in your cart and try again.' });
    }
    quantities.set(menuItemId, (quantities.get(menuItemId) || 0) + quantity);
  }
  if ([...quantities.values()].some(quantity => quantity > 20)) return res.status(400).json({ error: 'A maximum of 20 of each item can be ordered at once.' });

  const getItem = db.prepare('SELECT id, name, price, in_stock FROM menu_items WHERE id = ? AND cafe_id = ?');
  const orderLines = [];
  for (const [menuItemId, quantity] of quantities) {
    const item = getItem.get(menuItemId, cafeId);
    if (!item) return res.status(400).json({ error: 'One of the selected menu items is no longer available.' });
    if (!item.in_stock) return res.status(409).json({ error: `${item.name} is currently sold out.` });
    orderLines.push({ ...item, quantity });
  }

  const subtotal = orderLines.reduce((sum, item) => sum + item.price * item.quantity, 0);
  const serviceChargePct = Number(cafe.service_charge_pct);
  const serviceCharge = Math.round(subtotal * serviceChargePct / 100);
  const total = subtotal + serviceCharge;
  if (!Number.isSafeInteger(total) || total > 10000000) return res.status(400).json({ error: 'The order total is too high.' });

  const customerName = text(req.body.customerName, 80) || 'Guest';
  const customerPhone = normalizePhone(req.body.customerPhone);
  const notes = text(req.body.notes, 400);
  const channel = req.body.channel === 'whatsapp' ? 'whatsapp' : 'web';
  const id = crypto.randomUUID();
  const orderNumber = `CC-${Date.now().toString(36).toUpperCase()}-${crypto.randomBytes(2).toString('hex').toUpperCase()}`;
  const now = isoNow();
  const insertOrder = db.prepare(`INSERT INTO orders
    (id, cafe_id, order_number, table_code, customer_name, customer_phone, notes, subtotal, service_charge_pct, service_charge, total, channel, status, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'new', ?)`);
  const insertLine = db.prepare(`INSERT INTO order_items (id, order_id, menu_item_id, item_name, unit_price, quantity)
    VALUES (?, ?, ?, ?, ?, ?)`);
  const saveOrder = db.transaction(() => {
    insertOrder.run(id, cafeId, orderNumber, tableCode, customerName, customerPhone, notes, subtotal, serviceChargePct, serviceCharge, total, channel, now);
    for (const item of orderLines) insertLine.run(crypto.randomUUID(), id, item.id, item.name, item.price, item.quantity);
  });
  saveOrder();
  res.status(201).json({
    order: {
      id, orderNumber, cafeId, cafeName: cafe.name, tableCode, customerName, customerPhone,
      items: orderLines.map(item => ({ name: item.name, price: item.price, quantity: item.quantity })),
      subtotal, serviceChargePct, serviceCharge, total, channel, status: 'new', createdAt: now
    }
  });
});

app.post('/api/cafes/:id/reviews', publicActionLimiter, (req, res) => {
  const cafeId = text(req.params.id, 100);
  if (!db.prepare("SELECT 1 FROM cafes WHERE id = ? AND status = 'approved'").get(cafeId)) {
    return res.status(404).json({ error: 'Cafe not found.' });
  }
  const author = text(req.body.author, 60);
  const rating = Number(req.body.rating);
  const highlight = text(req.body.highlight, 50);
  const comment = text(req.body.comment, 1000);
  if (author.length < 2) return res.status(400).json({ error: 'Please add a name or nickname (at least 2 characters).' });
  if (!Number.isInteger(rating) || rating < 1 || rating > 5) return res.status(400).json({ error: 'Please choose a rating from 1 to 5.' });
  if (comment.length < 8) return res.status(400).json({ error: 'Please write a short review (at least 8 characters).' });
  const id = crypto.randomUUID();
  db.prepare('INSERT INTO reviews (id, cafe_id, author, rating, highlight, comment, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)')
    .run(id, cafeId, author, rating, highlight, comment, isoNow());
  res.status(201).json({ review: { id, author, rating, highlight, comment } });
});

app.post('/api/auth/signup', authLimiter, async (req, res) => {
  const ownerName = text(req.body.ownerName, 80);
  const cafeName = text(req.body.cafeName, 100);
  const city = text(req.body.city, 80);
  const address = text(req.body.address, 180);
  const cafePhone = text(req.body.cafePhone, 30);
  const email = normalizeEmail(req.body.email);
  const ownerPhone = normalizePhone(req.body.ownerPhone);
  const password = typeof req.body.password === 'string' ? req.body.password : '';
  const description = text(req.body.description, 700);
  const coverUrl = safeImageUrl(req.body.coverUrl);

  if (ownerName.length < 2 || cafeName.length < 2 || city.length < 2 || address.length < 5 || description.length < 10) {
    return res.status(400).json({ error: 'Please complete the owner and cafe details.' });
  }
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return res.status(400).json({ error: 'Enter a valid email address.' });
  if (ownerPhone.length < 7) return res.status(400).json({ error: 'Enter a valid owner phone number.' });
  if (password.length < 10 || password.length > 128) return res.status(400).json({ error: 'Password must be between 10 and 128 characters.' });
  if (req.body.coverUrl && !coverUrl) return res.status(400).json({ error: 'Cover image must use a valid HTTPS URL.' });

  const userId = crypto.randomUUID();
  const cafeId = createCafeSlug(cafeName);
  const now = isoNow();
  let passwordHash;
  try {
    passwordHash = await hashPassword(password);
  } catch (err) {
    console.error('Password hashing failed:', err);
    return res.status(500).json({ error: 'Could not create the account. Please try again.' });
  }

  try {
    const createAccount = db.transaction(() => {
      db.prepare('INSERT INTO users (id, name, email, phone, password_hash, created_at) VALUES (?, ?, ?, ?, ?, ?)')
        .run(userId, ownerName, email, ownerPhone, passwordHash, now);
      db.prepare(`INSERT INTO cafes
        (id, owner_id, name, city, address, phone, description, cover_url, hours, service_charge_pct, is_open, status, is_demo, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, '8:00 AM – 10:00 PM', 0, 1, 'pending', 0, ?, ?)`)
        .run(cafeId, userId, cafeName, city, address, cafePhone, description, coverUrl, now, now);
      const addTable = db.prepare('INSERT INTO cafe_tables (id, cafe_id, code, zone, note, created_at) VALUES (?, ?, ?, ?, ?, ?)');
      addTable.run(crypto.randomUUID(), cafeId, 'T-01', 'Main area', 'Scan the QR to view the menu and order.', now);
      addTable.run(crypto.randomUUID(), cafeId, 'T-02', 'Additional seating', 'Edit this table or create more in your portal.', now);
    });
    createAccount();
  } catch (err) {
    if (String(err.code || '').startsWith('SQLITE_CONSTRAINT')) return res.status(409).json({ error: 'That email address or phone number is already registered.' });
    console.error('Signup failed:', err);
    return res.status(500).json({ error: 'Could not create the owner account.' });
  }

  createSession('owner', userId, res);
  const cafe = db.prepare('SELECT * FROM cafes WHERE id = ?').get(cafeId);
  res.status(201).json({
    user: { id: userId, name: ownerName, email, phone: ownerPhone },
    cafe: ownerCafeSummary(cafe),
    message: 'Account created. Your cafe is pending platform approval.'
  });
});

app.post('/api/auth/login', authLimiter, async (req, res) => {
  const identifier = text(req.body.identifier, 254);
  const password = typeof req.body.password === 'string' ? req.body.password : '';
  if (!identifier || !password) return res.status(400).json({ error: 'Enter your email or phone and password.' });
  const email = normalizeEmail(identifier);
  const phone = normalizePhone(identifier);
  const user = identifier.includes('@')
    ? db.prepare('SELECT * FROM users WHERE email = ? COLLATE NOCASE').get(email)
    : db.prepare("SELECT * FROM users WHERE phone = ? AND phone <> ''").get(phone);
  const matches = user ? await verifyPassword(password, user.password_hash) : false;
  if (!user || !matches) return res.status(401).json({ error: 'The email/phone or password is incorrect.' });
  createSession('owner', user.id, res);
  const cafe = db.prepare('SELECT * FROM cafes WHERE owner_id = ?').get(user.id);
  res.json({
    user: { id: user.id, name: user.name, email: user.email, phone: user.phone },
    cafe: cafe ? ownerCafeSummary(cafe) : null
  });
});

app.get('/api/auth/me', (req, res) => {
  const session = loadSession(req);
  if (!session || session.role !== 'owner') return res.json({ user: null, cafe: null });
  const cafe = db.prepare('SELECT * FROM cafes WHERE owner_id = ?').get(session.userId);
  res.json({ user: { id: session.userId, name: session.name, email: session.email, phone: session.phone }, cafe: cafe ? ownerCafeSummary(cafe) : null });
});

app.post('/api/auth/logout', (req, res) => {
  const token = cookieToken(req);
  if (token) db.prepare('DELETE FROM auth_sessions WHERE token_hash = ?').run(tokenDigest(token));
  clearSessionCookie(res);
  res.json({ ok: true });
});

app.get('/api/owner/portal', requireOwner, (req, res) => res.json(getOwnerPortal(req.owner)));

app.patch('/api/owner/cafe', requireOwner, (req, res) => {
  const body = req.body || {};
  const fields = {};
  if (body.name !== undefined) {
    const name = text(body.name, 100);
    if (name.length < 2) return res.status(400).json({ error: 'Cafe name must be at least 2 characters.' });
    fields.name = name;
  }
  if (body.city !== undefined) {
    const city = text(body.city, 80);
    if (city.length < 2) return res.status(400).json({ error: 'Enter a valid city or town.' });
    fields.city = city;
  }
  if (body.address !== undefined) {
    const address = text(body.address, 180);
    if (address.length < 5) return res.status(400).json({ error: 'Enter a fuller cafe address.' });
    fields.address = address;
  }
  if (body.phone !== undefined) fields.phone = text(body.phone, 30);
  if (body.description !== undefined) {
    const description = text(body.description, 700);
    if (description.length < 10) return res.status(400).json({ error: 'Description must be at least 10 characters.' });
    fields.description = description;
  }
  if (body.coverUrl !== undefined) {
    const coverUrl = safeImageUrl(body.coverUrl);
    if (body.coverUrl && !coverUrl) return res.status(400).json({ error: 'Cover image must use a valid HTTPS URL.' });
    fields.cover_url = coverUrl;
  }
  if (body.hours !== undefined) fields.hours = text(body.hours, 80) || 'Hours not set';
  if (body.serviceChargePct !== undefined) {
    const pct = Number(body.serviceChargePct);
    if (!Number.isFinite(pct) || pct < 0 || pct > 35) return res.status(400).json({ error: 'Service charge must be between 0 and 35 percent.' });
    fields.service_charge_pct = Math.round(pct * 10) / 10;
  }
  if (body.isOpen !== undefined) fields.is_open = body.isOpen ? 1 : 0;
  if (Object.keys(fields).length === 0) return res.status(400).json({ error: 'No cafe settings were provided.' });
  fields.updated_at = isoNow();
  const setClause = Object.keys(fields).map(key => `${key} = @${key}`).join(', ');
  db.prepare(`UPDATE cafes SET ${setClause} WHERE id = @id AND owner_id = @ownerId`)
    .run({ ...fields, id: req.owner.cafe.id, ownerId: req.owner.session.userId });
  res.json({ cafe: ownerCafeSummary(db.prepare('SELECT * FROM cafes WHERE id = ?').get(req.owner.cafe.id)) });
});

app.post('/api/owner/menu', requireOwner, (req, res) => {
  const validated = validateMenuInput(req.body || {});
  if (validated.error) return res.status(400).json({ error: validated.error });
  const item = validated.value;
  const id = crypto.randomUUID();
  const now = isoNow();
  db.prepare(`INSERT INTO menu_items (id, cafe_id, name, category, description, price, photo_url, in_stock, sort_order, created_at, updated_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, 1, 0, ?, ?)`)
    .run(id, req.owner.cafe.id, item.name, item.category, item.description, item.price, item.photoUrl, now, now);
  res.status(201).json({ item: getMenu(req.owner.cafe.id).find(entry => entry.id === id) });
});

app.put('/api/owner/menu/:itemId', requireOwner, (req, res) => {
  const validated = validateMenuInput(req.body || {});
  if (validated.error) return res.status(400).json({ error: validated.error });
  const result = db.prepare(`UPDATE menu_items SET name = ?, category = ?, description = ?, price = ?, photo_url = ?, updated_at = ?
    WHERE id = ? AND cafe_id = ?`).run(
    validated.value.name, validated.value.category, validated.value.description,
    validated.value.price, validated.value.photoUrl, isoNow(), text(req.params.itemId, 80), req.owner.cafe.id
  );
  if (!result.changes) return res.status(404).json({ error: 'Menu item not found.' });
  res.json({ item: getMenu(req.owner.cafe.id).find(entry => entry.id === req.params.itemId) });
});

app.patch('/api/owner/menu/:itemId/stock', requireOwner, (req, res) => {
  if (typeof req.body.inStock !== 'boolean') return res.status(400).json({ error: 'Stock state must be true or false.' });
  const result = db.prepare('UPDATE menu_items SET in_stock = ?, updated_at = ? WHERE id = ? AND cafe_id = ?')
    .run(req.body.inStock ? 1 : 0, isoNow(), text(req.params.itemId, 80), req.owner.cafe.id);
  if (!result.changes) return res.status(404).json({ error: 'Menu item not found.' });
  res.json({ ok: true });
});

app.delete('/api/owner/menu/:itemId', requireOwner, (req, res) => {
  const result = db.prepare('DELETE FROM menu_items WHERE id = ? AND cafe_id = ?').run(text(req.params.itemId, 80), req.owner.cafe.id);
  if (!result.changes) return res.status(404).json({ error: 'Menu item not found.' });
  res.json({ ok: true });
});

app.post('/api/owner/tables', requireOwner, (req, res) => {
  const code = text(req.body.code, 16).toUpperCase();
  const zone = text(req.body.zone, 60);
  const note = text(req.body.note, 160);
  if (!/^[A-Z0-9_-]{1,16}$/.test(code)) return res.status(400).json({ error: 'Table code may only use letters, numbers, hyphens or underscores.' });
  try {
    const id = crypto.randomUUID();
    db.prepare('INSERT INTO cafe_tables (id, cafe_id, code, zone, note, created_at) VALUES (?, ?, ?, ?, ?, ?)')
      .run(id, req.owner.cafe.id, code, zone, note, isoNow());
    res.status(201).json({ table: getTables(req.owner.cafe.id).find(table => table.id === id) });
  } catch (err) {
    if (String(err.code || '').startsWith('SQLITE_CONSTRAINT')) return res.status(409).json({ error: 'That table code already exists for this cafe.' });
    throw err;
  }
});

app.put('/api/owner/tables/:tableId', requireOwner, (req, res) => {
  const code = text(req.body.code, 16).toUpperCase();
  const zone = text(req.body.zone, 60);
  const note = text(req.body.note, 160);
  if (!/^[A-Z0-9_-]{1,16}$/.test(code)) return res.status(400).json({ error: 'Enter a valid table code.' });
  try {
    const result = db.prepare('UPDATE cafe_tables SET code = ?, zone = ?, note = ? WHERE id = ? AND cafe_id = ?')
      .run(code, zone, note, text(req.params.tableId, 80), req.owner.cafe.id);
    if (!result.changes) return res.status(404).json({ error: 'Table not found.' });
    res.json({ tables: getTables(req.owner.cafe.id) });
  } catch (err) {
    if (String(err.code || '').startsWith('SQLITE_CONSTRAINT')) return res.status(409).json({ error: 'That table code already exists for this cafe.' });
    throw err;
  }
});

app.delete('/api/owner/tables/:tableId', requireOwner, (req, res) => {
  const result = db.prepare('DELETE FROM cafe_tables WHERE id = ? AND cafe_id = ?').run(text(req.params.tableId, 80), req.owner.cafe.id);
  if (!result.changes) return res.status(404).json({ error: 'Table not found.' });
  res.json({ ok: true });
});

app.patch('/api/owner/orders/:orderId/status', requireOwner, (req, res) => {
  const allowed = new Set(['preparing', 'ready', 'completed', 'cancelled']);
  const status = text(req.body.status, 20);
  if (!allowed.has(status)) return res.status(400).json({ error: 'Choose a valid order status.' });
  const result = db.prepare('UPDATE orders SET status = ? WHERE id = ? AND cafe_id = ?')
    .run(status, text(req.params.orderId, 80), req.owner.cafe.id);
  if (!result.changes) return res.status(404).json({ error: 'Order not found.' });
  res.json({ ok: true });
});

app.delete('/api/owner/reviews/:reviewId', requireOwner, (req, res) => {
  const result = db.prepare('DELETE FROM reviews WHERE id = ? AND cafe_id = ?').run(text(req.params.reviewId, 80), req.owner.cafe.id);
  if (!result.changes) return res.status(404).json({ error: 'Review not found.' });
  res.json({ ok: true });
});

app.post('/api/admin/login', authLimiter, (req, res) => {
  const email = normalizeEmail(req.body.email);
  const password = typeof req.body.password === 'string' ? req.body.password : '';
  const expectedEmail = normalizeEmail(process.env.ADMIN_EMAIL);
  const expectedPassword = process.env.ADMIN_PASSWORD || '';
  if (!expectedEmail || !expectedPassword) return res.status(503).json({ error: 'Admin credentials are not configured on this server.' });
  if (!safeEqualString(email, expectedEmail) || !safeEqualString(password, expectedPassword)) {
    return res.status(401).json({ error: 'Administrator email or password is incorrect.' });
  }
  createSession('admin', null, res);
  res.json({ ok: true, email: expectedEmail });
});

app.get('/api/admin/me', (req, res) => {
  const session = loadSession(req);
  if (!session || session.role !== 'admin') return res.json({ admin: false });
  res.json({ admin: true, email: normalizeEmail(process.env.ADMIN_EMAIL) });
});

app.post('/api/admin/logout', requireAdmin, (req, res) => {
  const token = cookieToken(req);
  if (token) db.prepare('DELETE FROM auth_sessions WHERE token_hash = ?').run(tokenDigest(token));
  clearSessionCookie(res);
  res.json({ ok: true });
});

app.get('/api/admin/overview', requireAdmin, (req, res) => {
  const counts = db.prepare(`SELECT
    SUM(CASE WHEN status = 'pending' THEN 1 ELSE 0 END) AS pending,
    SUM(CASE WHEN status = 'approved' THEN 1 ELSE 0 END) AS approved,
    SUM(CASE WHEN status = 'rejected' THEN 1 ELSE 0 END) AS rejected,
    SUM(CASE WHEN status = 'suspended' THEN 1 ELSE 0 END) AS suspended
    FROM cafes`).get();
  const cafes = db.prepare(`SELECT c.id, c.name, c.city, c.address, c.phone, c.description, c.cover_url,
      c.status, c.review_note, c.is_open, c.is_demo, c.created_at, c.reviewed_at,
      u.name AS owner_name, u.email AS owner_email, u.phone AS owner_phone,
      (SELECT COUNT(*) FROM menu_items m WHERE m.cafe_id = c.id) AS menu_count
    FROM cafes c LEFT JOIN users u ON u.id = c.owner_id
    ORDER BY CASE c.status WHEN 'pending' THEN 0 WHEN 'approved' THEN 1 WHEN 'rejected' THEN 2 ELSE 3 END,
      c.created_at DESC`).all().map(cafe => ({
    id: cafe.id,
    name: cafe.name,
    city: cafe.city,
    address: cafe.address,
    phone: cafe.phone,
    description: cafe.description,
    coverUrl: cafe.cover_url,
    status: cafe.status,
    reviewNote: cafe.review_note,
    isOpen: Boolean(cafe.is_open),
    isDemo: Boolean(cafe.is_demo),
    createdAt: cafe.created_at,
    reviewedAt: cafe.reviewed_at,
    menuCount: cafe.menu_count,
    owner: cafe.owner_name ? { name: cafe.owner_name, email: cafe.owner_email, phone: cafe.owner_phone } : null
  }));
  res.json({ counts: Object.fromEntries(Object.entries(counts).map(([key, value]) => [key, Number(value || 0)])), cafes });
});

app.patch('/api/admin/cafes/:id/status', requireAdmin, (req, res) => {
  const status = text(req.body.status, 20);
  const allowed = new Set(['pending', 'approved', 'rejected', 'suspended']);
  if (!allowed.has(status)) return res.status(400).json({ error: 'Choose a valid approval status.' });
  const reviewNote = text(req.body.reviewNote, 400);
  const cafeId = text(req.params.id, 100);
  const reviewedAt = status === 'pending' ? null : isoNow();
  const result = db.prepare('UPDATE cafes SET status = ?, review_note = ?, reviewed_at = ?, updated_at = ? WHERE id = ?')
    .run(status, reviewNote, reviewedAt, isoNow(), cafeId);
  if (!result.changes) return res.status(404).json({ error: 'Cafe listing not found.' });
  res.json({ ok: true });
});

app.get('/api/qr.svg', async (req, res, next) => {
  const value = text(req.query.text, 800);
  if (!value || !/^https?:\/\//i.test(value)) return res.status(400).type('text/plain').send('Provide a valid HTTP(S) URL.');
  try {
    const svg = await QRCode.toString(value, { type: 'svg', errorCorrectionLevel: 'M', margin: 1, width: 240, color: { dark: '#111827', light: '#ffffff' } });
    res.type('image/svg+xml').set('Cache-Control', 'private, max-age=3600').send(svg);
  } catch (err) {
    next(err);
  }
});

app.use(express.static(publicDirectory, { index: false, maxAge: NODE_ENV === 'production' ? '1h' : 0 }));
app.get('/', (req, res) => res.sendFile(path.join(publicDirectory, 'index.html')));
app.get('*', (req, res, next) => {
  if (req.path.startsWith('/api/')) return res.status(404).json({ error: 'API route not found.' });
  res.sendFile(path.join(publicDirectory, 'index.html'), err => err && next(err));
});

app.use((err, req, res, next) => {
  if (res.headersSent) return next(err);
  console.error('Request failed:', err);
  const status = Number(err.status || err.statusCode) || 500;
  res.status(status).json({ error: status >= 500 ? 'Something went wrong. Please try again.' : (err.message || 'Request failed.') });
});

if (NODE_ENV === 'production') {
  const adminEmail = normalizeEmail(process.env.ADMIN_EMAIL);
  const adminPassword = process.env.ADMIN_PASSWORD || '';
  if (!adminEmail || adminPassword.length < 16) {
    console.error('Production requires ADMIN_EMAIL and an ADMIN_PASSWORD of at least 16 characters.');
    process.exit(1);
  }
  if (!process.env.DB_PATH || process.env.DB_PATH === ':memory:' || !path.isAbsolute(process.env.DB_PATH)) {
    console.error('Production requires DB_PATH to be an absolute path on a persistent disk.');
    process.exit(1);
  }
}

if (require.main === module) {
  const server = app.listen(PORT, '0.0.0.0', () => {
    console.log(`CeylonCafe LK listening on 0.0.0.0:${PORT} (${NODE_ENV})`);
    console.log(`SQLite database: ${process.env.DB_PATH || path.join(__dirname, 'data', 'ceyloncafe.sqlite')}`);
    if (!process.env.ADMIN_EMAIL || !process.env.ADMIN_PASSWORD) console.warn('Admin login is disabled until ADMIN_EMAIL and ADMIN_PASSWORD are configured.');
  });
  const shutdown = () => server.close(() => process.exit(0));
  process.on('SIGTERM', shutdown);
  process.on('SIGINT', shutdown);
}

module.exports = { app, db };
