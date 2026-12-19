const fs = require('node:fs');
const path = require('node:path');
const Database = require('better-sqlite3');

const configuredPath = process.env.DB_PATH || path.join(__dirname, 'data', 'ceyloncafe.sqlite');
if (configuredPath !== ':memory:') {
  fs.mkdirSync(path.dirname(path.resolve(configuredPath)), { recursive: true });
}

const db = new Database(configuredPath);
db.pragma('foreign_keys = ON');
db.pragma('journal_mode = WAL');
db.pragma('busy_timeout = 5000');

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    email TEXT NOT NULL COLLATE NOCASE UNIQUE,
    phone TEXT NOT NULL DEFAULT '',
    password_hash TEXT NOT NULL,
    created_at TEXT NOT NULL
  );

  CREATE UNIQUE INDEX IF NOT EXISTS users_phone_unique
    ON users(phone) WHERE phone <> '';

  CREATE TABLE IF NOT EXISTS cafes (
    id TEXT PRIMARY KEY,
    owner_id TEXT UNIQUE REFERENCES users(id) ON DELETE SET NULL,
    name TEXT NOT NULL,
    city TEXT NOT NULL,
    address TEXT NOT NULL,
    phone TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    cover_url TEXT NOT NULL DEFAULT '',
    hours TEXT NOT NULL DEFAULT '8:00 AM – 10:00 PM',
    service_charge_pct REAL NOT NULL DEFAULT 0 CHECK (service_charge_pct >= 0 AND service_charge_pct <= 35),
    is_open INTEGER NOT NULL DEFAULT 1 CHECK (is_open IN (0, 1)),
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'rejected', 'suspended')),
    review_note TEXT NOT NULL DEFAULT '',
    is_demo INTEGER NOT NULL DEFAULT 0 CHECK (is_demo IN (0, 1)),
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    reviewed_at TEXT
  );

  CREATE INDEX IF NOT EXISTS cafes_status_city_idx ON cafes(status, city);
  CREATE INDEX IF NOT EXISTS cafes_owner_idx ON cafes(owner_id);

  CREATE TABLE IF NOT EXISTS menu_items (
    id TEXT PRIMARY KEY,
    cafe_id TEXT NOT NULL REFERENCES cafes(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    category TEXT NOT NULL DEFAULT 'Menu',
    description TEXT NOT NULL DEFAULT '',
    price INTEGER NOT NULL CHECK (price >= 0),
    photo_url TEXT NOT NULL DEFAULT '',
    in_stock INTEGER NOT NULL DEFAULT 1 CHECK (in_stock IN (0, 1)),
    sort_order INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  );

  CREATE INDEX IF NOT EXISTS menu_cafe_idx ON menu_items(cafe_id, sort_order, created_at);

  CREATE TABLE IF NOT EXISTS cafe_tables (
    id TEXT PRIMARY KEY,
    cafe_id TEXT NOT NULL REFERENCES cafes(id) ON DELETE CASCADE,
    code TEXT NOT NULL,
    zone TEXT NOT NULL DEFAULT '',
    note TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    UNIQUE(cafe_id, code)
  );

  CREATE INDEX IF NOT EXISTS tables_cafe_idx ON cafe_tables(cafe_id, code);

  CREATE TABLE IF NOT EXISTS orders (
    id TEXT PRIMARY KEY,
    cafe_id TEXT NOT NULL REFERENCES cafes(id) ON DELETE CASCADE,
    order_number TEXT NOT NULL UNIQUE,
    table_code TEXT NOT NULL DEFAULT '',
    customer_name TEXT NOT NULL DEFAULT 'Guest',
    customer_phone TEXT NOT NULL DEFAULT '',
    notes TEXT NOT NULL DEFAULT '',
    subtotal INTEGER NOT NULL CHECK (subtotal >= 0),
    service_charge_pct REAL NOT NULL DEFAULT 0,
    service_charge INTEGER NOT NULL DEFAULT 0 CHECK (service_charge >= 0),
    total INTEGER NOT NULL CHECK (total >= 0),
    channel TEXT NOT NULL DEFAULT 'web',
    status TEXT NOT NULL DEFAULT 'new' CHECK (status IN ('new', 'preparing', 'ready', 'completed', 'cancelled')),
    created_at TEXT NOT NULL
  );

  CREATE INDEX IF NOT EXISTS orders_cafe_created_idx ON orders(cafe_id, created_at DESC);

  CREATE TABLE IF NOT EXISTS order_items (
    id TEXT PRIMARY KEY,
    order_id TEXT NOT NULL REFERENCES orders(id) ON DELETE CASCADE,
    menu_item_id TEXT REFERENCES menu_items(id) ON DELETE SET NULL,
    item_name TEXT NOT NULL,
    unit_price INTEGER NOT NULL CHECK (unit_price >= 0),
    quantity INTEGER NOT NULL CHECK (quantity > 0)
  );

  CREATE INDEX IF NOT EXISTS order_items_order_idx ON order_items(order_id);

  CREATE TABLE IF NOT EXISTS reviews (
    id TEXT PRIMARY KEY,
    cafe_id TEXT NOT NULL REFERENCES cafes(id) ON DELETE CASCADE,
    author TEXT NOT NULL,
    rating INTEGER NOT NULL CHECK (rating >= 1 AND rating <= 5),
    highlight TEXT NOT NULL DEFAULT '',
    comment TEXT NOT NULL,
    created_at TEXT NOT NULL
  );

  CREATE INDEX IF NOT EXISTS reviews_cafe_created_idx ON reviews(cafe_id, created_at DESC);

  CREATE TABLE IF NOT EXISTS auth_sessions (
    token_hash TEXT PRIMARY KEY,
    role TEXT NOT NULL CHECK (role IN ('owner', 'admin')),
    user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL,
    expires_at INTEGER NOT NULL
  );

  CREATE INDEX IF NOT EXISTS auth_sessions_expiry_idx ON auth_sessions(expires_at);
`);

function isoNow() {
  return new Date().toISOString();
}

function seedDemoData() {
  const cafes = [
    {
      id: 'kandy-lakeview-brew', name: 'Kandy Lakeview Brew', city: 'Kandy',
      address: 'Sangaraja Mawatha, Kandy (sample listing)', phone: '',
      description: 'A sample cafe profile overlooking Kandy Lake, serving locally roasted coffee, Ceylon tea and fresh bakes.',
      cover: 'https://images.unsplash.com/photo-1554118811-1e0d58224f24?auto=format&fit=crop&w=1200&q=85',
      hours: '7:30 AM – 9:30 PM', fee: 10,
      tags: ['Lake view', 'Ceylon coffee', 'Free Wi-Fi'],
      menu: [
        ['Knuckles Single-Origin Cappuccino', 'Coffee & Espresso', 'Velvety microfoam over a fresh Knuckles estate espresso.', 850, 'https://images.unsplash.com/photo-1509042239860-f550ce710b93?auto=format&fit=crop&w=800&q=80'],
        ['Iced Kithul Treacle Latte', 'Coffee & Espresso', 'Chilled espresso sweetened with Sri Lankan kithul treacle.', 980, 'https://images.unsplash.com/photo-1461023058943-07fcbe16d735?auto=format&fit=crop&w=800&q=80'],
        ['Seeni Sambol Croissant', 'Bakes & Snacks', 'Buttery croissant filled with caramelised seeni sambol and cheese.', 790, 'https://images.unsplash.com/photo-1555507036-ab1f4038808a?auto=format&fit=crop&w=800&q=80'],
        ['Cardamom Wattalappam Tart', 'Desserts', 'A rich spiced custard tart finished with toasted cashews.', 1150, 'https://images.unsplash.com/photo-1563729784474-d77dbb933a9e?auto=format&fit=crop&w=800&q=80']
      ],
      tables: [['T-01', 'Lake Veranda', 'A relaxed view of the lake.'], ['T-04', 'Espresso Bar', 'Scan and order from your seat.'], ['T-06', 'Garden', 'Shaded outdoor seating.']],
      reviews: [['Sample guest', 5, 'Scenic view', 'Lovely coffee and a peaceful lake view.'], ['Sample guest 2', 5, 'Great coffee', 'The iced kithul latte was excellent.']]
    },
    {
      id: 'cinnamon-and-bean', name: 'Cinnamon & Bean', city: 'Colombo',
      address: 'Horton Place, Colombo 07 (sample listing)', phone: '',
      description: 'A sample Colombo coffee bar with Ceylon cinnamon lattes, cold brew and a comfortable all-day lounge.',
      cover: 'https://images.unsplash.com/photo-1501339847302-ac426a4a7cbb?auto=format&fit=crop&w=1200&q=85',
      hours: '7:00 AM – 11:00 PM', fee: 10,
      tags: ['Work friendly', 'Specialty roast', 'AC lounge'],
      menu: [
        ['Ceylon Cinnamon Flat White', 'Coffee & Espresso', 'Double ristretto, silky milk and aromatic Ceylon cinnamon.', 950, 'https://images.unsplash.com/photo-1509042239860-f550ce710b93?auto=format&fit=crop&w=800&q=80'],
        ['Colombo Cold Brew Tonic', 'Coffee & Espresso', 'Slow-steeped cold brew with botanical tonic and lime.', 1050, 'https://images.unsplash.com/photo-1461023058943-07fcbe16d735?auto=format&fit=crop&w=800&q=80'],
        ['Cinnamon French Toast', 'Brunch', 'Brioche toast with cinnamon sugar and seasonal fruit.', 1450, 'https://images.unsplash.com/photo-1484723091739-30a097e8f929?auto=format&fit=crop&w=800&q=80']
      ],
      tables: [['T-01', 'Window booth', 'Power socket available.'], ['T-02', 'Espresso counter', 'Quick bar seating.']],
      reviews: [['Sample guest', 5, 'Work friendly', 'Comfortable place to work with a very good flat white.']]
    },
    {
      id: 'fort-espresso-lounge', name: 'Fort Espresso Lounge', city: 'Galle',
      address: 'Pedlar Street, Galle Fort (sample listing)', phone: '',
      description: 'A sample courtyard cafe in Galle Fort with espresso classics, king coconut refreshers and coastal brunch.',
      cover: 'https://images.unsplash.com/photo-1559925393-8be0ec4767c8?auto=format&fit=crop&w=1200&q=85',
      hours: '8:00 AM – 10:00 PM', fee: 8,
      tags: ['Galle Fort', 'Courtyard', 'Tropical drinks'],
      menu: [
        ['King Coconut Cooler', 'Drinks', 'Chilled thambili water shaken with southern passionfruit.', 850, 'https://images.unsplash.com/photo-1544787219-7f47ccb76574?auto=format&fit=crop&w=800&q=80'],
        ['Galle Fort Iced Mocha', 'Coffee & Espresso', 'Double espresso, cocoa and chilled milk over ice.', 1050, 'https://images.unsplash.com/photo-1461023058943-07fcbe16d735?auto=format&fit=crop&w=800&q=80'],
        ['Coconut Pancakes', 'Brunch', 'Fluffy pancakes with coconut, treacle and tropical fruit.', 1350, 'https://images.unsplash.com/photo-1528207776546-365bb710ee93?auto=format&fit=crop&w=800&q=80']
      ],
      tables: [['T-01', 'Courtyard arch', 'A breezy courtyard table.']],
      reviews: [['Sample guest', 5, 'Courtyard', 'A lovely place to stop after exploring the Fort.']]
    },
    {
      id: 'negombo-bean-house', name: 'Negombo Bean House', city: 'Negombo',
      address: 'Porutota Road, Negombo (sample listing)', phone: '',
      description: 'A sample coastal coffee stop for locally roasted brews, seafood-friendly bites and a relaxed Negombo afternoon.',
      cover: 'https://images.unsplash.com/photo-1495474472287-4d71bcdd2085?auto=format&fit=crop&w=1200&q=85',
      hours: '7:00 AM – 9:00 PM', fee: 0,
      tags: ['Coastal', 'Local roast', 'Breakfast'],
      menu: [
        ['Negombo Iced Latte', 'Coffee & Espresso', 'A smooth double shot with chilled milk.', 900, 'https://images.unsplash.com/photo-1461023058943-07fcbe16d735?auto=format&fit=crop&w=800&q=80'],
        ['Pol Roti & Lunu Miris', 'Bakes & Snacks', 'Fresh coconut roti with a house-made chilli sambol.', 650, 'https://images.unsplash.com/photo-1555507036-ab1f4038808a?auto=format&fit=crop&w=800&q=80'],
        ['Ceylon Tea Pot', 'Drinks', 'A pot of strong, bright Ceylon black tea.', 500, 'https://images.unsplash.com/photo-1544787219-7f47ccb76574?auto=format&fit=crop&w=800&q=80']
      ],
      tables: [['T-01', 'Front room', 'Order from your table.'], ['T-02', 'Garden deck', 'Outdoor seating.']],
      reviews: [['Sample guest', 5, 'Local favourite', 'Great tea and a friendly, relaxed atmosphere.']]
    }
  ];

  const insertCafe = db.prepare(`INSERT OR IGNORE INTO cafes
    (id, owner_id, name, city, address, phone, description, cover_url, hours, service_charge_pct, is_open, status, is_demo, created_at, updated_at, reviewed_at)
    VALUES (?, NULL, ?, ?, ?, ?, ?, ?, ?, ?, 1, 'approved', 1, ?, ?, ?)`);
  const insertMenu = db.prepare(`INSERT OR IGNORE INTO menu_items
    (id, cafe_id, name, category, description, price, photo_url, in_stock, sort_order, created_at, updated_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)`);
  const insertTable = db.prepare(`INSERT OR IGNORE INTO cafe_tables (id, cafe_id, code, zone, note, created_at) VALUES (?, ?, ?, ?, ?, ?)`);
  const insertReview = db.prepare(`INSERT OR IGNORE INTO reviews (id, cafe_id, author, rating, highlight, comment, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`);

  const seed = db.transaction(() => {
    for (const cafe of cafes) {
      const now = isoNow();
      insertCafe.run(cafe.id, cafe.name, cafe.city, cafe.address, cafe.phone, cafe.description, cafe.cover, cafe.hours, cafe.fee, now, now, now);
      cafe.menu.forEach((item, idx) => insertMenu.run(`${cafe.id}-demo-item-${idx + 1}`, cafe.id, item[0], item[1], item[2], item[3], item[4], idx, now, now));
      cafe.tables.forEach((table, idx) => insertTable.run(`${cafe.id}-demo-table-${idx + 1}`, cafe.id, table[0], table[1], table[2], now));
      cafe.reviews.forEach((review, idx) => insertReview.run(`${cafe.id}-demo-review-${idx + 1}`, cafe.id, review[0], review[1], review[2], review[3], now));
    }
  });
  seed();
}

const seedSetting = process.env.SEED_DEMO_DATA;
const shouldSeed = seedSetting === 'true' || (seedSetting !== 'false' && process.env.NODE_ENV !== 'production');
if (shouldSeed) seedDemoData();

module.exports = { db, isoNow };
