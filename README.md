# CeylonCafe LK — hosting-ready cafe directory

A full-stack version of the attached prototype, with a persistent SQLite database, public customer ordering, owner accounts, cafe approval, and isolated merchant dashboards.

## Included

- Public Sri Lankan cafe directory with search and town filters.
- Cafe profiles, menu categories, availability, table selection, reviews, and mobile-friendly QR deep links.
- Guest ordering without customer signup. Name and phone are optional; the server validates item IDs, stock and prices, then saves the order to the correct cafe.
- Shop owner registration and login by email or owner mobile, with scrypt password hashes and HTTP-only sessions.
- Per-owner isolation: owner endpoints always scope reads and writes to the cafe attached to the authenticated account.
- New cafes start as **Pending approval**. Owners can prepare their profile/menu while it is private; only approved cafes appear publicly.
- Platform admin review queue to approve, reject, suspend or return a listing to pending.
- Merchant tools for orders, menu/stock, cafe profile, tables and printable/downloadable SVG QR codes, guest-contact summaries with CSV export, and review moderation.
- SQLite schema is created automatically on first start. A development-only sample directory is seeded by default; production defaults to an empty database.
- Docker/VPS and Render deployment templates, health check, and a SQLite backup command.

The old single-file prototype is kept at `original-prototype.html` for reference only. It stores data in browser local storage and contains demo-only auth, so **do not deploy that file**. Deploy this project instead.

## Run locally

Requires Node.js 20.11+.

```bash
cp .env.example .env
# Edit .env: set a real unique ADMIN_EMAIL and ADMIN_PASSWORD (16+ characters).
npm install
npm start
```

Open <http://localhost:3000>. In development the app seeds four clearly labeled sample cafes. They are example content, not claimed real/verified businesses. To start with an empty local database, set `SEED_DEMO_DATA=false` in `.env` and remove the local `data/ceyloncafe.sqlite` file before restarting.

The platform admin login is **not hard-coded**. It uses `ADMIN_EMAIL` and `ADMIN_PASSWORD` from the server environment. Do not use the example placeholder password for a public deployment.

## Deploy with Docker

1. Copy `.env.example` to `.env`; set `NODE_ENV=production`, a unique admin email, and a strong admin password of at least 16 characters. Keep `SEED_DEMO_DATA=false`.
2. Run:

```bash
docker compose up --build -d
```

The SQLite file is stored in the named `ceyloncafe_data` volume at `/data/ceyloncafe.sqlite`, so it survives container restarts. Back up that volume regularly.

## Deploy to Render

The included `render.yaml` defines a Node web service, health check, and **persistent disk** for SQLite. Connect the repository to Render and apply the blueprint, then add `ADMIN_EMAIL` and a strong `ADMIN_PASSWORD` under the service's environment settings. Keep `SEED_DEMO_DATA=false`. A persistent disk is a paid Render feature; an ephemeral filesystem will lose the database on redeploy.

For another VPS/PaaS, use Node 20+, run `npm ci && npm start`, provide the environment variables below, and set `DB_PATH` to an **absolute path on persistent storage**.

## Production environment

| Variable | Purpose |
| --- | --- |
| `NODE_ENV` | Set to `production`; enables secure cookies and production checks. |
| `PORT` | HTTP port supplied by the host (defaults to `3000`). |
| `DB_PATH` | SQLite file path. Use a persistent mounted volume, e.g. `/var/data/ceyloncafe.sqlite`. |
| `ADMIN_EMAIL` | Admin login email; configured only on the server. |
| `ADMIN_PASSWORD` | Admin login password; at least 16 characters in production. Store as a hosting secret. |
| `SEED_DEMO_DATA` | Set `false` for a clean production directory. |

### SQLite hosting note

SQLite is a real persistent database and is suitable for a first production release on a **single app instance** with a persistent disk. Do not run multiple app instances against the same SQLite file or put it on an ephemeral filesystem. For a larger multi-instance deployment, migrate the data layer to a managed PostgreSQL service before scaling horizontally.

## Backups

With the app stopped or running, create a consistent SQLite backup using the built-in backup API:

```bash
npm run backup
```

Backups are written to `backups/` (or `BACKUP_DIR` if set). Copy backups off the server; local backups on the same disk are not disaster recovery.

## Main flows

### Customer

1. Browse cafes and open a cafe menu, or scan a table QR (URL contains `?cafe=...&table=...`).
2. Add available items to the cart and submit an order without creating an account.
3. The server recomputes totals from database prices and stores the order for that cafe. Optional name, phone and notes are saved with the order.
4. Leave a review without an account. Orders are pay-at-cafe; this release does not collect card payments.

### Shop owner

1. Register with owner name, email, phone, password and cafe details.
2. The cafe is created as **Pending** and stays out of the public directory until an administrator approves it.
3. Sign in any time to manage profile, prices, stock, tables/QR links and orders. Other cafes are never available through owner API routes.

### Platform admin

1. Visit **Admin** in the header/footer and sign in using the server-configured admin credentials.
2. Review owner details and listing information; approve, reject or suspend a cafe. An approval publishes it to the customer directory.
3. Add an optional note when approving/rejecting; owners can see the note in their private portal.

## API surface

- `GET /api/cafes`, `GET /api/cafes/:id` — approved public directory/menu.
- `POST /api/cafes/:id/orders`, `POST /api/cafes/:id/reviews` — guest checkout and feedback.
- `POST /api/auth/signup`, `POST /api/auth/login`, `GET /api/auth/me`, `POST /api/auth/logout` — owner sessions.
- `/api/owner/*` — authenticated, cafe-scoped merchant operations.
- `/api/admin/*` — admin login, review queue and approval status actions.
- `GET /api/qr.svg?text=<absolute-URL>` — locally generated QR SVG.
- `GET /healthz` — host health check.

## Security/launch checklist

- Set real admin secrets on the host and remove/rotate any temporary credentials.
- Serve the app over HTTPS (the production cookie is `Secure`, `HttpOnly`, and `SameSite=Lax`).
- Keep the database path on a persistent disk; schedule and verify off-site backups.
- Set `SEED_DEMO_DATA=false` and use a clean production database.
- Confirm that the platform has a privacy policy and terms before taking public customer orders; customer name/phone/notes are stored for the cafe to fulfill the order.
- Add a proper payment provider/webhook before advertising online payments. No card or payment credentials are collected by this release.
- Sample cafes are for demo only and should not be presented as actual verified businesses.
