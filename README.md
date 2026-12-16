# AKS Employee Time Quota Tracker by template team

A dark-mode employee time quota tracker built for Cloudflare Workers and D1.

## Features
- Employee registration and sign-in with private time records
- Calendar-based daily entries using hour, minute, and optional note
- Sundays locked by default; unlock an individual Sunday after selecting it
- Monthly quota overrides saved independently for each user and month
- Personal default quota used for months without an override
- Worked total, workdays remaining, and remaining daily average shown as hours and minutes
- Daily chart with date, exact time, and note tooltip
- Admin account activation/deactivation, role changes, and deletion
- Asia/Manila-friendly local calendar display

## Stack
- Cloudflare Workers (API)
- Cloudflare D1 (database)
- Static HTML/CSS/JavaScript (frontend)

## Setup

### 1. Create the D1 database
In Cloudflare, create a D1 database named `aks-time-quota-db` and copy its database ID. Replace `REPLACE_WITH_YOUR_D1_DATABASE_ID` in `wrangler.toml` with that ID.

### 2. Apply the database migration
Install Wrangler and authenticate:
```bash
npm install -g wrangler
wrangler login
wrangler d1 migrations apply aks-time-quota-db --remote
```
The migration is `migrations/0001_initial.sql`. Alternatively, execute that SQL in the D1 dashboard console.

### 3. Create the first administrator
Set a strong one-time Worker secret:
```bash
wrangler secret put ADMIN_SETUP_SECRET
```
Deploy the Worker, open the site, expand **Initial administrator setup**, and create the first admin account. Then immediately remove the secret:
```bash
wrangler secret delete ADMIN_SETUP_SECRET
```
Never share the setup secret or administrator password.

### 4. Deploy
From the project root:
```bash
wrangler deploy
```
The Worker serves the static site from `public/` and the API from `src/worker.js`.

## Configuration notes
- The default monthly quota is 200 hours (12,000 minutes).
- Daily entries are limited to 24 hours per date.
- The calendar uses the browser's local date; the intended business timezone is Asia/Manila. Ensure employee devices use Philippine time.
- `schema.sql` is a standalone schema reference; use the migration for normal deployment.

## Security and production readiness
This is an initial implementation and should be tested in a staging environment before real employee use. Before opening registration publicly, add Cloudflare rate limiting or Turnstile, email verification, password reset, security/audit logging, scheduled D1 backups, and monitoring. Use a strong one-time admin setup secret and delete it immediately after bootstrapping the first administrator. Verify account isolation, Sunday locking, monthly quota persistence, and admin actions before deployment.

## Repository structure
```
public/index.html           Frontend
src/worker.js               Worker API
migrations/0001_initial.sql D1 migration
schema.sql                  Standalone schema reference
wrangler.toml               Cloudflare configuration
```
