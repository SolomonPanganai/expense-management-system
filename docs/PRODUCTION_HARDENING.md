# Production Hardening and Load Testing

## Target environment (baseline)
- App tier: 2 vCPU, 4-8 GB RAM, 20+ GB SSD, Ubuntu 22.04 LTS
- DB tier: 2+ vCPU, 4-8 GB RAM, 50+ GB SSD, nightly backups
- Network: HTTPS at the edge, private DB subnet, inbound 80/443 only
- Runtime: Gunicorn behind Nginx, MySQL 8.0
- Observability: log rotation and centralized log shipping

## Tooling choices
- WSGI: Gunicorn (ops/gunicorn.conf.py)
- Reverse proxy: Nginx (ops/nginx.conf)
- Load testing: k6 (load_tests/)

## Config layout
- docker-compose.prod.yml
- ops/production.env.example (copy to ops/production.env)
- ops/gunicorn.conf.py
- ops/nginx.conf
- load_tests/k6_smoke.js
- load_tests/k6_load.js

## Production compose quick start
1. Copy env: `copy ops\production.env.example ops\production.env` (Windows) or `cp ops/production.env.example ops/production.env`.
2. Fill SECRET_KEY and ENCRYPTION_KEY with strong values.
3. Start stack: `docker compose -f docker-compose.prod.yml up -d`.
4. Initialize DB: `docker compose -f docker-compose.prod.yml exec web python init_db.py`.
5. Browse http://localhost (or the TLS endpoint if fronted by a proxy).

## Load testing (optional, k6 CLI)
- Install k6 from https://k6.io
- Smoke: `k6 run load_tests/k6_smoke.js -e BASE_URL=http://localhost:5001`
- Load: `k6 run load_tests/k6_load.js -e BASE_URL=http://localhost:5001`
- For authenticated flows, set `K6_USER_EMAIL` and `K6_USER_PASSWORD`.

## Hardening notes
- Use ENFORCE_HTTPS=1 and SESSION_COOKIE_SECURE=1 behind TLS.
- Rotate SECRET_KEY and ENCRYPTION_KEY per environment.
- Keep the database on a private network and restrict inbound access.
- Set backup retention and alerting outside the container.
