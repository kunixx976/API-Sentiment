# API Sentinel backend

## Setup

From `backend`:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
```

Edit `.env` before use. `JWT_SECRET` must be replaced with a random secret and
`ADMIN_PASSWORD` must be changed. These values initialize a local demo admin;
do not use them in a deployed environment.

Start the API:

```powershell
uvicorn app.main:app --reload
```

Interactive API documentation is at `http://localhost:8000/docs`. The SQLite
database is created in the backend directory. For PostgreSQL, set `DATABASE_URL`
to a SQLAlchemy URL such as
`postgresql+psycopg://user:password@host:5432/api_sentinel`.

## Demo endpoints

The documented shop API includes login, products, orders, and admin login. The
deliberately undocumented `/api/debug/health-detail` and
`/api/internal/catalog-snapshot` routes are safe shadow-API demonstrations.
They do not disclose environment variables, credentials, or cross-user data.
The `/api/orders/{order_id}` endpoint enforces ownership and records blocked
cross-user access as a BOLA alert.

## Validation and simulation

```powershell
pytest
python scripts/simulate_traffic.py --base-url http://localhost:8000
```

The simulator targets only the explicitly supplied API Sentinel base URL and
uses locally created demo accounts.

## Deployment notes

Provide `JWT_SECRET` (at least 32 random characters), `ADMIN_USERNAME`, and a
strong `ADMIN_PASSWORD` through the hosting platform's secret manager. Set
`DATABASE_URL` to a managed PostgreSQL database and `CORS_ORIGINS` to the exact
dashboard origin. Build the frontend with `VITE_API_URL` set to the HTTPS API
origin, then host `frontend/dist` as static content. Terminate TLS at a trusted
reverse proxy, restrict API ingress, and avoid exposing sample security
demonstrations to real customer traffic. This starter does not include schema
migrations or production-grade API gateway controls.
