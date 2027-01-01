# API Sentinel

API Sentinel is a local-first API discovery and abuse-monitoring demo. It observes
requests to its own FastAPI e-commerce application, compares discovered routes
with the generated OpenAPI contract, evaluates risk, and serves dashboard data
from SQLite. The deliberately undocumented routes are isolated demo scenarios;
they do not expose real secrets or weaken normal authorization.

## Architecture

```text
frontend/                 React + Vite + Tailwind + Recharts dashboard
backend/app/
  main.py                 FastAPI application, middleware, route registration
  routers/                Authentication, e-commerce, dashboard/report APIs
  services/               Discovery, abuse detection, explainable risk scoring
  models.py               SQLAlchemy inventory, request, user, token, and alert models
  database.py             SQLite by default; DATABASE_URL can select PostgreSQL
backend/tests/            Pytest integration tests
backend/scripts/          Controlled traffic simulation
```

The request middleware records normalized route templates (not query-string
values), status, timing, payload size, caller and authentication context.
Detection rules consume these events and persist alerts with evidence. The
dashboard APIs require an administrator JWT; the sample shop has separate
customer authentication and ownership checks.

## Build sequence

1. Architecture and project structure
2. Test API, persistence, structured request logging, and authentication
3. API discovery and OpenAPI comparison
4. Traffic monitoring and abuse detection
5. Explainable risk scoring and dashboard APIs
6. React dashboard, controlled simulation, tests, and run instructions

## Local development

Backend setup and startup instructions are in [backend/README.md](backend/README.md).
Frontend setup and startup instructions are in [frontend/README.md](frontend/README.md).
Copy `backend/.env.example` to `backend/.env`, then configure a non-default
`JWT_SECRET` and the initial administrator credentials before starting the API.
Deployment guidance is in [backend/README.md](backend/README.md).

This is a contained demonstration platform, not a production API gateway or a
substitute for a security assessment. Run the simulator only against the local
API Sentinel instance.
