# Deployment Guide

## Docker Compose (Local / Staging)

```bash
cp backend/.env.example backend/.env
# Configure DATABASE_URL, REDIS_URL, API_KEY, MODERATOR_API_KEY, SECRET_KEY, GEMINI_API_KEY
docker compose up --build
```

## Production Security Checklist

When `ENVIRONMENT=production`, `Settings.validate_production_security()` requires:
1. `DEBUG=false`
2. `REQUIRE_API_KEY=true`
3. `API_KEY` >= 16 characters
4. `MODERATOR_API_KEY` >= 16 characters
5. `SECRET_KEY` >= 32 characters
6. PostgreSQL `DATABASE_URL` (SQLite is rejected in production)
7. Explicit `CORS_ORIGINS` without `*` wildcards

## Health Checks

- `GET /health` and `GET /api/v1/health` report status for PostgreSQL, Redis, ONNX model availability, and SHAP explainer readiness.
- The service starts cleanly in degraded mode if optional AI or cache components are temporarily unavailable.
