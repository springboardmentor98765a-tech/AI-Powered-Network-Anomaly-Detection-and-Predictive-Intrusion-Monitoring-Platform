# Docker deployment

## Local production-style stack

1. Copy `.env.example` to `.env`.
2. Replace `POSTGRES_PASSWORD` and `SECRET_KEY` with long, unique values.
3. Set `CORS_ORIGINS` and `NEXT_PUBLIC_API_URL` to the public frontend and API URLs for your deployment.
4. Run `docker compose up --build` from the repository root.

The stack starts PostgreSQL, FastAPI on port 8000, and Next.js on port 3000. It disables demo-user seeding in production, so create the first administrator before exposing the stack:

```bash
docker compose exec backend python -m app.create_admin --username admin --email admin@example.com
```

The command asks for the password (hidden). Running it again for the same username resets that password.

## Before a cloud release

- Terminate HTTPS at a reverse proxy or managed load balancer.
- Use managed PostgreSQL backups and restrict database network access to the API service.
- Store secrets in AWS Secrets Manager, Azure Key Vault, or the deployment platform secret store - never in Git.
- Set exact HTTPS origins in `CORS_ORIGINS`; do not use `*`.
- Put the frontend and API behind authenticated monitoring, health checks, and log retention.
- Run the backend tests and production build in CI before deploying.
