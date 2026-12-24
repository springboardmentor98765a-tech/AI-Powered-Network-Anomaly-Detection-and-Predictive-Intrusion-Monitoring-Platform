# Docker deployment

## Local production-style stack

1. Copy `.env.example` to `.env`.
2. Replace `POSTGRES_PASSWORD` and `SECRET_KEY` with long, unique values.
3. Set `CORS_ORIGINS` and `NEXT_PUBLIC_API_URL` to the public frontend and API URLs for your deployment.
4. Run `docker compose up --build` from the repository root.

The stack starts PostgreSQL, FastAPI on port 8000, and Next.js on port 3000. It starts empty, with no accounts and no traffic, so create the first administrator before exposing the stack:

```bash
docker compose exec backend python -m app.create_admin --username admin --email admin@example.com
```

The command asks for the password (hidden). Running it again for the same username resets that password.

Tested on 24 December 2026: all three containers start and report healthy, and the API works on PostgreSQL. If ports 8000 or 3000 are in use, set `BACKEND_PORT` and `FRONTEND_PORT` in `.env` (and update `NEXT_PUBLIC_API_URL` and `CORS_ORIGINS` to match).

The live `tshark` sensor is not part of the containers. To use it, run the backend directly on the monitoring machine. With Docker, traffic comes in through CSV upload.

The trained model is part of the backend image. The training datasets are not, so retrain on your own computer and rebuild the image.

## Where to host it (free options first)

Free plans change often, so check the linked page before you sign up.

| Option | Type | Good to know |
| --- | --- | --- |
| Your own computer with Docker | **Open source** | No account needed. |
| [Azure for Students](https://azure.microsoft.com/en-us/pricing/offers/students/) | **Free tier** | $100 credit for 12 months, no credit card, needs a college email. Run `docker compose` on a small Linux VM; stop the VM when you do not need it. |
| [Oracle Cloud Always Free](https://docs.oracle.com/iaas/Content/FreeTier/freetier.htm) | **Free tier** | ARM virtual machine that can run the whole Compose stack. Sign-up needs a card. The free limits were reported as reduced in 2026. |
| [Render](https://render.com/docs/free) | **Free tier** | Sleeps after 15 minutes without visitors, and a free PostgreSQL database expires after 30 days. Suitable for a short trial only. |
| AWS or Azure pay-as-you-go | **Paid** | Only needed for real production use. |

On any Linux virtual machine: install Docker, clone the repository, create `.env` with your own secrets and public addresses, run `docker compose up --build -d`, create the administrator, and put an HTTPS proxy such as [Caddy](https://caddyserver.com) (open source) in front.

## Before a cloud release

- Terminate HTTPS at a reverse proxy or managed load balancer.
- Use managed PostgreSQL backups and restrict database network access to the API service.
- Store secrets in AWS Secrets Manager, Azure Key Vault, or the deployment platform secret store - never in Git.
- Set exact HTTPS origins in `CORS_ORIGINS`; do not use `*`.
- Put the frontend and API behind authenticated monitoring, health checks, and log retention.
- Run the backend tests and production build in CI before deploying.
