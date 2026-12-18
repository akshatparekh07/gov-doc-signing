# Putting it online for real users

You need: a small Linux server (any provider, 1 GB RAM is enough), a domain name, and Docker installed on the server.

1. Point your domain's DNS **A record** at the server's public IP.
2. Copy the project to the server. Copy `deploy/production.env.example` to `.env`, set `chmod 600 .env`, and fill in every value.
   Generate the secrets on the server; never email or chat them.
3. Open ports 80 and 443 only (close everything else, including 8000).
4. Run `docker compose up -d --build`. Caddy fetches the HTTPS certificate; the app runs `alembic upgrade head` first.
5. Open `https://your-domain/`, use the first-time set-up box with `SETUP_TOKEN`, then create officers.
6. Set up email and Telegram or SMS (see README) so admin login codes are delivered.

Before real documents are issued, still to decide: the offline Root CA ceremony and who holds it, the production issuing key in a KMS/HSM,
a timestamp authority you trust, database backups (`pgdata`, `keys/`, `vault`), and your privacy and legal review.
The app refuses to start with `APP_ENV=production` if console codes are on, the public address is not https, or the timestamp authority is `dev-local`.
