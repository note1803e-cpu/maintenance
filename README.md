# Maintenance v2

Deployment target: Cloudflare Worker `maintenance`
D1: `maintenance-v2` (existing database; do not recreate)
R2: `maintenance-v2`
Hub: https://hub.note1803e.workers.dev
Admin: note1803e@gmail.com

The Worker uses Hub handoff audience `maintenance`. User permissions are enforced server-side. Static assets are served from `public/`.

**Deployment is not ready until the complete original application is present at `public/index.html` and reviewed.** Do not deploy a Worker-only package.
