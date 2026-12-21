# Qwen all-in-one package

One container: backend proxy, public profile (SOUL/MEMORY/AGENTS/SKILL/TASK/
CURRICULUM), contract checker, admission control before search, priority
queue (PentAGI internal first, public bounded), stream resume bound to the
creating client, rate limits, and the PentAGI bridge route.

Honest boundary: the llama.cpp model container (graphics device) and
PentAGI (Docker socket) are not merged into this image. Merging them would
give the public-facing container graphics and host-level Docker power.
They connect over the private Coolify network instead.

Build: `docker build -t qwen-allinone .` (CI builds it; deploy via Coolify).
Token key auth stays disabled until the owner approves enabling it.

Admin plane: one-page private panel at /admin/panel (Tailscale Serve
https://alphaminds.tail20c2b.ts.net:18089/admin/panel, container port bound
to 127.0.0.1:18089). Policy as code in policy.json; live policy versions,
content proposals for soul/memory/agents/skill/task/curriculum/instructions/
mindmap, diff, approve, rollback, review queue and audit are stored in the
data volume. See ADMIN-PLAN.md. Admin login is an owner toggle (off while testing, Tailscale only).
Locked guardrails:
core unauthorised-harm boundary, audit logging, public health minimising.
