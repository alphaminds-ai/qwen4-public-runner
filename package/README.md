# Qwen all-in-one package

One container: backend proxy, public profile (SOUL/MEMORY/SKILLS/TASK/
CURRICULUM), contract checker, admission control before search, priority
queue (PentAGI internal first, public bounded), stream resume bound to the
creating client, rate limits, and the PentAGI bridge route.

Honest boundary: the llama.cpp model container (graphics device) and
PentAGI (Docker socket) are not merged into this image. Merging them would
give the public-facing container graphics and host-level Docker power.
They connect over the private Coolify network instead.

Build: `docker build -t qwen-allinone .` (CI builds it; deploy via Coolify).
Token key auth stays disabled until the owner approves enabling it.
