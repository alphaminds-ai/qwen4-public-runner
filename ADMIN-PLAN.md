# Qwen admin plan — policy as code, one private panel, full coverage

Plain English: one private page where the owner can see and change how Qwen
behaves, without editing code and without redeploying. Every change is a new
version, every change is written in the audit log, and any old version can be
rolled back. A small set of guardrails is locked and cannot be switched off.

## How to reach it

- Panel: `https://<tailnet-host>:18089/admin/panel`
  (Tailscale only; the container port is bound to the mini computer itself,
  and Tailscale Serve publishes it only inside the tailnet.)
- Login: OFF while the owner tests (21 December 2026). The panel opens
  straight away on Tailscale, no token box. To restore login, turn
  "Admin authentication (login)" back on in the panel Security section and
  Apply; the token box returns on next load (token from Coolify environment
  variables, kept only in the browser tab session). The one-time testing
  switch is Coolify env `QWEN_ADMIN_TESTING_NO_LOGIN=true`; it flipped the
  policy toggle off once, as a versioned change, and restoring login in the
  panel sticks across restarts.
- Public route: the panel and every admin API return "not found" (404) when
  the request arrives through the public proxy, login on or off. The private
  network (Tailscale/internal) check always applies.

## The three coverage areas

### 1. Operational coverage
Public chat on/off with maintenance message, PentAGI bridge on/off, public
and PentAGI search on/off, queue sizes, thinking budgets (public, deep,
PentAGI), answer caps, search source count and source text size. Status
section shows queue, circuit breaker, review pending count, policy version
and profile size, live.

### 2. Security tuning coverage
Token key auth switch (prepared, off until owner enables), review queue
on/off, checked-reasoning visibility, rate limits (chat, search, stream),
body/message/history limits, extra boundary patterns (add or remove regex
lines; invalid regex is rejected before saving), extra private leak terms.
Admin authentication (login) is an owner toggle, off only while testing.
Locked: audit logging, public health minimising.

### 3. Administration and quality coverage
Contract checker toggles (invented URLs, citation range, citation support,
numeric claims, private leaks, false claims, citation proof), unknown and
lab-redirect messages, and per-file prompt injection switches for SOUL,
MEMORY, AGENTS, SKILL, TASK and CURRICULUM. Locked: the core unauthorised-harm
boundary. Lab teaching always continues; unauthorised harm redirects to the
lab equivalent and queues for owner review. The lab redirect message cannot
be saved unless it still teaches the lab equivalent.

## Locked guardrails — why, and the unlock procedure

Only three switches are locked (dashed cards with a red "Locked guardrail —
cannot change here" badge in the panel; owner asked 21 December 2026 why a
section looked locked). Everything else — 43 controls — is editable.

1. **Audit logging — always on.** Why: every admin change stays provable, so
   history and rollback cannot be hidden.
2. **Public health detail — always off.** Why: public health must not reveal
   queue, policy, or configuration details to visitors. Full detail is in the
   panel Status section, Tailscale only.
3. **Core unauthorised-harm boundary — always on.** Why: authorised lab
   teaching always continues, while unauthorised harm is redirected to the lab
   equivalent and queued for owner review. The owner can still edit the lab
   redirect message, add extra boundary patterns, and decide queued requests.

Unlock procedure: a locked switch cannot be unlocked in the panel, by policy
import, or by rollback — the server rejects it. Unlocking needs an
owner-approved code change to `POLICY_SCHEMA` in `backend/app.py`, passing
tests and GitHub CI, then a Coolify deploy. Not recommended for any of the
three.

## Mind content governance

Documents: SOUL.md, MEMORY.md, AGENTS.md, SKILL.md, TASK.md,
CURRICULUM.md, INSTRUCTIONS.md, MINDMAP.md. All eight are shown as
visible tab cards in the panel (no dropdown; owner feedback 21 December
2026 — a dropdown hid every file except SOUL.md). Tap a card to edit
that file; cards show purpose, version, size, and whether the file is
live in the public prompt or an owner record only. For each: edit in the panel, view a line diff
against the live version, save as a proposal (not live), approve to publish,
reject to discard, or roll back to any earlier version. Approved profile
content is injected into the public prompt immediately, no redeploy.
Guardrails on save and approve: no secrets, no private owner terms in public
profile files, each file at most 12,000 characters, public profile total at
most 9,000 characters for speed.

## Policy as code and versioning

- `policy.json` in this repo is the code form of the default policy.
- Panel Apply creates a new numbered policy version in the data volume with
  note, hash, actor fingerprint and source (panel, import, rollback, seed).
- Export copies the live policy JSON; commit it to Git to make Git the
  long-term record. Import applies a pasted policy as a new version after
  the same validation (unknown keys, wrong types, out-of-range numbers,
  invalid regex and locked-guardrail changes are all rejected).
- Rollback never rewrites history: it creates a new version copying the old
  one. Content rollback works the same way by re-approving an old version.
- Audit log records policy apply, content propose/approve/reject/rollback
  and review-queue decisions, with time and actor fingerprint. It cannot be
  switched off.

## Review queue

Unauthorised-harm requests are answered with lab teaching and stored pending.
The panel lists them; owner can approve lab teaching or dismiss. Decisions
are audited. Public visitors can never see or touch the queue.

## What is deliberately not in the panel

Model weights, graphics settings, container resources, Coolify and Traefik
routing, and secrets. Those stay in Coolify/Git where they belong; the panel
never displays or accepts a secret value. Token auth enabling is a policy
toggle, but the token value itself only ever lives in Coolify environment
variables.

## Verification

`backend/test_contract.py` covers contract traps plus admin plane: schema
coverage across operations/security/quality, apply takes effect, custom leak
term and boundary pattern enforcement, locked guardrail rejection, range,
unknown-key and invalid-regex rejection, policy rollback, proposal not live
until approved, diff, approve, reject, secret and oversize content
rejection, audit rows, and panel presence. Panel is screenshot-tested with
Playwright at mobile and desktop sizes, light and dark.
