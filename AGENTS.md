# Agent Notes

This file is the handoff map for coding agents working in this repository. Keep it short and link to durable project knowledge instead of turning it into a large manual.

## First Rule

- Any backend schema change must be wired into an idempotent startup migration in `main.py` and verified as part of the server restart path. A standalone script in `migrations/` is useful for manual repair/backfill, but it is never sufficient on its own.

- **This rule is now enforced by CI, not trust** (`tests/test_schema_migrations.py`, added
  2026-07-28). A baseline of every table and column lives in `tests/schema_snapshot.json`, and
  four guards fail the build on: schema drift that hasn't been acknowledged; a column added to
  a table that already exists in production with no `ADD COLUMN` in `main.py`; a new table
  nothing creates at startup; and any `ADD COLUMN` that isn't idempotent.
- Workflow when you change a model: CI fails and names the columns → write the idempotent
  migration in `main.py` → `python scripts/schema_snapshot.py --write` → commit the refreshed
  baseline **in the same change**.
- Why the guard is needed at all: `Base.metadata.create_all()` only creates tables that are
  MISSING and never alters an existing one, so a new column on a live table is invisible to
  it — and this app never calls it over the full metadata anyway (both call sites pass an
  explicit `tables=` list). New tables and new columns both need deliberate wiring.
- Three idempotency patterns are accepted, all in use: `ADD COLUMN IF NOT EXISTS`; a plain
  `ADD COLUMN` behind an `information_schema` existence check; and one inside
  `DO $$ ... EXCEPTION WHEN duplicate_column`.

## Worktree Rule

- ALL agents do implementation work from a dedicated git worktree, ALWAYS — even for
  small changes and even when the task doesn't ask for it (`EnterWorktree`, or
  `git worktree add <path> origin/main`). The main checkout is for reading, queries,
  and prod-access scripts only: it permanently carries other agents' uncommitted WIP,
  and working in it has already caused collisions and a production outage
  (2026-07-21: `main.py` feedback-board wiring was pushed while the four modules it
  imports sat untracked in the main checkout; the next deploy crash-looped the app
  on ModuleNotFoundError until they were committed).
- Corollary: never commit/push wiring or imports for files that are not themselves
  committed. Before pushing anything that touches `main.py`, run `git status app/`
  and confirm no untracked module you depend on is left behind.

## Project Context

- Backend: this repository, `isp-billing`.
- Frontend sibling: `../isp-billing-admin`.
- The app controls ISP billing, customer access, MikroTik routers, M-Pesa flows, subscription billing, and RADIUS/direct-router provisioning.

## Before Making Changes

- Check `docs/agent-memory/README.md` for current operational context.
- Check `docs/agent-memory/backlog.md` for deferred architecture and reliability work.
- If working on a production incident or recurring bug, read the relevant note in `docs/agent-memory/incidents/`.
- Preserve unrelated user changes in the worktree.
- Writing code that touches the DB and also does network/router I/O? Read **Database Session Discipline** below FIRST — it is the single most common cause of outages in this app.

## Database Session Discipline

Read this before writing any endpoint, background job, or service that touches the
database and also does I/O.

This app runs as a single worker with a small connection pool (`DB_POOL_SIZE=15` +
`DB_MAX_OVERFLOW=15` = 30 max). A DB transaction left open across slow or external
I/O pins a pooled connection; enough at once drains the pool and takes the whole
app down. This has caused repeated production incidents — latest and most detailed:
`docs/agent-memory/incidents/2026-06-05-db-pool-lock-convoy.md`.

Rules:

1. Keep transactions short. Read/write, `commit()`/close the session, and only
   THEN do slow I/O — RouterOS (`api.connect()`, `send_command`), any payment
   provider (M-Pesa/Safaricom, ZenoPay, MoMo), the WG-manager, any `httpx` call,
   `asyncio.sleep`, or `asyncio.to_thread` of slow work. Never `await` the network
   with a DB session open.
2. Independent side-effects (telemetry, audit, router availability) commit in their
   OWN short session — they must not ride the caller's transaction, especially for
   writes to a hot shared row like the `routers` summary row. Otherwise one stalled
   caller wedges the row lock and fans out into a pool-draining lock convoy.
3. No fan-out with a held session. Don't loop over many routers/customers with one
   session open across per-item network I/O; commit before the fan-out, or use a
   fresh short session per item.

```python
# BAD — pooled connection pinned for the whole network call
async with async_session() as db:
    row = await db.get(Model, id)
    result = await call_router_or_provider()   # entire pool slot held here
    row.field = result
    await db.commit()

# GOOD — release the DB before I/O, persist afterward
async with async_session() as db:
    data = await read_inputs(db)
    await db.commit()
result = await call_router_or_provider()        # no DB connection held
async with async_session() as db:
    await persist(db, result)
    await db.commit()
```

Guardrails already in place (do not remove without understanding why):
`idle_in_transaction_session_timeout=60s` and `lock_timeout=5s` are set on app
connections in `app/config.py` / `app/db/database.py`, so a wedged transaction
self-aborts instead of exhausting the pool.

Diagnose pool pressure with `GET /api/admin/db-pool?include_activity=true`: a
healthy pool oscillates up and down; a leak/convoy shows `idle in transaction`
sessions plus many `Lock: tuple` waiters that only clear on restart.

## Production Reliability Guardrails

- For DB pool or app-unresponsive incidents, check background jobs first, especially MikroTik cleanup, safety-net scans, bandwidth snapshots, and provisioning retry.
- DB session/transaction discipline (short transactions, never held across I/O, telemetry in its own session): see **Database Session Discipline** above — the #1 source of pool incidents.
- Optional background work must shed load when the DB pool is busy and must back off recently-offline routers instead of retrying the same unreachable devices every scheduler tick.
- Full-fleet router jobs, especially bandwidth snapshots, must be chunked and time-budgeted; do not scan every router on every short scheduler interval.
- Avoid per-router concurrent DB rechecks after router scans; batch DB verification before fan-out or after fan-in.
- Keep customer-facing request paths and payment provisioning higher priority than cleanup, snapshots, and retry safety nets.
- Current detailed lesson: `docs/agent-memory/incidents/2026-06-05-db-pool-lock-convoy.md`.

## Server Access And Deploys

- Production is the Hetzner box since 2026-09-22: `ssh -o BatchMode=yes root@91.98.238.12`,
  repo at `/opt/isp-billing-shadow/repo`, containers `isp_billing_hetzner_app` /
  `isp_billing_hetzner_db` / `isp_billing_hetzner_radius`, image built on the host with
  `docker compose --env-file .env.hetzner -f docker-compose.hetzner.yml`. CI
  (`.github/workflows/deploy.yml`) deploys every push to `main` there and refuses a host
  whose `.env.hetzner` says `SHADOW_MODE=true`.
- The old AWS box (`dennis@54.91.202.229`) is a FENCED standby: its Postgres, RADIUS and
  wg-manager keep running because its tunnels still carry transit for routers without a
  native Hetzner path, but **`isp_billing_app` there must stay STOPPED**. On 2026-09-22 the
  old CI step restarted it and its stale scheduler deleted 1,062 paid-client router bindings.
  Never start it — by hand or from CI.
- Routers keep their stored `10.0.X.Y` address; the Hetzner host routes each one natively
  via wg2 (`10.251.0.0/16`) once `ops/native-router-route-sync.py` (30 s timer) has verified
  it, else via `wg-aws-transit`. Scripts never choose a path.
- SSH access details (key-based, non-interactive for agents), the backend
  deploy runbook, the AWS standby facts, and the one-time procedure to grant the same
  capability on any new server: [`docs/agent-memory/server-access.md`](docs/agent-memory/server-access.md).
- Claude Code skill **`accessing-production-server`** (`.claude/skills/`) packages this for
  agents: how to connect and run commands/scripts inside the prod containers safely (read-only
  first, never restart). Auto-discovered — describe a prod task and it triggers, or run
  `/accessing-production-server`.
- Never commit SSH private keys, passwords, or credentials — public keys only.

## Router Push Agent (usage + health)

- One owner, one script, one tool. Before installing, editing or copying
  `bitwave-usage-push` on ANY router read
  [`docs/agent-memory/realtime-push-rollout.md`](docs/agent-memory/realtime-push-rollout.md)
  and use `scripts/realtime_push_install.py`. Never copy a script off a live
  router: token and identity are per router.
- Every Bitwave router script starts with the one-at-a-time gate
  (`app/services/router_script_gate.py`): all schedulers use `start-time=startup`,
  so without it the watchdog, reaper and push fire in the same second (RB951 at
  100% CPU for ~4 s every minute, router 585, 2026-10-10). A new router script
  must render through `with_gate`/`gate_rsc_body` and be added to
  `GATED_SCRIPTS`. Existing routers: `scripts/router_script_gate_rollout.py`.
- Routers that do not push health (hAP lites, no encrypted tunnel) are read by
  the server every 5 min (`app/services/router_health_poll.py`, `source='poll'`,
  kill switch `ROUTER_HEALTH_POLL_ENABLED`), 15 min while at >=85% CPU. Staged
  rollout via `app_settings` rows `health_poll_router_ids` (""/ids/"all"),
  `health_poll_exclude_router_ids`, `health_poll_exclude_boards`; no deploy needed
  to widen or back out. Each router has one minute slot in five. Measured
  on hAP lites (2026-11-24): ~0.2 CPU-s per poll, but `/ip/route/print` costs up
  to 1.4 s at 90% CPU on ROS 6, so the WAN name is cached for a day. Don't add
  per-poll reads without measuring them on a hAP lite first.

## Router Health Monitoring (every router, new ones too)

Rule (Dennis, 2026-11-24): every router we add gets the same health monitoring as the
existing fleet, automatically, with the same safety limits. That covers CPU/memory history,
p95/p99/peak, the Router load ranking, and reboot and WAN-drop counts. Nobody has to remember
it per router.

- **Every way of creating a router must enrol it.** Today those are
  `/api/provision/{token}/complete` and `POST /api/routers/create`, and both call
  `schedule_install_after_provisioning`. A new creation path (import, bulk add, re-provision
  onto a new row) must call it too, and must be added to
  `tests/test_new_router_health_contract.py`.
- **Monitoring must never be what overloads a router.** hAP lite / hAP mini (`smips`) never
  get the push agent: the installer skips them, and you must not use `ALLOW_SMALL`. Whatever
  feeds their graphs must be measured on canary routers first (`/tool profile`, CPU before and
  after), be cheap and infrequent, back off when CPU is high or a call is slow, and have a kill
  switch. The same goes for any board added to `SMALL_ARCHITECTURES` later.
- **Routers without the push agent get graphs from the server health poll**
  (`app/services/router_health_poll.py`, `source='poll'`). It selects from the routers
  table on every run (online, owner not cut off, no push/SNMP reading in 10 min), so a new
  router is covered with no script. The rollout's end state is
  `app_settings.health_poll_router_ids = all`; never narrow it back to an ID list as a
  permanent setting, since new routers would then be missed. Turn single routers or boards
  off with the exclude keys instead.
- **A new router with no readings is listed, never hidden.** It shows under "Online but no
  health readings" on the Router load page (`ranking()["not_reporting"]`) until data arrives.
  The panel says "never reported", not "fills in soon".
- **Anything new the push sends stays in the rendered script for every router.** Graphs, p95/p99
  and WAN drops must not depend on a hand-installed extra. WAN drops come from `ports[]`
  (`wan_link_downs_from_ports`), so `ports[]` must stay in every report.
- How it works and the rollout history: `docs/agent-memory/realtime-push-rollout.md`.

## Router Provisioning Gotchas

- Provisioning import dies with `Script Error: expected end of command` at an
  `/ip hotspot` line → the router lacks the hotspot feature. Most common: hAP
  lite/mini (smips) on RouterOS 7.20+ ship hotspot as a separate, uninstalled
  package (`/tool fetch` the exact-version npk from download.mikrotik.com, reboot,
  re-run); also caused by a device-mode lock (needs physical button press).
  Full diagnosis, field-verified fix, and manual `/complete` registration for a
  router that works but never appeared in the admin panel:
  `docs/agent-memory/incidents/2026-06-10-provision-import-parse-abort-hotspot.md`.
  The admin frontend shows this runbook in the add-router flow
  (`../isp-billing-admin/app/components/HotspotPackageTroubleshoot.tsx`).

- WAN-down means management tunnel is down. If a router has no internet (WAN not
  up on `ether1`), its WireGuard management tunnel to `10.0.0.x` is also down —
  the app and `diagnose_mikrotik.py` cannot reach it. Access locally via Winbox
  Neighbors tab (connect by MAC address from a LAN port, ether2–5, not port 1),
  or serial console. Common root causes for "ether1 connected but no internet":
  upstream is fiber ONT in bridge mode (needs PPPoE, not DHCP); WAN/LAN subnet
  conflict (upstream hands `192.168.88.x`, colliding with hotspot LAN); or
  provisioning didn't complete (ether1 still in bridge). Clients not logged into
  hotspot = no internet by design (not a fault).

- Customer router already in the system acting up (clients "connected, no internet", captive
  portal not appearing, not redirected)? Use the Claude Code skill
  **`diagnose-customer-router`** (`.claude/skills/`): pass the router id for a read-only
  diagnosis against a known-good router plus a catalog of proven fixes (7.20+ hotspot-file bug,
  DHCP subnet mismatch, leftover config) — proposed, never auto-applied. Builds on
  **`accessing-production-server`** for prod access.

- **Ex-provider (second-hand) routers** — provisioning is additive, so old-ISP config survives.
  Five confirmed instances as of 2026-07-10; all on RB951/hEX from WispMan/Simbafastnet. Check:
  (1) **foreign management tunnels** (ovpn/l2tp/pptp out-interface) + schedulers that re-arm them —
  delete scheduler FIRST, then disable tunnel; (2) **`html-directory-override`** on the hotspot
  profile — silently overrides `html-directory`; clear with `set html-directory-override=""`; 
  (3) **ether2–5 in wrong bridge** — bridgeLocal vs. bridge (additive script fails silently if port
  already in a bridge); (4) **conflicting subnet on bridge** — if the old ISP used `10.0.0.x/y`,
  the router may own `10.0.0.1`, causing `ping 10.0.0.1` to return 0ms (self-ping, not our server);
  real server RTT ~200ms. Detailed incident notes + cleanup script:
  see `project-secondhand-router-onboarding` memory and
  `.claude/skills/diagnose-customer-router/cleanup_wispman_leftovers.py`.

- **L2TP NAT collision — two routers, one public IP** — when two ROS6 routers at the same premises
  dial L2TP/IPsec to the server from behind one NAT (identical public IP), each new IKE phase-1
  handshake evicts the other's SA → both tunnels cycle every ~90–120 s indefinitely, breaking
  provisioning and payment delivery. Diagnostic: availability cliff on router A matches router B's
  `created_at` exactly; both share the same `/ip cloud` public-address; L2TP logs show
  `session closed` → redial every ~90 s. Fix: separate uplinks, or migrate one to ROS7 WireGuard
  (WireGuard multiplexes any number of peers behind one NAT). Confirm with `wan_state_probe.py`
  in `.claude/skills/diagnose-customer-router/`. Backlog: warn at registration when a new L2TP
  router's WAN IP matches an existing active router's WAN IP. hAP lite gotcha: no RTC → log
  timestamps unreliable until SNTP syncs after reboot. Server-side gotcha: stale `ppp<N>` iface
  may show `10.0.100.x` via `ip -br addr` even when router is unreachable — confirm with live ping.

- **Standard router runtime (auto-installed)** — `app/services/standard_runtime_enrol.py` (15-min
  job, off unless `STANDARD_RUNTIME_AUTO_INSTALL=true`) installs the check-in applier (skipped on
  anything "lite"/smips and RADIUS routers, only where `CHECKIN_ROUTER_IDS` enrols the router;
  `"all"` = every router) and the SSTP/WireGuard mgmt-tunnel watchdog
  (`app/services/mgmt_watchdog_script.py`, the app copy of `/root/bw_watchdog.py` v4). State per
  router in `routers.checkin_*` / `routers.mgmt_watchdog_*`. Never enables the command agent.

- **Insurance tunnel rescue** — when a router's AWS-side L2TP/WG path is dead, reach it over
  the Hetzner wg2 plane from the production box: `ssh -o BatchMode=yes root@91.98.238.12`, then
  connect to `10.251.0.x` (WireGuard peers) or `10.251.100.x` (native L2TP). Manager API is
  `:8730`; always pass `INSURANCE_WG_SUBNET` to `derive_insurance_ip` (code still defaults to
  `10.250`). The old AWS Elastic-IP insurance box `35.170.199.141` (`10.250.0.0/16`) is retired
  as of 2026-09-22 — do not ssh there. The raw-stdlib RouterOS client trick (no
  `librouteros` on the host) still applies outside the app container; inside
  `isp_billing_hetzner_app` use the app's own `MikroTikAPI`. Proved in anger on Router-0715
  (2026-07-10, AWS era).

- **Router logs are EAT (UTC+3); server/DB is UTC.** When correlating MikroTik `/log print`
  timestamps against app logs, DB records, or customer expiry fields, subtract 3 hours from the
  router timestamp (or add 3h to UTC to compare). Getting this backwards produces a ~3h ghost offset
  in incident timelines.

- **SIMSEAS #4 (router 110) has a live egress tunnel as of 2026-07-19.** A `wg-egress` WireGuard
  interface (`10.60.0.2/24` → AWS `35.170.199.141:51822`) was routing ALL customer traffic through
  AWS Virginia to test Starlink congestion bypass. Off-peak this added ~270ms latency (10× worse).
  Failover to direct Starlink in ~3s. Production plan was to move egress to Hetzner `91.98.238.12`
  (see `project-simseas-starlink-egress` memory); that AWS box is retired as of 2026-09-22, so
  check the router's live `wg-egress` peer endpoint before relying on this note. Don't remove
  the tunnel without checking with Dennis.

## Router Actions Over Check-in (tunnel dead, router still online)

- A router can be restarted, have its tunnel repaired, and get access-credential
  changes on its next HTTPS check-in (applier v3), with a strict allowlist and no
  script text from the server. Reboot runs at most once. Credential changes a
  router could not take are kept as `access_credentials.router_sync` and retried.
  The current applier cannot fetch a new script, so v3 goes out over the API
  with `scripts/checkin_actions_rollout.py`. Read
  [`docs/agent-memory/router-checkin-actions.md`](docs/agent-memory/router-checkin-actions.md)
  first.

## Expiry Enforcement (who removes expired customers)

- Most routers remove their own expired hotspot customers: a 1-min RouterOS
  script reads an `EXP:<unix seconds>` deadline from the ip-binding comment,
  asks `POST /api/router/expiry-check` before removing, and reports after. The
  server cleanup job (every 45 s) is the backstop, with a 3-min grace on those
  routers. hAP lite class boards stay server-side by design.
- New routers are enrolled automatically (at `/complete` and every 30 min;
  `routers.expiry_reaper_mode` / `_reason` say why). Full architecture,
  protocol, safety rules and runbook:
  [`docs/expiry-enforcement-architecture.md`](docs/expiry-enforcement-architecture.md).

## Customer Pause / Resume

- `POST /api/customers/{id}/pause` / `/resume` (`app/services/customer_pause.py`), PPPoE and
  static IP only. Paused = `INACTIVE` + `paused_at` set + `expiry` frozen at the pause moment;
  the unused paid time is in `paused_remaining_seconds`. Every expiry/reminder/retry job keys on
  ACTIVE or "expiry in the future", so they ignore paused customers without knowing about pauses;
  `customer_grace.effective_expiry` gives no grace while paused.
- Invariant enforced by a `before_flush` hook in `app/db/models.py`: an ACTIVE customer is never
  paused. A payment while paused ends the pause and adds the paused time to the new expiry.

## PPPoE Expired Redirect (payment page for expired PPPoE customers)

- Per-router opt-in `routers.pppoe_expired_redirect` (admin: Edit Router switch,
  `PUT /api/routers/{id}/pppoe-expired-redirect`, staff `routers.manage`). Code:
  `app/services/pppoe_expired_redirect.py`, routes `app/api/pppoe_expired_routes.py`.
- With it on, expiry (and the inactive safety net) keeps the PPP secret, moves it to the
  `bw-pppoe-expired` profile (own /22 pool, address list `BW_PPPOE_EXPIRED`) and kicks the
  session. DNS + portal/API hosts are allowed, tcp/80 is redirected to the router's web
  proxy whose access list redirects to the portal's `expired.html`, everything else is
  rejected (tcp-reset). Every router object is tagged `ISP_BILLING_PPPOE_EXPIRED*`; apply
  is idempotent and runs again on each expiry batch, so a reset router self-repairs.
- If the walled state can't be ensured, expiry falls back to removing the secret: an
  expired customer never keeps access. Paused customers are always removed, never walled.
- Any normal PPPoE provisioning (STK/C2B/Activate/resume) puts the plan profile back and
  kicks: no special restore path. The recovery sweep treats a walled secret of a paying
  customer as missing. Turning the switch off removes walled secrets (old behaviour) and
  every walled-state object.
- Walled sessions are real PPP sessions: they appear in the router's active PPPoE list.
- Those sessions have queues and traffic, so the usage jobs reach `fup.evaluate_and_enforce`. It
  takes no router action for an expired customer on a router with the switch on: a throttle or
  restore points the secret at a real profile, which would give an unpaid customer internet.
- The public page endpoints go through `app/services/pppoe_expired_guards.py`: lookup misses are
  capped per caller and per router (so usernames can't be tested), prompts per customer and per
  phone. A plan picked on the page goes in `pending_update_data` tagged `source` and `amount`;
  payment sites call `drop_unpaid_page_plan` first, so it only counts for a payment of exactly
  that amount. Any new payment-confirmation path that reads `pending_update_data` must do the same.

## PPPoE Device Lock (login only works from the customer's own router)

- Per customer, off by default: `customers.pppoe_device_lock`, `pppoe_bound_mac`, `pppoe_bound_at`,
  `pppoe_lock_learn_after`, `pppoe_lock_applied_mac`; per-router default for NEW customers
  `routers.pppoe_lock_new_customers`. Code: `app/services/pppoe_device_lock.py`, routes
  `app/api/pppoe_device_lock_routes.py`. Admin: "Lock to this router" card on the PPPoE customer page,
  switch in Edit Router.
- Locked = the PPP secret carries `caller-id=<CPE MAC>`; RouterOS refuses the login from any other MAC.
  The MAC is learned from the first session (after "Allow new router": only a session that STARTED
  after the press). The `reconcile_pppoe_device_locks` job (2 min) learns and retries router writes;
  it only reads customers with the lock on or a caller-id of ours still applied.
- Every PPPoE push builds its payload through `build_pppoe_payload` / `add_caller_id`: a NEW push path
  must too, or a renewal after expiry re-adds the secret without the lock. No `caller_id` key = the
  secret's caller-id is not touched (all unlocked customers).

## Customer Register Details

- Optional per-customer details a reseller fills on the add/edit form: `national_id`
  (ID / passport), `email`, `alt_phone`, `address_line` (house / unit), `building`
  (building / estate), `installation_date`, `notes`. Validation, masking and the field
  list live in `app/services/customer_profile.py` (`PROFILE_FIELDS`); the columns come
  from `run_customer_profile_migrations` in `main.py`.
- `national_id` is personal data: list endpoints return only `national_id_masked`
  (`***` + last 3); the full number only on `GET/PUT /api/customers/{id}` and the
  register response for the owning reseller. Admin search by ID goes through
  `GET /api/customers/national-id-matches?q=` (ids only). Never log it: the audit log
  records "ID / passport number changed", and register/edit errors go through
  `_error_text`, which drops SQL parameters.

## Customer Audit Log

- `GET /api/customers/{id}/audit-log` (`app/api/customer_audit_routes.py`) merges, at read
  time, `customer_events` with payments, failed/pending M-Pesa prompts, provisioning
  attempts/logs and portal reconnects. Frontend: `/customers/[id]/activity`.
- `customer_events` holds only what no other table keeps (`app/services/customer_events.py`):
  session connect/drop/silent-reconnect diffed in memory from usage-push reports (queued,
  flushed every 30 s, never written on the push path); router log lines naming the customer
  (`app/services/customer_router_logs.py`, de-duplicated by `dedup_key`); and who edited
  the customer. Session and router-log rows are pruned after `CUSTOMER_EVENT_RETENTION_DAYS`.
- "Site went offline" vs "management tunnel down": everything uptime is judged on (usage
  reports, RouterOS checks) travels through the management tunnel, so a dead tunnel looks
  like a dead site. The expiry reaper falls back to public HTTPS when the tunnel fails; each
  such call is kept in `router_public_contacts`, and `split_tunnel_outages`
  (`app/services/router_availability.py`) turns an outage with calls inside into a tunnel
  outage — listed apart in uptime and the activity log, not counted as downtime.
- Router logs live in router RAM (~1000 lines). They are kept only when read: the
  per-customer "Pull router logs now" button, or the collector job, which is OFF unless
  `CUSTOMER_LOG_COLLECTOR_ENABLED=true` (a few PPPoE routers per 2-min tick, each at most
  every 15 min, skips offline routers, sheds on pool pressure).

## Feedback Board (Ideas + Bugs)

- Shared reseller feedback board (levelsio-style): bug reports / feature ideas
  with upvote/downvote, comments, statuses, and Claude AI triage on submission
  (spam filter, severity, affected area, duplicate suggestion, critical-bug
  inbox alert to the admin). Backend: `app/api/feedback_routes.py`,
  `app/api/admin_feedback_routes.py`, `app/services/feedback_queue.py`
  (priority formula + work packets), `app/services/feedback_ai.py` (Anthropic
  calls — follows Database Session Discipline; degrades to manual triage when
  `ANTHROPIC_API_KEY` is unset). Frontend: `/feedback` board +
  `/admin/feedback` triage in `../isp-billing-admin`.
- To work the queue from Claude Code, use the **`handle-feedback`** skill
  (`.claude/skills/handle-feedback/`). Status changes notify the reporter's
  inbox — never mark a post `fixed` before the fix is deployed.
- Tests: `tests/test_feedback_routes.py`, `tests/test_admin_feedback_routes.py`,
  `tests/test_feedback_ai.py`.

## Dashboard Assistant (chat that does everything the dashboard does)

- `app/services/assistant/` + `app/api/assistant_routes.py`; screen at `/assistant`
  in `../isp-billing-admin`, Bitwave support view at `/admin/assistant`. Onboarding
  starts there (`/assistant?start=setup`) when the assistant is switched on.
- The model sees an index of every bearer-secured JSON route, built from `app.openapi()` and
  filtered by role / staff permissions (`catalog.py`). It calls them through
  `executor.call_api`: an in-process ASGI request through ALL middleware with the
  caller's own token. Nothing in the assistant grants access; the guards decide.
- Reads run at once. Anything else becomes an `assistant_actions` row and runs only
  from `POST /api/assistant/conversations/{id}/decide` after the person taps Confirm
  (single use, same identity, 15-min expiry). Read-only POSTs are listed in
  `catalog.READ_ONLY_POSTS`; a new POST that only reads belongs there.
- Secrets never go through the chat: secret-looking fields are masked in results
  and refused in requests (`shaping.py`). Conversation history is append-only
  (thinking blocks).
- New routes appear in the assistant automatically. Give them a clear docstring
  (it is the model's description) and, if staff may use them, a staff rule.
- Model provider is configuration (`ASSISTANT_PROVIDER`): `deepseek` (default; DeepSeek's
  Anthropic-compatible API, model `deepseek-flash`, key `DEEPSEEK_API_KEY`),
  `openai_compatible` (any `/chat/completions` endpoint such as Tencent TokenHub, the way
  the OVES Assets Assistant calls DeepSeek; `openai_compat.py` translates the history), or
  `anthropic` (Claude, `ANTHROPIC_API_KEY`). History is stored in one format, so switching
  keeps conversations. Thinking is off for DeepSeek unless `ASSISTANT_THINKING=enabled`.
  With DeepSeek, photos stay inline in the history (its files expire after 30 days).
- The page draws results, the model only picks how: `call_api` takes `show`
  (`auto|table|card|none|tiles|trend|bars|share`) and an optional `fields` hint
  (`{label, value[]}`, names of fields in the response; `agent.clean_fields` drops
  anything malformed). Both ride on the `data` event; every number on screen comes
  from the API result. A finished answer ends with a `NEXT: a | b | c` line that the
  page turns into follow-up buttons (it is part of the stored text).
- The drawing is the route's, not the model's: the admin frontend's `app/lib/assistantTables.ts`
  holds `DISPLAY_RULES` (route -> table / card / tiles / trend / bars, `show` only a hint where a
  rule allows it) and `TABLE_SPECS` (each list's columns). The intents resellers ask, with the
  route and display each must get, are in its `app/lib/assistantIntents.json`, read by the
  frontend tests and by `tests/workflow_eval/test_display_intents.py`. Id-only routes are never
  drawn (`agent.NEVER_DRAWN`).
- Home screen figures: `GET /api/assistant/briefing` (`briefing.py`). One short session
  of COUNT/SUM queries, kept 60 s per person, never 500s. Each section is gated by the
  dashboard route that shows the same thing (`briefing.GATES`), so staff permissions and
  View-as follow the existing rules; "today" and revenue match `/api/dashboard/analytics`
  (UTC days, `created_at`, `counts_as_revenue`). A new figure there needs a gate too.
  `routers.list` is the network section: each router with its status, reachability, paying
  customers on it (only for someone who may see customers) and `live`, the CPU / memory /
  people online / WAN traffic from the router's own usage-push report held in memory
  (`realtime_state`). It never contacts a router; a report older than 10 minutes is not live.
- Who starts on the assistant (`home.py`): a person's own choice
  (`PUT /api/assistant/home`, table `assistant_home_choices`) wins; otherwise reseller
  accounts are in when `crc32("assistant-home:{user_id}") % 100` is below
  `app_settings.assistant_home_percent` (admins set it with
  `PUT /api/admin/assistant/rollout`, default 0). At 100% ("Everyone") every reseller
  account with no choice starts on the assistant (trial and suspended too); a "classic"
  choice still wins, and nothing closes the classic dashboard (`classic_closed` is always
  false). Platform admins and View-as are never moved by the percentage.
  `GET /api/assistant/status` reports `home` / `home_choice`.
- For resellers the chat does the job itself: it never sends anyone to a dashboard page or writes
  page links (`PAGES_IN_CHAT` in `agent.py`; platform admins keep `PAGES_ADMIN`). Something the
  bot cannot do in the chat is said plainly and recorded with `POST /api/feedback/requests`.
- `/api/assistant/*` holds no DB session during model or API calls (Session
  Discipline). Tests: `tests/test_assistant.py` (scripted fake model / fake HTTP stream).

## AWS Migration / Insurance Tunnel Handoff

**Status 2026-09-22: the cutover is done.** Hetzner `91.98.238.12` is the primary (app,
DB, RADIUS, wg2 insurance/native plane on `10.251.0.0/16`); AWS `54.91.202.229` is the
fenced standby whose app stays stopped; the AWS Elastic-IP insurance box `35.170.199.141`
is retired. The phases below are kept as the record of how we got here; see
`docs/agent-memory/server-access.md` for the live facts.

The migration strategy was deliberately staged. The first milestone is not to move
traffic or users; it is to make every reachable, eligible router reachable from
the new AWS server through a secondary management tunnel while the old production
server remains the primary control plane. Only after this safety layer exists
should the platform/database/application cutover be attempted.

### Intended Migration Phases

1. Prepare the new AWS server with a static Elastic IP and the same required
   network services: HTTP/HTTPS routing, Docker, Apache, WireGuard, and L2TP/IPsec.
2. Deploy only the small "insurance manager" service to the new server first. It
   registers backup peers/credentials and verifies ping/API reachability over the
   backup network; it is not the full billing platform.
3. From the old production admin app, add secondary tunnels to routers remotely.
   Old operations keep using the existing `10.0.0.0/16` management path.
4. Batch the backup rollout slowly across active/trial routers only. Confirm
   backup status before expanding the batch size.
5. After enough routers have verified backup reachability, deploy the full
   platform to the new server on a separate branch/CI path and test it against a
   replicated or restored database.
6. Cut over public DNS/API/frontend traffic only after router control, payments,
   background jobs, Apache routing, and database restore/replication are proven.
   Keep the old server available for rollback until the new server is stable.

### Current Server/Tunnel Facts

- Hetzner `91.98.238.12` is the production app path (since 2026-09-22).
- AWS `54.91.202.229` is the fenced standby: Postgres/RADIUS/wg-manager up, app
  stopped; its `10.0.0.0/16` WireGuard and L2TP tunnels still carry transit for
  routers that have no native Hetzner path.
- The AWS Elastic-IP insurance box `35.170.199.141` (`10.250.0.0/16`, `wg1`, UDP
  `51821`) is retired.
- The live insurance/native plane is Hetzner `wg2`: `10.251.0.0/16`, server side
  `10.251.0.1`, UDP `51823`, manager API `:8730`, RouterOS v7 routers; strongSwan/
  xl2tpd on the same host serves RouterOS v6 L2TP/IPsec (`10.251.100.x`).
- Do not commit manager API keys, L2TP PSKs, private keys, or router credentials.
  Keep those in server env files and GitHub secrets only.

### What Has Been Proved

- Manual proof succeeded on `Router-0244`: the primary tunnel stayed up, a
  secondary WireGuard tunnel reached `10.250.0.1`, and the new server could verify
  backup reachability.
- RouterOS v7 path: secondary WireGuard is supported.
- RouterOS v6 path: secondary L2TP/IPsec is supported, using credentials from the
  linked provisioning token where available.
- The admin frontend can show planned tunnel type and backup status/progress.

### Current Implementation

- Backend implementation lives mainly in:
  `app/api/router_management.py`, `app/services/insurance_wireguard.py`,
  `app/services/insurance_l2tp.py`, and `app/services/insurance_tunnel_batch.py`.
- Frontend admin controls live in `../isp-billing-admin/app/routers/page.tsx`
  with API/types in `../isp-billing-admin/app/lib/api.ts` and `types.ts`.
- Single-router endpoint can preview or apply the correct insurance tunnel.
  Preview uses token metadata; apply still reads RouterOS version live before
  deciding WireGuard vs L2TP.
- Batch rollout is admin-only and conservative: preview first, confirmation
  required, default UI limit `5`, default concurrency `1`, backend raw-start
  fallback limit `10`, max limit `50`, max concurrency `3`.
- Batch eligibility: admin-owned routers may be processed; reseller-owned routers
  are eligible only when owner subscription is `active` or `trial`. Suspended,
  inactive, missing-owner, recently-offline, and invalid-backup-IP routers are
  skipped before router access.
- Batch progress is in backend memory, not DB schema. It stores recent job/item
  status only, caps completed job history, and truncates large stored text/list
  values. No DB migration is needed for progress display.
- DB/session rule for this rollout: load routers/tokens/owners in a short DB
  section, release the session, then perform RouterOS/manager/ping/TCP work.
  Background router work skips when DB pool pressure is warning/critical.

### Tests And Safety Checks

- Focused tests for this area include:
  `tests/test_insurance_wireguard.py`, `tests/test_insurance_l2tp.py`, and
  `tests/test_insurance_tunnel_batch.py`.
- Before pushing migration/insurance changes, run those focused tests and a
  frontend build in `../isp-billing-admin`.

### Related Docs For Perusal

- Overall agent memory index: [`docs/agent-memory/README.md`](docs/agent-memory/README.md).
- Deferred reliability/architecture work: [`docs/agent-memory/backlog.md`](docs/agent-memory/backlog.md).
- DB pool incident that drives the short-session/no-I/O-with-DB rule:
  [`docs/agent-memory/incidents/2026-06-05-db-pool-lock-convoy.md`](docs/agent-memory/incidents/2026-06-05-db-pool-lock-convoy.md).
- Earlier DB pool incidents:
  [`docs/agent-memory/incidents/2026-05-31-db-pool-exhaustion.md`](docs/agent-memory/incidents/2026-05-31-db-pool-exhaustion.md) and
  [`docs/agent-memory/incidents/2026-06-02-db-pool-exhaustion-recurrence.md`](docs/agent-memory/incidents/2026-06-02-db-pool-exhaustion-recurrence.md).
- Router provisioning/hotspot package incident:
  [`docs/agent-memory/incidents/2026-06-10-provision-import-parse-abort-hotspot.md`](docs/agent-memory/incidents/2026-06-10-provision-import-parse-abort-hotspot.md).
- Router/VPN setup background:
  [`MIKROTIK_VPN_README.md`](MIKROTIK_VPN_README.md),
  [`WIREGUARD_SETUP.md`](WIREGUARD_SETUP.md),
  [`WIREGUARD_QUICK_START.md`](WIREGUARD_QUICK_START.md), and
  [`ROUTER_SETUP_GUIDE.md`](ROUTER_SETUP_GUIDE.md).
- Docker/server setup background:
  [`DOCKER_SETUP.md`](DOCKER_SETUP.md).
- DB pool frontend/ops monitor:
  [`DB_POOL_MONITORING_FRONTEND.md`](DB_POOL_MONITORING_FRONTEND.md).

## After Incidents

When an error teaches us something useful, add or update an incident note under:

- `docs/agent-memory/incidents/`

Use `docs/agent-memory/templates/incident-learning.md` as the format. Record symptoms, suspected cause, fix, verification, and follow-up work.

## Planned Work

Use `docs/agent-memory/backlog.md` for project-level to-do items that should survive across agent sessions.

Keep backlog items concrete. Prefer:

- problem
- why it matters
- proposed next step
- status

## Testing Notes

### Every bug fix ships with a test. Every new feature ships with tests.

Not a preference — the rule. A change that fixes a bug or adds behaviour and carries no test
does not get pushed.

- **Fixing a bug?** Write the test that REPRODUCES it first, watch it fail, then fix it and
  watch it pass. A test written after the fix, never having failed, proves nothing — it can
  pass for reasons unrelated to the bug. If the root cause turns out to be router-side or
  config rather than code, write the runbook and an incident note instead, and say so.
- **Adding a feature?** Tests land in the same commit range, covering the behaviour a user
  depends on and the way it fails — not just the happy path.
- **Name what the test forbids.** `test_expired_customer_is_disconnected` beats
  `test_cleanup_2`. The name is the specification.
- Prefer focused tests for the area touched.
- `pytest` runs in parallel by default (`-n auto` in `pytest.ini`, pytest-xdist): the full
  suite takes ~3 min this way versus 40+ min serially. Pass `-n 0` to debug a test serially.
- If tests cannot run because dependencies are missing, say that explicitly in the final handoff.
- For router/MikroTik work, distinguish DB-only behavior from live-router behavior.

Why this is worth the discipline, from this repo's own history:

- The **PPPoE usage 0 MB** defect (PKT-001) was fixed only after a test reproduced it —
  which is how we learned the real cause was case-drifted secrets dropping usage deltas
  silently, not the queue collection everyone assumed.
- The **payout over-pay** fix is pinned by tests that fail with the exact shilling amounts
  (`assert 975.0 == 675.0`). When someone later removed the DIRECT filter as an experiment,
  seven tests across three suites named the money difference immediately.
- Every incident note under `docs/agent-memory/incidents/` that has a matching regression
  test cannot recur silently. Every one that does not, can.

### Tests run against Postgres, the engine production uses

CI runs the suite against `postgres:15-alpine`, matching the production container. SQLite
remains the fast local default, but a green SQLite run is **not** evidence about production:
it cannot execute the Postgres-only syntax in the startup migrations, cannot create enum
types, and does not enforce foreign keys by default. On 2026-07-28 the switch to real
Postgres immediately exposed an orphaned foreign key that had passed for months, and two test
modules silently fighting over the shape of a shared `radius_check` table.

Run the suite the way CI does when a change is risky:

```bash
DATABASE_URL=postgresql+asyncpg://... python -m pytest -q
```
