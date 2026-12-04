from pydantic_settings import BaseSettings
from dotenv import load_dotenv


load_dotenv()  # Optional if you use a .env file

class Settings(BaseSettings):
    # Kill switch for the installation-charges ledger (tracking only; no
    # service/payment behaviour depends on it). Open to every reseller.
    INSTALLATION_CHARGES_ENABLED: bool = True
    # Legacy name from the single-account canary. Still honoured: setting
    # either one to false turns the ledger off.
    TECHMID_INSTALLATION_CHARGES_ENABLED: bool = True
    # A restored migration/DR stack must be safe to start alongside production.
    # Shadow mode makes application DB connections read-only, skips startup
    # migrations/schedulers, blocks unsafe HTTP methods, and guards outbound
    # router/provider mutation boundaries.
    SHADOW_MODE: bool = False
    # Allow startup migrations while keeping a dark migration candidate from
    # launching fleet scans, payment reconciliation, notifications, or other
    # scheduled work. Production defaults to enabled; deployment candidates
    # must opt out explicitly until traffic ownership is transferred.
    SCHEDULER_ENABLED: bool = True

    # PostgreSQL connection - set via environment variable
    DATABASE_URL: str = "postgresql+asyncpg://isp_user:isp_secure_pass_2024@localhost:5434/isp_billing_db"
    # Real-time push pilot (2026-09-25). Comma-separated router ids that report
    # every REALTIME_PUSH_INTERVAL_SECONDS with the v2 payload (hosts, queue
    # targets, router health), are metered per device from /ip hotspot host
    # instead of per queue, and get their queues repaired as soon as a report
    # shows a problem. Every other router keeps today's behaviour.
    # 10 = Bitwave Wangige, 487 = OPIC INTERNET SERVICES #2 (hotspot + PPPoE),
    # 351 / 390 / 426 = reseller "aayan" (RB951 / hAP lite / hAP lite).
    # Canaries 2026-09-25: 224 (RB951, ROS 6.49), 163 (RB951, 7.20),
    # 521 (RB951, 7.24), 478 (hAP lite, 6 MB free RAM).
    REALTIME_PILOT_ROUTER_IDS: str = "10,487,351,390,426,224,163,521,478"
    # Uniform cadence for every pilot router (Dennis, 2026-09-25). Over the
    # management tunnel a hAP lite at ~60 s ran at ~19% CPU against a 14% baseline.
    REALTIME_PUSH_INTERVAL_SECONDS: int = 60
    # Per-router cadence, "id:seconds,...". Measured 2026-09-25 on hAP lite 390
    # (ROS 6.49.6): one v2 run takes ~11 s and pins the CPU at 100% (HTTPS on
    # smips); at 30 s the average went 12% -> 41%, at 60 s to 51%. Small boards
    # therefore stay at 120 s, the cost of today's standard push. Every router
    # also backs off on its own reported CPU.
    # Applies to HTTPS reports only: over the management tunnel (plain HTTP
    # inside WireGuard / L2TP-IPsec, no TLS on the router) a report costs a
    # hAP lite ~1-2 s, so tunnel reports get the base cadence.
    REALTIME_PUSH_INTERVAL_OVERRIDES: str = "351:120,390:120,426:120"
    # Where pilot routers post when their tunnel reaches this server. Port
    # 8088, not 80: routers carry ISP_BILLING_PROXY_RELAY_BLOCK, which rejects
    # the router's own outbound tcp 80/3128/8080 to non-portal hosts (hotspot
    # bypass fix) and must stay. Caddy binds 8088 on the tunnel address only.
    REALTIME_TUNNEL_PUSH_URL: str = "http://10.251.0.1:8088/api/router/usage-push"
    # New routers get the real-time push when they finish setup (provisioning
    # /complete), once their encrypted management tunnel answers. hAP lite/mini
    # are skipped. False = switch off (existing routers are unaffected).
    REALTIME_PUSH_INSTALL_AT_SETUP: bool = True
    # When a router comes back online, re-add the missing PPPoE secrets of its
    # active customers and remove secrets left by deleted/moved customers
    # (app/services/pppoe_resync.py). False = switch the sweep off.
    PPPOE_RECOVERY_SWEEP_ENABLED: bool = True
    # Opt-in only: selected RB951s whose exact reporter source was reviewed.
    NATIVE_STREAM_ROUTER_IDS: str = ""
    NATIVE_STREAM_REPORTER_HASHES: str = ""
    NATIVE_STREAM_GRACEFUL_HANDOFF: bool = False
    # Router expiry reaper (app/services/expiry_reaper_script.py): tried in this
    # order. The tunnel one is plain HTTP inside the management tunnel (Caddy's
    # 10.251.0.1:8088 site); public HTTPS costs a hAP lite ~5-7 s of full CPU.
    EXPIRY_REAPER_TUNNEL_URL: str = "http://10.251.0.1:8088/api/router/expiry-check"
    EXPIRY_REAPER_PUBLIC_URL: str = "https://isp.bitwavetechnologies.net/api/router/expiry-check"
    # Automatic reaper enrolment (app/services/expiry_reaper_enrol.py): every
    # 30 min, up to EXPIRY_REAPER_ENROL_BATCH routers not yet on the reaper are
    # classified; hAP lite class boards stay on server-side removal, other
    # eligible boards get the reaper installed. On since 2026-09-27 (Dennis:
    # every new router enrolled automatically); set false to pause.
    EXPIRY_REAPER_AUTO_ENROL: bool = True
    EXPIRY_REAPER_ENROL_BATCH: int = 5
    # A router on the reaper that reports an older script version (v= on its
    # expiry-check call) gets the current script source rewritten in place:
    # app/services/expiry_reaper_upgrade.py. False = leave scripts as they are.
    EXPIRY_REAPER_AUTO_UPGRADE: bool = True
    # Keep reaper routers' EXP deadlines in step when an expiry moves later
    # outside a payment (outage compensation, admin edit, pairing):
    # app/services/expiry_tag_sync.py. Only ever moves a deadline later.
    EXPIRY_TAG_SYNC_ENABLED: bool = True
    # Hotspot MAC-login pilot (2026-09-28): paid hotspot devices on these
    # routers are logged in as hotspot users named after their MAC
    # (login-by=mac) with a rate-limited user profile, instead of getting a
    # bypassed ip-binding plus a static per-IP queue. The router then owns the
    # per-session queue, so the limit follows the device across IP changes.
    # Comma list of router ids, or "all". See app/services/hotspot_mac_login.py.
    HOTSPOT_MAC_LOGIN_ROUTER_IDS: str = ""
    # Routers with id >= this are MAC-login from birth (0 = off), so every new
    # router is speed-limited the Wangige way without being listed.
    HOTSPOT_MAC_LOGIN_MIN_ROUTER_ID: int = 0
    # Always wins over the list / "all" / min id (e.g. a Level-4 router with
    # more than 200 concurrent customers, or a load-balanced one).
    HOTSPOT_MAC_LOGIN_EXCLUDE_ROUTER_IDS: str = ""
    # MAC-login routers are reconciled on their own rotation, this many per
    # queue-sync run (the reconcile is cheap; the fleet cycles in ~N/8 runs).
    HOTSPOT_MAC_LOGIN_RECONCILE_PER_RUN: int = 8
    # Router check-in delivery pilot (2026-09-26). The router POSTs the MACs of
    # its app-tagged bypass bindings to /api/router/checkin; the server answers
    # with the paid MACs it is missing. Off by default, and only routers listed
    # in CHECKIN_ROUTER_IDS ("12,47") are ever answered with work.
    # CHECKIN_MODE: "shadow" = compute + log what would be sent, reply with
    # nothing; "add" = reply with add lines. Removals are never sent (pilot).
    # CHECKIN_KILL_SWITCH makes every reply an empty idle frame, which also
    # reaches routers whose management tunnel is down.
    CHECKIN_ENABLED: bool = False
    # Comma list of router ids, or "all" = every router (only routers running
    # the applier ever check in, so "all" = every router it is installed on,
    # which the standard-runtime installer below takes care of for new
    # routers). CHECKIN_EXCLUDE_ROUTER_IDS always wins over both.
    CHECKIN_ROUTER_IDS: str = ""
    CHECKIN_EXCLUDE_ROUTER_IDS: str = ""
    # Where the applier posts. Public HTTPS (through Cloudflare): it keeps
    # working when the management tunnel is down, which is the point.
    CHECKIN_ENDPOINT_URL: str = "https://isp.bitwavetechnologies.net/api/router/checkin"
    # Explicit transport pilot; this does not enroll routers for check-in.
    CHECKIN_TUNNEL_ROUTER_IDS: str = ""
    CHECKIN_TUNNEL_ENDPOINT_URL: str = "http://10.251.0.1:8088/api/router/checkin"
    # New check-in installs get applier v3 (router actions: restart, tunnel
    # repair, access credentials over check-in) plus bitwave-heal-tunnel.
    # Off until the canary of scripts/checkin_actions_rollout.py has run.
    CHECKIN_APPLIER_ACTIONS: bool = False
    CHECKIN_MODE: str = "shadow"
    CHECKIN_KILL_SWITCH: bool = False
    CHECKIN_MAX_LINES_PER_REPLY: int = 10
    # A paid MAC must be missing from the router's report for at least this
    # long, across check-ins, before an add line is offered. Covers the
    # Reconnect race (2026-09-26): the app removes the OLD MAC's binding a few
    # seconds before the customer row switches to the NEW MAC, and a check-in
    # in that gap must not re-add the OLD MAC as an orphan binding.
    CHECKIN_MISSING_GRACE_SECONDS: int = 60
    # Race mode (the standard after the 2026-09-26/27 push-vs-check-in A/B):
    # the push fires at payment time and the check-in sends the A line once
    # the payment's provisioning attempt is this old and the router still
    # does not show the MAC. The A/B measured the push landing 78% of
    # payments within 20 s, so 20 s rarely duplicates its work but catches
    # the slow tail (push p99 351 s vs check-in p99 146 s). Measured from the
    # attempt's DB created_at. The Reconnect guard above keeps its own 60 s.
    CHECKIN_RACE_HEAD_START_SECONDS: int = 20
    # Per-router delivery mode for the push-vs-check-in A/B (2026-09-26).
    # Comma lists of router ids; a router in neither list (or in both) keeps
    # the default "both paths" behaviour.
    #   CHECKIN_PUSH_ONLY_ROUTER_IDS: the check-in never sends A/Q lines there
    #     (it still accepts reports and records 'observed').
    #   CHECKIN_ONLY_ROUTER_IDS: the payment-time push is skipped; the
    #     check-in sends A lines with no grace. Effective only while the
    #     channel can deliver (enabled, not killed, mode=add, router in
    #     CHECKIN_ROUTER_IDS); otherwise the push runs as usual.
    # Empty both lists to roll back.
    CHECKIN_PUSH_ONLY_ROUTER_IDS: str = ""
    CHECKIN_ONLY_ROUTER_IDS: str = ""
    # Safety net for CHECKIN_ONLY routers: if the check-in has not delivered
    # this long after the attempt was created, the normal push/retry path
    # takes over.
    CHECKIN_ONLY_FALLBACK_SECONDS: int = 120
    # Standard router runtime (app/services/standard_runtime_enrol.py): every
    # 15 min, up to STANDARD_RUNTIME_BATCH in-scope routers get
    #   * the check-in applier, when the check-in channel is live and enrols
    #     the router (CHECKIN_ROUTER_IDS / "all"), except hAP lite / smips
    #     boards (HTTPS check-in cost them ~+40 CPU points) and RADIUS routers;
    #   * the management-tunnel watchdog (SSTP or WireGuard, from what the
    #     router has).
    # The command agent is not part of it (router_agent_enabled stays false).
    # Off by default: merging changes nothing until this is flipped.
    STANDARD_RUNTIME_AUTO_INSTALL: bool = False
    # Scope: routers with id >= STANDARD_RUNTIME_MIN_ROUTER_ID (0 = every
    # router), plus the ids in STANDARD_RUNTIME_EXTRA_ROUTER_IDS; never the
    # ids in STANDARD_RUNTIME_EXCLUDE_ROUTER_IDS. Setting the minimum to the
    # next router id covers "every new router" without touching the fleet.
    STANDARD_RUNTIME_MIN_ROUTER_ID: int = 0
    STANDARD_RUNTIME_EXTRA_ROUTER_IDS: str = ""
    STANDARD_RUNTIME_EXCLUDE_ROUTER_IDS: str = ""
    STANDARD_RUNTIME_BATCH: int = 5
    STANDARD_RUNTIME_INSTALL_CHECKIN: bool = True
    STANDARD_RUNTIME_INSTALL_WATCHDOG: bool = True
    # Who may use remote access-point control (app/services/ap_control.py):
    #   "admins" (default) -> Bitwave platform admins only, so the feature can
    #     ship and be tested in the live dashboard without exposing it to
    #     resellers before the Tenda protocol is bench-confirmed;
    #   "all" -> every owner/staff who already has routers.view / routers.manage.
    AP_CONTROL_ENABLED_FOR: str = "admins"
    DB_POOL_SIZE: int = 15
    DB_MAX_OVERFLOW: int = 15
    DB_POOL_TIMEOUT: int = 10
    DB_POOL_RECYCLE_SECONDS: int = 1800
    # Per-connection guardrails against lock convoys / wedged transactions.
    # Postgres auto-aborts any app session left idle-in-transaction past this,
    # releasing its locks + pooled connection; and a writer gives up after
    # DB_LOCK_TIMEOUT_MS instead of pinning a connection while it waits.
    # Scoped to the app's connections only (does not affect FreeRADIUS).
    # 60s (not 30s): comfortably covers the synchronous M-Pesa STK-push API
    # handshake — two payment endpoints hold a tx across it — while still being
    # ~43x tighter than the wedge this guards against. See incident note.
    DB_IDLE_TX_TIMEOUT_MS: int = 60000
    DB_LOCK_TIMEOUT_MS: int = 5000
    # Local billing calendar offset from UTC. Everything is stored in UTC, but
    # "today" on a dashboard means the local calendar day (00:00 EAT -> now),
    # not a rolling 24h window. Kenya/EAT = UTC+3 and has no DST.
    LOCAL_UTC_OFFSET_HOURS: int = 3
    # Local hour (0-23, in LOCAL_UTC_OFFSET_HOURS time) at which plans with
    # fup_period='daily' start a fresh daily allowance. 0 = local midnight.
    FUP_DAILY_RESET_HOUR: int = 0
    SECRET_KEY: str = "your-secret-key-change-in-production"
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 1440
    
    # MikroTik Configuration (via WireGuard VPN)
    MIKROTIK_HOST: str = "10.0.0.2"  # MikroTik IP over WireGuard VPN
    MIKROTIK_PORT: int = 8728
    MIKROTIK_USERNAME: str = "admin"
    MIKROTIK_PASSWORD: str = "mvnm"  # Set in .env file
    PPPOE_RATE_LIMIT_HEADROOM: float = 1.08
    # Customer audit log (app/services/customer_router_logs.py): a background
    # job reads the in-memory log of routers that have PPPoE customers, a few
    # routers per tick, and keeps the lines that name a customer. Off by
    # default: it is router I/O across the fleet. The per-customer "pull router
    # logs" button works either way.
    CUSTOMER_LOG_COLLECTOR_ENABLED: bool = False
    # When a new device enters a full shared plan's code, free one slot held by a
    # randomized MAC unseen for this many days (minimum 7) and not on the Wi-Fi now.
    # See app/services/shared_slot_release.py.
    SHARED_SLOT_IDLE_RELEASE_ENABLED: bool = False
    SHARED_SLOT_IDLE_RELEASE_DAYS: int = 7
    CUSTOMER_LOG_COLLECTOR_ROUTERS_PER_TICK: int = 4
    # A router is read at most this often by the collector.
    CUSTOMER_LOG_COLLECTOR_MIN_REVISIT_SECONDS: int = 900
    # Session and router-log entries older than this are pruned daily;
    # record changes are kept.
    CUSTOMER_EVENT_RETENTION_DAYS: int = 60
    # Max compensation (zero-revenue) vouchers a reseller may issue per UTC day.
    COMPENSATION_DAILY_LIMIT: int = 10
    # Longest power-outage window a single bulk compensation run may credit.
    # Fat-finger guard: a mistyped year-long window would hand everyone a year
    # of free time. Genuinely longer outages = multiple runs.
    OUTAGE_COMPENSATION_MAX_HOURS: int = 72
    # Rows the preview ships for display. Totals are always computed over
    # everyone; this only bounds the payload sent to the browser.
    OUTAGE_COMPENSATION_PREVIEW_ROWS: int = 500

    # M-Pesa Configuration
    MPESA_CONSUMER_KEY: str
    MPESA_CONSUMER_SECRET: str
    MPESA_SHORTCODE: str
    MPESA_PASSKEY: str
    MPESA_CALLBACK_URL: str
    MPESA_ENVIRONMENT: str

    # M-Pesa B2B (Business-to-Business) Payouts
    MPESA_B2B_INITIATOR_NAME: str = ""
    MPESA_B2B_INITIATOR_PASSWORD: str = ""
    MPESA_B2B_SECURITY_CREDENTIAL: str = ""
    MPESA_B2B_RESULT_URL: str = ""
    MPESA_B2B_TIMEOUT_URL: str = ""
    MPESA_B2B_STATUS_RESULT_URL: str = ""
    MPESA_B2B_STATUS_TIMEOUT_URL: str = ""
    MPESA_B2B_DAILY_PAYOUT_ENABLED: bool = False

    # A parallel standby must never run billing, payment reconciliation, or
    # router-maintenance jobs while the production instance is active.
    RUN_SCHEDULER: bool = True

    # Router Auto-Provisioning
    SERVER_PUBLIC_IP: str = ""
    WG_MANAGER_URL: str = "http://host.docker.internal:8729"
    WG_MANAGER_SECRET: str = "change-me-wg-secret"
    PROVISION_BASE_URL: str = "https://isp.bitwavetechnologies.net"
    # RouterOS v6 often cannot complete a TLS handshake with modern CDN edges.
    # When set, L2TP/v6 provisioning fetches scripts from this URL instead of
    # PROVISION_BASE_URL. Leave blank to auto-downgrade https://... to http://...
    # for v6 bootstrap only.
    PROVISION_LEGACY_BASE_URL: str = ""
    L2TP_IPSEC_PSK: str = "BitwaveL2TP2026!Secure"
    # Vercel anycast ranges the hotspot portal is served from. Provisioning puts
    # them in the router's isp_portal_allow address list (with the backend IPs),
    # the only destinations the hotspot's transparent proxy may still relay to
    # once ISP_BILLING_PROXY_RELAY_BLOCK is in place (HTTP Injector fix).
    # Comma-separated CIDRs.
    HOTSPOT_PORTAL_ALLOW_CIDRS: str = "216.198.79.0/24,64.29.17.0/24,76.76.21.0/24"

    # Access credential idle reaper: minutes a bound MAC can be unseen on the
    # router's hotspot host table before the credential is auto-released so
    # another device can use it.
    ACCESS_CRED_IDLE_RELEASE_MINUTES: int = 15

    # PPPoE expired redirect (app/services/pppoe_expired_redirect.py), per-router
    # opt-in. Expired customers reconnect into a walled profile; plain HTTP is
    # redirected to this page and everything else outside the allow-list is
    # rejected. The page must be HTTPS (port 80 is what gets redirected).
    PPPOE_EXPIRED_PORTAL_URL: str = "https://isp-frontend-two.vercel.app/expired.html"
    # Hosts the walled customer may still reach: the portal and the API hosts it
    # calls. RouterOS resolves FQDN address-list entries itself.
    PPPOE_EXPIRED_ALLOW_HOSTS: str = (
        "isp-frontend-two.vercel.app,isp.bitwavetechnologies.com,"
        "isp.bitwavetechnologies.net,ispp.bitwavetechnologies.com"
    )
    # Vercel edge ranges (same list the hotspot anti-tunnel allow-list uses), so
    # the portal still loads when a phone resolves it to another edge IP.
    PPPOE_EXPIRED_ALLOW_CIDRS: str = "216.198.79.0/24,64.29.17.0/24,76.76.21.0/24"
    PPPOE_EXPIRED_RATE_LIMIT: str = "512k/1M"
    # Port the router's web proxy listens on when we enable it (an already
    # enabled proxy keeps its own port). One ISP's routers used 3346 too.
    PPPOE_EXPIRED_PROXY_PORT: int = 3346
    # DNS handed to walled CPEs when the router's PPPoE profile names none.
    PPPOE_EXPIRED_DNS: str = "8.8.8.8,1.1.1.1"

    # Secondary/insurance WireGuard endpoint. The old app can use these values
    # to add a backup tunnel to an existing router while normal operations keep
    # using the current 10.0.0.0/16 management network.
    INSURANCE_WG_MANAGER_URL: str = ""
    INSURANCE_WG_MANAGER_SECRET: str = ""
    INSURANCE_SERVER_PUBLIC_IP: str = ""
    INSURANCE_SERVER_WG_PUBLIC_KEY: str = ""
    INSURANCE_SERVER_VPN_IP: str = "10.250.0.1"
    INSURANCE_WG_PORT: int = 51821
    INSURANCE_ROUTER_INTERFACE: str = "wg-aws2"
    INSURANCE_WG_SUBNET: str = "10.250.0.0/16"
    INSURANCE_L2TP_INTERFACE: str = "l2tp-aws2"
    INSURANCE_L2TP_IPSEC_PSK: str = ""
    INSURANCE_MANAGER_TIMEOUT: int = 10

    # Single management tunnel to Hetzner for NEW routers. On by default since
    # 2026-10-02: Hetzner has been production since 2026-09-22 and the AWS box
    # is a fenced standby, so new routers must not depend on it. Setting it to
    # false brings back the old layout (AWS primary + Hetzner insurance/standby,
    # L2TP/IPsec on RouterOS 6) -- a rollback lever only. When on, a new token
    # gets exactly ONE management tunnel, to the Hetzner server:
    #   * RouterOS 7 (vpn_type="wireguard"): WireGuard `wg-hz` to the wg2
    #     manager at INSURANCE_WG_MANAGER_URL (endpoint
    #     INSURANCE_SERVER_PUBLIC_IP:INSURANCE_WG_PORT, address 10.251.X.Y).
    #   * RouterOS 6 (vpn_type="l2tp"): SSTP client `sstp-hetzner` to the
    #     accel-ppp server SSTP_SERVER (login registered through the same
    #     manager's /add-sstp-peer, address 10.251.X.Y).
    # The router keeps its 10.0.X.Y DB address pinned on a loopback bridge
    # `lo-mgmt`; the host's route-sync steers 10.0.X.Y over the tunnel. The
    # decision is stored on the token (provisioning_tokens.management_tunnel),
    # so flipping the flag never changes a token that was already issued.
    PROVISION_MGMT_TO_HETZNER: bool = True
    # With the flag on, false keeps NEW RouterOS 7 tokens on AWS primary +
    # Hetzner insurance, so only RouterOS 6 moves (to SSTP). Some ISPs drop
    # Hetzner's replies (Router-1054's, 2026-09-30); a v7 router there would
    # have no working tunnel at all with Hetzner as its only one.
    PROVISION_MGMT_TO_HETZNER_ROS7: bool = True
    # host:port of the SSTP server. RouterOS 6 takes the port INSIDE
    # connect-to (ip:port); RouterOS 7 takes a separate port= (the script
    # picks the right form at import time).
    SSTP_SERVER: str = "91.98.238.12:4443"
    # accel-ppp gw-ip-address; the source address the server uses towards SSTP
    # routers, so it must be allowed on the router's API service.
    SSTP_SERVER_VPN_IP: str = "10.251.0.1"
    # Router 10.0.X.Y gets SSTP peer address 10.251.X.Y (same host offset).
    SSTP_SUBNET: str = "10.251.0.0/16"
    # PUBLIC CA certificate (PEM) that signed the SSTP server cert
    # (/etc/accel-ppp-router-mgmt/ca.crt, CN "Bitwave Router Management CA").
    # Served to routers at GET /api/provision/router-mgmt-ca.crt. Literal "\n"
    # sequences are accepted so it fits on one .env line. Never the CA key.
    ROUTER_MGMT_CA_PEM: str = ""

    # --- Messaging / SMS -------------------------------------------------
    SMS_PROVIDER: str = "talksasa"
    SMS_SENDER_ID: str = "TALKSASA"
    AT_USERNAME: str = ""
    AT_API_KEY: str = ""
    AT_SENDER_ID: str = ""
    AT_BASE_URL: str = "https://api.africastalking.com"
    TALKSASA_API_TOKEN: str = ""
    TALKSASA_SENDER_ID: str = "TALKSASA"
    TALKSASA_BASE_URL: str = "https://bulksms.talksasa.com/api/v3"
    SMS_DISPATCH_CHUNK_SIZE: int = 100
    SMS_DISPATCH_ENABLED: bool = True
    # Router overload alerts to resellers (app/services/router_overload_alerts.py).
    # Payment-failure signal needs no router access and is on by default; the
    # SNMP CPU poll stays off until routers are enrolled with
    # scripts/router_snmp_rollout.py and a community is configured.
    ROUTER_OVERLOAD_ALERTS_ENABLED: bool = True
    ROUTER_SNMP_POLL_ENABLED: bool = False
    ROUTER_SNMP_COMMUNITY: str = ""
    # Server-side health poll (~5 min) for online routers that send no health
    # readings (hAP lites kept off the push agent, routers without an
    # encrypted tunnel). app/services/router_health_poll.py. Kill switch; the
    # staged allowlist lives in app_settings (see that module).
    ROUTER_HEALTH_POLL_ENABLED: bool = True
    # Fallback allowlist when app_settings has no health_poll_router_ids row:
    # "" polls nobody, "all", or comma-separated router ids.
    ROUTER_HEALTH_POLL_ROUTER_IDS: str = ""

    # --- Feedback board (Ideas + Bugs) / AI triage -----------------------
    # ANTHROPIC_API_KEY lives in the server .env only — never committed.
    # Empty key = AI features degrade gracefully to manual triage.
    ANTHROPIC_API_KEY: str = ""
    FEEDBACK_AI_ENABLED: bool = True
    FEEDBACK_TRIAGE_MODEL: str = "claude-opus-4-8"
    FEEDBACK_REPLY_MODEL: str = "claude-opus-4-8"
    FEEDBACK_DAILY_POST_CAP: int = 15

    # --- Dashboard assistant (chat that can do everything the dashboard does) --
    # app/services/assistant/. Every action runs through this app's own API with
    # the caller's token, so permissions, staff rules and View-as read-only
    # apply unchanged. With no key for the chosen provider, /api/assistant/*
    # answers "not configured" and nothing else changes.
    #
    # Provider "deepseek" (default) uses DeepSeek's Anthropic-compatible API
    # (https://api.deepseek.com/anthropic) with DEEPSEEK_API_KEY; "anthropic"
    # uses Claude with ANTHROPIC_API_KEY. Both keys live in the server env only.
    ASSISTANT_ENABLED: bool = True
    # Provider "openai_compatible" speaks plain Chat Completions to any
    # OpenAI-style endpoint (e.g. DeepSeek on Tencent TokenHub, like the OVES
    # Assets Assistant): set ASSISTANT_BASE_URL and ASSISTANT_MODEL; key in
    # DEEPSEEK_API_KEY.
    ASSISTANT_PROVIDER: str = "deepseek"        # deepseek | openai_compatible | anthropic
    ASSISTANT_MODEL: str = ""                   # empty: deepseek-flash / claude-opus-5-5
    ASSISTANT_BASE_URL: str = ""                # empty: the provider's default
    ASSISTANT_EFFORT: str = ""                  # empty: the provider's default
    ASSISTANT_THINKING: str = ""                # DeepSeek: empty = "disabled" (quick); "enabled"
    # How much chat history the model sees (DeepSeek / OpenAI-style), in tokens,
    # on top of the ~16k-token instructions. Old results are shortened first.
    ASSISTANT_CONTEXT_TOKENS: int = 60000
    DEEPSEEK_API_KEY: str = ""
    ASSISTANT_MAX_STEPS: int = 14               # model calls per question
    ASSISTANT_ACTION_TTL_MINUTES: int = 15      # an unconfirmed action expires
    ASSISTANT_RETENTION_DAYS: int = 90          # conversations are deleted after
    ASSISTANT_CALL_TIMEOUT_SECONDS: int = 150   # one API call made for the chat

    # --- Support desk snapshot (platform admin only) ----------------------
    # Dennis's laptop builds the WhatsApp support dashboard JSON and POSTs it
    # to /api/admin/support-desk/snapshot with this bearer token. Empty (the
    # default) or shorter than SUPPORT_DESK_INGEST_TOKEN_MIN_LENGTH means the
    # ingest endpoint is disabled and answers 503. Server env only, never
    # committed. Generate with: openssl rand -hex 32
    SUPPORT_DESK_INGEST_TOKEN: str = ""
    SUPPORT_DESK_INGEST_TOKEN_MIN_LENGTH: int = 32
    SUPPORT_DESK_SNAPSHOT_MAX_BYTES: int = 2 * 1024 * 1024

    # --- Transactional email (password reset) ----------------------------
    # Credentials live in the server .env only — never committed.
    # SMTP is preferred when SMTP_HOST is set (e.g. smtp.gmail.com + app
    # password); otherwise Resend is used if RESEND_API_KEY is set. With
    # neither configured, reset emails are skipped and logged; the
    # forgot-password endpoint still returns its generic response.
    SMTP_HOST: str = ""
    SMTP_PORT: int = 587
    SMTP_USERNAME: str = ""
    SMTP_PASSWORD: str = ""
    SMTP_USE_SSL: bool = False  # False = STARTTLS on 587; True = implicit TLS on 465
    RESEND_API_KEY: str = ""
    RESEND_BASE_URL: str = "https://api.resend.com"
    EMAIL_FROM: str = "Bitwave Technologies <noreply@bitwavetechnologies.com>"
    # Base URL of the admin frontend, used to build password reset links.
    FRONTEND_BASE_URL: str = "https://bitwavetechnologies.com"
    PASSWORD_RESET_TOKEN_TTL_MINUTES: int = 60

    # Card payments for subscriptions (PayAfrica -> Paystack hosted checkout).
    PAYAFRICA_BASE_URL: str = "https://api.payafrica.org"
    # Public base URL PayAfrica calls when a card payment succeeds. Must be a
    # destination PayAfrica has registered; empty disables sending webhook_url.
    PAYAFRICA_WEBHOOK_BASE_URL: str = "https://isp.bitwavetechnologies.net"

    # Just-in-time RouterOS operator access. This is the source allowed to
    # reach WinBox/SSH/WebFig when an admin opens remote access for a router.
    ROUTER_REMOTE_ACCESS_SOURCE_CIDRS: str = "10.0.0.1/32"
    ROUTER_WEBFIG_SESSION_MINUTES: int = 120
    ROUTER_WEBFIG_PROXY_TIMEOUT_SECONDS: int = 20

    # --- Operations health monitor (app/services/ops_health.py) ------------
    # Optional JSON written by ops/native-router-route-sync.py on the tunnel
    # host: {"checked_at": iso, "native": n, "transit_fallback": n, "unrouted": n}.
    # Empty = the control-path tile reports available=false.
    OPS_ROUTE_STATE_FILE: str = ""
    # Critical-only SMS destination for ops alerts. Empty = inbox alerts only.
    OPS_ALERT_SMS_PHONE: str = ""

    # --- Load-balancing per-WAN health (app/services/lb_wan_health.py) -----
    # Catches a WAN that still answers ping (check-gateway stays green) but
    # drops replies for real flows (KWETU WIFI / router 671, 2026-11-19).
    # A WAN is "degraded" in one check when, among its established TCP flows,
    # the share with < STARVED_REPLY_BYTES of reply is >= MIN_STARVED_RATIO,
    # it has >= MIN_FLOWS flows, and that share is >= RELATIVE_FACTOR x the
    # healthiest other WAN's share (floored at BASELINE_FLOOR). With no other
    # WAN to compare against, only ABSOLUTE_ONLY_RATIO counts.
    LB_HEALTH_CHECK_ENABLED: bool = True
    # False = detect + alert only, never touch a router.
    LB_HEALTH_AUTO_MITIGATE: bool = True
    LB_HEALTH_INTERVAL_SECONDS: int = 300
    LB_HEALTH_STARVED_REPLY_BYTES: int = 1024
    LB_HEALTH_MIN_FLOWS: int = 50
    LB_HEALTH_MIN_BASELINE_FLOWS: int = 30
    LB_HEALTH_MIN_STARVED_RATIO: float = 0.25
    LB_HEALTH_RELATIVE_FACTOR: float = 4.0
    LB_HEALTH_BASELINE_FLOOR: float = 0.02
    # Healthy routers 537 and 354 run 44-48% "starved" on BOTH lines (idle
    # keep-alives, 2026-11-19 fleet read), so the no-baseline bar sits well above.
    LB_HEALTH_ABSOLUTE_ONLY_RATIO: float = 0.75
    # Consecutive degraded checks before a WAN is pulled out of balancing, and
    # consecutive healthy checks on trial before it counts as recovered.
    LB_HEALTH_DEGRADED_CHECKS: int = 3
    LB_HEALTH_HEALTHY_CHECKS: int = 3
    # How long a pulled WAN rests before a trial; doubles after a failed trial.
    LB_HEALTH_COOLDOWN_MINUTES: int = 30
    LB_HEALTH_MAX_COOLDOWN_MINUTES: int = 240

    # --- OVES platform health (app/services/oves_health/) -------------------
    # A 60 s collector that watches the OVES EKS clusters, code generation,
    # MongoDB, and the external services OVES and this app depend on. Off
    # until enabled; every source below is optional and reports
    # "not configured" rather than failing when its credentials are absent.
    OVES_HEALTH_ENABLED: bool = False
    # Kubernetes API access per cluster: a read-only ServiceAccount token
    # (deploy/oves-health/rbac.yaml) plus the cluster CA (base64 PEM, exactly
    # as it appears in kubeconfig certificate-authority-data).
    OVES_K8S_PROD_SERVER: str = ""
    OVES_K8S_PROD_TOKEN: str = ""
    OVES_K8S_PROD_CA_B64: str = ""
    OVES_K8S_DEV_SERVER: str = ""
    OVES_K8S_DEV_TOKEN: str = ""
    OVES_K8S_DEV_CA_B64: str = ""
    # Tencent TKE oves-dev (ap-singapore) -- since 2026-10-08 it serves the
    # production MQTT broker, wvapp, ABS and the DIRAC portal API.
    OVES_K8S_TENCENT_SERVER: str = ""
    OVES_K8S_TENCENT_TOKEN: str = ""
    OVES_K8S_TENCENT_CA_B64: str = ""
    # Read-only IAM key (CloudWatch GetMetricData + EC2 DescribeInstanceStatus)
    # for the MongoDB EC2 members in eu-central-1. Empty = DB host tile off.
    OVES_AWS_ACCESS_KEY_ID: str = ""
    OVES_AWS_SECRET_ACCESS_KEY: str = ""
    OVES_AWS_DB_REGION: str = "eu-central-1"
    # Comma-separated "name=instance-id" pairs for the MongoDB members.
    OVES_AWS_DB_INSTANCES: str = (
        "mongo1 (10.0.1.19)=i-0d45d621c58b850c0,"
        "mongo (10.0.1.97)=i-0017ff94ab0464d93,"
        "mongo0 (10.0.1.129)=i-0dd1b03899e0bb058"
    )
    OVES_HEALTH_PROBE_TIMEOUT_SECONDS: float = 10.0
    # Apollo GraphOS insights (errors + error rate per operation, like Studio):
    # comma-separated "Graph-Id=service:Graph-Id:..." -- each subgraph's own
    # key, as in its deployment-charts APOLLO_KEY. Empty = GraphQL tab off.
    OVES_APOLLO_GRAPH_KEYS: str = ""

    # Ad media (hero ad photos and videos) on Cloudflare R2, uploaded straight
    # from the browser with a presigned PUT so the bytes never pass through
    # this box (its container filesystem is read-only anyway). Served to
    # portals from AD_MEDIA_PUBLIC_BASE, which must be a host already in every
    # router's walled garden, e.g. https://isp.bitwavetechnologies.com/media
    # routed to the bucket by Cloudflare. Any value empty = uploads disabled.
    R2_ACCOUNT_ID: str = ""
    R2_ACCESS_KEY_ID: str = ""
    R2_SECRET_ACCESS_KEY: str = ""
    R2_BUCKET: str = ""
    AD_MEDIA_PUBLIC_BASE: str = ""

    class Config:
        env_file = ".env"
        env_file_encoding = "utf-8"

settings = Settings()
