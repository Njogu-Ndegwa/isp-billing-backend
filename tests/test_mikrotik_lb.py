"""Service-layer tests for app/services/mikrotik_lb.py.

Uses the FakeMikroTikAPI idiom from tests/test_mikrotik_anti_tethering.py:
subclass MikroTikAPI, set connected=True, record every write command. The fake
here is STATEFUL — adds mutate the printed data — so idempotency (skip objects
whose comment already exists) can be exercised with two real runs.
"""

from datetime import datetime, timedelta

import pytest

from app.services import mikrotik_lb
from app.services.mikrotik_api import MikroTikAPI


class FakeLBAPI(MikroTikAPI):
    def __init__(
        self,
        *,
        dhcp_clients=None,
        hotspots=None,
        interfaces=None,
        bridge_ports=None,
        bridge_hosts=None,
        routing_tables=None,
        routes=None,
        address_lists=None,
        filter_rules=None,
        mangle_rules=None,
        wg_peers=None,
        connections=None,
        hotspot_hosts=None,
        list_members=None,
        nat_rules=None,
        dhcp_networks=None,
        fail_commands=None,
        ros_version="7.15.2",
        ip_addresses=None,
        arp=None,
        leases=None,
        sstp_clients=None,
        clock=None,
        internet=True,
    ):
        self.connected = True
        self.commands = []
        self._id = 0
        self.fail_commands = set(fail_commands or [])
        self.system_resources = [{"version": ros_version, "free-memory": "104857600"}]
        self.ros6 = ros_version.startswith("6")
        self.ip_addresses = ip_addresses or []
        self.arp = arp or []
        self.leases = leases or []
        self.sstp_clients = sstp_clients or []
        self.clock = clock if clock is not None else [{"date": "sep/30/2026", "time": "15:05:56"}]
        self.internet = internet
        self.schedulers = []
        self.dhcp_clients = dhcp_clients if dhcp_clients is not None else [
            {"interface": "ether1", "status": "bound",
             "gateway": "41.90.1.1", "address": "41.90.1.20/24"},
        ]
        self.hotspots = hotspots if hotspots is not None else [
            {"name": "hotspot1", "interface": "bridge", "profile": "hsprof1",
             "disabled": "false"},
        ]
        self.interfaces = interfaces if interfaces is not None else [
            {"name": "ether1", "running": "true"},
            {"name": "ether2", "running": "true"},
            {"name": "ether3", "running": "true"},
        ]
        self.bridge_ports = bridge_ports or []
        self.bridge_hosts = bridge_hosts or []
        self.routing_tables = routing_tables or []
        self.routes = routes or []
        self.address_lists = address_lists or []
        self.filter_rules = filter_rules if filter_rules is not None else [
            {".id": "*F1", "action": "fasttrack-connection", "connection-mark": ""},
        ]
        self.mangle_rules = mangle_rules or []
        self.wg_peers = wg_peers or []
        self.connections = connections or []
        self.hotspot_hosts = hotspot_hosts or []
        self.list_members = list_members or []
        self.nat_rules = nat_rules or []
        self.dhcp_networks = dhcp_networks or []

    # -- helpers -----------------------------------------------------------

    def _next_id(self):
        self._id += 1
        return f"*A{self._id:X}"

    def _print(self, command):
        mapping = {
            "/system/resource/print": self.system_resources,
            "/ip/dhcp-client/print": self.dhcp_clients,
            "/interface/print": self.interfaces,
            "/interface/bridge/port/print": self.bridge_ports,
            "/interface/bridge/host/print": self.bridge_hosts,
            "/ip/hotspot/print": self.hotspots,
            "/ip/dhcp-server/network/print": self.dhcp_networks,
            "/ip/firewall/filter/print": self.filter_rules,
            "/ip/firewall/mangle/print": self.mangle_rules,
            "/interface/wireguard/peers/print": self.wg_peers,
            "/routing/table/print": self.routing_tables,
            "/ip/route/print": self.routes,
            "/ip/firewall/address-list/print": self.address_lists,
            "/ip/firewall/connection/print": self.connections,
            "/ip/hotspot/host/print": self.hotspot_hosts,
            "/interface/list/member/print": self.list_members,
            "/ip/firewall/nat/print": self.nat_rules,
            "/ip/address/print": self.ip_addresses,
            "/ip/arp/print": self.arp,
            "/ip/dhcp-server/lease/print": self.leases,
            "/interface/sstp-client/print": self.sstp_clients,
            "/interface/l2tp-client/print": [],
            "/system/clock/print": self.clock,
            "/system/scheduler/print": self.schedulers,
        }
        if self.ros6 and command.startswith(("/routing/table", "/interface/wireguard")):
            return {"error": "no such command prefix"}
        if command in mapping:
            return {"success": True, "data": list(mapping[command])}
        return {"error": f"Unexpected print command: {command}"}

    V7_ONLY_PROPS = ("immediate-gw", "routing-table")

    def send_command_optimized(self, command, proplist=None, query=None):
        if command == "/ip/firewall/filter/print" and query == "?action=fasttrack-connection":
            return {"success": True,
                    "data": [f for f in self.filter_rules
                             if f.get("action") == "fasttrack-connection"]}
        result = self._print(command)
        if self.ros6 and proplist and result.get("success"):
            # Real RouterOS 6 silently drops every property from the first
            # unknown name onward (measured on router 537).
            kept = []
            for name in proplist:
                if name in self.V7_ONLY_PROPS:
                    break
                kept.append(name)
            result["data"] = [{k: v for k, v in row.items() if k in kept}
                              for row in result["data"]]
        return result

    def _remove_by_id(self, rows, rid):
        rows[:] = [r for r in rows if r.get(".id") != rid]

    def send_command(self, command, arguments=None):
        args = dict(arguments or {})
        if command.endswith("/print"):
            return self._print(command)
        self.commands.append((command, args))
        if command == "/ping":
            return {"success": True,
                    "data": [{"host": args.get("address"),
                              "received": "3" if self.internet else "0"}]}
        if command in self.fail_commands:
            return {"error": f"forced failure for {command}"}
        if self.ros6 and command.startswith(("/routing/table", "/interface/wireguard")):
            return {"error": "no such command prefix"}
        row = {".id": self._next_id(), **args}
        if command == "/routing/table/add":
            self.routing_tables.append(row)
        elif command == "/routing/table/remove":
            self._remove_by_id(self.routing_tables, args.get(".id"))
        elif command == "/ip/route/add":
            self.routes.append(row)
        elif command == "/ip/route/remove":
            self._remove_by_id(self.routes, args.get(".id"))
        elif command == "/ip/firewall/address-list/add":
            self.address_lists.append(row)
        elif command == "/ip/firewall/address-list/remove":
            self._remove_by_id(self.address_lists, args.get(".id"))
        elif command == "/ip/firewall/mangle/add":
            row.setdefault("disabled", "false")
            before = row.pop("place-before", None)
            if before is None:
                self.mangle_rules.append(row)
            else:
                idx = next((i for i, r in enumerate(self.mangle_rules)
                            if r.get(".id") == before), None)
                if idx is None:
                    return {"error": "no such item (place-before)"}
                self.mangle_rules.insert(idx, row)
        elif command == "/ip/firewall/mangle/set":
            for r in self.mangle_rules:
                if r.get(".id") == args.get(".id"):
                    r.update({k: v for k, v in args.items() if k != ".id"})
        elif command == "/ip/firewall/mangle/remove":
            self._remove_by_id(self.mangle_rules, args.get(".id"))
        elif command == "/interface/bridge/port/add":
            self.bridge_ports.append(row)
        elif command == "/interface/bridge/port/remove":
            self._remove_by_id(self.bridge_ports, args.get(".id"))
        elif command == "/system/scheduler/add":
            self.schedulers.append(row)
        elif command == "/system/scheduler/remove":
            self._remove_by_id(self.schedulers, args.get(".id"))
        elif command == "/interface/list/member/add":
            self.list_members.append(row)
        elif command == "/interface/list/member/remove":
            self._remove_by_id(self.list_members, args.get(".id"))
        elif command == "/ip/dhcp-client/remove":
            self._remove_by_id(self.dhcp_clients, args.get(".id"))
        elif command == "/ip/firewall/filter/set":
            for r in self.filter_rules:
                if r.get(".id") == args.get(".id"):
                    r.update({k: v for k, v in args.items() if k != ".id"})
        return {"success": True, "data": []}


@pytest.fixture(autouse=True)
def _no_settle(monkeypatch):
    monkeypatch.setattr(mikrotik_lb, "LB_APPLY_SETTLE_SECONDS", 0)
    monkeypatch.setattr(mikrotik_lb, "LB_CONVERT_SETTLE_SECONDS", 0)
    monkeypatch.setattr(mikrotik_lb, "LB_CONVERT_DHCP_BIND_DELAY_SECONDS", 0)
    monkeypatch.setattr(mikrotik_lb, "LB_CLASSIFY_RETRY_DELAY_SECONDS", 0)
    monkeypatch.setattr(mikrotik_lb, "LB_LINK_SAMPLE_SECONDS", 0)


def _commands(api, command):
    return [args for cmd, args in api.commands if cmd == command]


# ---------------------------------------------------------------------------
# (a) mangle order: GUARD -> BYPASS -> MARK rules -> ROUTE rules
# ---------------------------------------------------------------------------

def test_apply_orders_guard_before_bypass_before_marks_before_routes():
    api = FakeLBAPI()
    report = mikrotik_lb.lb_apply(api, ["ether1", "ether2"])

    assert report["success"] is True
    mangle_comments = [a["comment"] for a in _commands(api, "/ip/firewall/mangle/add")]
    assert mangle_comments == [
        "ISP_BILLING_PCC_UNAUTH_GUARD_V2",
        "ISP_BILLING_PCC_BYPASS",
        "ISP_BILLING_PCC_MARK_WAN1",
        "ISP_BILLING_PCC_MARK_WAN2",
        "ISP_BILLING_PCC_ROUTE_WAN1",
        "ISP_BILLING_PCC_ROUTE_WAN2",
        "ISP_BILLING_PCC_PROBE_DST_FAILOVER",
    ]

    guard = _commands(api, "/ip/firewall/mangle/add")[0]
    assert guard["action"] == "accept"
    assert guard["in-interface"] == "bridge"
    assert guard["hotspot"] == "!auth"
    assert guard["src-address-list"] == "!LB_PAID"

    # PCC mark rules carry the anti-mid-flow and anti-local protections.
    for mark in _commands(api, "/ip/firewall/mangle/add")[2:4]:
        assert mark["connection-state"] == "new"
        assert mark["dst-address-type"] == "!local"
        assert mark["connection-mark"] == "no-mark"


# ---------------------------------------------------------------------------
# (b) PCC classifiers per WAN count
# ---------------------------------------------------------------------------

def test_apply_pcc_classifiers_two_wans():
    api = FakeLBAPI()
    mikrotik_lb.lb_apply(api, ["ether1", "ether2"])
    classifiers = [a["per-connection-classifier"]
                   for a in _commands(api, "/ip/firewall/mangle/add")
                   if a.get("action") == "mark-connection"]
    assert classifiers == ["both-addresses:2/0", "both-addresses:2/1"]


def test_apply_pcc_classifiers_three_wans():
    api = FakeLBAPI()
    mikrotik_lb.lb_apply(api, ["ether1", "ether2", "ether3"])
    classifiers = [a["per-connection-classifier"]
                   for a in _commands(api, "/ip/firewall/mangle/add")
                   if a.get("action") == "mark-connection"]
    assert classifiers == [
        "both-addresses:3/0", "both-addresses:3/1", "both-addresses:3/2",
    ]


# ---------------------------------------------------------------------------
# (c) re-apply is idempotent
# ---------------------------------------------------------------------------

def test_reapply_skips_existing_objects():
    api = FakeLBAPI()
    first = mikrotik_lb.lb_apply(api, ["ether1", "ether2"])
    assert first["success"] is True
    adds_after_first = len(api.commands)
    assert adds_after_first > 0

    second = mikrotik_lb.lb_apply(api, ["ether1", "ether2"])
    assert second["success"] is True
    new_commands = api.commands[adds_after_first:]
    creating = [c for c, _ in new_commands
                if c in ("/ip/firewall/mangle/add", "/ip/route/add",
                         "/ip/firewall/address-list/add", "/routing/table/add")]
    assert creating == [], f"re-apply created objects again: {creating}"


# ---------------------------------------------------------------------------
# (d) rollback: disable marks FIRST, then routes, guard/bypass only after
# ---------------------------------------------------------------------------

# WAN1's own dynamic DHCP default (add-default-route=yes), as on most routers.
WAN1_DHCP_DEFAULT = {".id": "*DD1", "dst-address": "0.0.0.0/0", "gateway": "10.0.0.1",
                     "distance": "1", "active": "true", "dynamic": "true"}


def _applied_api(wan1_dhcp_default=True):
    api = FakeLBAPI()
    report = mikrotik_lb.lb_apply(api, ["ether1", "ether2"])
    assert report["success"] is True
    if wan1_dhcp_default:
        api.routes.append(dict(WAN1_DHCP_DEFAULT))
    api.commands = []  # keep only rollback traffic
    return api


def test_rollback_disables_marks_before_routes_before_guard_removal():
    api = _applied_api()
    id_to_comment = {r[".id"]: r.get("comment") for r in api.mangle_rules}

    report = mikrotik_lb.lb_rollback(api)
    assert report["success"] is True

    disabled = [id_to_comment[a[".id"]]
                for cmd, a in api.commands
                if cmd == "/ip/firewall/mangle/set" and a.get("disabled") == "yes"]
    assert disabled == [
        "ISP_BILLING_PCC_MARK_WAN1",
        "ISP_BILLING_PCC_MARK_WAN2",
        "ISP_BILLING_PCC_ROUTE_WAN1",
        "ISP_BILLING_PCC_ROUTE_WAN2",
    ]

    removed = [id_to_comment.get(a[".id"])
               for cmd, a in api.commands
               if cmd == "/ip/firewall/mangle/remove"]
    # marks removed before routes, then the probe-destination rule (it marks
    # into to_wan1, which goes later), guard/bypass strictly last
    assert removed == [
        "ISP_BILLING_PCC_MARK_WAN1",
        "ISP_BILLING_PCC_MARK_WAN2",
        "ISP_BILLING_PCC_ROUTE_WAN1",
        "ISP_BILLING_PCC_ROUTE_WAN2",
        "ISP_BILLING_PCC_PROBE_DST_FAILOVER",
        "ISP_BILLING_PCC_UNAUTH_GUARD_V2",
        "ISP_BILLING_PCC_BYPASS",
    ]

    # guard is only touched after every mark rule is already disabled
    ops = [(cmd, id_to_comment.get(a.get(".id")))
           for cmd, a in api.commands
           if cmd in ("/ip/firewall/mangle/set", "/ip/firewall/mangle/remove")]
    guard_idx = next(i for i, (cmd, c) in enumerate(ops)
                     if c == "ISP_BILLING_PCC_UNAUTH_GUARD_V2")
    mark_disable_idx = [i for i, (cmd, c) in enumerate(ops)
                        if cmd == "/ip/firewall/mangle/set"
                        and c and c.startswith("ISP_BILLING_PCC_MARK_")]
    assert all(i < guard_idx for i in mark_disable_idx)

    # fasttrack restored (connection-mark back to "") and cleanup done
    ft_restores = [a for cmd, a in api.commands
                   if cmd == "/ip/firewall/filter/set" and a.get("connection-mark") == ""]
    assert len(ft_restores) == 1
    assert all(a.get("list") != "LB_SRC" for a in api.address_lists)
    assert api.routing_tables == []
    assert all(not (r.get("comment") or "").startswith("ISP_BILLING")
               for r in api.routes)


def test_rollback_restores_fasttrack_after_guard_removal():
    api = _applied_api()
    ordered = []

    original = api.send_command

    def tracking(command, arguments=None):
        ordered.append((command, dict(arguments or {})))
        return original(command, arguments)

    api.send_command = tracking
    mikrotik_lb.lb_rollback(api)

    guard_remove_idx = next(
        i for i, (cmd, a) in enumerate(ordered) if cmd == "/ip/firewall/mangle/remove"
    )
    ft_idx = next(
        i for i, (cmd, a) in enumerate(ordered)
        if cmd == "/ip/firewall/filter/set" and a.get("connection-mark") == ""
    )
    assert ft_idx > guard_remove_idx


# ---------------------------------------------------------------------------
# (e) LB_PAID timeout clamped to [60, 21_000_000]
# ---------------------------------------------------------------------------

def test_seed_paid_timeout_capped_at_routeros_max():
    api = FakeLBAPI(hotspot_hosts=[
        {"mac-address": "AA:BB:CC:DD:EE:01", "address": "192.168.88.50",
         "bypassed": "true"},
    ])
    far_future = datetime.utcnow() + timedelta(days=2000)  # ~172.8M seconds
    report = mikrotik_lb.lb_seed_paid(
        api, [{"mac": "AA:BB:CC:DD:EE:01", "expiry": far_future}]
    )
    adds = _commands(api, "/ip/firewall/address-list/add")
    assert len(adds) == 1
    assert adds[0]["list"] == "LB_PAID"
    assert adds[0]["timeout"] == "21000000s"
    assert report["added"][0]["timeout_s"] == 21_000_000


def test_seed_paid_timeout_has_min_and_always_present():
    api = FakeLBAPI(hotspot_hosts=[
        {"mac-address": "AA:BB:CC:DD:EE:02", "address": "192.168.88.51",
         "bypassed": "true"},
    ])
    nearly_expired = datetime.utcnow() + timedelta(seconds=5)
    mikrotik_lb.lb_seed_paid(
        api, [{"mac": "AA:BB:CC:DD:EE:02", "expiry": nearly_expired}]
    )
    adds = _commands(api, "/ip/firewall/address-list/add")
    assert adds[0]["timeout"] == "60s"


def test_seed_paid_skips_unbypassed_and_offline_hosts():
    api = FakeLBAPI(hotspot_hosts=[
        {"mac-address": "AA:BB:CC:DD:EE:03", "address": "192.168.88.52",
         "bypassed": "false"},
    ])
    expiry = datetime.utcnow() + timedelta(hours=1)
    report = mikrotik_lb.lb_seed_paid(api, [
        {"mac": "AA:BB:CC:DD:EE:03", "expiry": expiry},   # online, not bypassed
        {"mac": "AA:BB:CC:DD:EE:04", "expiry": expiry},   # not online
    ])
    assert _commands(api, "/ip/firewall/address-list/add") == []
    reasons = {s["mac"]: s["why"] for s in report["skipped"]}
    assert "not bypassed" in reasons["AA:BB:CC:DD:EE:03"]
    assert reasons["AA:BB:CC:DD:EE:04"] == "not currently online"


# ---------------------------------------------------------------------------
# (f) recursive routes carry target-scope=11
# ---------------------------------------------------------------------------

def test_apply_recursive_routes_have_target_scope_11():
    api = FakeLBAPI(wg_peers=[
        {"interface": "wg-aws", "endpoint-address": "54.91.202.229"},
        {"interface": "wg-aws2", "endpoint-address": "35.170.199.141"},
    ])
    mikrotik_lb.lb_apply(api, ["ether1", "ether2"])

    route_adds = _commands(api, "/ip/route/add")
    recursive = [r for r in route_adds if r.get("check-gateway") == "ping"]
    assert recursive, "expected recursive checked routes"
    assert all(r.get("target-scope") == "11" for r in recursive)

    # probe host route is interface-qualified and NOT recursive
    probes = [r for r in route_adds
              if r["comment"].endswith("_PROBE")]
    assert probes and all("%" in p["gateway"] and p["scope"] == "10" for p in probes)

    # main checked default for WAN1 exists at distance 1
    primary = next(r for r in route_adds
                   if r["comment"] == "ISP_BILLING_DUAL_WAN_PRIMARY_CHECKED")
    assert primary["distance"] == "1"
    assert primary["target-scope"] == "11"

    # VPN pins: wg-aws pinned to WAN1 probe, wg-aws2 to WAN2 probe
    pin_aws = next(r for r in route_adds
                   if r["comment"] == "ISP_BILLING_VPN_PIN_WGAWS")
    pin_aws2 = next(r for r in route_adds
                    if r["comment"] == "ISP_BILLING_VPN_PIN_WGAWS2")
    assert pin_aws["gateway"] == "8.8.8.8"
    assert pin_aws2["gateway"] == "1.1.1.1"
    assert pin_aws["target-scope"] == "11"


def test_apply_dormant_wan_gets_table_with_fallback_but_no_probe():
    """Second WAN not yet DHCP-bound: no probe/checked default for it, but its
    to_wan2 table exists with a fallback via WAN1's probe."""
    api = FakeLBAPI()
    report = mikrotik_lb.lb_apply(api, ["ether1", "ether2"])
    assert report["success"] is True

    route_adds = _commands(api, "/ip/route/add")
    comments = [r["comment"] for r in route_adds]
    assert "ISP_BILLING_DUAL_WAN_ETHER2_PROBE" not in comments
    assert "ISP_BILLING_DUAL_WAN_BACKUP_CHECKED" not in comments
    to_wan2 = [r for r in route_adds if r.get("routing-table") == "to_wan2"]
    assert {r["gateway"] for r in to_wan2} == {"1.1.1.1", "8.8.8.8"}
    fallback = next(r for r in to_wan2
                    if r["comment"] == "ISP_BILLING_PCC_WAN2_FALLBACK")
    assert fallback["gateway"] == "8.8.8.8"
    assert fallback["distance"] == "2"


def test_apply_three_wans_every_table_falls_back_to_every_other_wan():
    """With 3+ WANs a single cross-fallback is not enough: if two WANs are
    dormant, a table whose own probe AND whose one fallback are both dead has no
    active route left and every flow marked into it black-holes (router 247,
    2026-08-13). Each table must chain through all the other WANs."""
    api = FakeLBAPI()
    report = mikrotik_lb.lb_apply(api, ["ether1", "ether2", "ether3"])
    assert report["success"] is True

    route_adds = _commands(api, "/ip/route/add")
    probes = ["8.8.8.8", "1.1.1.1", "9.9.9.9"]
    for i in range(3):
        table = f"to_wan{i + 1}"
        rows = [r for r in route_adds if r.get("routing-table") == table]
        # own probe first, then the other two at increasing distance
        assert [r["gateway"] for r in sorted(rows, key=lambda r: int(r["distance"]))] == [
            probes[i], probes[(i + 1) % 3], probes[(i + 2) % 3]
        ]
        assert [r["distance"] for r in sorted(rows, key=lambda r: int(r["distance"]))] == \
            ["1", "2", "3"]
        # WAN1 is the only bound WAN here, so every table must be able to reach it
        assert probes[0] in {r["gateway"] for r in rows}
        assert all(r["check-gateway"] == "ping" for r in rows)
        assert all(r["target-scope"] == "11" for r in rows)

    comments = {r["comment"] for r in route_adds}
    assert "ISP_BILLING_PCC_WAN2_FALLBACK" in comments
    assert "ISP_BILLING_PCC_WAN2_FALLBACK2" in comments


# ---------------------------------------------------------------------------
# preflight + convert safety
# ---------------------------------------------------------------------------

def test_preflight_blocks_port_serving_customers():
    api = FakeLBAPI(
        bridge_ports=[{".id": "*B1", "interface": "ether2", "bridge": "bridge"}],
        bridge_hosts=[
            {"mac-address": "11:22:33:44:55:66", "on-interface": "ether2",
             "local": "false"},
        ],
    )
    report = mikrotik_lb.lb_preflight(api, ["ether1", "ether2"])
    assert report["success"] is False
    assert any("serves customers" in b for b in report["blockers"])
    assert report["verdict"].startswith("BLOCKED")


def test_preflight_ok_on_clean_router():
    api = FakeLBAPI()
    report = mikrotik_lb.lb_preflight(api, ["ether1", "ether2"])
    assert report["blockers"] == []
    assert report["success"] is True
    assert report["per_port"]["ether2"]["link"] == "true"


def test_convert_aborts_when_port_serves_lan_devices():
    api = FakeLBAPI(
        bridge_ports=[{".id": "*B1", "interface": "ether2", "bridge": "bridge"}],
        bridge_hosts=[
            {"mac-address": "11:22:33:44:55:66", "on-interface": "ether2",
             "local": "false"},
        ],
    )
    report = mikrotik_lb.lb_convert_port(api, "ether2", 1, wan1_port="ether1")
    assert report["success"] is False
    assert "serves devices" in report["aborted"]
    assert _commands(api, "/interface/bridge/port/remove") == []


def test_convert_sets_up_dhcp_probe_and_checked_default():
    api = FakeLBAPI(
        bridge_ports=[{".id": "*B1", "interface": "ether2", "bridge": "bridge"}],
        list_members=[{".id": "*M1", "list": "WAN", "interface": "ether1"}],
    )

    # DHCP binds as soon as the client is added.
    original = api.send_command

    def with_dhcp_bind(command, arguments=None):
        result = original(command, arguments)
        if command == "/ip/dhcp-client/add":
            api.dhcp_clients.append({
                "interface": (arguments or {}).get("interface"),
                "status": "bound", "gateway": "10.20.0.1",
                "address": "10.20.0.5/24",
            })
        return result

    api.send_command = with_dhcp_bind
    report = mikrotik_lb.lb_convert_port(api, "ether2", 1, wan1_port="ether1")

    assert report["success"] is True
    assert report["lease"]["gateway"] == "10.20.0.1"
    dhcp_adds = [a for cmd, a in api.commands if cmd == "/ip/dhcp-client/add"]
    assert dhcp_adds == [{
        "interface": "ether2", "add-default-route": "no",
        "use-peer-dns": "no", "use-peer-ntp": "no", "disabled": "no",
        "comment": "ISP_BILLING_WAN2",
    }]
    route_adds = [a for cmd, a in api.commands if cmd == "/ip/route/add"]
    probe = next(r for r in route_adds
                 if r["comment"] == "ISP_BILLING_DUAL_WAN_ETHER2_PROBE")
    assert probe["gateway"] == "10.20.0.1%ether2"
    checked = next(r for r in route_adds
                   if r["comment"] == "ISP_BILLING_DUAL_WAN_BACKUP_CHECKED")
    assert checked["target-scope"] == "11"
    assert checked["distance"] == "2"
    # ether2 mirrored into WAN1's interface list for masquerade coverage
    member_adds = [a for cmd, a in api.commands
                   if cmd == "/interface/list/member/add"]
    assert member_adds == [{"list": "WAN", "interface": "ether2"}]


# ---------------------------------------------------------------------------
# verify: the portal-killer state is flagged
# ---------------------------------------------------------------------------

def test_verify_flags_guard_disabled_while_marks_live():
    api = FakeLBAPI(mangle_rules=[
        {".id": "*1", "comment": "ISP_BILLING_PCC_UNAUTH_GUARD_V2",
         "disabled": "true", "packets": "0"},
        {".id": "*2", "comment": "ISP_BILLING_PCC_MARK_WAN1",
         "disabled": "false", "packets": "10"},
    ])
    report = mikrotik_lb.lb_verify(api)
    assert report["success"] is False
    assert any("portal-killer" in w for w in report["warnings"])


def test_verify_flags_lb_paid_entry_held_by_unauth_host():
    api = FakeLBAPI(
        hotspot_hosts=[{"mac-address": "AA:BB:CC:DD:EE:05",
                        "address": "192.168.88.60",
                        "bypassed": "false", "authorized": "false"}],
        address_lists=[{".id": "*L1", "list": "LB_PAID",
                        "address": "192.168.88.60"}],
    )
    report = mikrotik_lb.lb_verify(api)
    assert any("DANGER" in w for w in report["warnings"])
    assert report["success"] is False

def test_rollback_keeps_main_routes_when_wan1_adds_no_default():
    """ZEUS (router 671), 23 Nov 2026: WAN1 DHCP add-default-route=no, so the
    dashboard disable removed every default route and the router went dark for
    16 h. With no other default, the main-table routes must stay."""
    api = _applied_api(wan1_dhcp_default=False)
    main_before = {r.get("comment") for r in api.routes
                   if (r.get("comment") or "").startswith("ISP_BILLING")
                   and (r.get("routing-table") or "main") == "main"
                   and not r.get("routing-mark")}
    assert any(r.get("dst-address") == "0.0.0.0/0" for r in api.routes
               if r.get("comment") in main_before)

    report = mikrotik_lb.lb_rollback(api)

    assert report["success"] is True
    assert set(report["kept_failover_routes"]) == main_before
    left = {r.get("comment") for r in api.routes}
    assert main_before <= left
    # a default route survives, the per-WAN tables and their routes are gone
    assert any(r.get("dst-address") == "0.0.0.0/0" for r in api.routes)
    assert api.routing_tables == []
    assert not any((r.get("routing-table") or "").startswith("to_wan") for r in api.routes)
    assert report["warnings"]


def test_rollback_removes_main_routes_when_wan1_dhcp_default_exists():
    api = _applied_api(wan1_dhcp_default=True)
    report = mikrotik_lb.lb_rollback(api)
    assert report["kept_failover_routes"] == []
    assert [r[".id"] for r in api.routes] == ["*DD1"]


# ---------------------------------------------------------------------------
# Probe-destination failover: the /32 probe route of a dead WAN must not swallow
# customer traffic to that IP (router 628, 2026-12-08: every PPPoE customer's
# DNS was 8.8.8.8, pinned to a dead fibre — "connected, no internet").
# ---------------------------------------------------------------------------

def _mangle_order(api):
    return [r.get("comment") for r in api.mangle_rules]


def test_apply_routes_customer_traffic_for_probe_ips_via_failover_table():
    api = FakeLBAPI(dhcp_clients=[
        {"interface": "ether1", "status": "bound", "gateway": "41.90.1.1",
         "address": "41.90.1.20/24"},
        {"interface": "ether2", "status": "bound", "gateway": "10.20.0.1",
         "address": "10.20.0.5/24"},
    ])
    report = mikrotik_lb.lb_apply(api, ["ether1", "ether2"])

    assert report["probe_dst_failover"] == "installed"
    order = _mangle_order(api)
    # directly after the unauth guard: unauth hotspot DNS is never marked
    assert order.index(mikrotik_lb.PROBE_DST_COMMENT) == order.index(mikrotik_lb.GUARD_COMMENT) + 1
    rule = next(r for r in api.mangle_rules if r.get("comment") == mikrotik_lb.PROBE_DST_COMMENT)
    assert rule["chain"] == "prerouting"
    assert rule["action"] == "mark-routing"
    assert rule["new-routing-mark"] == "to_wan1"      # the table that fails over across every WAN
    assert rule["passthrough"] == "no"
    assert rule["dst-address-list"] == mikrotik_lb.PROBE_DST_LIST
    listed = sorted(a["address"] for a in api.address_lists
                    if a.get("list") == mikrotik_lb.PROBE_DST_LIST)
    assert listed == ["1.1.1.1", "8.8.8.8"]
    # every probe IP that has a /32 route is covered
    probes = {r["dst-address"].split("/")[0] for r in api.routes
              if (r.get("comment") or "").endswith("_PROBE")}
    assert probes <= set(listed)


def test_reapply_leaves_probe_dst_rule_alone():
    api = FakeLBAPI()
    mikrotik_lb.lb_apply(api, ["ether1", "ether2"])
    api.commands = []
    report = mikrotik_lb.lb_apply(api, ["ether1", "ether2"])
    assert report["probe_dst_failover"] == "unchanged"
    assert not [a for c, a in api.commands
                if c.startswith("/ip/firewall/mangle/") and c != "/ip/firewall/mangle/print"]


def test_reapply_moves_a_probe_dst_rule_sitting_before_the_guard():
    """The state hand-applied on router 628 first: above the guard it would mark
    unauth hotspot DNS out of the WAN and kill the portal."""
    api = FakeLBAPI()
    mikrotik_lb.lb_apply(api, ["ether1", "ether2"])
    rule = next(r for r in api.mangle_rules if r.get("comment") == mikrotik_lb.PROBE_DST_COMMENT)
    api.mangle_rules.remove(rule)
    api.mangle_rules.insert(0, rule)

    report = mikrotik_lb.lb_apply(api, ["ether1", "ether2"])
    assert report["probe_dst_failover"] == "installed"
    order = _mangle_order(api)
    assert order.count(mikrotik_lb.PROBE_DST_COMMENT) == 1
    assert order.index(mikrotik_lb.PROBE_DST_COMMENT) == order.index(mikrotik_lb.GUARD_COMMENT) + 1


def test_rollback_removes_probe_dst_rule_and_list():
    api = FakeLBAPI()
    mikrotik_lb.lb_apply(api, ["ether1", "ether2"])
    mikrotik_lb.lb_rollback(api)
    assert mikrotik_lb.PROBE_DST_COMMENT not in _mangle_order(api)
    assert not [a for a in api.address_lists if a.get("list") == mikrotik_lb.PROBE_DST_LIST]
