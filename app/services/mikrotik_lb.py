"""Multi-WAN PCC load balancing (hotspot-safe), ported from the bench-certified
skill scripts in .claude/skills/setup-dual-wan-lb/ (certified 2026-08-08 on
router 333).

Every function takes an ALREADY-CONNECTED MikroTikAPI instance and is pure-sync
(callers run them in a thread). Every function returns a step-report dict:

    {"steps": [{"step": name, "ok": bool, "detail": ...}], "success": bool, ...}

Domain rules baked in here (breaking these has killed live captive portals):

1. Mangle prerouting order MUST be UNAUTH_GUARD -> BYPASS -> MARK rules ->
   ROUTE rules. The guard (accept, in-interface=<LAN bridge>, hotspot=!auth,
   src-address-list=!LB_PAID) must exist and precede everything else. Never
   leave MARK/ROUTE rules enabled without the guard.
2. Rollback disables the MARK rules FIRST, then ROUTE rules, then removes
   guard/bypass, then restores fasttrack.
3. Fasttrack filter rules are restricted to connection-mark=no-mark while LB
   is enabled and restored on disable.
4. Recursive checked routes need target-scope=11 (default 10 silently fails).
   Probe routes are interface-qualified (gw%iface).
5. PCC mark rules need connection-state=new and dst-address-type=!local.
6. LB_PAID entries are ALWAYS created WITH a timeout, capped at 21,000,000
   seconds (RouterOS max is 35w3d13:13:56 = 21,475,396s). An LB_PAID entry
   outliving its ip-binding breaks the portal for the next holder of that IP.
7. All router objects are comment-tagged ISP_BILLING_* and idempotent.

RouterOS 6 vs 7: the mangle/PCC/guard/fasttrack rules are identical. v6 has no
/routing/table — a route joins a policy table via `routing-mark=` (the table
exists implicitly), where v7 needs the table created first and uses
`routing-table=`. v6 routers carry their management tunnel as SSTP/L2TP (router-
originated, never touched by prerouting mangle) instead of WireGuard peers, so
there are no VPN pins to add there.
"""

import ipaddress
import logging
import math
import re
import time
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)

# --- constants (mirroring the skill scripts) --------------------------------

PROBE_IPS = ("8.8.8.8", "1.1.1.1", "9.9.9.9", "208.67.222.222")
MIN_WAN_PORTS = 2
MAX_WAN_PORTS = len(PROBE_IPS)  # 4

LB_SRC_NETWORKS = [
    "192.168.88.0/24", "192.168.89.0/24", "192.168.90.0/24", "192.168.91.0/24",
    # PPPoE subnets used when 192.168.89.0/24 clashes with the router's uplink
    # (mikrotik_api.PPPOE_SUBNET_CANDIDATES).
    "192.168.189.0/24", "192.168.199.0/24", "172.16.89.0/24",
]
BACKEND_IPS = ["54.91.202.229", "35.170.199.141", "91.98.238.12"]
LB_BYPASS_BASE = ["192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12", "100.64.0.0/10"]

LB_SRC_LIST = "LB_SRC"
LB_BYPASS_LIST = "LB_BYPASS_DST"
LB_PAID_LIST = "LB_PAID"
# Entries apply adds carry these comments; rollback removes only those (plus
# untagged built-ins left by older versions) and keeps hand-added entries.
LB_SRC_COMMENT = "ISP_BILLING_LB_SRC"
LB_BYPASS_COMMENT = "ISP_BILLING_LB_BYPASS"

# A LAN subnet the router itself serves is derived from /ip address on every
# interface that is not a WAN, a DHCP client, or a tunnel. Router 606's
# customers sit on 172.172.10.0/24 (outside every built-in), so its LB_SRC had
# to be patched by hand and a disable silently lost it (2026-11-12).
_TUNNEL_IFACE_RE = re.compile(
    r"^(<|wg|wireguard|sstp|l2tp|pptp|ovpn|pppoe-out|lte|gre|ipip|eoip|6to4)", re.I)
_TUNNEL_IFACE_TYPES = {
    "wg", "wireguard", "sstp-out", "l2tp-out", "pptp-out", "ovpn-out", "pppoe-out",
    "lte", "gre", "ipip", "eoip", "6to4", "sstp-in", "l2tp-in", "pptp-in",
    "ovpn-in", "pppoe-in",
}
LB_DERIVED_MIN_PREFIX = 16
LB_DERIVED_MAX_PREFIX = 30

LB_PAID_MAX_TIMEOUT_SECONDS = 21_000_000
LB_PAID_MIN_TIMEOUT_SECONDS = 60

GUARD_COMMENT = "ISP_BILLING_PCC_UNAUTH_GUARD_V2"
BYPASS_COMMENT = "ISP_BILLING_PCC_BYPASS"

# Link checks ping PROBE_IPS through a /32 route pinned to each WAN. Those IPs
# are public DNS resolvers, and the /32 also catches CUSTOMER traffic to them:
# when a WAN dies, every customer whose DNS is that IP (all PPPoE profiles hand
# out 8.8.8.8) is "connected, no internet" while the other line is fine.
# Kainan home #1 (router 628, 2026-12-08): fibre down, 8.8.8.8 pinned to it,
# modem line idle at 27 Mbps; this rule took it to ~110 Mbps in a minute.
# The rule sends forwarded traffic for the probe IPs through to_wan1, which
# fails over across every WAN; the router's own probe pings never traverse
# prerouting, so the link check still tests its own line honestly.
# It sits directly AFTER the unauth guard: marking an unauth hotspot client's
# DNS (dst-natted to the router after mangle) would forward it out instead of
# to the portal — the bench-proven portal killer.
PROBE_DST_LIST = "LB_PROBE_DST"
PROBE_DST_COMMENT = "ISP_BILLING_PCC_PROBE_DST_FAILOVER"
COMMENT_PREFIX = "ISP_BILLING"

# Settle delays after route/rule writes (tests set these to 0).
LB_APPLY_SETTLE_SECONDS = 6
LB_CONVERT_SETTLE_SECONDS = 8
LB_CONVERT_DHCP_BIND_ATTEMPTS = 20
LB_CONVERT_DHCP_BIND_DELAY_SECONDS = 2

SUPPORTED_ROS_MAJORS = (6, 7)
# A secondary line plugged into a port that is still a LAN bridge member shows
# up as learned MAC(s) on that port. We only treat them as the upstream modem
# when there are at most this many and every one holds an address OUTSIDE the
# LAN subnets (a modem keeps its own 192.168.100.1-style IP; customer devices
# lease from the router). Convert still reverts if DHCP then fails to bind.
UPSTREAM_MAX_MACS = 2
LB_CLASSIFY_RETRIES = 3
LB_CLASSIFY_RETRY_DELAY_SECONDS = 3
# Preflight reads each WAN port's link counters twice, this far apart, so a
# flapping cable shows up instead of whatever one snapshot happened to see.
LB_LINK_SAMPLE_SECONDS = 3
# Cumulative link drops (since the router booted) worth mentioning on a spare port.
LB_LINK_DOWNS_WARN = 10


def _mark_comment(index: int) -> str:
    return f"ISP_BILLING_PCC_MARK_WAN{index + 1}"


def _route_comment(index: int) -> str:
    return f"ISP_BILLING_PCC_ROUTE_WAN{index + 1}"


def _table_name(index: int) -> str:
    return f"to_wan{index + 1}"


def _table_route_comment(index: int) -> str:
    return f"ISP_BILLING_PCC_WAN{index + 1}"


def _probe_comment(port: str) -> str:
    return f"ISP_BILLING_DUAL_WAN_{port.upper()}_PROBE"


def _checked_comment(index: int) -> str:
    # Keep the bench-certified names for the dual-WAN case.
    if index == 0:
        return "ISP_BILLING_DUAL_WAN_PRIMARY_CHECKED"
    if index == 1:
        return "ISP_BILLING_DUAL_WAN_BACKUP_CHECKED"
    return f"ISP_BILLING_DUAL_WAN_WAN{index + 1}_CHECKED"


def _wan_dhcp_comment(index: int) -> str:
    return f"ISP_BILLING_WAN{index + 1}"


_MARK_COMMENT_RE = re.compile(r"ISP_BILLING_PCC_MARK_WAN(\d+)")
_ROUTE_COMMENT_RE = re.compile(r"ISP_BILLING_PCC_ROUTE_WAN(\d+)")


def _is_body_rule(comment: Optional[str]) -> bool:
    """A managed PCC MARK or ROUTE mangle rule."""
    c = comment or ""
    return bool(_MARK_COMMENT_RE.fullmatch(c) or _ROUTE_COMMENT_RE.fullmatch(c))


def _is_managed_mangle(comment: Optional[str]) -> bool:
    return (comment or "") in (GUARD_COMMENT, BYPASS_COMMENT) or _is_body_rule(comment)


def _norm(value: Any) -> str:
    """RouterOS prints booleans as true/false; we write yes/no."""
    s = str(value if value is not None else "").strip().lower()
    return {"yes": "true", "no": "false"}.get(s, s)


def _row_matches(row: dict, args: Dict[str, str]) -> bool:
    if row.get("disabled") == "true":
        return False
    return all(_norm(row.get(k)) == _norm(v) for k, v in args.items())


def lb_lan_subnets(api, wan_ports: List[str]) -> List[dict]:
    """LAN/hotspot/PPPoE subnets this router serves, read from the router itself.

    Sources: static /ip address rows on non-WAN, non-tunnel interfaces, plus the
    DHCP server networks. Skips DHCP-client interfaces (uplinks), dynamic rows
    (leases, PPP sessions), and anything outside /16../30 (a /32 tunnel address
    or a whole /8 is never a customer LAN). Returns [{"network", "source"}].
    """
    dhcp_ifaces = {d.get("interface") for d in _rd(api, "/ip/dhcp-client/print")}
    types = {i.get("name"): (i.get("type") or "")
             for i in _rd(api, "/interface/print", ["name", "type"])}
    out: List[dict] = []
    seen: set = set()

    def _take(raw: str, source: str, host_form: bool) -> None:
        try:
            net = (ipaddress.ip_interface(raw).network if host_form
                   else ipaddress.ip_network(raw, strict=False))
        except ValueError:
            return
        if net.version != 4:
            return
        if not (LB_DERIVED_MIN_PREFIX <= net.prefixlen <= LB_DERIVED_MAX_PREFIX):
            return
        key = str(net)
        if key in seen:
            return
        seen.add(key)
        out.append({"network": key, "source": source})

    for a in _rd(api, "/ip/address/print",
                 ["address", "interface", "disabled", "dynamic", "invalid"]):
        iface = a.get("interface") or ""
        if (not iface or iface in wan_ports or iface in dhcp_ifaces
                or a.get("disabled") == "true" or a.get("dynamic") == "true"
                or a.get("invalid") == "true"
                or _TUNNEL_IFACE_RE.match(iface)
                or types.get(iface, "").lower() in _TUNNEL_IFACE_TYPES):
            continue
        _take(a.get("address") or "", iface, host_form=True)
    for n in _rd(api, "/ip/dhcp-server/network/print", ["address"]):
        _take(n.get("address") or "", "dhcp-server", host_form=False)
    return out


def lb_paid_timeout_seconds(expiry: Any, now: Optional[datetime] = None) -> Optional[int]:
    """Seconds-to-expiry clamped into [60, 21_000_000]. None when expiry unusable."""
    if expiry is None:
        return None
    if isinstance(expiry, str):
        try:
            expiry = datetime.fromisoformat(expiry)
        except ValueError:
            return None
    if not isinstance(expiry, datetime):
        return None
    now = now or datetime.utcnow()
    secs = int((expiry - now).total_seconds())
    return max(LB_PAID_MIN_TIMEOUT_SECONDS, min(LB_PAID_MAX_TIMEOUT_SECONDS, secs))


# --- tiny read/write helpers ------------------------------------------------

def _rd(api, cmd: str, proplist: Optional[list] = None, query: Optional[str] = None) -> list:
    if proplist or query:
        r = api.send_command_optimized(cmd, proplist=proplist, query=query)
    else:
        r = api.send_command(cmd)
    return r.get("data", []) if r.get("success") else []


def _step(report: dict, name: str, ok: bool, detail: Any = None) -> None:
    report["steps"].append({"step": name, "ok": ok, "detail": detail})
    if not ok:
        report["success"] = False


def _wr(api, report: dict, name: str, cmd: str, args: Dict[str, str]) -> bool:
    r = api.send_command(cmd, args)
    ok = bool(r.get("success"))
    _step(report, name, ok, {"cmd": cmd, "args": args} if ok
          else {"cmd": cmd, "args": args, "error": r.get("error")})
    return ok


def ros_major(version: Optional[str]) -> Optional[int]:
    """'6.49.21 (long-term)' -> 6; unreadable -> None."""
    m = re.match(r"\s*(\d+)\.", version or "")
    return int(m.group(1)) if m else None


def _read_ros_major(api) -> Optional[int]:
    res = _rd(api, "/system/resource/print")
    return ros_major(res[0].get("version")) if res else None


def _classify_port_macs(api, macs: List[str], lan_bridge: str) -> dict:
    """Split MACs learned on a would-be WAN port into upstream-looking vs clients.

    Upstream-looking = every address we know for the MAC (hotspot host / ARP) is
    outside the LAN bridge's own subnets. A MAC with no known address counts as a
    client (conservative: PPPoE CPEs and silent devices look like that).

    A modem's hotspot-host entry blinks out while it is idle (router 537 lost it
    between preflight and convert), so an inconclusive answer is re-read a few
    times before it counts.
    """
    out = _classify_port_macs_once(api, macs, lan_bridge)
    for _ in range(LB_CLASSIFY_RETRIES):
        if not out["clients"]:
            break
        if LB_CLASSIFY_RETRY_DELAY_SECONDS:
            time.sleep(LB_CLASSIFY_RETRY_DELAY_SECONDS)
        out = _classify_port_macs_once(api, macs, lan_bridge)
    return out


def _classify_port_macs_once(api, macs: List[str], lan_bridge: str) -> dict:
    out: dict = {"upstream": [], "clients": []}
    if not macs:
        return out
    lan_nets = []
    for a in _rd(api, "/ip/address/print", ["address", "interface"]):
        if a.get("interface") != lan_bridge:
            continue
        try:
            lan_nets.append(ipaddress.ip_interface(a.get("address") or "").network)
        except ValueError:
            continue
    known: Dict[str, set] = {}
    # A device with a foreign static IP gets a hotspot 1:1-NAT alias (to-address)
    # inside the LAN, and an ARP entry for that alias on the bridge. The alias is
    # the hotspot's doing, not the device's address — ignore it (router 537's
    # modem: address 192.168.100.1, to-address/ARP 192.168.88.151).
    nat_alias: Dict[str, set] = {}
    for h in _rd(api, "/ip/hotspot/host/print", ["mac-address", "address", "to-address"]):
        mac = (h.get("mac-address") or "").upper()
        if not mac or not h.get("address"):
            continue
        known.setdefault(mac, set()).add(h["address"])
        if h.get("to-address") and h["to-address"] != h["address"]:
            nat_alias.setdefault(mac, set()).add(h["to-address"])
    for row in _rd(api, "/ip/arp/print", ["mac-address", "address"]):
        mac = (row.get("mac-address") or "").upper()
        if mac and row.get("address") and row["address"] not in nat_alias.get(mac, set()):
            known.setdefault(mac, set()).add(row["address"])
    # Anything leasing from our own DHCP server is a LAN client, full stop.
    leased = {(x.get("mac-address") or "").upper()
              for x in _rd(api, "/ip/dhcp-server/lease/print", ["mac-address", "status"])
              if x.get("status") == "bound"}
    for mac in macs:
        if (mac or "").upper() in leased:
            out["clients"].append(mac)
            continue
        ips = set()
        for raw in known.get((mac or "").upper(), set()):
            try:
                ips.add(ipaddress.ip_address(raw))
            except ValueError:
                continue
        foreign = sorted(str(ip) for ip in ips if not any(ip in n for n in lan_nets))
        if lan_nets and ips and len(foreign) == len(ips):
            out["upstream"].append({"mac": mac, "addresses": foreign})
        else:
            out["clients"].append(mac)
    return out


def _port_macs_block(classified: dict) -> bool:
    """True when learned MACs mean the port serves devices (never convert it)."""
    return bool(classified["clients"]) or len(classified["upstream"]) > UPSTREAM_MAX_MACS


# --- preflight ---------------------------------------------------------------

_LINK_PROPLIST = ["name", "running", "link-downs", "rx-byte"]


def _int_or_none(value: Any) -> Optional[int]:
    try:
        return int(str(value))
    except (TypeError, ValueError):
        return None


def _link_stability(first: Optional[dict], second: Optional[dict]) -> dict:
    """Compare two /interface samples of one port."""
    first, second = first or {}, second or {}
    downs_a, downs_b = _int_or_none(first.get("link-downs")), _int_or_none(second.get("link-downs"))
    rx_a, rx_b = _int_or_none(first.get("rx-byte")), _int_or_none(second.get("rx-byte"))
    out = {
        "running_first": first.get("running"),
        "running_second": second.get("running"),
        "link_downs": downs_b if downs_b is not None else downs_a,
        "link_downs_during_check": (
            max(0, downs_b - downs_a) if downs_a is not None and downs_b is not None else None
        ),
        "rx_bytes": rx_b if rx_b is not None else rx_a,
        "rx_bytes_during_check": (
            max(0, rx_b - rx_a) if rx_a is not None and rx_b is not None else None
        ),
    }
    out["flapping"] = bool(
        (out["link_downs_during_check"] or 0) > 0
        or (first.get("running") and second.get("running")
            and first.get("running") != second.get("running"))
    )
    return out


def _link_stability_warnings(port: str, st: dict) -> List[str]:
    """Warnings only: a spare port may be saved in any link state."""
    out: List[str] = []
    later = "You can still save the setup; this port won't carry traffic while its link is down."
    if st.get("flapping"):
        drops = st.get("link_downs_during_check")
        drops_txt = f"went down {drops} time(s)" if drops else "went up and down"
        out.append(
            f"{port}'s link is unstable: it {drops_txt} during the "
            f"{LB_LINK_SAMPLE_SECONDS}s check ({st.get('link_downs')} drop(s) since the "
            f"router started). Check the cable and the modem's power. {later}"
        )
    elif (st.get("running_second") or st.get("running_first")) == "true":
        if st.get("rx_bytes") == 0:
            out.append(
                f"{port} shows a link but has never received any data — the modem "
                f"may still be starting, or the cable may be faulty. {later}"
            )
        elif (st.get("link_downs") or 0) >= LB_LINK_DOWNS_WARN:
            out.append(
                f"{port} has dropped its link {st.get('link_downs')} times since the "
                "router started; if that line keeps cutting out, check the cable."
            )
    return out


def lb_preflight(api, wan_ports: List[str]) -> dict:
    """Read-only preflight, generalized to N WAN ports (wan_ports[0] is WAN1)."""
    report: dict = {"steps": [], "success": True, "blockers": [], "warnings": [],
                    "per_port": {}}
    wan1 = wan_ports[0]

    res = _rd(api, "/system/resource/print")
    ver = res[0].get("version", "?") if res else "?"
    report["version"] = ver
    report["board_free_mem_MB"] = (
        round(int(res[0].get("free-memory", 0)) / 1048576) if res else None
    )
    _step(report, "read.system_resource", bool(res), {"version": ver})
    major = ros_major(ver) if res else None
    report["ros_major"] = major
    if major is None:
        report["blockers"].append(
            "Could not read the RouterOS version (router slow or unreachable?) — retry"
        )
    elif major not in SUPPORTED_ROS_MAJORS:
        report["blockers"].append(
            f"RouterOS {ver} is not supported — load balancing needs RouterOS 6 or 7"
        )

    hs = _rd(api, "/ip/hotspot/print")
    report["hotspot"] = [{k: h.get(k) for k in ("name", "interface", "profile", "disabled")}
                         for h in hs]
    if not hs:
        report["warnings"].append("no hotspot server found — LB still works, guard is inert")
    report["lan_bridge"] = hs[0].get("interface") if hs else "bridge"
    _step(report, "read.hotspot", True, {"lan_bridge": report["lan_bridge"]})

    dhcp = _rd(api, "/ip/dhcp-client/print")
    w1 = next((d for d in dhcp if d.get("interface") == wan1), None)
    report["wan1_dhcp"] = {k: (w1 or {}).get(k) for k in ("status", "address", "gateway")}
    if not w1 or w1.get("status") != "bound":
        report["blockers"].append(f"{wan1} has no bound DHCP client — WAN1 must work first")
    _step(report, "read.dhcp_clients", True, report["wan1_dhcp"])

    first_sample_at = time.monotonic()
    ifs = _rd(api, "/interface/print", _LINK_PROPLIST)
    first = {i.get("name"): i for i in ifs if i.get("name") in wan_ports}
    links = {name: row.get("running") for name, row in first.items()}
    bps = _rd(api, "/interface/bridge/port/print", ["interface", "bridge"])
    fdb = _rd(api, "/interface/bridge/host/print", ["mac-address", "on-interface", "local"])

    for idx, port in enumerate(wan_ports):
        in_bridge = next((p.get("bridge") for p in bps if p.get("interface") == port), None)
        macs = [h.get("mac-address") for h in fdb
                if h.get("on-interface") == port and h.get("local") != "true"]
        existing_dhcp = next((d for d in dhcp if d.get("interface") == port), None)
        info = {
            "wan_index": idx,
            "link": links.get(port),
            "in_bridge": in_bridge,
            "macs_learned": macs,
            "dhcp": {k: (existing_dhcp or {}).get(k) for k in ("status", "address", "gateway")}
            if existing_dhcp else None,
        }
        report["per_port"][port] = info
        if idx > 0 and in_bridge and macs:
            classified = _classify_port_macs(api, macs, report["lan_bridge"])
            info["upstream_devices"] = classified["upstream"]
            if _port_macs_block(classified):
                report["blockers"].append(
                    f"{len(macs)} client MAC(s) learned on {port} while it is a bridge "
                    "port — that port serves customers/devices; converting it "
                    "disconnects them. Pick another port or move them."
                )
            else:
                seen = ", ".join(f"{u['mac']} ({'/'.join(u['addresses'])})"
                                 for u in classified["upstream"])
                report["warnings"].append(
                    f"{port} is still a LAN port but has what looks like the second "
                    f"line's modem on it: {seen}. Enabling takes {port} out of the "
                    "LAN and puts it back if the modem does not hand out DHCP."
                )
    _step(report, "read.ports", True, report["per_port"])

    # Second link sample: link drops / traffic during the check, not a snapshot.
    if LB_LINK_SAMPLE_SECONDS:
        remaining = LB_LINK_SAMPLE_SECONDS - (time.monotonic() - first_sample_at)
        if remaining > 0:
            time.sleep(remaining)
    second = {i.get("name"): i for i in _rd(api, "/interface/print", _LINK_PROPLIST)
              if i.get("name") in wan_ports}
    for idx, port in enumerate(wan_ports):
        stability = _link_stability(first.get(port), second.get(port))
        report["per_port"][port]["link_stability"] = stability
        if idx == 0:
            continue
        report["warnings"].extend(_link_stability_warnings(port, stability))

    dsn = _rd(api, "/ip/dhcp-server/network/print")
    report["dhcp_dns"] = [{k: n.get(k) for k in ("address", "dns-server")} for n in dsn]
    for n in dsn:
        gw = n.get("gateway") or ""
        if n.get("dns-server") and n.get("dns-server") != gw:
            report["warnings"].append(
                f"DHCP network {n.get('address')} hands out DNS {n.get('dns-server')} "
                f"(not the router {gw}) — fleet standard is router-as-DNS; "
                "hardcoded-public-DNS clients still work but resolve unbalanced"
            )

    ft = _rd(api, "/ip/firewall/filter/print", ["connection-mark", "comment"],
             query="?action=fasttrack-connection")
    report["fasttrack"] = ft

    mangle = _rd(api, "/ip/firewall/mangle/print", ["comment", "disabled"])
    existing = [m for m in mangle if (m.get("comment") or "").startswith(COMMENT_PREFIX)]
    report["existing_pcc_rules"] = existing
    if existing:
        report["warnings"].append(
            "ISP_BILLING rules already present — apply is idempotent, but review "
            "state before re-running"
        )

    report["wg_peers"] = _rd(api, "/interface/wireguard/peers/print",
                             ["interface", "endpoint-address", "last-handshake"])

    if report["blockers"]:
        report["verdict"] = "BLOCKED: " + "; ".join(report["blockers"])
        report["success"] = False
    else:
        report["verdict"] = ("OK to proceed (apply is safe now; convert secondary "
                             "ports after their lines are plugged in)")
    return report


def _fallback_suffix(step: int) -> str:
    if step == 0:
        return ""
    return "_FALLBACK" if step == 1 else f"_FALLBACK{step}"


def _v7_wan_routes(wan_ports: List[str], gateways: Dict[str, Optional[str]],
                   probes: List[str]) -> List[tuple]:
    """v7 probe / checked-default / to_wanX routes (bench-certified shape)."""
    n = len(wan_ports)
    plan: List[tuple] = []
    for i, port in enumerate(wan_ports):
        gw = gateways.get(port)
        if not gw:
            continue  # dormant WAN: no probe/checked-default yet (convert adds them)
        plan.append((
            {"dst-address": probes[i] + "/32", "gateway": gw + "%" + port, "scope": "10"},
            _probe_comment(port),
        ))
        plan.append((
            {"dst-address": "0.0.0.0/0", "gateway": probes[i], "distance": str(i + 1),
             "check-gateway": "ping", "target-scope": "11"},
            _checked_comment(i),
        ))
    for i in range(n):
        # Own probe first, then every OTHER WAN in rotation at increasing distance.
        # A single fallback is sufficient for n=2 (it always lands on the live WAN)
        # but not beyond: with two dormant WANs a 3-WAN table had NO active route,
        # so every flow PCC-marked into it black-holed. Found live on router 247
        # (2026-08-13) between apply and the second/third lines being plugged in.
        for step in range(n):
            plan.append((
                {"dst-address": "0.0.0.0/0", "gateway": probes[(i + step) % n],
                 "routing-table": _table_name(i), "distance": str(step + 1),
                 "check-gateway": "ping", "target-scope": "11"},
                _table_route_comment(i) + _fallback_suffix(step),
            ))
    return plan


# RouterOS 6 routes. Measured on router 537 (6.49.21, 2026-09-30):
#  * a recursive route can NOT resolve through a probe whose gateway is
#    interface-qualified (gw%iface) — it stays "unreachable" whatever the
#    target-scope. Through a plain-gateway probe it resolves at once.
#  * so v6 uses plain-gateway probes (full upstream failover) when every WAN is
#    on its own subnet, and falls back to the classic direct gw%iface routes with
#    check-gateway=ping (failover on modem/cable loss only) when two lines share
#    a subnet — e.g. two ONTs that both answer on 192.168.100.1, where a plain
#    gateway would be ambiguous.
_V6_MANAGED_ROUTE = re.compile(
    r"ISP_BILLING_(DUAL_WAN_.+_PROBE|DUAL_WAN_.+_CHECKED|PCC_WAN\d+(_FALLBACK\d*)?"
    r"|MGMT_PIN_[0-9_]+(_FALLBACK\d*)?)"
)
_V6_ROUTE_COMPARE = ("dst-address", "gateway", "routing-mark", "distance", "scope",
                     "target-scope", "check-gateway")


def _v6_wan_leases(api, wan_ports: List[str]) -> Dict[str, dict]:
    leases: Dict[str, dict] = {}
    for d in _rd(api, "/ip/dhcp-client/print"):
        port = d.get("interface")
        if port in wan_ports and d.get("status") == "bound" and d.get("gateway"):
            leases[port] = {"gateway": d.get("gateway"), "address": d.get("address")}
    return leases


def _v6_mgmt_endpoints(api) -> List[str]:
    """IP-literal connect-to of enabled SSTP/L2TP management tunnels."""
    eps: List[str] = []
    for cmd in ("/interface/sstp-client/print", "/interface/l2tp-client/print"):
        for row in _rd(api, cmd, ["connect-to", "disabled"]):
            ep = (row.get("connect-to") or "").strip()
            # SSTP carries its port: "91.98.238.12:4443" (router 537). Missing
            # that left the tunnel unpinned and it followed ether2's lease.
            if ep.count(":") == 1:
                ep = ep.split(":", 1)[0]
            if row.get("disabled") == "true" or not ep or ep in eps:
                continue
            try:
                ipaddress.ip_address(ep)
            except ValueError:
                continue
            eps.append(ep)
    return eps


def _v6_pin_plan(wan_ports: List[str], leases: Dict[str, dict],
                 endpoints: List[str]) -> List[tuple]:
    """Pin each management tunnel endpoint to WAN1, then every other bound WAN.

    Always direct gw%port routes: they stay put when a second port lands in the
    same subnet. Without them, the moment ether2 on router 537 got a
    192.168.100.x lease the unqualified default route flipped to ether2 and took
    the SSTP tunnel (and our API session) with it, mid-change.
    """
    plan: List[tuple] = []
    for ep in endpoints:
        tag = "ISP_BILLING_MGMT_PIN_" + ep.replace(".", "_")
        step = 0
        for port in wan_ports:
            lease = leases.get(port)
            if not lease:
                continue
            plan.append((tag + _fallback_suffix(step),
                         {"dst-address": ep + "/32", "gateway": lease["gateway"] + "%" + port,
                          "distance": str(step + 1), "check-gateway": "ping"}))
            step += 1
    return plan


def _v6_route_plan(wan_ports: List[str], leases: Dict[str, dict],
                   endpoints: Optional[List[str]] = None) -> tuple:
    """(mode, [(comment, args)]) for a v6 router, from the current WAN leases."""
    mode, plan = _v6_wan_route_plan(wan_ports, leases)
    return mode, plan + _v6_pin_plan(wan_ports, leases, list(endpoints or []))


def _v6_wan_route_plan(wan_ports: List[str], leases: Dict[str, dict]) -> tuple:
    n = len(wan_ports)
    probes = list(PROBE_IPS[:n])
    nets = {}
    for port, lease in leases.items():
        iface = _safe_interface(lease.get("address"))
        if iface:
            nets[port] = iface.network
    bound = list(nets)
    overlap = any(nets[a].overlaps(nets[b])
                  for x, a in enumerate(bound) for b in bound[x + 1:])
    plan: List[tuple] = []
    if not overlap:
        for i, port in enumerate(wan_ports):
            lease = leases.get(port)
            if not lease:
                continue
            plan.append((_probe_comment(port),
                         {"dst-address": probes[i] + "/32", "gateway": lease["gateway"],
                          "scope": "10"}))
            plan.append((_checked_comment(i),
                         {"dst-address": "0.0.0.0/0", "gateway": probes[i],
                          "distance": str(i + 1), "check-gateway": "ping",
                          "target-scope": "10"}))
        for i in range(n):
            for step in range(n):
                plan.append((_table_route_comment(i) + _fallback_suffix(step),
                             {"dst-address": "0.0.0.0/0", "gateway": probes[(i + step) % n],
                              "routing-mark": _table_name(i), "distance": str(step + 1),
                              "check-gateway": "ping", "target-scope": "10"}))
        return "recursive", plan
    for i, port in enumerate(wan_ports):
        lease = leases.get(port)
        if lease:
            plan.append((_checked_comment(i),
                         {"dst-address": "0.0.0.0/0",
                          "gateway": lease["gateway"] + "%" + port,
                          "distance": str(i + 1), "check-gateway": "ping"}))
    for i in range(n):
        for step in range(n):
            port = wan_ports[(i + step) % n]
            lease = leases.get(port)
            if not lease:
                continue
            plan.append((_table_route_comment(i) + _fallback_suffix(step),
                         {"dst-address": "0.0.0.0/0",
                          "gateway": lease["gateway"] + "%" + port,
                          "routing-mark": _table_name(i), "distance": str(step + 1),
                          "check-gateway": "ping"}))
    return "direct", plan


def _v6_reconcile_routes(api, report: dict, wan_ports: List[str],
                         exclude: Optional[List[str]] = None) -> str:
    """Make the router's managed v6 routes match the plan for the current leases.

    Wrong/stale managed routes are replaced; matching ones are left alone, so
    re-running (or converting another port) is cheap and idempotent.

    Never leaves the router without a route: new routes are added BEFORE stale
    ones are removed (the API session itself may ride a route being replaced),
    and nothing is touched while WAN1 has no bound lease — that plan would drop
    WAN1's checked default and the management pins, and on a router whose WAN1
    DHCP adds no default route of its own that is no default at all (the
    lb_rollback outage on router 671, 2026-11-23).
    """
    leases = _v6_wan_leases(api, wan_ports)
    for port in exclude or ():
        leases.pop(port, None)  # treated as dormant: no routes, tables fall back
    if wan_ports and wan_ports[0] not in leases:
        _step(report, "routes.reconcile", False,
              f"WAN1 ({wan_ports[0]}) has no bound DHCP lease (or was excluded); "
              "routes left unchanged so the router keeps its internet")
        report["success"] = False
        return "unchanged"
    mode, plan = _v6_route_plan(wan_ports, leases, _v6_mgmt_endpoints(api))
    wanted = dict(plan)
    existing = _rd(api, "/ip/route/print", [".id", "comment"] + list(_V6_ROUTE_COMPARE))
    stale: List[dict] = []
    for r in existing:
        comment = r.get("comment") or ""
        if not _V6_MANAGED_ROUTE.fullmatch(comment):
            continue
        want = wanted.get(comment)
        if want is not None and all(str(want[k]) == str(r.get(k) or "") for k in want):
            wanted.pop(comment)  # already correct
            continue
        stale.append(r)
    for comment, args in plan:
        if comment in wanted:
            _wr(api, report, f"route.add.{comment}", "/ip/route/add",
                {**args, "comment": comment})
    for r in stale:
        comment = r.get("comment") or ""
        _wr(api, report, f"route.remove.{comment}", "/ip/route/remove", {".id": r[".id"]})
    report["route_mode"] = mode
    if mode == "direct":
        report.setdefault("warnings", []).append(
            "Two lines share one subnet, so RouterOS 6 routes each line directly "
            "(gw%port). Balancing works; failover reacts to a dead modem or cable but "
            "not to an upstream outage behind a live modem. Give the second modem its "
            "own LAN subnet (e.g. 192.168.101.1) and re-apply for full failover."
        )
    return mode


def _route_proplist(major: Optional[int]) -> List[str]:
    # RouterOS 6 silently drops every property AFTER an unknown name in a
    # .proplist (measured on router 537), so never ask v6 for v7-only fields.
    base = ["dst-address", "gateway", "distance", "active", "comment"]
    if major == 6:
        return base + ["routing-mark", "gateway-status"]
    return base + ["immediate-gw", "routing-table"]


_V7_TABLE_ROUTE_RE = re.compile(r"ISP_BILLING_PCC_WAN(\d+)(_FALLBACK\d*)?")
_V7_CHECKED_RE = re.compile(r"ISP_BILLING_DUAL_WAN_(PRIMARY|BACKUP|WAN\d+)_CHECKED")
_V7_PROBE_RE = re.compile(r"ISP_BILLING_DUAL_WAN_(.+)_PROBE")
_V7_ROUTE_COMPARE = ("dst-address", "gateway", "routing-table", "distance", "scope",
                     "target-scope", "check-gateway")


def _checked_index(comment: str) -> Optional[int]:
    m = _V7_CHECKED_RE.fullmatch(comment or "")
    if not m:
        return None
    tag = m.group(1)
    if tag == "PRIMARY":
        return 0
    if tag == "BACKUP":
        return 1
    return int(tag[3:]) - 1


def _v7_route_stale(comment: str, row: dict, wan_ports: List[str],
                    probes: List[str], planned: set) -> bool:
    """Is a managed v7 route that the current plan does NOT contain left over
    from a different WAN set? Only provably-stale shapes are removed: a dormant
    WAN's probe/checked routes (added later by convert) survive as long as they
    still describe that WAN's slot. VPN pins are never removed here (a failed
    WireGuard read must not strip the management path)."""
    if comment in planned:
        return False
    n = len(wan_ports)
    m = _V7_TABLE_ROUTE_RE.fullmatch(comment)
    if m:
        return True  # every table route for the current set is in the plan
    idx = _checked_index(comment)
    if idx is not None:
        return idx >= n or (row.get("gateway") or "") != probes[idx]
    m = _V7_PROBE_RE.fullmatch(comment)
    if m:
        ports = {p.upper(): i for i, p in enumerate(wan_ports)}
        i = ports.get(m.group(1))
        if i is None:
            return True
        return (row.get("dst-address") or "") != probes[i] + "/32"
    return False


def _v7_reconcile_routes(api, report: dict, wan_ports: List[str],
                         plan: List[tuple]) -> List[dict]:
    """Make the managed v7 routes match *plan* ([(args, comment)]).

    Matching routes are left alone (an unchanged re-apply writes nothing).
    A route whose args changed — e.g. to_wan2's fallback moves from WAN1 to WAN3
    when a third line is added — is replaced make-before-break: the new route
    goes in first, then the old one is removed, so the table is never empty.

    Returns the routes left over from a different WAN set WITHOUT removing
    them: the caller removes those only after the mangle block has moved off
    them (a live ROUTE rule must never point at a table we just emptied).
    """
    probes = list(PROBE_IPS[:len(wan_ports)])
    existing = [r for r in _rd(api, "/ip/route/print", [".id", "comment"] + list(_V7_ROUTE_COMPARE))
                if (r.get("comment") or "").startswith(COMMENT_PREFIX)]
    by_comment: Dict[str, List[dict]] = {}
    for r in existing:
        by_comment.setdefault(r["comment"], []).append(r)
    planned = {c for _, c in plan}
    retire: List[dict] = []
    for args, comment in plan:
        rows = by_comment.get(comment, [])
        good = [r for r in rows if _row_matches(r, args)]
        if good:
            retire.extend(r for r in rows if r is not good[0])  # stray duplicates
            continue
        _wr(api, report, f"route.add.{comment}", "/ip/route/add", {**args, "comment": comment})
        retire.extend(rows)
    for r in retire:
        _wr(api, report, f"route.remove.{r['comment']}", "/ip/route/remove", {".id": r[".id"]})
    return [r for r in existing
            if _v7_route_stale(r["comment"], r, wan_ports, probes, planned)]


def _mangle_plan(lan_bridge: str, n: int) -> List[tuple]:
    """[(comment, args)] in the ONLY safe order: GUARD -> BYPASS -> MARK x N -> ROUTE x N."""
    plan: List[tuple] = [
        (GUARD_COMMENT,
         {"chain": "prerouting", "action": "accept",
          "in-interface": lan_bridge, "hotspot": "!auth",
          "src-address-list": "!" + LB_PAID_LIST}),
        (BYPASS_COMMENT,
         {"chain": "prerouting", "action": "accept",
          "src-address-list": LB_SRC_LIST, "dst-address-list": LB_BYPASS_LIST}),
    ]
    for i in range(n):
        plan.append((
            _mark_comment(i),
            {"chain": "prerouting", "action": "mark-connection",
             "new-connection-mark": f"WAN{i + 1}_conn", "passthrough": "yes",
             "src-address-list": LB_SRC_LIST, "connection-mark": "no-mark",
             "connection-state": "new", "dst-address-type": "!local",
             "per-connection-classifier": f"both-addresses:{n}/{i}"},
        ))
    for i in range(n):
        plan.append((
            _route_comment(i),
            {"chain": "prerouting", "action": "mark-routing",
             "new-routing-mark": _table_name(i), "passthrough": "no",
             "src-address-list": LB_SRC_LIST, "connection-mark": f"WAN{i + 1}_conn",
             "dst-address-type": "!local"},
        ))
    return plan


def _body_index(row: dict) -> tuple:
    c = row.get("comment") or ""
    m = _MARK_COMMENT_RE.fullmatch(c)
    if m:
        return (0, int(m.group(1)))
    m = _ROUTE_COMMENT_RE.fullmatch(c)
    return (1, int(m.group(1)) if m else 0)


def _retire_body_rules(api, report: dict, rows: List[dict], tag: str) -> bool:
    """Disable MARK rules, then ROUTE rules, then remove them in that order
    (rollback's safe order). True when every write succeeded."""
    ok = True
    ordered = sorted(rows, key=_body_index)
    for row in ordered:
        if row.get("disabled") != "true":
            ok &= _wr(api, report, f"mangle.{tag}.disable.{row.get('comment')}",
                      "/ip/firewall/mangle/set", {".id": row[".id"], "disabled": "yes"})
    for row in ordered:
        ok &= _wr(api, report, f"mangle.{tag}.remove.{row.get('comment')}",
                  "/ip/firewall/mangle/remove", {".id": row[".id"]})
    return ok


def _add_mangle(api, report: dict, comment: str, args: dict,
                before: Optional[str] = None) -> bool:
    args = {**args, "comment": comment}
    if before:
        args["place-before"] = before
    return _wr(api, report, f"mangle.add.{comment}", "/ip/firewall/mangle/add", args)


def _probe_dst_rule_args() -> dict:
    return {"chain": "prerouting", "action": "mark-routing",
            "new-routing-mark": _table_name(0), "passthrough": "no",
            "dst-address-list": PROBE_DST_LIST}


def _ensure_probe_dst_failover(api, report: dict, probes: List[str]) -> str:
    """Keep customer traffic for the probe IPs off a dead WAN (see PROBE_DST_COMMENT).

    *probes* are the IPs that have a per-WAN /32 probe route on this router; an
    empty list (ROS6 "direct" mode has no probe routes) removes the rule.
    Returns ``unchanged`` / ``installed`` / ``removed`` / ``failed``.
    """
    al = _rd(api, "/ip/firewall/address-list/print", [".id", "list", "address", "comment"])
    have = {a.get("address"): a for a in al if a.get("list") == PROBE_DST_LIST}
    rows = _rd(api, "/ip/firewall/mangle/print")
    ours = [r for r in rows if r.get("comment") == PROBE_DST_COMMENT]

    if not probes:
        for r in ours:
            _wr(api, report, "mangle.remove." + PROBE_DST_COMMENT,
                "/ip/firewall/mangle/remove", {".id": r[".id"]})
        for a in have.values():
            if (a.get("comment") or "").startswith(COMMENT_PREFIX):
                _wr(api, report, f"address_list.remove.{PROBE_DST_LIST}.{a.get('address')}",
                    "/ip/firewall/address-list/remove", {".id": a[".id"]})
        return "removed" if ours else "unchanged"

    for ip in probes:
        if ip not in have:
            _wr(api, report, f"address_list.add.{PROBE_DST_LIST}.{ip}",
                "/ip/firewall/address-list/add",
                {"list": PROBE_DST_LIST, "address": ip, "comment": PROBE_DST_COMMENT})
    for ip, a in have.items():
        if ip not in probes and (a.get("comment") or "") == PROBE_DST_COMMENT:
            _wr(api, report, f"address_list.remove.{PROBE_DST_LIST}.{ip}",
                "/ip/firewall/address-list/remove", {".id": a[".id"]})

    args = _probe_dst_rule_args()
    static = [r for r in rows if r.get("dynamic") != "true"]
    gpos = next((i for i, r in enumerate(static) if r.get("comment") == GUARD_COMMENT), None)
    if gpos is None:
        report.setdefault("warnings", []).append(
            "no unauth guard rule, so the probe-destination failover rule was not added")
        return "failed"
    nxt = static[gpos + 1] if gpos + 1 < len(static) else None
    if (len(ours) == 1 and nxt is ours[0] and _row_matches(ours[0], args)
            and ours[0].get("disabled") != "true"):
        return "unchanged"
    for r in ours:
        _wr(api, report, "mangle.remove." + PROBE_DST_COMMENT,
            "/ip/firewall/mangle/remove", {".id": r[".id"]})
    rows = [r for r in _rd(api, "/ip/firewall/mangle/print") if r.get("dynamic") != "true"]
    gpos = next(i for i, r in enumerate(rows) if r.get("comment") == GUARD_COMMENT)
    before = rows[gpos + 1].get(".id") if gpos + 1 < len(rows) else None
    ok = _add_mangle(api, report, PROBE_DST_COMMENT, args, before=before)
    return "installed" if ok else "failed"


def _reconcile_mangle(api, report: dict, plan: List[tuple]) -> str:
    """Bring the managed mangle block to *plan*. Returns the mode taken:

    * ``installed``  — nothing managed existed; the block is appended.
    * ``unchanged``  — the block already matches, in order: no writes at all.
    * ``rebuilt``    — the WAN set (or a rule) changed. When the guard and
      bypass are intact and lead the block, the new MARK/ROUTE rules are
      inserted directly in front of the old ones and only then are the old
      ones retired — new connections are balanced over the new set the moment
      the new rules land, and the guard stays in front throughout. Otherwise
      the old block is torn down (marks first, guard last) and re-added.

    Sets ``report["aborted"]`` when the guard cannot be written (marks without
    the guard is the portal-killer state; none are added then).
    """
    rows = _rd(api, "/ip/firewall/mangle/print")
    managed = [r for r in rows if _is_managed_mangle(r.get("comment"))]
    want = [c for c, _ in plan]

    def _append_all() -> None:
        for comment, args in plan:
            ok = _add_mangle(api, report, comment, args)
            if comment == GUARD_COMMENT and not ok:
                report["aborted"] = "unauth guard rule could not be added — no mark rules added"
                return

    if not managed:
        _append_all()
        return "installed"
    if ([r.get("comment") for r in managed] == want
            and all(_row_matches(r, args) for r, (_, args) in zip(managed, plan))):
        return "unchanged"

    pos = {id(r): i for i, r in enumerate(rows)}
    guards = [r for r in managed if r.get("comment") == GUARD_COMMENT]
    bypasses = [r for r in managed if r.get("comment") == BYPASS_COMMENT]
    old_body = [r for r in managed if _is_body_rule(r.get("comment"))]
    head_ok = (
        len(guards) == 1 and len(bypasses) == 1
        and _row_matches(guards[0], plan[0][1]) and _row_matches(bypasses[0], plan[1][1])
        and pos[id(guards[0])] < pos[id(bypasses[0])]
        and all(pos[id(bypasses[0])] < pos[id(r)] for r in old_body)
    )
    report["mangle_previous"] = [r.get("comment") for r in managed]

    if head_ok:
        if old_body:
            anchor = old_body[0].get(".id")
        else:
            after = [r for r in rows[pos[id(bypasses[0])] + 1:] if r.get("dynamic") != "true"]
            anchor = after[0].get(".id") if after else None
        old_ids = {r.get(".id") for r in old_body}
        for comment, args in plan[2:]:
            if not _add_mangle(api, report, comment, args, before=anchor):
                # Never leave a half-built block in front of the old one:
                # take back what we added; the old rules keep working.
                added = [r for r in _rd(api, "/ip/firewall/mangle/print")
                         if _is_body_rule(r.get("comment")) and r.get(".id") not in old_ids]
                _retire_body_rules(api, report, added, "undo")
                report["aborted"] = (f"could not add {comment}; the previous "
                                     "load-balancing rules were left in place")
                return "failed"
        _retire_body_rules(api, report, old_body, "retire")
        return "rebuilt"

    # Guard/bypass missing, wrong or out of order: break-before-make.
    if not _retire_body_rules(api, report, old_body, "retire"):
        report["aborted"] = "could not remove the previous mark/route rules"
        return "failed"
    for r in guards + bypasses:
        _wr(api, report, f"mangle.retire.remove.{r.get('comment')}",
            "/ip/firewall/mangle/remove", {".id": r[".id"]})
    _append_all()
    return "rebuilt"


def lb_pcc_order_check(mangle_rows: List[dict], n: Optional[int] = None) -> dict:
    """Walk the prerouting mangle rules the way RouterOS does for the first
    packet of a new connection, once per PCC hash bucket, and report which WANs
    can actually receive connections.

    Catches the router-606 state (2026-11-12): MARK 2/0 and 2/1 claim every
    connection, so a MARK 3/2 rule further down never sees an unmarked one and
    WAN3 gets nothing. Also catches a WAN whose first packet is marked but not
    routed (its mark-routing rule is missing or sits before the mark rule), so
    the connection is NATed out WAN1 and then breaks.

    *n* is the number of configured WANs; inferred from the rules when None.
    """
    rules = []
    denoms: List[int] = []
    seen_wans: set = set()
    for r in mangle_rows:
        if (r.get("chain") != "prerouting" or r.get("disabled") == "true"
                or r.get("dynamic") == "true"):
            continue
        action = r.get("action")
        passthrough = _norm(r.get("passthrough") or "yes") == "true"
        if action == "mark-connection":
            ncm = r.get("new-connection-mark") or ""
            m = re.fullmatch(r"WAN(\d+)_conn", ncm)
            if not m:
                continue
            seen_wans.add(int(m.group(1)))
            pm = re.search(r":(\d+)/(\d+)$", r.get("per-connection-classifier") or "")
            pcc = (int(pm.group(1)), int(pm.group(2))) if pm else None
            if pcc and pcc[0] > 0:
                denoms.append(pcc[0])
            rules.append(("mark", r.get("connection-mark") or "", ncm, pcc, passthrough))
        elif action == "mark-routing":
            cm = r.get("connection-mark") or ""
            if not re.fullmatch(r"WAN\d+_conn", cm):
                continue
            rules.append(("route", cm, r.get("new-routing-mark") or "", None, passthrough))
    if n is None:
        n = max(seen_wans) if seen_wans else 0
    out: dict = {"wans": n, "ok": True, "unreachable": [], "unrouted": [],
                 "share": {}, "unbalanced_share": 0.0}
    if n <= 0:
        return out
    space = math.lcm(*denoms) if denoms else 1
    hits: Dict[str, int] = {}
    unbalanced = 0
    unrouted: set = set()
    for h in range(space):
        conn, rmark = "no-mark", None
        for kind, need, value, pcc, passthrough in rules:
            if kind == "mark":
                if need and need != conn:
                    continue
                if pcc and h % pcc[0] != pcc[1]:
                    continue
                conn = value
            else:
                if need != conn:
                    continue
                rmark = value
            if not passthrough:
                break
        if conn == "no-mark":
            unbalanced += 1
        elif not rmark:
            unrouted.add(conn)
        else:
            hits[conn] = hits.get(conn, 0) + 1
    for k in range(1, n + 1):
        mark = f"WAN{k}_conn"
        out["share"][f"WAN{k}"] = round(hits.get(mark, 0) / space, 3)
        if not hits.get(mark):
            out["unreachable"].append(f"WAN{k}")
    out["unrouted"] = sorted(c.replace("_conn", "") for c in unrouted)
    out["unbalanced_share"] = round(unbalanced / space, 3)
    out["ok"] = not out["unreachable"] and not out["unrouted"]
    return out


# --- apply -------------------------------------------------------------------

def lb_apply(api, wan_ports: List[str]) -> dict:
    """Install routes, tables, address lists, guard + PCC mangle rules for N WANs.

    Safe to run before the secondary lines exist: a dormant WAN's to_wanX table
    falls back onto the next WAN, so traffic keeps flowing via WAN1.
    """
    report: dict = {"steps": [], "success": True}
    n = len(wan_ports)
    probes = list(PROBE_IPS[:n])

    dhcp = _rd(api, "/ip/dhcp-client/print")
    gateways: Dict[str, Optional[str]] = {}
    for port in wan_ports:
        row = next((d for d in dhcp
                    if d.get("interface") == port and d.get("status") == "bound"), None)
        gateways[port] = row.get("gateway") if row else None
    report["gateways"] = gateways
    if not gateways.get(wan_ports[0]):
        report["aborted"] = f"{wan_ports[0]} not DHCP-bound"
        _step(report, "check.wan1_bound", False, report["aborted"])
        return report
    _step(report, "check.wan1_bound", True, gateways[wan_ports[0]])

    major = _read_ros_major(api)
    report["ros_major"] = major
    if major not in SUPPORTED_ROS_MAJORS:
        report["aborted"] = (
            "could not read the RouterOS version" if major is None
            else f"RouterOS {major}.x is not supported (needs 6 or 7)"
        )
        _step(report, "check.ros_version", False, report["aborted"])
        return report
    _step(report, "check.ros_version", True, major)

    hs = _rd(api, "/ip/hotspot/print")
    lan_bridge = hs[0].get("interface") if hs else "bridge"
    report["lan_bridge"] = lan_bridge

    # 1. routing tables to_wan1..to_wanN (fib). v7 only: on v6 a routing-mark
    #    table exists implicitly as soon as a route carries that mark.
    if major == 7:
        tables = {t.get("name") for t in _rd(api, "/routing/table/print")}
        for i in range(n):
            name = _table_name(i)
            if name not in tables:
                _wr(api, report, f"routing_table.add.{name}", "/routing/table/add",
                    {"name": name, "fib": ""})

    # 2. routes, reconciled against the plan for THIS WAN set (a changed set —
    #    2 -> 3 lines — moves every table's fallbacks). v6 reconciles its own
    #    route set (see _v6_reconcile_routes) after the VPN-pin step (v7-only).
    route_plan: List[tuple] = []
    if major == 7:
        route_plan.extend(_v7_wan_routes(wan_ports, gateways, probes))

    # 3. management VPN pins: wg-aws -> WAN1, wg-aws2 -> WAN2 (when present),
    #    other endpoints round-robin; each gets a fallback via the next WAN.
    peers = _rd(api, "/interface/wireguard/peers/print",
                ["interface", "endpoint-address", "current-endpoint-address"]) \
        if major == 7 else []
    seen_eps: List[str] = []
    rr_counter = 0
    for p in peers:
        ep = p.get("endpoint-address") or p.get("current-endpoint-address")
        if not ep or ep in seen_eps:
            continue
        seen_eps.append(ep)
        iface = p.get("interface", "wg")
        if iface == "wg-aws":
            widx = 0
        elif iface == "wg-aws2" and n >= 2:
            widx = 1
        else:
            widx = rr_counter % n
            rr_counter += 1
        prim = probes[widx]
        sec = probes[(widx + 1) % n]
        tag = "".join(c for c in iface.upper() if c.isalnum())
        route_plan.append((
            {"dst-address": ep + "/32", "gateway": prim, "distance": "1",
             "check-gateway": "ping", "target-scope": "11"},
            "ISP_BILLING_VPN_PIN_" + tag,
        ))
        route_plan.append((
            {"dst-address": ep + "/32", "gateway": sec, "distance": "2",
             "check-gateway": "ping", "target-scope": "11"},
            "ISP_BILLING_VPN_PIN_" + tag + "_FALLBACK",
        ))

    stale_routes: List[dict] = []
    if major == 7:
        stale_routes = _v7_reconcile_routes(api, report, wan_ports, route_plan)
    if major == 6:
        _v6_reconcile_routes(api, report, wan_ports)

    # 4. address lists: LB_SRC = built-ins + the subnets this router serves
    #    (so a LAN like 172.172.10.0/24 balances without hand edits);
    #    LB_BYPASS_DST = private ranges, backends, live wg endpoints and those
    #    same LAN subnets (LAN-to-LAN traffic is never balanced). Only adds:
    #    entries already there, hand-added ones included, are kept.
    lan_nets = lb_lan_subnets(api, wan_ports)
    report["lan_subnets"] = lan_nets
    al = _rd(api, "/ip/firewall/address-list/print", ["list", "address"])
    have_al = {(a.get("list"), a.get("address")) for a in al}
    bypass_base = [ipaddress.ip_network(b) for b in LB_BYPASS_BASE]
    src_want = [(a, LB_SRC_COMMENT) for a in LB_SRC_NETWORKS] + [
        (x["network"], f"{LB_SRC_COMMENT} {x['source']}") for x in lan_nets
        if x["network"] not in LB_SRC_NETWORKS]
    bypass_want = [(a, LB_BYPASS_COMMENT)
                   for a in LB_BYPASS_BASE + BACKEND_IPS + sorted(seen_eps)] + [
        (x["network"], f"{LB_BYPASS_COMMENT} {x['source']}") for x in lan_nets
        if not any(ipaddress.ip_network(x["network"]).subnet_of(b) for b in bypass_base)]
    for lst, wanted in ((LB_SRC_LIST, src_want), (LB_BYPASS_LIST, bypass_want)):
        for addr, comment in wanted:
            if (lst, addr) in have_al:
                continue
            have_al.add((lst, addr))
            _wr(api, report, f"address_list.add.{lst}.{addr}",
                "/ip/firewall/address-list/add",
                {"list": lst, "address": addr, "comment": comment})

    # 5. fasttrack restricted to connection-mark=no-mark (record prior state)
    ft = _rd(api, "/ip/firewall/filter/print", [".id", "connection-mark"],
             query="?action=fasttrack-connection")
    report["fasttrack_prior"] = ft
    for rule in ft:
        if rule.get("connection-mark") != "no-mark":
            _wr(api, report, "fasttrack.restrict", "/ip/firewall/filter/set",
                {".id": rule[".id"], "connection-mark": "no-mark"})

    # 6. mangle: GUARD -> BYPASS -> MARK x N -> ROUTE x N. DO NOT reorder.
    #    Reconciled, not skip-if-present: re-applying with a different WAN
    #    count must rebuild the PCC split (router 606 kept 2/0 + 2/1 and got a
    #    3/2 rule appended after the ROUTE rules, so WAN3 never got traffic).
    report["mangle_mode"] = _reconcile_mangle(api, report, _mangle_plan(lan_bridge, n))
    if report.get("aborted"):
        return report

    # 6b. customer traffic for the probe IPs follows a LIVE WAN, not the /32
    #     probe route of a dead one. v6 "direct" mode has no probe routes.
    probe_routed = probes
    if major == 6:
        mode, _ = _v6_wan_route_plan(wan_ports, _v6_wan_leases(api, wan_ports))
        probe_routed = probes if mode == "recursive" else []
    report["probe_dst_failover"] = _ensure_probe_dst_failover(api, report, probe_routed)

    # 7. now that no rule routes into them, drop routes/tables of WANs that
    #    are no longer in the set (v7; v6 reconciled them in step 2).
    for r in stale_routes:
        _wr(api, report, f"route.remove.{r['comment']}", "/ip/route/remove", {".id": r[".id"]})
    if major == 7:
        for t in _rd(api, "/routing/table/print", [".id", "name"]):
            m = re.fullmatch(r"to_wan(\d+)", t.get("name") or "")
            if m and int(m.group(1)) > n:
                _wr(api, report, f"routing_table.remove.{t.get('name')}",
                    "/routing/table/remove", {".id": t[".id"]})

    if LB_APPLY_SETTLE_SECONDS:
        time.sleep(LB_APPLY_SETTLE_SECONDS)
    after = _rd(api, "/ip/route/print", _route_proplist(major))
    report["routes_after"] = [r for r in after
                              if (r.get("comment") or "").startswith(COMMENT_PREFIX)]
    report["mangle_after"] = _rd(api, "/ip/firewall/mangle/print",
                                 ["comment", "packets", "disabled"])
    return report


# --- convert a bridge port into a secondary WAN ------------------------------

def lb_convert_port(api, port: str, wan_index: int, wan1_port: str = "ether1",
                    wan_ports: Optional[List[str]] = None) -> dict:
    """Pull *port* out of the LAN bridge and turn it into WAN<wan_index+1>.

    Hard aborts: no link; port is a bridge member with learned client MACs.
    *wan_ports* (all WANs, WAN1 first) lets RouterOS 6 rebuild its whole route
    set; without it the WAN list is taken as [wan1_port, ..., port].
    """
    report: dict = {"steps": [], "success": True}
    probe = PROBE_IPS[wan_index]

    eth = _rd(api, "/interface/print", ["name", "running"])
    running = next((i.get("running") for i in eth if i.get("name") == port), None)
    if running != "true":
        report["aborted"] = f"{port} has no link — plug the uplink in first"
        _step(report, "check.link", False, report["aborted"])
        return report
    _step(report, "check.link", True)

    fdb = _rd(api, "/interface/bridge/host/print", ["mac-address", "on-interface", "local"])
    client_macs = [h.get("mac-address") for h in fdb
                   if h.get("on-interface") == port and h.get("local") != "true"]
    bridge_ports = _rd(api, "/interface/bridge/port/print", [".id", "interface", "bridge"])
    in_bridge = any(p.get("interface") == port for p in bridge_ports)
    upstream_in_lan = False
    if in_bridge and client_macs:
        hs = _rd(api, "/ip/hotspot/print")
        lan_bridge = hs[0].get("interface") if hs else "bridge"
        classified = _classify_port_macs(api, client_macs, lan_bridge)
        if _port_macs_block(classified):
            report["aborted"] = (
                f"{len(client_macs)} MAC(s) learned on {port} while it is a bridge "
                f"port: {client_macs[:5]} — it serves devices; move them to another "
                "LAN port first"
            )
            _step(report, "check.bridge_macs", False, report["aborted"])
            return report
        upstream_in_lan = True
        report["upstream_devices"] = classified["upstream"]
    _step(report, "check.bridge_macs", True,
          {"in_bridge": in_bridge, "upstream_in_lan": upstream_in_lan})

    removed_from: List[str] = []
    for p in bridge_ports:
        if p.get("interface") == port:
            if _wr(api, report, f"bridge_port.remove.{port}",
                   "/interface/bridge/port/remove", {".id": p[".id"]}):
                removed_from.append(p.get("bridge") or "bridge")

    # Masquerade coverage BEFORE the port gets an address: once it holds a lease,
    # traffic may leave through it (on router 537 the unqualified default route
    # flipped to ether2 the instant it got 192.168.100.3), and un-NATed customer
    # traffic is an outage.
    added_nat = _ensure_masquerade(api, report, port, wan_index, wan1_port)

    dhc = _rd(api, "/ip/dhcp-client/print", [".id", "interface"])
    added_dhcp = False
    if not any(d.get("interface") == port for d in dhc):
        added_dhcp = _wr(api, report, f"dhcp_client.add.{port}", "/ip/dhcp-client/add",
                         {"interface": port, "add-default-route": "no",
                          "use-peer-dns": "no", "use-peer-ntp": "no", "disabled": "no",
                          "comment": _wan_dhcp_comment(wan_index)})

    gw = None
    for _ in range(LB_CONVERT_DHCP_BIND_ATTEMPTS):
        if LB_CONVERT_DHCP_BIND_DELAY_SECONDS:
            time.sleep(LB_CONVERT_DHCP_BIND_DELAY_SECONDS)
        row = next((d for d in _rd(api, "/ip/dhcp-client/print")
                    if d.get("interface") == port), None)
        if row and row.get("status") == "bound":
            gw = row.get("gateway")
            report["lease"] = {"address": row.get("address"), "gateway": gw}
            break
    if not gw:
        report["aborted"] = (
            f"{port} DHCP did not bind within "
            f"{LB_CONVERT_DHCP_BIND_ATTEMPTS * LB_CONVERT_DHCP_BIND_DELAY_SECONDS}s — "
            "check the upstream hands out DHCP (fiber ONT in bridge mode needs "
            "PPPoE instead)"
        )
        _step(report, "check.dhcp_bound", False, report["aborted"])
        if upstream_in_lan:
            # We only pulled a port with learned MACs on the strength of the
            # "looks like a modem" heuristic. No lease = not proven; put it back.
            _revert_convert(api, report, port, removed_from, added_dhcp, added_nat)
        return report
    _step(report, "check.dhcp_bound", True, report["lease"])

    report["warnings"] = []
    lease_if = _safe_interface(report["lease"].get("address"))
    for d in _rd(api, "/ip/dhcp-client/print"):
        if d.get("interface") == port or d.get("status") != "bound":
            continue
        other = _safe_interface(d.get("address"))
        if not (lease_if and other):
            continue
        if lease_if.ip == other.ip:
            report["warnings"].append(
                f"{port} got the same address as {d.get('interface')} "
                f"({lease_if.ip}) — balancing still routes, but change the second "
                "modem's LAN subnet (e.g. 192.168.101.1) to keep the lines apart"
            )
        elif lease_if.network == other.network:
            report["warnings"].append(
                f"{port} and {d.get('interface')} share subnet {lease_if.network} "
                "(both modems use the same LAN range) — works via interface-pinned "
                "gateways; changing the second modem's LAN subnet is cleaner"
            )

    major = _read_ros_major(api)
    if major == 6:
        wans = list(wan_ports) if wan_ports else (
            [wan1_port] + [f"_wan{k + 1}" for k in range(1, wan_index)] + [port])
        _v6_reconcile_routes(api, report, wans)
    else:
        _v7_convert_routes(api, report, port, wan_index, gw, probe)

    if LB_CONVERT_SETTLE_SECONDS:
        time.sleep(LB_CONVERT_SETTLE_SECONDS)
    after = _rd(api, "/ip/route/print", _route_proplist(major))
    report["active_managed_routes"] = [
        r for r in after
        if (r.get("comment") or "").startswith(COMMENT_PREFIX) and r.get("active") == "true"
    ]
    return report


def _v7_convert_routes(api, report: dict, port: str, wan_index: int, gw: str,
                       probe: str) -> None:
    have = {r.get("comment") for r in _rd(api, "/ip/route/print", ["comment"])
            if r.get("comment")}
    if _probe_comment(port) not in have:
        _wr(api, report, f"route.add.{_probe_comment(port)}", "/ip/route/add",
            {"dst-address": probe + "/32", "gateway": gw + "%" + port,
             "scope": "10", "comment": _probe_comment(port)})
    if _checked_comment(wan_index) not in have:
        _wr(api, report, f"route.add.{_checked_comment(wan_index)}", "/ip/route/add",
            {"dst-address": "0.0.0.0/0", "gateway": probe,
             "distance": str(wan_index + 1), "check-gateway": "ping",
             "target-scope": "11", "comment": _checked_comment(wan_index)})


def _safe_interface(addr: Optional[str]):
    try:
        return ipaddress.ip_interface(addr or "")
    except ValueError:
        return None


def _ensure_masquerade(api, report: dict, port: str, wan_index: int,
                       wan1_port: str) -> List[tuple]:
    """Mirror WAN1's interface-list membership onto *port* (else an explicit
    masquerade rule). Returns what was added, for revert."""
    added: List[tuple] = []
    members = _rd(api, "/interface/list/member/print", [".id", "list", "interface"])
    wan_lists = {m.get("list") for m in members if m.get("interface") == wan1_port}
    for wl in sorted(wan_lists):
        if not any(m.get("list") == wl and m.get("interface") == port for m in members):
            if _wr(api, report, f"interface_list.add.{wl}.{port}",
                   "/interface/list/member/add", {"list": wl, "interface": port}):
                added.append(("list", wl))
    # The list membership only helps if a masquerade actually uses one of those
    # lists. Provisioning writes out-interface=ether1 rules on many routers, so
    # "ether1 is in WAN" does not mean anything NATs the WAN list: check the
    # rules, else balanced flows leave this port un-NATed and die.
    nat = _rd(api, "/ip/firewall/nat/print",
              ["out-interface", "out-interface-list", "action", "dynamic", "disabled", "chain"])
    covered = any(
        x.get("action") == "masquerade" and x.get("disabled") != "true"
        and x.get("chain", "srcnat") == "srcnat"
        and (x.get("out-interface") == port or x.get("out-interface-list") in wan_lists)
        for x in nat if x.get("dynamic") != "true"
    )
    if not covered:
        comment = f"{_wan_dhcp_comment(wan_index)}_MASQ"
        if _wr(api, report, f"nat.add.masquerade.{port}", "/ip/firewall/nat/add",
               {"chain": "srcnat", "action": "masquerade", "out-interface": port,
                "comment": comment}):
            added.append(("nat", comment))
    return added


def _revert_convert(api, report: dict, port: str, removed_from: List[str],
                    added_dhcp: bool, added_nat: Optional[List[tuple]] = None) -> None:
    """Undo a failed convert: drop the DHCP client and NAT coverage we added,
    rejoin the bridge."""
    if added_dhcp:
        for d in _rd(api, "/ip/dhcp-client/print", [".id", "interface", "comment"]):
            if d.get("interface") == port and (d.get("comment") or "").startswith(COMMENT_PREFIX):
                _wr(api, report, f"revert.dhcp_client.remove.{port}",
                    "/ip/dhcp-client/remove", {".id": d[".id"]})
    for kind, name in added_nat or []:
        if kind == "list":
            for m in _rd(api, "/interface/list/member/print", [".id", "list", "interface"]):
                if m.get("list") == name and m.get("interface") == port:
                    _wr(api, report, f"revert.interface_list.remove.{name}.{port}",
                        "/interface/list/member/remove", {".id": m[".id"]})
        else:
            for x in _rd(api, "/ip/firewall/nat/print", [".id", "comment"]):
                if x.get("comment") == name:
                    _wr(api, report, f"revert.nat.remove.{name}",
                        "/ip/firewall/nat/remove", {".id": x[".id"]})
    for bridge in removed_from:
        _wr(api, report, f"revert.bridge_port.add.{port}",
            "/interface/bridge/port/add", {"bridge": bridge, "interface": port})
    report["reverted"] = True


# --- convert dead-man switch -------------------------------------------------
#
# Converting a port can cut the very path we manage the router through: on
# router 537 (2026-09-30) ether2's lease landed in ether1's subnet, the default
# route and SSTP tunnel followed it, and the API session died mid-convert with
# ether2 half-converted. A one-shot scheduler ON THE ROUTER undoes the port
# conversions unless we come back and cancel it — so a lost session heals itself.

DEADMAN_NAME = "ISP_BILLING_LB_DEADMAN"
LB_DEADMAN_MINUTES = 5


def _router_now(api) -> Optional[tuple]:
    """(datetime, date_format) from /system/clock. v6: 'sep/30/2026'; v7.10+: '2026-09-30'."""
    clk = _rd(api, "/system/clock/print")
    if not clk:
        return None
    date, tod = clk[0].get("date") or "", clk[0].get("time") or ""
    for fmt in ("%b/%d/%Y", "%Y-%m-%d"):
        try:
            return datetime.strptime(f"{date.title()} {tod}", f"{fmt} %H:%M:%S"), fmt
        except ValueError:
            continue
    return None


def _deadman_script(ports: List[dict]) -> str:
    """RouterOS script that returns each converted port to how it was."""
    parts = []
    for p in ports:
        port, comment = p["port"], p["dhcp_comment"]
        parts.append(f'/ip dhcp-client remove [find interface="{port}" comment="{comment}"]')
        for wl in p.get("lists", []):
            parts.append(f'/interface list member remove [find list="{wl}" interface="{port}"]')
        parts.append(f'/ip firewall nat remove [find comment="{comment}_MASQ"]')
        if p.get("bridge"):
            parts.append(
                f':if ([:len [/interface bridge port find interface="{port}"]] = 0) do={{'
                f'/interface bridge port add bridge="{p["bridge"]}" interface="{port}"}}'
            )
    parts.append(f':log warning "{DEADMAN_NAME}: management lost during convert, ports reverted"')
    parts.append(f'/system scheduler remove [find name="{DEADMAN_NAME}"]')
    return "; ".join(parts)


def lb_arm_convert_deadman(api, ports: List[str], wan_ports: List[str],
                           minutes: int = LB_DEADMAN_MINUTES) -> dict:
    """Arm the router-side revert for *ports* before converting them."""
    report: dict = {"steps": [], "success": True}
    now = _router_now(api)
    if not now:
        report["aborted"] = "could not read the router clock"
        _step(report, "deadman.clock", False, report["aborted"])
        return report
    router_now, fmt = now
    bps = _rd(api, "/interface/bridge/port/print", ["interface", "bridge"])
    members = _rd(api, "/interface/list/member/print", ["list", "interface"])
    wan1_lists = sorted({m.get("list") for m in members if m.get("interface") == wan_ports[0]})
    plan = []
    for port in ports:
        plan.append({
            "port": port,
            "dhcp_comment": _wan_dhcp_comment(wan_ports.index(port)),
            "bridge": next((b.get("bridge") for b in bps if b.get("interface") == port), None),
            # only lists the port is NOT already in get reverted
            "lists": [wl for wl in wan1_lists
                      if not any(m.get("list") == wl and m.get("interface") == port
                                 for m in members)],
        })
    for s in _rd(api, "/system/scheduler/print", [".id", "name"]):
        if s.get("name") == DEADMAN_NAME:
            _wr(api, report, "deadman.remove_stale", "/system/scheduler/remove", {".id": s[".id"]})
    fire = router_now + timedelta(minutes=minutes)
    ok = _wr(api, report, "deadman.add", "/system/scheduler/add", {
        "name": DEADMAN_NAME,
        "start-date": fire.strftime(fmt).lower(),
        "start-time": fire.strftime("%H:%M:%S"),
        "interval": "0s",
        "on-event": _deadman_script(plan),
        "comment": "ISP_BILLING load-balancing convert dead-man switch",
    })
    report["fires_at"] = fire.isoformat()
    report["plan"] = plan
    if not ok:
        report["aborted"] = "could not arm the dead-man switch"
    return report


def lb_disarm_convert_deadman(api) -> bool:
    """Cancel the pending revert. True when no dead-man scheduler remains."""
    for s in _rd(api, "/system/scheduler/print", [".id", "name"]):
        if s.get("name") == DEADMAN_NAME:
            api.send_command("/system/scheduler/remove", {".id": s[".id"]})
    sched = api.send_command_optimized("/system/scheduler/print", proplist=["name"])
    if not sched.get("success"):
        return False  # can't confirm — the router will revert on its own
    return not any(s.get("name") == DEADMAN_NAME for s in sched.get("data", []))


def lb_internet_ok(api, targets=("8.8.8.8", "1.1.1.1")) -> bool:
    """True when the router itself reaches at least one public target."""
    for addr in targets:
        r = api.send_command("/ping", {"address": addr, "count": "3"})
        rows = r.get("data", []) if r.get("success") else []
        if rows and str(rows[-1].get("received") or "0") not in ("0", ""):
            return True
    return False


def lb_port_internet_ok(api, wan_index: int, route_mode: Optional[str] = None) -> bool:
    """True when the internet answers through WAN<wan_index+1> itself.

    v7 and v6 "recursive" mode route the WAN's probe address only through its
    own gateway, so pinging the probe tests that line alone. v6 "direct" mode
    (two modems on one subnet) has no probe route; ping through the WAN's own
    routing table instead.
    """
    args = {"address": PROBE_IPS[wan_index], "count": "3"}
    if route_mode == "direct":
        args["routing-table"] = _table_name(wan_index)
    r = api.send_command("/ping", args)
    rows = r.get("data", []) if r.get("success") else []
    return bool(rows) and str(rows[-1].get("received") or "0") not in ("0", "")


def lb_park_ports_v6(api, wan_ports: List[str], parked: List[str]) -> dict:
    """RouterOS 6 direct mode: drop *parked* WANs' routes so their tables fall back.

    Direct routes are checked by pinging the modem, which answers even when
    the line behind it is dead; without this, connections PCC-marked for a
    line with no internet would be black-holed. Re-enabling (or "Activate
    connected lines") rebuilds them once the line works.
    """
    report: dict = {"steps": [], "success": True, "parked": list(parked)}
    _v6_reconcile_routes(api, report, wan_ports, exclude=parked)
    return report


# --- verify ------------------------------------------------------------------

def lb_verify(api, wan_ports: Optional[List[str]] = None) -> dict:
    """Counters, live conntrack flow attribution, LB_PAID safety cross-check,
    and a rule-order check that every configured WAN can receive connections.

    *wan_ports* is the configured WAN set (WAN1 first); when omitted the WAN
    count is inferred from the mark rules on the router.
    """
    report: dict = {"steps": [], "success": True, "warnings": []}

    dhcp = _rd(api, "/ip/dhcp-client/print")
    wan_ips: Dict[str, str] = {}
    for d in dhcp:
        if d.get("status") == "bound" and d.get("address"):
            wan_ips[d.get("interface")] = d["address"].split("/")[0]
    report["wan_ips"] = wan_ips
    _step(report, "read.dhcp_clients", True, wan_ips)

    # Map WAN index -> interface via the managed routes: probe routes (v7
    # "gw%iface"; v6 plain gw, matched to its DHCP client) or, in v6 direct mode,
    # each table's own route ("gw%iface").
    major = _read_ros_major(api)
    routes = _rd(api, "/ip/route/print", _route_proplist(major))
    gw_iface = {d.get("gateway"): d.get("interface") for d in dhcp
                if d.get("status") == "bound" and d.get("gateway")}
    index_iface: Dict[int, str] = {}
    for r in routes:
        comment = r.get("comment") or ""
        gw = r.get("gateway") or ""
        iface = gw.split("%", 1)[1] if "%" in gw else None
        if re.fullmatch(r"ISP_BILLING_DUAL_WAN_(.+)_PROBE", comment):
            dst = (r.get("dst-address") or "").split("/")[0]
            iface = iface or gw_iface.get(gw)
            if iface and dst in PROBE_IPS:
                index_iface[PROBE_IPS.index(dst)] = iface
            continue
        m = re.fullmatch(r"ISP_BILLING_PCC_WAN(\d+)", comment)
        if m and iface:
            index_iface.setdefault(int(m.group(1)) - 1, iface)

    # Full print, in rule order: the order check needs every matcher.
    mangle = _rd(api, "/ip/firewall/mangle/print")
    counters = {x.get("comment"): {"packets": x.get("packets"), "disabled": x.get("disabled")}
                for x in mangle if (x.get("comment") or "").startswith(COMMENT_PREFIX)}
    report["counters"] = counters
    guard = counters.get(GUARD_COMMENT, {})
    marks_on = any(
        counters.get(c, {}).get("disabled") != "true"
        for c in counters if re.fullmatch(r"ISP_BILLING_PCC_MARK_WAN\d+", c or "")
    )
    if marks_on and (not guard or guard.get("disabled") == "true"):
        report["warnings"].append(
            "CRITICAL: guard disabled/missing while mark rules live — this IS the "
            "portal-killer state; re-enable the guard NOW"
        )
        report["success"] = False

    order = lb_pcc_order_check(mangle, len(wan_ports) if wan_ports else None)
    report["pcc_order"] = order
    _step(report, "check.pcc_order", order["ok"], order)
    if order["unreachable"]:
        report["warnings"].append(
            f"PCC rule order: {', '.join(order['unreachable'])} never receive(s) new "
            "connections — the mark rules ahead of them already claim every "
            "connection. Re-apply load balancing to rebuild the split."
        )
    if order["unrouted"]:
        report["warnings"].append(
            f"PCC rule order: connections marked for {', '.join(order['unrouted'])} "
            "are not routed on their first packet (mark-routing rule missing or "
            "ahead of the mark rule) — those connections break. Re-apply."
        )
    if order["wans"] and order["unbalanced_share"] and order["ok"]:
        report["warnings"].append(
            f"{round(order['unbalanced_share'] * 100)}% of new connections match no "
            "PCC mark rule and stay on the main route"
        )

    conns = _rd(api, "/ip/firewall/connection/print")
    attribution: Dict[str, dict] = {}
    known_ips = set(wan_ips.values())
    for c in conns:
        mark = c.get("connection-mark") or ""
        m = re.fullmatch(r"WAN(\d+)_conn", mark)
        if not m:
            continue
        idx = int(m.group(1)) - 1
        bucket = attribution.setdefault(mark, {"correct": 0, "wrong": 0, "unknown": 0})
        rdst = (c.get("reply-dst-address") or "").split(":")[0]
        want = wan_ips.get(index_iface.get(idx, ""), None)
        if want and rdst == want:
            bucket["correct"] += 1
        elif rdst in known_ips:
            bucket["wrong"] += 1
        else:
            bucket["unknown"] += 1
    report["flow_attribution"] = attribution
    report["attribution_note"] = (
        "'wrong' entries are usually connections established before the current "
        "WAN state (srcnat is fixed at birth); judge by FRESH flows only"
    )

    hosts = _rd(api, "/ip/hotspot/host/print",
                ["mac-address", "address", "bypassed", "authorized"])
    report["hosts"] = hosts
    al = _rd(api, "/ip/firewall/address-list/print",
             ["list", "address", "timeout", "comment"])
    paid = [a for a in al if a.get("list") == LB_PAID_LIST]
    report["lb_paid"] = paid
    by_ip = {h.get("address"): h for h in hosts}
    for a in paid:
        h = by_ip.get(a.get("address"))
        if h and h.get("bypassed") != "true" and h.get("authorized") != "true":
            report["warnings"].append(
                f"DANGER: LB_PAID IP {a.get('address')} is held by an UNAUTH host "
                f"({h.get('mac-address')}) — its portal is broken; remove the entry"
            )
            report["success"] = False

    report["active_managed_routes"] = [
        r for r in routes
        if (r.get("comment") or "").startswith(COMMENT_PREFIX) and r.get("active") == "true"
    ]
    report["wg"] = _rd(api, "/interface/wireguard/peers/print",
                       ["interface", "last-handshake"])
    report["reminder"] = (
        "Portal ground truth = a real unauth phone on-site (or watch "
        "customer_payments resume). Counters alone do not prove the portal."
    )
    return report


# --- rollback ----------------------------------------------------------------

def lb_rollback(api) -> dict:
    """Full teardown of the LB state. Ordering is load-bearing:

      1. disable MARK rules   (no NEW connections get marked)
      2. disable ROUTE rules  (existing marks become inert)
      3. remove all ISP_BILLING mangle rules (marks, routes, THEN guard/bypass —
         the guard is only removed after the marks are gone)
      4. restore fasttrack connection-mark=""
      5. remove ISP_BILLING routes, LB address lists, to_wanX routing tables
         (hand-added LB_SRC / LB_BYPASS_DST entries are kept)

    Leaves the router on plain WAN1 (its original dynamic DHCP default route).
    If WAN1's DHCP client adds no default route (add-default-route=no), the
    main-table managed routes (probes, checked defaults, VPN pins) are KEPT so
    the router is never left without a default; only the to_wanX tables go.
    Secondary-WAN DHCP clients and interface-list memberships are left in place;
    they are harmless without the routes and make re-enable instant.
    """
    report: dict = {"steps": [], "success": True}

    mangle = _rd(api, "/ip/firewall/mangle/print", [".id", "comment", "disabled"])

    # Every row, not one per comment: an interrupted rebuild can leave two
    # rules with the same comment, and both must go.
    def _indexed(pattern) -> List[dict]:
        found = []
        for pos, row in enumerate(mangle):
            m = pattern.fullmatch(row.get("comment") or "")
            if m:
                found.append((int(m.group(1)), pos, row))
        return [row for _, _, row in sorted(found, key=lambda t: (t[0], t[1]))]

    mark_rows = _indexed(_MARK_COMMENT_RE)
    route_rows = _indexed(_ROUTE_COMMENT_RE)
    # Marks into to_wan1, which goes in step 5c: removed before the guard.
    probe_rows = [r for r in mangle if r.get("comment") == PROBE_DST_COMMENT]
    head_rows = ([r for r in mangle if r.get("comment") == GUARD_COMMENT]
                 + [r for r in mangle if r.get("comment") == BYPASS_COMMENT])

    # 1 + 2: disable marks FIRST, then route rules.
    for row in mark_rows + route_rows:
        comment = row.get("comment")
        if row.get("disabled") == "true":
            _step(report, f"mangle.disable.{comment}", True, "already disabled")
            continue
        _wr(api, report, f"mangle.disable.{comment}", "/ip/firewall/mangle/set",
            {".id": row[".id"], "disabled": "yes"})

    # 3: remove managed mangle rules — marks, routes, then guard/bypass last.
    for row in mark_rows + route_rows + probe_rows + head_rows:
        _wr(api, report, f"mangle.remove.{row.get('comment')}", "/ip/firewall/mangle/remove",
            {".id": row[".id"]})

    # 4: restore fasttrack.
    ft = _rd(api, "/ip/firewall/filter/print", [".id", "connection-mark"],
             query="?action=fasttrack-connection")
    for rule in ft:
        if rule.get("connection-mark") == "no-mark":
            _wr(api, report, "fasttrack.restore", "/ip/firewall/filter/set",
                {".id": rule[".id"], "connection-mark": ""})

    # 5a: remove LB address-list entries: all of LB_PAID, and the LB_SRC /
    #     LB_BYPASS_DST entries apply added (comment-tagged, or untagged
    #     built-ins from before tagging). Hand-added entries — a LAN subnet
    #     someone patched in — are kept, so a re-enable still balances them.
    legacy = {LB_SRC_LIST: set(LB_SRC_NETWORKS),
              LB_BYPASS_LIST: set(LB_BYPASS_BASE + BACKEND_IPS)}
    al = _rd(api, "/ip/firewall/address-list/print", [".id", "list", "address", "comment"])
    kept = []
    for entry in al:
        lst = entry.get("list")
        if lst == PROBE_DST_LIST:
            _wr(api, report, f"address_list.remove.{lst}.{entry.get('address')}",
                "/ip/firewall/address-list/remove", {".id": entry[".id"]})
            continue
        if lst not in (LB_SRC_LIST, LB_BYPASS_LIST, LB_PAID_LIST):
            continue
        comment = entry.get("comment") or ""
        ours = (lst == LB_PAID_LIST or comment.startswith(COMMENT_PREFIX)
                or (not comment and entry.get("address") in legacy[lst]))
        if not ours:
            kept.append({"list": lst, "address": entry.get("address"), "comment": comment})
            continue
        _wr(api, report,
            f"address_list.remove.{lst}.{entry.get('address')}",
            "/ip/firewall/address-list/remove", {".id": entry[".id"]})
    report["address_list_kept"] = kept

    # 5b: remove managed routes (probes, checked defaults, to_wan, vpn pins).
    #     The main-table ones may only go when something else gives the router
    #     a default route. WAN1's DHCP client is set to add-default-route=no on
    #     routers whose WANs share a subnet (its route spread unmarked traffic
    #     over both ports; ZEUS, router 671, 2026-11-19): removing the checked
    #     defaults there left NO default route. Then keep them — checked WAN1
    #     default, other lines as failover, exactly what rollback_lb.py leaves.
    major = _read_ros_major(api)
    routes = _rd(api, "/ip/route/print", [".id"] + _route_proplist(major))
    keep_main = not lb_has_unmanaged_default(routes)
    kept_routes = []
    for r in routes:
        comment = r.get("comment") or ""
        if not comment.startswith(COMMENT_PREFIX):
            continue
        if keep_main and _is_main_table_route(r):
            kept_routes.append(comment)
            continue
        _wr(api, report, f"route.remove.{comment}", "/ip/route/remove",
            {".id": r[".id"]})
    report["kept_failover_routes"] = kept_routes

    # 5c: remove the to_wanX routing tables.
    for t in _rd(api, "/routing/table/print", [".id", "name"]):
        if re.fullmatch(r"to_wan\d+", t.get("name") or ""):
            _wr(api, report, f"routing_table.remove.{t.get('name')}",
                "/routing/table/remove", {".id": t[".id"]})

    if kept_routes:
        report["state"] = (
            "LB off; WAN1 has no DHCP default route of its own, so the router stays "
            "on its checked WAN1 default with the other line(s) as failover. "
            "Secondary DHCP clients and interface-list memberships left in place.")
        report.setdefault("warnings", []).append(
            "WAN1's DHCP client adds no default route (add-default-route=no), so the "
            "checked default routes were kept to keep the router online; balancing "
            "is off.")
        report["warnings"].append(
            "The per-line probe routes were kept too: while a line is down, customer "
            "traffic to that line's probe IP (e.g. 8.8.8.8 DNS) still goes into it.")
    else:
        report["state"] = ("LB off; router on plain WAN1. Secondary DHCP clients and "
                           "interface-list memberships left in place (harmless).")
    return report


def _is_main_table_route(row: dict) -> bool:
    table = row.get("routing-table") or ""
    return table in ("", "main") and not row.get("routing-mark")


def lb_has_unmanaged_default(routes: List[dict]) -> bool:
    """True when an active main-table default route exists that LB did not
    add (normally WAN1's own DHCP default), so the managed ones can go."""
    for r in routes:
        if (r.get("dst-address") == "0.0.0.0/0" and r.get("active") == "true"
                and r.get("disabled") != "true"
                and not (r.get("comment") or "").startswith(COMMENT_PREFIX)
                and _is_main_table_route(r)):
            return True
    return False


# --- LB_PAID seeding + single-entry helpers ---------------------------------

def lb_seed_paid(api, active_customers: List[dict]) -> dict:
    """Seed LB_PAID from active (paid) customers: [{"mac": ..., "expiry": ...}].

    Only currently-online, BYPASSED hosts are added, always with a timeout of
    seconds-to-expiry clamped into [60, 21_000_000] so entries self-clean and
    can never outlive their binding by more than the clamp window.
    """
    report: dict = {"steps": [], "success": True,
                    "active_customers_with_mac": len(active_customers),
                    "added": [], "skipped": []}
    hosts = _rd(api, "/ip/hotspot/host/print",
                ["mac-address", "address", "bypassed"])
    by_mac = {(h.get("mac-address") or "").upper(): h for h in hosts}
    al = _rd(api, "/ip/firewall/address-list/print", ["list", "address"])
    have = {a.get("address") for a in al if a.get("list") == LB_PAID_LIST}
    now = datetime.utcnow()

    for c in active_customers:
        mac = (c.get("mac") or "").upper()
        if not mac:
            continue
        h = by_mac.get(mac)
        if not h:
            report["skipped"].append({"mac": mac, "why": "not currently online"})
            continue
        if h.get("bypassed") != "true":
            report["skipped"].append({"mac": mac, "why": "host not bypassed (no binding?)"})
            continue
        ip = h.get("address")
        if ip in have:
            report["skipped"].append({"mac": mac, "why": "already in LB_PAID"})
            continue
        secs = lb_paid_timeout_seconds(c.get("expiry"), now=now)
        if secs is None:
            report["skipped"].append({"mac": mac, "why": "no usable expiry"})
            continue
        r = api.send_command("/ip/firewall/address-list/add", {
            "list": LB_PAID_LIST, "address": ip, "timeout": f"{secs}s",
            "comment": f"PAID:{mac}",
        })
        ok = bool(r.get("success"))
        report["added"].append({"mac": mac, "ip": ip, "timeout_s": secs, "ok": ok})
        _step(report, f"lb_paid.add.{ip}", ok,
              None if ok else r.get("error"))
        if ok:
            have.add(ip)
    return report


def lb_seed_static_paid(api, active_customers: List[dict]) -> dict:
    """Restore static subscribers after reboot, using owned bypass bindings.

    Static customers need neither a hotspot MAC nor a currently-online host.
    Their exact IP/customer binding is the authority; an unbypassed host at that
    IP blocks seeding. Entries always expire and renewals update their timeout.
    """
    from app.services.static_ip import normalize_static_ip

    prefix = "ISP_BILLING_STATIC_PAID:"
    report = {"steps": [], "success": True, "added": [], "updated": [],
              "removed": [], "skipped": []}
    snapshots = []
    for path, props in [
        ("/ip/hotspot/ip-binding/print", ["address", "type", "disabled", "comment"]),
        ("/ip/hotspot/host/print", ["address", "bypassed"]),
        ("/ip/firewall/address-list/print", [".id", "list", "address", "comment", "timeout"]),
    ]:
        result = api.send_command_optimized(path, proplist=props)
        if not result.get("success"):
            _step(report, path, False, result.get("error"))
            return report  # A failed read is not an empty authoritative table.
        snapshots.append(result.get("data") or [])
    bindings, hosts, address_lists = snapshots
    entries = [a for a in address_lists if a.get("list") == LB_PAID_LIST]
    now = datetime.utcnow()
    eligible = {}
    for customer in active_customers:
        ip = normalize_static_ip(customer.get("static_ip"))
        cid = customer.get("id")
        expiry = customer.get("expiry")
        remaining = int((expiry - now).total_seconds()) if isinstance(expiry, datetime) else 0
        if not ip or not cid or remaining <= 0:
            report["skipped"].append({"id": cid, "why": "no usable IP or expiry"})
            continue
        secs = min(LB_PAID_MAX_TIMEOUT_SECONDS, remaining)
        matching = [b for b in bindings if b.get("address") == ip]
        if (len(matching) != 1 or matching[0].get("type") != "bypassed"
                or matching[0].get("disabled") == "true"
                or not matching[0].get("comment", "").startswith("STATIC:")
                or not matching[0].get("comment", "").endswith(f"(cust {cid})")):
            report["skipped"].append({"id": cid, "why": "no unique owned enabled bypass binding"})
            continue
        if any(h.get("address") == ip and h.get("bypassed") != "true" for h in hosts):
            report["skipped"].append({"id": cid, "why": "host not bypassed"})
            continue
        eligible[ip] = (customer, secs)

    # Only this helper's entries are removed by reconciliation; hotspot entries
    # remain owned by their existing lifecycle. Disabling/deleting a static
    # binding also removes its LB entry synchronously in static_ip.py.
    for entry in entries:
        if entry.get("comment", "").startswith(prefix) and entry.get("address") not in eligible:
            result = api.send_command("/ip/firewall/address-list/remove", {".id": entry[".id"]})
            ok = bool(result.get("success"))
            _step(report, f"lb_static.remove.{entry.get('address')}", ok, result.get("error"))
            if ok:
                report["removed"].append(entry["address"])

    for ip, (customer, secs) in eligible.items():
        # Router calls can be slow: never extend access by the time spent
        # processing the preceding customers in this batch.
        secs = min(LB_PAID_MAX_TIMEOUT_SECONDS,
                   int((customer["expiry"] - datetime.utcnow()).total_seconds()))
        if secs <= 0:
            continue
        comment = f"{prefix}{customer['id']}:{customer['expiry'].isoformat()}"
        existing = [e for e in entries if e.get("address") == ip]
        if existing and all(e.get("comment") == comment and e.get("timeout") for e in existing):
            continue
        args = {"timeout": f"{secs}s", "comment": comment}
        if existing:
            for entry in existing:
                result = api.send_command("/ip/firewall/address-list/set", {".id": entry[".id"], **args})
                ok = bool(result.get("success"))
                _step(report, f"lb_static.update.{ip}", ok, result.get("error"))
                if ok:
                    report["updated"].append(ip)
        else:
            result = api.send_command("/ip/firewall/address-list/add",
                                      {"list": LB_PAID_LIST, "address": ip, **args})
            ok = bool(result.get("success"))
            _step(report, f"lb_static.add.{ip}", ok, result.get("error"))
            if ok:
                report["added"].append(ip)
    return report


def lb_add_paid_entry(api, mac_address: str, expiry: Any) -> dict:
    """Best-effort single LB_PAID add for a just-provisioned bypassed customer.

    NEVER raises — a paid customer missing from LB_PAID just doesn't balance,
    which is benign; a provisioning failure over this would not be.
    """
    try:
        mac = (mac_address or "").upper()
        secs = lb_paid_timeout_seconds(expiry)
        if secs is None:
            return {"ok": False, "reason": "no usable expiry"}
        hosts = _rd(api, "/ip/hotspot/host/print",
                    ["mac-address", "address", "bypassed"])
        host = next((h for h in hosts
                     if (h.get("mac-address") or "").upper() == mac), None)
        if not host:
            return {"ok": False, "reason": "hotspot host not found (client offline?)"}
        if host.get("bypassed") != "true":
            return {"ok": False, "reason": "host not bypassed"}
        ip = host.get("address")
        al = _rd(api, "/ip/firewall/address-list/print", ["list", "address"])
        if any(a.get("list") == LB_PAID_LIST and a.get("address") == ip for a in al):
            return {"ok": True, "skipped": "already in LB_PAID", "ip": ip}
        r = api.send_command("/ip/firewall/address-list/add", {
            "list": LB_PAID_LIST, "address": ip, "timeout": f"{secs}s",
            "comment": f"PAID:{mac}",
        })
        if r.get("success"):
            return {"ok": True, "ip": ip, "timeout_s": secs}
        return {"ok": False, "reason": r.get("error") or "add failed"}
    except Exception as exc:  # pragma: no cover - defensive
        logger.warning("[LB] lb_add_paid_entry failed for %s: %s", mac_address, exc)
        return {"ok": False, "reason": str(exc)}


def lb_remove_paid_entry(api, client_ip: str) -> dict:
    """Best-effort removal of the LB_PAID entry for *client_ip*. NEVER raises."""
    try:
        if not client_ip:
            return {"ok": False, "reason": "no client ip"}
        al = _rd(api, "/ip/firewall/address-list/print", [".id", "list", "address"])
        removed = 0
        for entry in al:
            if entry.get("list") == LB_PAID_LIST and entry.get("address") == client_ip:
                r = api.send_command("/ip/firewall/address-list/remove",
                                     {".id": entry[".id"]})
                if r.get("success"):
                    removed += 1
        return {"ok": True, "removed": removed}
    except Exception as exc:  # pragma: no cover - defensive
        logger.warning("[LB] lb_remove_paid_entry failed for %s: %s", client_ip, exc)
        return {"ok": False, "reason": str(exc)}
