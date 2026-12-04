"""Complete Cisco IOS device configuration exporter for Batfish-ready snapshots."""

from __future__ import annotations

import ipaddress
import json
from collections import defaultdict
from datetime import date
from pathlib import Path
from typing import Any

SUPPORTED_PROTOCOLS = {"ip", "tcp", "udp", "icmp"}
EXPLICIT_DEFAULT_DENY_SEQ = 999999

# Deterministic zone-to-firewall Layer 3 attachment map (every zone subnet owned by one firewall)
ZONE_OWNERSHIP: dict[str, tuple[str, str, bool]] = {
    # zone_id: (firewall_id, interface_name, apply_inbound_acl)
    "EMPLOYEE": ("FW-01", "GigabitEthernet0/0", True),
    "DMZ": ("FW-01", "GigabitEthernet0/1", True),
    "GUEST": ("FW-02", "GigabitEthernet0/0", True),
    "DATABASE": ("FW-02", "GigabitEthernet0/1", False),
    "SERVER": ("FW-02", "GigabitEthernet0/2", False),
    "BRANCH": ("FW-03", "GigabitEthernet0/0", True),
    "MANAGEMENT": ("FW-04", "GigabitEthernet0/0", False),
    "BACKUP": ("FW-05", "GigabitEthernet0/0", True),
}

# Deterministic /30 inter-firewall transit links forming a connected OSPF area 0 backbone
# tuple: (link_id, fw_a, intf_a, ip_a, acl_in_a, fw_b, intf_b, ip_b, acl_in_b, subnet)
TRANSIT_LINKS: list[tuple[str, str, str, str, bool, str, str, str, bool, str]] = [
    (
        "TRANSIT-01",
        "FW-01",
        "GigabitEthernet0/10",
        "172.16.0.1",
        False,
        "FW-02",
        "GigabitEthernet0/10",
        "172.16.0.2",
        False,
        "172.16.0.0/30",
    ),
    (
        "TRANSIT-02",
        "FW-02",
        "GigabitEthernet0/11",
        "172.16.0.5",
        False,
        "FW-03",
        "GigabitEthernet0/10",
        "172.16.0.6",
        True,
        "172.16.0.4/30",
    ),
    (
        "TRANSIT-03",
        "FW-02",
        "GigabitEthernet0/12",
        "172.16.0.9",
        True,
        "FW-04",
        "GigabitEthernet0/10",
        "172.16.0.10",
        False,
        "172.16.0.8/30",
    ),
    (
        "TRANSIT-04",
        "FW-04",
        "GigabitEthernet0/11",
        "172.16.0.13",
        False,
        "FW-05",
        "GigabitEthernet0/10",
        "172.16.0.14",
        False,
        "172.16.0.12/30",
    ),
    (
        "TRANSIT-05",
        "FW-03",
        "GigabitEthernet0/11",
        "172.16.0.17",
        False,
        "FW-04",
        "GigabitEthernet0/12",
        "172.16.0.18",
        True,
        "172.16.0.16/30",
    ),
]


def _wildcard(cidr: str) -> tuple[str, str]:
    network = ipaddress.ip_network(cidr, strict=True)
    if not isinstance(network, ipaddress.IPv4Network):
        raise ValueError(f"Cisco IOS exporter supports IPv4 only: {cidr}")
    return str(network.network_address), str(network.hostmask)


def _address(cidr: str) -> str:
    address, wildcard = _wildcard(cidr)
    if wildcard == "0.0.0.0":
        return f"host {address}"
    if wildcard == "255.255.255.255":
        return "any"
    return f"{address} {wildcard}"


def render_acl(
    acl_name: str,
    rules: list[dict[str, Any]],
    *,
    include_explicit_default_deny: bool = True,
) -> str:
    """Render ordered enabled rules (including enabled temporary rules with remarks)."""
    lines = [f"ip access-list extended {acl_name}"]
    for rule in sorted(rules, key=lambda item: int(item["sequence_number"])):
        if not rule["enabled"]:
            raise ValueError(f"Disabled rule cannot be rendered: {rule['rule_id']}")

        protocol = str(rule["protocol"]).lower()
        if protocol not in SUPPORTED_PROTOCOLS:
            raise ValueError(f"Unsupported protocol {protocol}: {rule['rule_id']}")

        start = rule.get("destination_port_start")
        end = rule.get("destination_port_end")
        if protocol not in {"tcp", "udp"} and (start is not None or end is not None):
            raise ValueError(f"Ports are unsupported for {protocol}: {rule['rule_id']}")
        if (start is None) != (end is None):
            raise ValueError(f"Incomplete destination port range: {rule['rule_id']}")

        if rule.get("temporary"):
            exp = rule.get("expiration_date") or "unspecified"
            lines.append(
                f" remark TEMPORARY_RULE {rule['rule_id']} expires {exp} "
                "(calendar expiry not enforced by IOS ACL)"
            )

        source = _address(str(rule["source_cidr"]))
        destination = _address(str(rule["destination_cidr"]))
        line = (
            f" {int(rule['sequence_number'])} {str(rule['action']).lower()} "
            f"{protocol} {source} {destination}"
        )
        if start is not None and end is not None and (int(start), int(end)) != (1, 65535):
            if int(start) == int(end):
                line += f" eq {int(start)}"
            else:
                line += f" range {int(start)} {int(end)}"
        lines.append(line)

    if include_explicit_default_deny:
        lines.append(" remark Explicit default deny")
        lines.append(f" {EXPLICIT_DEFAULT_DENY_SEQ} deny ip any any")
    return "\n".join(lines) + "\n"


def _render_device_config(
    firewall: dict[str, Any],
    fw_index: int,
    acls_by_direction: dict[str, tuple[str, list[dict[str, Any]]]],
    zone_map: dict[str, dict[str, Any]],
) -> tuple[str, list[dict[str, Any]]]:
    """Render a full Batfish-valid Cisco IOS configuration for one synthetic firewall."""
    fw_id = str(firewall["firewall_id"])
    fw_name = str(firewall.get("name", fw_id))
    location = str(firewall.get("location", "Synthetic"))
    router_id = f"172.16.255.{fw_index}"

    inbound_acl_name = acls_by_direction["inbound"][0] if "inbound" in acls_by_direction else None
    outbound_acl_name = (
        acls_by_direction["outbound"][0] if "outbound" in acls_by_direction else None
    )

    lines = [
        f"! Synthetic Cisco IOS configuration for {fw_id} ({fw_name}, {location})",
        "! Read-only synthetic model for Batfish verification; not for production deployment.",
        "version 15.2",
        "service timestamps debug datetime msec",
        "service timestamps log datetime msec",
        "!",
        f"hostname {fw_id}",
        "!",
        "ip routing",
        "!",
        "interface Loopback0",
        f" description Router ID for {fw_id}",
        f" ip address {router_id} 255.255.255.255",
        "!",
    ]

    attachments: list[dict[str, Any]] = []
    active_ospf_interfaces: list[str] = []
    ospf_networks: list[tuple[str, str]] = [(router_id, "0.0.0.0")]

    # Zone-facing Layer 3 interfaces
    for zone_id, (owner_fw, intf_name, apply_in) in ZONE_OWNERSHIP.items():
        if owner_fw != fw_id or zone_id not in zone_map:
            continue
        zone = zone_map[zone_id]
        net = ipaddress.IPv4Network(str(zone["cidr"]), strict=True)
        gateway_ip = str(net.network_address + 1)
        lines.extend(
            [
                f"interface {intf_name}",
                f" description Zone {zone_id} ({zone['cidr']})",
                f" ip address {gateway_ip} {net.netmask}",
            ]
        )
        if apply_in and inbound_acl_name:
            lines.append(f" ip access-group {inbound_acl_name} in")
            attachments.append(
                {
                    "firewall_id": fw_id,
                    "interface": intf_name,
                    "zone_id": zone_id,
                    "acl_id": inbound_acl_name,
                    "direction": "in",
                }
            )
        lines.extend([" no shutdown", "!"])
        ospf_networks.append((str(net.network_address), str(net.hostmask)))

    # Dedicated outbound service interface when outbound ACL rules exist on this firewall
    if outbound_acl_name:
        egress_net = ipaddress.IPv4Network(f"172.16.{100 + fw_index}.0/30", strict=True)
        egress_ip = str(egress_net.network_address + 1)
        lines.extend(
            [
                "interface GigabitEthernet0/9",
                f" description Outbound policy enforcement segment for {fw_id}",
                f" ip address {egress_ip} {egress_net.netmask}",
                f" ip access-group {outbound_acl_name} out",
                " no shutdown",
                "!",
            ]
        )
        attachments.append(
            {
                "firewall_id": fw_id,
                "interface": "GigabitEthernet0/9",
                "zone_id": "EGRESS_POLICY",
                "acl_id": outbound_acl_name,
                "direction": "out",
            }
        )
        ospf_networks.append((str(egress_net.network_address), str(egress_net.hostmask)))

    # Inter-firewall L3 transit interfaces
    for link_id, fw_a, intf_a, ip_a, acl_a, fw_b, intf_b, ip_b, acl_b, subnet in TRANSIT_LINKS:
        if fw_id == fw_a:
            intf, local_ip, peer_fw, apply_in = intf_a, ip_a, fw_b, acl_a
        elif fw_id == fw_b:
            intf, local_ip, peer_fw, apply_in = intf_b, ip_b, fw_a, acl_b
        else:
            continue
        tnet = ipaddress.IPv4Network(subnet, strict=True)
        lines.extend(
            [
                f"interface {intf}",
                f" description Transit {link_id} to {peer_fw}",
                f" ip address {local_ip} {tnet.netmask}",
                " ip ospf network point-to-point",
            ]
        )
        if apply_in and inbound_acl_name:
            lines.append(f" ip access-group {inbound_acl_name} in")
            attachments.append(
                {
                    "firewall_id": fw_id,
                    "interface": intf,
                    "zone_id": f"TRANSIT:{peer_fw}",
                    "acl_id": inbound_acl_name,
                    "direction": "in",
                }
            )
        lines.extend([" no shutdown", "!"])
        active_ospf_interfaces.append(intf)
        ospf_networks.append((str(tnet.network_address), str(tnet.hostmask)))

    # OSPF routing across all zones and transit links
    lines.extend(
        [
            "router ospf 1",
            f" router-id {router_id}",
            " passive-interface default",
        ]
    )
    for intf in sorted(active_ospf_interfaces):
        lines.append(f" no passive-interface {intf}")
    for net_addr, wildcard in sorted(set(ospf_networks)):
        lines.append(f" network {net_addr} {wildcard} area 0")
    lines.append("!")

    # Extended ACL definitions
    for direction in ("inbound", "outbound"):
        if direction not in acls_by_direction:
            continue
        acl_name, acl_rules = acls_by_direction[direction]
        lines.append(render_acl(acl_name, acl_rules, include_explicit_default_deny=True).rstrip())
        lines.append("!")

    lines.append("end")
    return "\n".join(lines) + "\n", attachments


def export_dataset(
    rules: list[dict[str, Any]],
    firewalls: list[dict[str, Any]],
    output_dir: Path,
    assessment_date: date,
    dataset_id: str,
    zones: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Write Batfish-ready Cisco IOS device configs under configs/ plus export_manifest.json."""
    output_dir.mkdir(parents=True, exist_ok=True)
    configs_dir = output_dir / "configs"
    configs_dir.mkdir(parents=True, exist_ok=True)

    # Remove legacy top-level .cfg files so Batfish sees only the clean configs/ snapshot layout
    for stale_cfg in output_dir.glob("*.cfg"):
        stale_cfg.unlink()

    firewall_ids = {str(firewall["firewall_id"]) for firewall in firewalls}
    grouped: dict[tuple[str, str], tuple[str, list[dict[str, Any]]]] = {}
    unsupported: list[dict[str, str]] = []
    temporary_exported: list[dict[str, Any]] = []

    temp_buckets: dict[tuple[str, str, str], list[dict[str, Any]]] = defaultdict(list)
    for rule in rules:
        firewall_id = str(rule["firewall_id"])
        if firewall_id not in firewall_ids:
            raise ValueError(f"Rule references unknown firewall: {rule['rule_id']}")
        if not rule["enabled"]:
            unsupported.append(
                {"rule_id": str(rule["rule_id"]), "reason": "disabled_rule_not_exported"}
            )
            continue
        direction = str(rule["direction"]).lower()
        if direction not in {"inbound", "outbound"}:
            unsupported.append(
                {"rule_id": str(rule["rule_id"]), "reason": "unsupported_direction"}
            )
            continue
        if rule.get("temporary"):
            temporary_exported.append(
                {
                    "rule_id": str(rule["rule_id"]),
                    "firewall_id": firewall_id,
                    "acl_id": str(rule["acl_id"]),
                    "expiration_date": rule.get("expiration_date"),
                    "calendar_expiry_enforced_by_acl": False,
                }
            )
        temp_buckets[(firewall_id, direction, str(rule["acl_id"]))].append(rule)

    for (fw_id, direction, acl_id), bucket_rules in sorted(temp_buckets.items()):
        grouped[(fw_id, direction)] = (acl_id, bucket_rules)

    default_zones = zones or [
        {"zone_id": "EMPLOYEE", "cidr": "10.10.0.0/16"},
        {"zone_id": "SERVER", "cidr": "10.20.0.0/16"},
        {"zone_id": "DATABASE", "cidr": "10.30.0.0/16"},
        {"zone_id": "DMZ", "cidr": "10.40.0.0/16"},
        {"zone_id": "MANAGEMENT", "cidr": "10.50.0.0/16"},
        {"zone_id": "BACKUP", "cidr": "10.60.0.0/16"},
        {"zone_id": "GUEST", "cidr": "10.70.0.0/16"},
        {"zone_id": "BRANCH", "cidr": "10.80.0.0/16"},
    ]
    zone_map = {str(z["zone_id"]): z for z in default_zones}

    exported_files: list[str] = []
    all_attachments: list[dict[str, Any]] = []
    ordered_firewalls = sorted(firewalls, key=lambda item: str(item["firewall_id"]))
    for fw_index, firewall in enumerate(ordered_firewalls, start=1):
        fw_id = str(firewall["firewall_id"])
        fw_acls: dict[str, tuple[str, list[dict[str, Any]]]] = {}
        for direction in ("inbound", "outbound"):
            if (fw_id, direction) in grouped:
                fw_acls[direction] = grouped[(fw_id, direction)]
        config_text, attachments = _render_device_config(firewall, fw_index, fw_acls, zone_map)
        config_path = configs_dir / f"{fw_id}.cfg"
        config_path.write_text(config_text, encoding="utf-8", newline="\n")
        exported_files.append(f"configs/{config_path.name}")
        all_attachments.extend(attachments)

    manifest = {
        "dataset_id": dataset_id,
        "export_format": "cisco_ios_device_snapshot",
        "snapshot_layout": "configs",
        "assessment_date": assessment_date.isoformat(),
        "verification_status": "unverified",
        "verification_note": (
            "Complete Cisco IOS device configs with interfaces, OSPF routing, ACL "
            "attachments, and explicit default deny; run Batfish in FPI to verify."
        ),
        "routing_protocol": "ospf_area_0",
        "default_action": "deny",
        "explicit_default_deny_sequence": EXPLICIT_DEFAULT_DENY_SEQ,
        "interface_attachment": "modelled_and_exported",
        "exported_files": exported_files,
        "acl_attachments": all_attachments,
        "zone_ownership": {
            zone_id: {"firewall_id": fw_id, "interface": intf}
            for zone_id, (fw_id, intf, _) in sorted(ZONE_OWNERSHIP.items())
            if zone_id in zone_map
        },
        "transit_links": [
            {
                "link_id": link_id,
                "source_firewall": fw_a,
                "source_interface": intf_a,
                "target_firewall": fw_b,
                "target_interface": intf_b,
                "subnet": subnet,
            }
            for link_id, fw_a, intf_a, _, _, fw_b, intf_b, _, _, subnet in TRANSIT_LINKS
        ],
        "temporary_rules_exported": temporary_exported,
        "unsupported_cases": unsupported,
    }
    (output_dir / "export_manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    return manifest
