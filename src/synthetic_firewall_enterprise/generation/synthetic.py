"""Deterministic, local-first synthetic dataset generation."""

from __future__ import annotations

import csv
import hashlib
import ipaddress
import json
import random
from collections import defaultdict
from datetime import date, datetime, timedelta
from pathlib import Path
from typing import Any

import pandas as pd
import yaml

from synthetic_firewall_enterprise.adapters.cisco_ios import (
    TRANSIT_LINKS,
    ZONE_OWNERSHIP,
    export_dataset,
)

PROBLEM_CATEGORIES = {
    "P01": "Duplicate rules",
    "P02": "Redundant rules",
    "P03": "Fully shadowed rules",
    "P04": "Partially shadowed rules",
    "P05": "Conflicting rules",
    "P06": "Unused rules",
    "P07": "Overly permissive rules",
    "P08": "Obsolete rules",
    "P09": "Segmentation violations",
    "P10": "Cross-firewall inconsistencies",
    "P11": "Expired temporary rules",
    "P12": "Governance failures",
}

RULE_FIELDS = [
    "rule_id",
    "firewall_id",
    "acl_id",
    "direction",
    "sequence_number",
    "source_cidr",
    "destination_cidr",
    "protocol",
    "destination_port_start",
    "destination_port_end",
    "action",
    "enabled",
    "business_justification",
    "application_id",
    "owner",
    "created_date",
    "last_review_date",
    "temporary",
    "expiration_date",
    "security_policy_id",
]

FIREWALL_FIELDS = [
    "firewall_id",
    "name",
    "location",
    "vendor",
    "platform",
    "environment",
    "enabled",
]
ZONE_FIELDS = ["zone_id", "name", "cidr", "trust_level", "description"]
APPLICATION_FIELDS = [
    "application_id",
    "name",
    "owner",
    "criticality",
    "data_classification",
    "status",
]
ASSET_FIELDS = [
    "asset_id",
    "name",
    "zone_id",
    "cidr",
    "application_id",
    "owner",
    "criticality",
    "status",
]

APPLICATION_NAMES = [
    "Identity Services",
    "Employee Portal",
    "Finance Ledger",
    "Customer API",
    "Document Store",
    "Monitoring",
    "Build Service",
    "Messaging",
    "Directory",
    "Analytics",
    "Payroll",
    "Legacy Billing",
    "Retired Archive",
    "Backup Coordinator",
    "Branch Operations",
    "Public Web",
    "Data Exchange",
    "Reporting",
    "Patch Service",
    "Inventory",
    "Disaster Recovery",
    "Secure Transfer",
    "Secrets Service",
    "Audit Store",
    "Network Management",
]

REFERENCE_RULE_SPECS: list[dict[str, Any]] = [
    # Explicit fixture cases. Labels and expected outcomes live only in ground truth.
    {
        "fw": "FW-01",
        "src": "10.10.0.0/16",
        "dst": "10.20.0.0/16",
        "proto": "tcp",
        "ports": (443, 443),
        "action": "permit",
        "app": 2,
        "why": "Approved broad HTTPS access for employee applications.",
    },
    {
        "fw": "FW-01",
        "src": "10.10.0.0/16",
        "dst": "10.20.0.0/16",
        "proto": "tcp",
        "ports": (443, 443),
        "action": "permit",
        "app": 2,
        "why": "Approved broad HTTPS access for employee applications.",
    },
    {
        "fw": "FW-01",
        "src": "10.10.0.0/16",
        "dst": "10.20.0.0/16",
        "proto": "tcp",
        "ports": (8443, 8443),
        "action": "permit",
        "app": 4,
        "why": "Finance API access.",
    },
    {
        "fw": "FW-01",
        "src": "10.10.20.0/24",
        "dst": "10.20.20.0/24",
        "proto": "tcp",
        "ports": (8443, 8443),
        "action": "permit",
        "app": 4,
        "why": "Finance API access for a managed subnet.",
    },
    {
        "fw": "FW-01",
        "src": "10.10.30.0/24",
        "dst": "10.20.30.0/24",
        "proto": "tcp",
        "ports": (22, 22),
        "action": "deny",
        "app": 25,
        "why": "Administrative SSH is not permitted from this subnet.",
    },
    {
        "fw": "FW-01",
        "src": "10.10.30.8/32",
        "dst": "10.20.30.8/32",
        "proto": "tcp",
        "ports": (22, 22),
        "action": "deny",
        "app": 25,
        "why": "Administrative SSH is not permitted from this host.",
    },
    {
        "fw": "FW-01",
        "src": "10.10.31.0/25",
        "dst": "10.20.31.0/24",
        "proto": "tcp",
        "ports": (9443, 9443),
        "action": "deny",
        "app": 6,
        "why": "Unapproved monitoring access is denied.",
    },
    {
        "fw": "FW-01",
        "src": "10.10.31.0/24",
        "dst": "10.20.31.0/24",
        "proto": "tcp",
        "ports": (9443, 9443),
        "action": "permit",
        "app": 6,
        "why": "Monitoring collectors use the registered endpoint.",
    },
    {
        "fw": "FW-01",
        "src": "10.10.40.128/25",
        "dst": "10.20.40.128/25",
        "proto": "udp",
        "ports": (53, 53),
        "action": "permit",
        "app": 9,
        "why": "Directory name resolution for the managed host segment.",
    },
    {
        "fw": "FW-01",
        "src": "10.10.40.0/24",
        "dst": "10.20.40.0/24",
        "proto": "udp",
        "ports": (53, 53),
        "action": "deny",
        "app": 9,
        "why": "Restricted hosts must not use this resolver.",
    },
    {
        "fw": "FW-01",
        "src": "10.10.51.11/32",
        "dst": "10.20.51.11/32",
        "proto": "tcp",
        "ports": (9010, 9010),
        "action": "permit",
        "app": 18,
        "why": "Historical reporting service access.",
    },
    {
        "fw": "FW-05",
        "src": "0.0.0.0/0",
        "dst": "0.0.0.0/0",
        "proto": "ip",
        "ports": (None, None),
        "action": "permit",
        "app": 16,
        "why": "Emergency rule retained for risk review.",
    },
    {
        "fw": "FW-02",
        "src": "10.50.0.0/16",
        "dst": "10.20.0.0/16",
        "proto": "ip",
        "ports": (None, None),
        "action": "permit",
        "app": 25,
        "why": "Approved network administration exception.",
        "policy": "POL-EXCEPTION",
    },
    {
        "fw": "FW-01",
        "src": "10.10.60.0/24",
        "dst": "10.20.60.0/24",
        "proto": "tcp",
        "ports": (8080, 8080),
        "action": "permit",
        "app": 13,
        "why": "Legacy billing transition access.",
    },
    {
        "fw": "FW-02",
        "src": "10.70.0.0/16",
        "dst": "10.30.0.0/16",
        "proto": "tcp",
        "ports": (5432, 5432),
        "action": "permit",
        "app": 3,
        "why": "Temporary integration path pending redesign.",
    },
    {
        "fw": "FW-01",
        "src": "10.10.50.0/24",
        "dst": "10.20.50.0/24",
        "proto": "tcp",
        "ports": (443, 443),
        "action": "permit",
        "app": 4,
        "why": "Approved customer API access.",
        "policy": "POL-CUSTOMER-API",
    },
    {
        "fw": "FW-02",
        "src": "10.10.50.0/24",
        "dst": "10.20.50.0/24",
        "proto": "tcp",
        "ports": (443, 443),
        "action": "deny",
        "app": 4,
        "why": "Customer API access is denied by the internal policy.",
        "policy": "POL-CUSTOMER-API",
    },
    {
        "fw": "FW-01",
        "src": "10.10.70.0/24",
        "dst": "10.20.70.0/24",
        "proto": "tcp",
        "ports": (9444, 9444),
        "action": "permit",
        "app": 21,
        "why": "Temporary recovery path from the previous release.",
        "temporary": True,
        "expires": "2026-11-30",
    },
    {
        "fw": "FW-01",
        "src": "10.10.80.0/24",
        "dst": "10.20.80.0/24",
        "proto": "tcp",
        "ports": (9445, 9445),
        "action": "permit",
        "app": 12,
        "why": "",
        "owner": "",
        "review": "2024-01-01",
    },
    {
        "fw": "FW-01",
        "src": "10.10.130.0/24",
        "dst": "10.20.130.0/24",
        "proto": "tcp",
        "ports": (7500, 7500),
        "action": "permit",
        "app": 5,
        "why": "Document storage service access.",
    },
    {
        "fw": "FW-01",
        "src": "10.10.130.0/24",
        "dst": "10.20.130.0/24",
        "proto": "tcp",
        "ports": (7501, 7501),
        "action": "permit",
        "app": 5,
        "why": "Separate documented service on the same hosts.",
    },
    {
        "fw": "FW-01",
        "src": "10.10.140.0/25",
        "dst": "10.20.140.0/24",
        "proto": "tcp",
        "ports": (7502, 7502),
        "action": "permit",
        "app": 5,
        "why": "Managed half-subnet access.",
    },
    {
        "fw": "FW-01",
        "src": "10.10.140.0/24",
        "dst": "10.20.140.0/24",
        "proto": "tcp",
        "ports": (7502, 7502),
        "action": "permit",
        "app": 5,
        "why": "Broad access also serves the unmanaged half-subnet.",
    },
    {
        "fw": "FW-01",
        "src": "10.10.150.0/24",
        "dst": "10.20.150.0/24",
        "proto": "tcp",
        "ports": (7503, 7503),
        "action": "deny",
        "app": 25,
        "why": "First isolated deny example.",
    },
    {
        "fw": "FW-01",
        "src": "10.10.151.0/24",
        "dst": "10.20.151.0/24",
        "proto": "tcp",
        "ports": (7503, 7503),
        "action": "permit",
        "app": 5,
        "why": "Disjoint permitted service; no conflict with the preceding rule.",
    },
    {
        "fw": "FW-01",
        "src": "10.10.160.0/24",
        "dst": "10.20.160.0/24",
        "proto": "udp",
        "ports": (7504, 7504),
        "action": "permit",
        "app": 9,
        "why": "Resolver service on all registered hosts.",
    },
    {
        "fw": "FW-01",
        "src": "10.10.160.128/25",
        "dst": "10.20.160.128/25",
        "proto": "udp",
        "ports": (7504, 7504),
        "action": "permit",
        "app": 9,
        "why": "Same resolver service for a restricted host segment.",
    },
    {
        "fw": "FW-01",
        "src": "10.10.170.0/24",
        "dst": "10.20.170.0/24",
        "proto": "tcp",
        "ports": (7505, 7505),
        "action": "permit",
        "app": 18,
        "why": "Telemetry is unavailable for this service during the fixture window.",
    },
    {
        "fw": "FW-01",
        "src": "10.10.171.0/24",
        "dst": "10.20.171.0/24",
        "proto": "tcp",
        "ports": (7506, 7506),
        "action": "permit",
        "app": 18,
        "why": "Reporting service with recorded activity.",
    },
    {
        "fw": "FW-01",
        "src": "10.10.172.0/24",
        "dst": "10.20.172.0/24",
        "proto": "tcp",
        "ports": (7507, 7507),
        "action": "permit",
        "app": 10,
        "why": "Current analytics service access.",
    },
    {
        "fw": "FW-03",
        "src": "10.10.180.0/24",
        "dst": "10.20.180.0/24",
        "proto": "tcp",
        "ports": (7508, 7508),
        "action": "permit",
        "app": 5,
        "why": "Matching service policy on the branch path.",
        "policy": "POL-CONSISTENT",
    },
    {
        "fw": "FW-04",
        "src": "10.10.180.0/24",
        "dst": "10.20.180.0/24",
        "proto": "tcp",
        "ports": (7508, 7508),
        "action": "permit",
        "app": 5,
        "why": "Matching service policy on the data center path.",
        "policy": "POL-CONSISTENT",
    },
    {
        "fw": "FW-02",
        "src": "10.60.0.0/16",
        "dst": "10.20.0.0/16",
        "proto": "tcp",
        "ports": (22, 22),
        "action": "permit",
        "app": 21,
        "why": "Approved disaster-recovery administration path.",
        "policy": "POL-DR",
    },
    {
        "fw": "FW-01",
        "src": "10.10.190.0/24",
        "dst": "10.20.190.0/24",
        "proto": "tcp",
        "ports": (7509, 7509),
        "action": "permit",
        "app": 21,
        "why": "Temporary recovery access with an active approval.",
        "temporary": True,
        "expires": "2027-01-31",
    },
    {
        "fw": "FW-01",
        "src": "10.10.191.0/24",
        "dst": "10.20.191.0/24",
        "proto": "tcp",
        "ports": (7510, 7510),
        "action": "permit",
        "app": 5,
        "why": "Approved document access.",
        "owner": "Application-Operations",
        "review": "2026-10-01",
    },
    {
        "fw": "FW-01",
        "src": "10.10.192.0/24",
        "dst": "10.20.192.0/24",
        "proto": "tcp",
        "ports": (7511, 7511),
        "action": "permit",
        "app": 5,
        "why": "Document storage service access.",
    },
    {
        "fw": "FW-01",
        "src": "10.10.193.0/24",
        "dst": "10.20.193.0/24",
        "proto": "tcp",
        "ports": (7512, 7512),
        "action": "permit",
        "app": 5,
        "why": "Document storage service access.",
    },
    {
        "fw": "FW-01",
        "src": "10.10.194.0/24",
        "dst": "10.20.194.0/24",
        "proto": "tcp",
        "ports": (7513, 7513),
        "action": "permit",
        "app": 5,
        "why": "Document storage service access.",
    },
    {
        "fw": "FW-01",
        "src": "10.10.195.0/24",
        "dst": "10.20.195.0/24",
        "proto": "tcp",
        "ports": (7514, 7514),
        "action": "permit",
        "app": 5,
        "why": "Document storage service access.",
    },
    {
        "fw": "FW-01",
        "src": "10.10.196.0/24",
        "dst": "10.20.196.0/24",
        "proto": "tcp",
        "ports": (7515, 7515),
        "action": "permit",
        "app": 5,
        "why": "Document storage service access.",
    },
    {
        "fw": "FW-01",
        "src": "10.10.197.0/24",
        "dst": "10.20.197.0/24",
        "proto": "tcp",
        "ports": (7516, 7516),
        "action": "permit",
        "app": 5,
        "why": "Document storage service access.",
    },
    {
        "fw": "FW-01",
        "src": "10.10.198.0/24",
        "dst": "10.20.198.0/24",
        "proto": "tcp",
        "ports": (7517, 7517),
        "action": "permit",
        "app": 5,
        "why": "Document storage service access.",
    },
    {
        "fw": "FW-01",
        "src": "10.10.199.0/24",
        "dst": "10.20.199.0/24",
        "proto": "tcp",
        "ports": (7518, 7518),
        "action": "permit",
        "app": 5,
        "why": "Document storage service access.",
    },
    {
        "fw": "FW-01",
        "src": "10.10.200.0/24",
        "dst": "10.20.200.0/24",
        "proto": "tcp",
        "ports": (7519, 7519),
        "action": "permit",
        "app": 5,
        "why": "Document storage service access.",
    },
    {
        "fw": "FW-02",
        "src": "10.10.210.0/24",
        "dst": "10.20.210.0/24",
        "proto": "tcp",
        "ports": (7520, 7520),
        "action": "permit",
        "app": 5,
        "why": "Reference fixture service flow.",
    },
    {
        "fw": "FW-02",
        "src": "10.10.211.0/24",
        "dst": "10.20.211.0/24",
        "proto": "tcp",
        "ports": (7521, 7521),
        "action": "deny",
        "app": 25,
        "why": "Reference fixture deny control.",
    },
    {
        "fw": "FW-03",
        "src": "10.10.212.0/24",
        "dst": "10.20.212.0/24",
        "proto": "udp",
        "ports": (7522, 7522),
        "action": "permit",
        "app": 9,
        "why": "Reference fixture resolver flow.",
    },
    {
        "fw": "FW-03",
        "src": "10.10.213.0/24",
        "dst": "10.20.213.0/24",
        "proto": "tcp",
        "ports": (7523, 7523),
        "action": "permit",
        "app": 10,
        "why": "Reference fixture analytics flow.",
    },
    {
        "fw": "FW-04",
        "src": "10.10.214.0/24",
        "dst": "10.20.214.0/24",
        "proto": "tcp",
        "ports": (7524, 7524),
        "action": "permit",
        "app": 14,
        "why": "Reference fixture backup-service flow.",
    },
    {
        "fw": "FW-04",
        "src": "10.10.215.0/24",
        "dst": "10.20.215.0/24",
        "proto": "tcp",
        "ports": (7525, 7525),
        "action": "deny",
        "app": 25,
        "why": "Reference fixture deny control.",
    },
]


def _read_config(config_path: Path) -> dict[str, Any]:
    with config_path.open(encoding="utf-8") as file:
        config = yaml.safe_load(file)
    if not isinstance(config, dict):
        raise ValueError("Simulation configuration must be a YAML mapping.")
    simulation = config.get("simulation")
    if not isinstance(simulation, dict):
        raise ValueError("Configuration is missing the simulation mapping.")
    required_counts = {
        "seed": int,
        "observation_days": int,
        "firewall_count": int,
        "rule_count": int,
        "application_count": int,
        "asset_count": int,
        "change_request_count": int,
    }
    for field, expected_type in required_counts.items():
        value = simulation.get(field)
        if isinstance(value, bool) or not isinstance(value, expected_type) or value <= 0:
            raise ValueError(f"simulation.{field} must be a positive integer.")
    if simulation["firewall_count"] != len(config.get("firewalls", [])):
        raise ValueError("simulation.firewall_count must match the configured firewalls.")
    if simulation["application_count"] != len(APPLICATION_NAMES):
        raise ValueError(
            "simulation.application_count must match the supported application fixture."
        )
    zones = config.get("zones")
    if not isinstance(zones, dict) or len(zones) != 8:
        raise ValueError("Exactly eight network zones are required.")
    for zone_name, cidr in zones.items():
        network = ipaddress.ip_network(cidr, strict=True)
        if not isinstance(network, ipaddress.IPv4Network):
            raise ValueError(f"Zone {zone_name} must be IPv4.")
    firewall_ids = [str(firewall.get("id", "")) for firewall in config["firewalls"]]
    if len(set(firewall_ids)) != len(firewall_ids) or any(not item for item in firewall_ids):
        raise ValueError("Firewall IDs must be present and unique.")
    try:
        assessment_date = date.fromisoformat(str(simulation["assessment_date"]))
    except (KeyError, ValueError) as error:
        raise ValueError("simulation.assessment_date must be an ISO date.") from error
    if simulation["observation_days"] != 365:
        raise ValueError("The initial synthetic model requires exactly 365 observation days.")
    if simulation["rule_count"] < len(REFERENCE_RULE_SPECS):
        raise ValueError("simulation.rule_count must fit all reference scenario rules.")
    if simulation.get("configuration_format") != "cisco_ios":
        raise ValueError("Only cisco_ios configuration_format is supported.")
    return {**config, "assessment_date": assessment_date}


def _firewalls(config: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        {
            "firewall_id": str(item["id"]),
            "name": str(item["name"]),
            "location": str(item["location"]),
            "vendor": "Cisco",
            "platform": "IOS",
            "environment": "synthetic",
            "enabled": True,
        }
        for item in config["firewalls"]
    ]


def _zones(config: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        {
            "zone_id": str(name),
            "name": str(name).replace("_", " ").title(),
            "cidr": str(cidr),
            "trust_level": (
                "low"
                if name == "GUEST"
                else "high"
                if name in {"DATABASE", "MANAGEMENT"}
                else "medium"
            ),
            "description": f"Synthetic {str(name).replace('_', ' ').lower()} network segment.",
        }
        for name, cidr in config["zones"].items()
    ]


def _applications(count: int) -> list[dict[str, Any]]:
    return [
        {
            "application_id": f"APP-{index:02d}",
            "name": name,
            "owner": f"Team-{index:02d}",
            "criticality": ("high" if index % 4 == 0 else "medium" if index % 2 == 0 else "low"),
            "data_classification": "confidential" if index in {3, 5, 10, 11, 24} else "internal",
            "status": "retired" if index == 13 else "active",
        }
        for index, name in enumerate(APPLICATION_NAMES[:count], start=1)
    ]


def _assets(
    count: int, zones: list[dict[str, Any]], applications: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for index in range(1, count + 1):
        zone = zones[(index - 1) % len(zones)]
        network = ipaddress.ip_network(zone["cidr"])
        address = network.network_address + 100 + index
        application = applications[(index - 1) % len(applications)]
        retired = application["status"] == "retired"
        records.append(
            {
                "asset_id": f"ASSET-{index:04d}",
                "name": f"synthetic-host-{index:04d}",
                "zone_id": zone["zone_id"],
                "cidr": f"{address}/32",
                "application_id": application["application_id"],
                "owner": application["owner"],
                "criticality": application["criticality"],
                "status": "decommissioned" if retired else "active",
            }
        )
    return records


def _manual_rules() -> list[dict[str, Any]]:
    rules = []
    for index, spec in enumerate(REFERENCE_RULE_SPECS, start=1):
        firewall_id = spec["fw"]
        start, end = spec["ports"]
        rules.append(
            {
                "rule_id": f"REF-R{index:03d}",
                "firewall_id": firewall_id,
                "acl_id": f"{firewall_id}-IN",
                "direction": "inbound",
                "sequence_number": index * 10,
                "source_cidr": spec["src"],
                "destination_cidr": spec["dst"],
                "protocol": spec["proto"],
                "destination_port_start": start,
                "destination_port_end": end,
                "action": spec["action"],
                "enabled": spec.get("enabled", True),
                "business_justification": spec.get("why", ""),
                "application_id": f"APP-{spec['app']:02d}",
                "owner": spec.get("owner", "Network-Operations"),
                "created_date": spec.get("created", "2024-01-15"),
                "last_review_date": spec.get("review", "2026-06-01"),
                "temporary": spec.get("temporary", False),
                "expiration_date": spec.get("expires"),
                "security_policy_id": spec.get("policy"),
            }
        )
    return rules


def _enterprise_rules(
    manual_rules: list[dict[str, Any]], config: dict[str, Any]
) -> list[dict[str, Any]]:
    rules = []
    for rule in manual_rules:
        enterprise_rule = dict(rule)
        enterprise_rule["rule_id"] = rule["rule_id"].replace("REF-", "ENT-", 1)
        rules.append(enterprise_rule)

    simulation = config["simulation"]
    rng = random.Random(int(simulation["seed"]))
    firewalls = [str(item["id"]) for item in config["firewalls"]]
    zones = list(config["zones"].items())
    sequences: defaultdict[tuple[str, str], int] = defaultdict(int)
    for rule in rules:
        key = (rule["firewall_id"], rule["direction"])
        sequences[key] = max(sequences[key], int(rule["sequence_number"]))

    filler_count = int(simulation["rule_count"]) - len(rules)
    for index in range(filler_count):
        firewall_id = firewalls[index % len(firewalls)]
        direction = (
            "outbound" if firewall_id == "FW-05" else ("inbound" if index % 2 == 0 else "outbound")
        )
        key = (firewall_id, direction)
        sequences[key] += 10
        source_name, source_cidr = zones[index % len(zones)]
        destination_name, destination_cidr = zones[(index + 3) % len(zones)]
        source_network = ipaddress.ip_network(source_cidr)
        destination_network = ipaddress.ip_network(destination_cidr)
        ordinal = index // len(zones)
        source = source_network.network_address + 40000 + ordinal
        destination = destination_network.network_address + 50000 + ordinal
        protocol = ("tcp", "udp", "icmp")[index % 3]
        port = 61000 + rng.randrange(100) if protocol in {"tcp", "udp"} else None
        rules.append(
            {
                "rule_id": f"ENT-R{len(manual_rules) + index + 1:04d}",
                "firewall_id": firewall_id,
                "acl_id": f"{firewall_id}-{'IN' if direction == 'inbound' else 'OUT'}",
                "direction": direction,
                "sequence_number": sequences[key],
                "source_cidr": f"{source}/32",
                "destination_cidr": f"{destination}/32",
                "protocol": protocol,
                "destination_port_start": port,
                "destination_port_end": port,
                "action": "permit" if index % 5 else "deny",
                "enabled": True,
                "business_justification": (
                    f"Approved synthetic {source_name.lower()} to "
                    f"{destination_name.lower()} service flow."
                ),
                "application_id": f"APP-{index % len(APPLICATION_NAMES) + 1:02d}",
                "owner": f"Team-{index % 20 + 1:02d}",
                "created_date": "2025-01-01",
                "last_review_date": "2026-06-01",
                "temporary": False,
                "expiration_date": None,
                "security_policy_id": None,
            }
        )
    return rules


def _policies() -> dict[str, Any]:
    return {
        "schema_version": "1.0",
        "policies": [
            {
                "policy_id": "POL-EXCEPTION",
                "name": "Network administration exception",
                "description": (
                    "Approved broad management-plane exception in the synthetic fixture."
                ),
                "policy_type": "approved_exception",
                "owner": "Security-Architecture",
                "status": "approved",
            },
            {
                "policy_id": "POL-CUSTOMER-API",
                "name": "Customer API access",
                "description": (
                    "Consistent customer API rule expected on designated firewall paths."
                ),
                "policy_type": "security_requirement",
                "owner": "Application-Security",
                "status": "approved",
            },
            {
                "policy_id": "POL-CONSISTENT",
                "name": "Consistent synthetic service path",
                "description": "The matched fixture rules on both firewalls are expected to agree.",
                "policy_type": "security_requirement",
                "owner": "Network-Architecture",
                "status": "approved",
            },
            {
                "policy_id": "POL-DR",
                "name": "Disaster recovery administration",
                "description": "Approved disaster-recovery path to managed server resources.",
                "policy_type": "security_requirement",
                "owner": "Resilience-Engineering",
                "status": "approved",
            },
        ],
    }


def _topology(firewalls: list[dict[str, Any]], zones: list[dict[str, Any]]) -> dict[str, Any]:
    nodes = [
        {"node_id": item["firewall_id"], "node_type": "firewall", "name": item["name"]}
        for item in firewalls
    ] + [{"node_id": item["zone_id"], "node_type": "zone", "name": item["name"]} for item in zones]
    firewall_ids = {str(item["firewall_id"]) for item in firewalls}
    zone_ids = {str(item["zone_id"]) for item in zones}
    links: list[dict[str, str]] = []
    link_counter = 0
    for zone_id, (fw_id, interface_name, _) in ZONE_OWNERSHIP.items():
        if zone_id in zone_ids and fw_id in firewall_ids:
            link_counter += 1
            links.append(
                {
                    "link_id": f"LINK-{link_counter:02d}",
                    "source_id": zone_id,
                    "target_id": fw_id,
                    "interface": interface_name,
                    "relationship": "connected_to",
                }
            )
    for transit_id, fw_a, intf_a, _, _, fw_b, intf_b, _, _, subnet in TRANSIT_LINKS:
        if fw_a in firewall_ids and fw_b in firewall_ids:
            links.append(
                {
                    "link_id": transit_id,
                    "source_id": fw_a,
                    "target_id": fw_b,
                    "source_interface": intf_a,
                    "target_interface": intf_b,
                    "subnet": subnet,
                    "relationship": "transit_link",
                }
            )
    return {"schema_version": "1.0", "nodes": nodes, "links": links}


def _reference_ground_truth(assessment_date: date) -> dict[str, Any]:
    definitions = {
        "P01": (
            "Exact duplicate enabled rules",
            ["REF-R001", "REF-R002"],
            ["REF-R020", "REF-R021"],
        ),
        "P02": (
            "A later rule contributes no packets beyond an earlier same-action rule",
            ["REF-R004"],
            ["REF-R022"],
        ),
        "P03": ("A preceding rule fully covers a later rule", ["REF-R006"], ["REF-R023"]),
        "P04": (
            "A preceding rule partially covers a later rule",
            ["REF-R008"],
            ["REF-R024", "REF-R025"],
        ),
        "P05": (
            "Overlapping rules have different actions",
            ["REF-R009", "REF-R010"],
            ["REF-R026", "REF-R027"],
        ),
        "P06": ("Complete observation window records zero hits", ["REF-R011"], ["REF-R029"]),
        "P07": (
            "Access scope is broader than the documented service requires",
            ["REF-R012"],
            ["REF-R013"],
        ),
        "P08": ("Rule points at a retired application", ["REF-R014"], ["REF-R030"]),
        "P09": ("Guest zone can reach the database zone", ["REF-R015"], ["REF-R033"]),
        "P10": (
            "Rules linked to one policy disagree across firewalls",
            ["REF-R016", "REF-R017"],
            ["REF-R031", "REF-R032"],
        ),
        "P11": ("Temporary rule expiration precedes assessment date", ["REF-R018"], ["REF-R034"]),
        "P12": (
            "Required ownership, justification, or review evidence is absent/stale",
            ["REF-R019"],
            ["REF-R035"],
        ),
    }
    categories: dict[str, Any] = {}
    test_cases = []
    for category, (description, positive, negative) in definitions.items():
        status = "candidate" if category in {"P02", "P04", "P07"} else "confirmed"
        categories[category] = {
            "title": PROBLEM_CATEGORIES[category],
            "description": description,
            "confirmed_findings": (
                [{"finding_id": f"GT-{category}-001", "rule_ids": positive, "status": "confirmed"}]
                if status == "confirmed"
                else []
            ),
            "candidates": (
                [{"finding_id": f"GT-{category}-001", "rule_ids": positive, "status": "candidate"}]
                if status == "candidate"
                else []
            ),
            "intentional_exceptions": [],
            "unknown_cases": [],
        }
        test_cases.append(
            {
                "case_id": f"{category}-positive",
                "category": category,
                "polarity": "positive",
                "expected_status": status,
                "rule_ids": positive,
            }
        )
        test_cases.append(
            {
                "case_id": f"{category}-negative",
                "category": category,
                "polarity": "negative",
                "expected_status": "no_finding",
                "rule_ids": negative,
            }
        )

    categories["P06"]["unknown_cases"].append(
        {
            "case_id": "P06-incomplete-telemetry",
            "rule_ids": ["REF-R028"],
            "reason": "Missing telemetry is not evidence of zero usage.",
        }
    )
    categories["P07"]["intentional_exceptions"].append(
        {
            "case_id": "P07-approved-broad-exception",
            "rule_ids": ["REF-R013"],
            "reason": "Broad access is explicitly approved for network administration.",
        }
    )
    categories["P11"]["intentional_exceptions"].append(
        {
            "case_id": "P11-valid-temporary-rule",
            "rule_ids": ["REF-R034"],
            "reason": "Temporary access is in date and has an owner.",
        }
    )
    return {
        "schema_version": "1.0",
        "dataset_id": "reference",
        "assessment_date": assessment_date.isoformat(),
        "categories": categories,
        "test_cases": test_cases,
        "notes": [
            "Expected outcomes are hand-authored fixture specifications, not detector output.",
            "Candidates and unknown cases must not be presented as confirmed findings.",
        ],
    }


def _enterprise_ground_truth(assessment_date: date) -> dict[str, Any]:
    ground_truth = _reference_ground_truth(assessment_date)
    ground_truth["dataset_id"] = "enterprise"
    for category in ground_truth["categories"].values():
        for group in (
            "confirmed_findings",
            "candidates",
            "intentional_exceptions",
            "unknown_cases",
        ):
            for case in category[group]:
                case["rule_ids"] = [
                    rule_id.replace("REF-", "ENT-", 1) for rule_id in case["rule_ids"]
                ]
    for test_case in ground_truth["test_cases"]:
        test_case["rule_ids"] = [
            rule_id.replace("REF-", "ENT-", 1) for rule_id in test_case["rule_ids"]
        ]
    return ground_truth


def _reference_usage_profiles() -> dict[str, str]:
    return {
        "REF-R002": "complete_zero",
        "REF-R004": "complete_zero",
        "REF-R006": "complete_zero",
        "REF-R011": "complete_zero",
        "REF-R028": "missing_all",
        "REF-R029": "positive",
    }


def _usage_rows(
    rules: list[dict[str, Any]], assessment_date: date, observation_days: int, seed: int
) -> pd.DataFrame:
    rng = random.Random(seed ^ 0x5EED)
    reference_profiles = _reference_usage_profiles()
    records: list[dict[str, Any]] = []
    first_day = assessment_date - timedelta(days=observation_days - 1)
    for rule_index, rule in enumerate(rules):
        profile_id = str(rule["rule_id"]).replace("ENT-", "REF-", 1)
        profile = reference_profiles.get(profile_id, "random")
        for day_index in range(observation_days):
            observation_date = first_day + timedelta(days=day_index)
            missing = profile == "missing_all" or (
                profile == "random" and rule_index % 29 == 0 and day_index < 20
            )
            if profile == "complete_zero":
                hits: int | None = 0
            elif profile == "missing_all" or missing:
                hits = None
            elif profile == "positive":
                hits = 1 + (day_index % 5)
            else:
                hits = rng.randint(1, 18)
            records.append(
                {
                    "record_id": f"USG-{rule['rule_id']}-{observation_date:%Y%m%d}",
                    "rule_id": rule["rule_id"],
                    "firewall_id": rule["firewall_id"],
                    "observation_date": observation_date,
                    "hits": hits,
                    "telemetry_status": "missing" if hits is None else "complete",
                }
            )
    frame = pd.DataFrame.from_records(records)
    frame["hits"] = pd.array(frame["hits"], dtype="Int64")
    return frame


def _event_log(
    rules: list[dict[str, Any]],
    assessment_date: date,
    case_count: int,
    seed: int,
    review_interval_days: int,
) -> pd.DataFrame:
    rng = random.Random(seed ^ 0xC0FFEE)
    rules_by_id = {str(rule["rule_id"]): rule for rule in rules}
    ordered_rules = sorted(rules, key=lambda item: str(item["rule_id"]))
    records: list[dict[str, Any]] = []
    event_no = 0
    for case_number in range(1, case_count + 1):
        rule = ordered_rules[(case_number - 1) % len(ordered_rules)]
        case_id = f"CHG-{case_number:05d}"
        submitted = assessment_date - timedelta(days=rng.randint(10, 350))
        invalid_workflow = case_number % 4 == 0
        rework_workflow = case_number % 7 == 0
        review_cutoff = assessment_date - timedelta(days=review_interval_days)
        delayed_review = case_number % 9 == 0 and date.fromisoformat(
            rule["last_review_date"]
        ) < review_cutoff
        activities = [("request_submitted", 0)]
        if invalid_workflow:
            activities.append(("change_implemented_without_approval", 1))
        else:
            activities.append(("approved", 1))
            if rework_workflow:
                activities.extend([("rework_requested", 2), ("resubmitted", 3), ("approved", 4)])
            activities.append(("change_implemented", 5 if rework_workflow else 2))
        review_offset = 100 if delayed_review else (6 if rework_workflow else 4)
        activities.append(("review_completed", review_offset))
        for activity, offset in activities:
            event_date = min(submitted + timedelta(days=offset), assessment_date)
            event_no += 1
            records.append(
                {
                    "event_id": f"EVT-{event_no:06d}",
                    "case_id": case_id,
                    "activity": activity,
                    "timestamp": datetime.combine(event_date, datetime.min.time()),
                    "resource": "firewall_rule",
                    "firewall_id": rule["firewall_id"],
                    "rule_id": rule["rule_id"],
                }
            )
    frame = pd.DataFrame.from_records(records)
    frame["timestamp"] = pd.to_datetime(frame["timestamp"])
    unknown_rules = set(frame["rule_id"]) - set(rules_by_id)
    if unknown_rules:
        raise ValueError(f"Event log contains unknown rules: {sorted(unknown_rules)}")
    return frame


def _write_csv(path: Path, fields: list[str], rows: list[dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=fields, extrasaction="raise", lineterminator="\n")
        writer.writeheader()
        for row in rows:
            writer.writerow(
                {
                    key: (
                        "true"
                        if value is True
                        else "false"
                        if value is False
                        else ""
                        if value is None
                        else value
                    )
                    for key, value in row.items()
                }
            )


def _write_json(path: Path, content: dict[str, Any]) -> None:
    path.write_text(
        json.dumps(content, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )


def _config_fingerprint(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _write_dataset(
    root: Path,
    dataset_id: str,
    firewalls: list[dict[str, Any]],
    rules: list[dict[str, Any]],
    zones: list[dict[str, Any]],
    topology: dict[str, Any],
    assets: list[dict[str, Any]],
    applications: list[dict[str, Any]],
    policies: dict[str, Any],
    usage: pd.DataFrame,
    events: pd.DataFrame,
    config: dict[str, Any],
    config_path: Path,
    ground_truth: dict[str, Any],
) -> dict[str, Any]:
    directory = root / "data" / "synthetic" / dataset_id
    directory.mkdir(parents=True, exist_ok=True)
    _write_csv(directory / "firewalls.csv", FIREWALL_FIELDS, firewalls)
    _write_csv(directory / "firewall_rules.csv", RULE_FIELDS, rules)
    _write_csv(directory / "network_zones.csv", ZONE_FIELDS, zones)
    _write_json(directory / "network_topology.json", topology)
    _write_csv(directory / "assets.csv", ASSET_FIELDS, assets)
    _write_csv(directory / "applications.csv", APPLICATION_FIELDS, applications)
    _write_json(directory / "security_policies.json", policies)
    usage.to_parquet(directory / "rule_usage.parquet", index=False, engine="pyarrow")
    events.to_parquet(directory / "change_event_log.parquet", index=False, engine="pyarrow")

    ground_truth_path = root / "data" / "ground_truth" / f"{dataset_id}_expected_findings.json"
    ground_truth_path.parent.mkdir(parents=True, exist_ok=True)
    _write_json(ground_truth_path, ground_truth)

    export_manifest = export_dataset(
        rules,
        firewalls,
        root / "snapshots" / "synthetic" / dataset_id,
        config["assessment_date"],
        dataset_id,
        zones=zones,
    )
    manifest = {
        "schema_version": "1.0",
        "dataset_id": dataset_id,
        "synthetic": True,
        "seed": int(config["simulation"]["seed"]),
        "assessment_date": config["assessment_date"].isoformat(),
        "observation_days": int(config["simulation"]["observation_days"]),
        "config_sha256": _config_fingerprint(config_path),
        "counts": {
            "firewalls": len(firewalls),
            "firewall_rules": len(rules),
            "network_zones": len(zones),
            "applications": len(applications),
            "assets": len(assets),
            "rule_usage_records": len(usage),
            "change_requests": int(config["simulation"]["change_request_count"]),
            "change_event_records": len(events),
        },
        "ground_truth_file": str(ground_truth_path.relative_to(root)).replace("\\", "/"),
        "export": {
            "format": export_manifest["export_format"],
            "verification_status": export_manifest["verification_status"],
            "manifest": f"snapshots/synthetic/{dataset_id}/export_manifest.json",
        },
    }
    _write_json(directory / "dataset_manifest.json", manifest)
    return manifest


def generate_all(
    output_root: Path | str,
    config_path: Path | str | None = None,
) -> dict[str, dict[str, Any]]:
    """Generate reference and enterprise datasets beneath output_root."""
    root = Path(output_root).resolve()
    if config_path is None:
        config_file = root / "config" / "simulation.yml"
    else:
        config_file = Path(config_path).resolve()
    config = _read_config(config_file)
    firewalls = _firewalls(config)
    zones = _zones(config)
    applications = _applications(int(config["simulation"]["application_count"]))
    enterprise_assets = _assets(int(config["simulation"]["asset_count"]), zones, applications)
    reference_assets = _assets(24, zones, applications)
    policies = _policies()
    topology = _topology(firewalls, zones)
    reference_rules = _manual_rules()
    enterprise_rules = _enterprise_rules(reference_rules, config)
    assessment_date = config["assessment_date"]
    observation_days = int(config["simulation"]["observation_days"])
    seed = int(config["simulation"]["seed"])

    reference_usage = _usage_rows(reference_rules, assessment_date, observation_days, seed)
    enterprise_usage = _usage_rows(enterprise_rules, assessment_date, observation_days, seed)
    reference_events = _event_log(
        reference_rules,
        assessment_date,
        int(config["simulation"]["change_request_count"]),
        seed,
        int(config["assessment"]["review_interval_days"]),
    )
    enterprise_events = _event_log(
        enterprise_rules,
        assessment_date,
        int(config["simulation"]["change_request_count"]),
        seed,
        int(config["assessment"]["review_interval_days"]),
    )
    reference_ground_truth = _reference_ground_truth(assessment_date)
    enterprise_ground_truth = _enterprise_ground_truth(assessment_date)

    return {
        "reference": _write_dataset(
            root,
            "reference",
            firewalls,
            reference_rules,
            zones,
            topology,
            reference_assets,
            applications,
            policies,
            reference_usage,
            reference_events,
            config,
            config_file,
            reference_ground_truth,
        ),
        "enterprise": _write_dataset(
            root,
            "enterprise",
            firewalls,
            enterprise_rules,
            zones,
            topology,
            enterprise_assets,
            applications,
            policies,
            enterprise_usage,
            enterprise_events,
            config,
            config_file,
            enterprise_ground_truth,
        ),
    }


__all__ = ["PROBLEM_CATEGORIES", "generate_all"]
