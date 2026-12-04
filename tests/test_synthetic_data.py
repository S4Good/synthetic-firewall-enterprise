from __future__ import annotations

import csv
import hashlib
import ipaddress
import json
from datetime import date
from pathlib import Path

import pandas as pd
import pytest

from synthetic_firewall_enterprise.adapters.cisco_ios import export_dataset, render_acl
from synthetic_firewall_enterprise.generation.synthetic import (
    PROBLEM_CATEGORIES,
    _read_config,
    generate_all,
)

ROOT = Path(__file__).resolve().parents[1]
CONFIG = ROOT / "config" / "simulation.yml"


def _csv(path: Path) -> list[dict[str, str]]:
    with path.open(encoding="utf-8", newline="") as file:
        return list(csv.DictReader(file))


@pytest.fixture(scope="module")
def generated(tmp_path_factory: pytest.TempPathFactory) -> Path:
    root = tmp_path_factory.mktemp("synthetic-one")
    generate_all(root, CONFIG)
    return root


def test_configuration_validation_rejects_non_ipv4_or_invalid_counts(tmp_path: Path) -> None:
    invalid = tmp_path / "simulation.yml"
    text = CONFIG.read_text(encoding="utf-8").replace("rule_count: 800", "rule_count: 0")
    invalid.write_text(text, encoding="utf-8")
    with pytest.raises(ValueError, match="rule_count"):
        _read_config(invalid)

    invalid.write_text(
        CONFIG.read_text(encoding="utf-8").replace("10.10.0.0/16", "10.10.0.1/16"),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="host bits set"):
        _read_config(invalid)


def test_generation_is_byte_deterministic(generated: Path, tmp_path: Path) -> None:
    second = tmp_path / "second"
    generate_all(second, CONFIG)
    first_files = {
        path.relative_to(generated).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
        for folder in ("data", "snapshots")
        for path in (generated / folder).rglob("*")
        if path.is_file()
    }
    second_files = {
        path.relative_to(second).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()
        for folder in ("data", "snapshots")
        for path in (second / folder).rglob("*")
        if path.is_file()
    }
    assert first_files == second_files


def test_enterprise_counts_and_reference_scale(generated: Path) -> None:
    expected = {
        "firewalls": 5,
        "firewall_rules": 800,
        "network_zones": 8,
        "applications": 25,
        "assets": 150,
        "rule_usage_records": 800 * 365,
        "change_requests": 500,
    }
    manifest = json.loads(
        (generated / "data" / "synthetic" / "enterprise" / "dataset_manifest.json").read_text(
            encoding="utf-8"
        )
    )
    assert {key: manifest["counts"][key] for key in expected} == expected

    reference = generated / "data" / "synthetic" / "reference"
    assert len(_csv(reference / "firewall_rules.csv")) == 50
    assert len(_csv(reference / "firewalls.csv")) == 5


def test_identifiers_relationships_cidrs_ports_and_order(generated: Path) -> None:
    directory = generated / "data" / "synthetic" / "enterprise"
    firewalls = _csv(directory / "firewalls.csv")
    rules = _csv(directory / "firewall_rules.csv")
    zones = _csv(directory / "network_zones.csv")
    applications = _csv(directory / "applications.csv")
    assets = _csv(directory / "assets.csv")
    policies = json.loads((directory / "security_policies.json").read_text(encoding="utf-8"))[
        "policies"
    ]
    topology = json.loads((directory / "network_topology.json").read_text(encoding="utf-8"))

    assert len({row["firewall_id"] for row in firewalls}) == 5
    assert len({row["rule_id"] for row in rules}) == 800
    assert len({row["zone_id"] for row in zones}) == 8
    assert len({row["application_id"] for row in applications}) == 25
    assert len({row["asset_id"] for row in assets}) == 150
    firewall_ids = {row["firewall_id"] for row in firewalls}
    application_ids = {row["application_id"] for row in applications}
    zone_ids = {row["zone_id"] for row in zones}
    policy_ids = {row["policy_id"] for row in policies}
    topology_node_ids = {node["node_id"] for node in topology["nodes"]}
    assert topology_node_ids == firewall_ids | zone_ids
    assert all(
        link["source_id"] in topology_node_ids and link["target_id"] in topology_node_ids
        for link in topology["links"]
    )

    for zone in zones:
        assert ipaddress.ip_network(zone["cidr"]).version == 4
    for asset in assets:
        assert asset["zone_id"] in zone_ids
        assert asset["application_id"] in application_ids
        assert ipaddress.ip_network(asset["cidr"]).version == 4
    sequence_groups: dict[tuple[str, str], list[int]] = {}
    for rule in rules:
        assert rule["firewall_id"] in firewall_ids
        assert rule["application_id"] in application_ids
        assert not rule["security_policy_id"] or rule["security_policy_id"] in policy_ids
        source = ipaddress.ip_network(rule["source_cidr"], strict=True)
        destination = ipaddress.ip_network(rule["destination_cidr"], strict=True)
        assert source.version == destination.version == 4
        start, end = rule["destination_port_start"], rule["destination_port_end"]
        if start or end:
            assert 1 <= int(start) <= int(end) <= 65535
            assert rule["protocol"] in {"tcp", "udp"}
        assert rule["action"] in {"permit", "deny"}
        sequence_groups.setdefault((rule["firewall_id"], rule["acl_id"]), []).append(
            int(rule["sequence_number"])
        )
    assert all(values == sorted(values) for values in sequence_groups.values())


def test_reference_fixture_encodes_each_expected_semantic_case(generated: Path) -> None:
    directory = generated / "data" / "synthetic" / "reference"
    rules = {row["rule_id"]: row for row in _csv(directory / "firewall_rules.csv")}
    applications = {row["application_id"]: row for row in _csv(directory / "applications.csv")}

    match_fields = [
        "firewall_id",
        "acl_id",
        "direction",
        "source_cidr",
        "destination_cidr",
        "protocol",
        "destination_port_start",
        "destination_port_end",
        "action",
        "enabled",
    ]
    assert [rules["REF-R001"][field] for field in match_fields] == [
        rules["REF-R002"][field] for field in match_fields
    ]

    broad, narrow = rules["REF-R003"], rules["REF-R004"]
    assert broad["sequence_number"] < narrow["sequence_number"]
    assert ipaddress.ip_network(narrow["source_cidr"]).subnet_of(
        ipaddress.ip_network(broad["source_cidr"])
    )
    assert broad["action"] == narrow["action"] == "permit"
    assert rules["REF-R004"]["rule_id"] != rules["REF-R003"]["rule_id"]

    broad_deny, blocked_subset = rules["REF-R005"], rules["REF-R006"]
    assert ipaddress.ip_network(blocked_subset["source_cidr"]).subnet_of(
        ipaddress.ip_network(broad_deny["source_cidr"])
    )
    partial_deny, partial_permit = rules["REF-R007"], rules["REF-R008"]
    assert ipaddress.ip_network(partial_deny["source_cidr"]).subnet_of(
        ipaddress.ip_network(partial_permit["source_cidr"])
    )
    conflict_first, conflict_later = rules["REF-R009"], rules["REF-R010"]
    assert conflict_first["action"] != conflict_later["action"]
    assert ipaddress.ip_network(conflict_first["source_cidr"]).overlaps(
        ipaddress.ip_network(conflict_later["source_cidr"])
    )
    assert int(conflict_first["sequence_number"]) < int(conflict_later["sequence_number"])

    broad_exception = rules["REF-R013"]
    assert broad_exception["security_policy_id"] == "POL-EXCEPTION"
    assert rules["REF-R012"]["source_cidr"] == "0.0.0.0/0"
    assert rules["REF-R012"]["protocol"] == "ip"
    assert applications[rules["REF-R014"]["application_id"]]["status"] == "retired"
    assert rules["REF-R015"]["source_cidr"] == "10.70.0.0/16"
    assert rules["REF-R015"]["destination_cidr"] == "10.30.0.0/16"

    inconsistent_a, inconsistent_b = rules["REF-R016"], rules["REF-R017"]
    assert inconsistent_a["security_policy_id"] == inconsistent_b["security_policy_id"]
    assert inconsistent_a["firewall_id"] != inconsistent_b["firewall_id"]
    assert inconsistent_a["action"] != inconsistent_b["action"]
    consistent_a, consistent_b = rules["REF-R031"], rules["REF-R032"]
    assert consistent_a["security_policy_id"] == consistent_b["security_policy_id"]
    assert consistent_a["action"] == consistent_b["action"]

    expired, valid_temporary = rules["REF-R018"], rules["REF-R034"]
    assert expired["temporary"] == valid_temporary["temporary"] == "true"
    assert date.fromisoformat(expired["expiration_date"]) < date(2026, 12, 4)
    assert date.fromisoformat(valid_temporary["expiration_date"]) > date(2026, 12, 4)
    governance_failure, governed = rules["REF-R019"], rules["REF-R035"]
    assert not governance_failure["owner"] and not governance_failure["business_justification"]
    assert governed["owner"] and governed["business_justification"]
    assert date.fromisoformat(governed["last_review_date"]) > date(2026, 1, 1)


def test_usage_and_change_events_preserve_evidence_states(generated: Path) -> None:
    directory = generated / "data" / "synthetic" / "reference"
    rules = _csv(directory / "firewall_rules.csv")
    usage = pd.read_parquet(directory / "rule_usage.parquet")
    events = pd.read_parquet(directory / "change_event_log.parquet")
    assert len(usage) == 50 * 365
    assert usage.groupby("rule_id").size().eq(365).all()
    assert usage["record_id"].is_unique
    assert set(usage["telemetry_status"]) == {"complete", "missing"}

    unused_id = "REF-R011"
    unused = usage[usage["rule_id"] == unused_id]
    assert unused["telemetry_status"].eq("complete").all()
    assert unused["hits"].notna().all() and unused["hits"].sum() == 0
    for unreachable_rule_id in ("REF-R002", "REF-R004", "REF-R006"):
        observed = usage[usage["rule_id"] == unreachable_rule_id]
        assert observed["telemetry_status"].eq("complete").all()
        assert observed["hits"].sum() == 0
    incomplete = usage[usage["rule_id"] == "REF-R028"]
    assert incomplete["telemetry_status"].eq("missing").all()
    assert incomplete["hits"].isna().all()

    expected_ids = {rule["rule_id"] for rule in rules}
    assert set(events["rule_id"]) <= expected_ids
    assert len(events["case_id"].unique()) == 500
    assert events["timestamp"].max().date() <= date(2026, 12, 4)
    assert (
        events.groupby("case_id")["timestamp"]
        .apply(lambda values: values.is_monotonic_increasing)
        .all()
    )
    activities = set(events["activity"])
    assert {
        "approved",
        "change_implemented_without_approval",
        "rework_requested",
        "review_completed",
    } <= activities


def test_ground_truth_covers_all_categories_and_separates_controls(generated: Path) -> None:
    for dataset_id in ("reference", "enterprise"):
        ground_truth_path = (
            generated / "data" / "ground_truth" / f"{dataset_id}_expected_findings.json"
        )
        ground_truth = json.loads(ground_truth_path.read_text(encoding="utf-8"))
        assert set(ground_truth["categories"]) == set(PROBLEM_CATEGORIES)
        for category in PROBLEM_CATEGORIES:
            cases = [item for item in ground_truth["test_cases"] if item["category"] == category]
            assert {item["polarity"] for item in cases} == {"positive", "negative"}
        assert ground_truth["categories"]["P07"]["intentional_exceptions"]
        assert ground_truth["categories"]["P06"]["unknown_cases"]
        assert any(category["candidates"] for category in ground_truth["categories"].values())

        rules = _csv(generated / "data" / "synthetic" / dataset_id / "firewall_rules.csv")
        field_names = set(rules[0])
        assert not field_names.intersection({"problem_category", "expected_status", "finding_id"})
        rule_ids = {row["rule_id"] for row in rules}
        for case in ground_truth["test_cases"]:
            assert set(case["rule_ids"]) <= rule_ids

    reference_truth = json.loads(
        (generated / "data" / "ground_truth" / "reference_expected_findings.json").read_text(
            encoding="utf-8"
        )
    )
    assert reference_truth["categories"]["P01"]["confirmed_findings"][0]["rule_ids"] == [
        "REF-R001",
        "REF-R002",
    ]


def test_exporter_renders_complete_ios_device_snapshot_with_temporary_rules(
    tmp_path: Path,
) -> None:
    rules = [
        {
            "rule_id": "R-1",
            "sequence_number": 10,
            "enabled": True,
            "temporary": False,
            "protocol": "tcp",
            "source_cidr": "10.0.0.1/32",
            "destination_cidr": "10.0.1.0/24",
            "action": "permit",
            "destination_port_start": 443,
            "destination_port_end": 443,
        },
        {
            "rule_id": "R-2",
            "sequence_number": 20,
            "enabled": True,
            "temporary": False,
            "protocol": "udp",
            "source_cidr": "0.0.0.0/0",
            "destination_cidr": "10.0.2.2/32",
            "action": "deny",
            "destination_port_start": 1000,
            "destination_port_end": 2000,
        },
    ]
    rendered = render_acl("TEST", rules)
    assert "ip access-list extended TEST\n" in rendered
    assert "10 permit tcp host 10.0.0.1 10.0.1.0 0.0.0.255 eq 443" in rendered
    assert "20 deny udp any host 10.0.2.2 range 1000 2000" in rendered
    assert "999999 deny ip any any" in rendered

    temporary = {
        **rules[0],
        "rule_id": "R-3",
        "acl_id": "FW-01-IN",
        "firewall_id": "FW-01",
        "direction": "inbound",
        "temporary": True,
        "expiration_date": "2026-11-30",
    }
    supported = {
        **rules[1],
        "rule_id": "R-4",
        "acl_id": "FW-01-IN",
        "firewall_id": "FW-01",
        "direction": "inbound",
    }
    disabled = {
        **rules[0],
        "rule_id": "R-5",
        "acl_id": "FW-01-IN",
        "firewall_id": "FW-01",
        "direction": "inbound",
        "enabled": False,
    }
    manifest = export_dataset(
        [temporary, supported, disabled],
        [{"firewall_id": "FW-01", "name": "Perimeter Firewall", "location": "Dresden"}],
        tmp_path,
        date(2026, 12, 4),
        "test",
    )
    assert manifest["verification_status"] == "unverified"
    assert manifest["interface_attachment"] == "modelled_and_exported"
    assert manifest["snapshot_layout"] == "configs"
    assert any(item["rule_id"] == "R-3" for item in manifest["temporary_rules_exported"])
    assert {"rule_id": "R-5", "reason": "disabled_rule_not_exported"} in manifest[
        "unsupported_cases"
    ]
    config = (tmp_path / manifest["exported_files"][0]).read_text(encoding="utf-8")
    assert "hostname FW-01" in config
    assert "router ospf 1" in config
    assert "ip access-group FW-01-IN in" in config
    assert "TEMPORARY_RULE R-3 expires 2026-11-30" in config
    assert "999999 deny ip any any" in config
    assert "20 deny udp any host 10.0.2.2 range 1000 2000" in config
    with pytest.raises(ValueError, match="Disabled"):
        render_acl("TEST", [disabled])


def test_dataset_manifests_and_snapshots_mark_configs_unverified(generated: Path) -> None:
    for dataset_id in ("reference", "enterprise"):
        manifest_path = generated / "data" / "synthetic" / dataset_id / "dataset_manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        assert manifest["synthetic"] is True
        assert manifest["export"]["verification_status"] == "unverified"
        export_manifest = json.loads(
            (generated / "snapshots" / "synthetic" / dataset_id / "export_manifest.json").read_text(
                encoding="utf-8"
            )
        )
        assert export_manifest["verification_status"] == "unverified"
        assert export_manifest["interface_attachment"] == "modelled_and_exported"
        assert export_manifest["temporary_rules_exported"]
        assert len(export_manifest["exported_files"]) == 5
