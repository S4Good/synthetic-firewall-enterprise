# Changelog

All notable changes to **Synthetic Firewall Enterprise** are documented in this file.

## [0.1.0] - 2026-12-04

Initial v0.1.0 freeze of the independent deterministic synthetic firewall dataset generator
for the fictional enterprise **Nexora GmbH**.

### Added

- **Deterministic Dataset Generation (`scripts/generate_data.py`):**
  - Generates byte-deterministic `reference` (50 rules) and `enterprise` (800 rules)
    operational datasets from `config/simulation.yml` (`seed=42`, `assessment_date=2026-12-04`).
  - Produces firewalls, ordered IPv4 rules, 8 network zones, 25 applications (including
    retired `APP-13`), 150 assets (including 6 decommissioned assets), 365-day rule usage
    telemetry Parquet logs (`292,000` records preserving `complete` vs `missing` semantics),
    and 500 change-management cases (`2,037` events).
- **Independent Ground Truth (`data/ground_truth/`):**
  - Isolated `reference_expected_findings.json` and `enterprise_expected_findings.json`
    covering positive controls, negative controls, candidates, unknown telemetry cases, and
    intentional exceptions across `P01`–`P12`.
- **Complete Batfish-Ready Cisco IOS Device Snapshots (`snapshots/synthetic/*/configs/`):**
  - Full Cisco IOS device configs (`FW-01.cfg`–`FW-05.cfg`) with Layer 3 zone interfaces,
    `/30` inter-firewall transit links, loopback router IDs, OSPF area 0 routing, inbound
    and outbound ACL interface attachments, explicit default deny (`999999 deny ip any any`),
    and enabled temporary rules with expiry remarks.
  - Complete `network_topology.json` connecting all 8 zones and 5 firewalls.
- **Validation & Release Hygiene:**
  - 9 pytest tests verifying schema contracts, byte determinism, semantic fixtures,
    telemetry/event integrity, and Cisco IOS snapshot generation; Ruff clean; cross-platform
    `.gitignore` for Windows and macOS ARM64; zero secrets, PII, or machine-specific paths.
