# Synthetic Firewall Enterprise (`v0.1.0`)

An independent, local-only generator that produces deterministic synthetic firewall datasets,
independent benchmark ground truth, and Batfish-ready Cisco IOS device snapshots for the
fictional enterprise **Nexora GmbH**.

This repository has **no runtime dependency** on Firewall Policy Intelligence, Batfish, Mangle,
DuckDB, or Open Process Intelligence.

---

## Architecture & Generated Outputs

```text
config/simulation.yml (seed=42, assessment_date=2026-12-04)
        │
        ▼
scripts/generate_data.py
        ├──► data/synthetic/reference/     50 hand-authored control rules + operational tables
        ├──► data/synthetic/enterprise/    800 rules, 5 firewalls, 8 zones, 25 apps, 150 assets,
        │                                  292,000 daily usage rows, 500 change requests (2,037 events)
        ├──► data/ground_truth/            Separate *_expected_findings.json (isolated from operational files)
        └──► snapshots/synthetic/*/        Batfish-ready Cisco IOS configs (configs/FW-01.cfg–FW-05.cfg)
                                           with L3 interfaces, OSPF area 0, ACL attachments,
                                           explicit default deny, and temporary-rule remarks
```

- **Fictional enterprise:** Nexora GmbH (5,000 simulated employees across Dresden, Munich, Frankfurt); all addresses are RFC 1918 synthetic space (`10.10.0.0/16`–`10.80.0.0/16`, transit `172.16.0.0/16`).
- **Ground-truth separation:** Operational rule tables never contain expected labels, categories, or finding IDs.

---

## Pinned Dependencies

| Package | Requirement (`pyproject.toml`) | Validated Version |
|---|---|---|
| Python | `>=3.12, <3.13` | `3.12.10` |
| pandas | `>=3.1, <4` | `3.1.2` |
| pyarrow | `>=26, <27` | `26.0.1` |
| PyYAML | `>=6, <7` | `6.0.4` |
| pytest (dev) | `>=9, <10` | `9.2.0` |
| ruff (dev) | `>=0.17, <1` | `0.17.6` |

---

## Installation

### Windows (PowerShell)

```powershell
cd synthetic-firewall-enterprise
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -e ".[test]"
```

### macOS ARM64 (Apple Silicon)

```bash
brew install python@3.12
cd synthetic-firewall-enterprise
python3.12 -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -e ".[test]"
```

---

## Generate & Validate

### Windows (PowerShell)

```powershell
.\.venv\Scripts\python.exe scripts\generate_data.py
.\.venv\Scripts\python.exe -m pytest -v
.\.venv\Scripts\python.exe -m ruff check .
```

### macOS / Linux

```bash
.venv/bin/python scripts/generate_data.py
.venv/bin/python -m pytest -v
.venv/bin/python -m ruff check .
```

---

## Documentation & Limitations

- See [docs/data-dictionary.md](docs/data-dictionary.md), [docs/problem-catalogue.md](docs/problem-catalogue.md), and [docs/methodology.md](docs/methodology.md).
- **Synthetic data only:** All network devices, usage counters, and change events are synthetic; generated Cisco IOS configs are modeling fixtures and are **not** production deployment configurations.
- **Unlabeled enterprise filler:** Only the 50 fixture controls carry hand-authored expected outcomes; the remaining 750 enterprise filler rules are unlabeled synthetic operational records.
- **Dataset realism note:** Most synthetic rules share `last_review_date = 2026-06-01` (6 days past a 180-day review cutoff at `2026-12-04`), which yields bulk stale-review findings during governance assessment.
