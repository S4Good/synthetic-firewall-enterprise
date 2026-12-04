# Synthetic Firewall Enterprise

An independent, local-only project that generates a deterministic fictional enterprise
firewall benchmark. The Nexora GmbH data is wholly synthetic. This project has no runtime
dependency on Firewall Policy Intelligence, Mangle, Batfish, or Open Process Intelligence.

## Generate

From the repository root, using an environment that already has the project dependencies:

```powershell
python scripts\generate_data.py
```

The generator reads `config\simulation.yml` and writes operational data to
`data\synthetic\reference` and `data\synthetic\enterprise`, separate expected outcomes to
`data\ground_truth`, and provisional IOS exports to `snapshots\synthetic`. Default seed:
42; assessment date: 2026-12-04.

Expected enterprise scale: 5 firewalls, 800 rules, 8 zones, 25 applications, 150 assets,
365 daily usage observations per rule, and 500 change-request cases. The manually specified
reference fixture has 50 rules and independently authored positive, negative, unknown, and
intentional-exception cases in all 12 categories.

## Validate

```powershell
python -m pytest -q
python -m ruff check .
```

Dependencies are declared in `pyproject.toml`; generation itself needs pandas, PyArrow,
and PyYAML. Test and lint tools are optional extras (`pip install -e ".[test]"`) when an
authorized package source is configured. No license is selected.

## Documentation

See `docs\data-dictionary.md`, `docs\problem-catalogue.md`, and `docs\methodology.md`.
Generated IOS ACL files remain unverified until parsed by Batfish; they are not deployment
configurations.
