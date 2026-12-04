"""Generate synthetic reference and enterprise firewall datasets."""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from synthetic_firewall_enterprise.generation.synthetic import generate_all  # noqa: E402


def main() -> None:
    repository_root = Path(__file__).resolve().parents[1]
    manifests = generate_all(repository_root)
    print(json.dumps(manifests, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
