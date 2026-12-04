# Synthetic-data methodology

## Reproducible generation

`python scripts/generate_data.py` loads `config/simulation.yml`, validates the supported
configuration shape, and generates both datasets without a network connection. Seed 42
drives pseudorandom enterprise rule attributes, daily usage, and event dates. Dates come
from the configured assessment date; no wall-clock generation timestamp is written.
Records and exported ACLs are emitted in stable order. Manifests include a hash of the
configuration used.

The reference rules are a manually specified fixture. Positive, negative, exception, and
unknown expectations are maintained independently in `data/ground_truth/`. The enterprise
generator carries those named scenarios into 50 fixture rules and fills the remainder
with deterministic unique host-to-host rules. Filler traffic uses dedicated ports and
addresses to reduce accidental match-space overlap with the designed cases. This reduces
known overlap risks but does not prove all generated policies semantically correct; no
independent reachability engine is run in this phase.

For each rule, usage contains one record per calendar day across the 365-day window ending
on the assessment date. `hits=0` with `telemetry_status=complete` means an observed zero;
null hits with `telemetry_status=missing` means no evidence. The event log contains 500
case IDs with submitted, approval/implementation, review, and, for selected cases, rework
activities. Some workflows intentionally lack approval; other cases have delayed reviews.

## Applying the method to authorized customer data

Later adapters may accept customer-provided configurations only with documented
authorization and an agreed scope. A safe workflow should preserve original evidence
read-only, record provenance and hashes, normalize through vendor-specific adapters,
retain unsupported syntax rather than dropping it, and validate normalized semantics
against the source. Keep customer data local by default, restrict access and retention,
and do not export or alter live configurations. Batfish, Mangle, and OPI integrations
should be modular and must label their own evidence and uncertainty. Any evaluation
against customer data requires separately approved ground truth; synthetic labels are not
a substitute.

## Output layout

* `data/synthetic/reference/` — small hand-authored rule fixture and associated entities.
* `data/synthetic/enterprise/` — configured 5-firewall, 800-rule generated dataset.
* `data/ground_truth/` — expected outcomes, separate from operational inputs.
* `snapshots/synthetic/` — provisional Cisco IOS named ACL text plus export manifests.

