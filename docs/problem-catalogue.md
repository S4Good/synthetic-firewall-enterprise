# Problem catalogue and fixture expectations

P01–P12 are benchmark labels, not detector output. Expected examples are hand-authored
under `data/ground_truth/`; operational rule files contain no category, expected status, or
finding labels. Each category has a positive and a negative reference test case. Ground
truth distinguishes confirmed examples, candidates, intentional exceptions, and unknown
cases. An unknown is not a negative and must not be reported as a confirmed defect.

| ID | Category | Evidence expected in this benchmark |
|---|---|---|
| P01 | Duplicate rules | Same firewall/ACL, match, and action on distinct rule IDs. Similar but non-identical service ports are a negative control. |
| P02 | Redundant rules | Earlier same-action match fully contains a later rule; a narrow-first/broad-later pair is not redundant. |
| P03 | Fully shadowed rules | Earlier rule covers the complete later match space; disjoint networks are a negative control. |
| P04 | Partially shadowed rules | Earlier deny covers part of a later permit's match space; disjoint rules are a negative control. |
| P05 | Conflicting rules | Overlapping match spaces have different actions; same-action overlap is a negative control. |
| P06 | Unused rules | A complete 365-day window with zero hits is positive. Recorded hits are negative; missing telemetry is unknown, never zero. |
| P07 | Overly permissive rules | An all-address, all-protocol rule is a candidate for review. A separately documented administration exception is intentional. |
| P08 | Obsolete rules | A rule references the fixture's retired application; an active application is a negative control. |
| P09 | Segmentation violations | Guest-to-database access is positive; approved backup administration for disaster recovery is intentional. |
| P10 | Cross-firewall inconsistencies | Rules linked to the same policy disagree in action; a matching policy pair is a negative control. |
| P11 | Expired temporary rules | Expiration precedes the configured assessment date. A valid in-date temporary rule is intentional. |
| P12 | Governance failures | Missing justification/owner and stale review evidence are positive; fully documented, recently reviewed rules are negative. |

The reference examples are purpose-built to expose semantic distinctions. Some categories
can legitimately co-occur (for example, exact duplicates can also make the later rule
unreachable). Such overlap is explicitly represented in expected outcomes rather than
resolved by a future detector. Operational telemetry includes both measured zero and
missing observations so consumers can preserve evidentiary uncertainty.

