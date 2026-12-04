# Data model and contracts

All records are synthetic. CSV files have a header row and UTF-8 encoding; JSON files use
UTF-8; usage and change events are Apache Parquet. Identifiers are stable within each
dataset and generated from fixed fixture IDs or deterministic sequence numbers. The
`dataset_manifest.json` records counts, the assessment date, seed, and input-config SHA-256.

## Entity contracts

| Entity | Required fields | Identifier and relationships |
|---|---|---|
| Firewall inventory (`firewalls.csv`) | `firewall_id`, `name`, `location`, `vendor`, `platform`, `environment`, `enabled` | `firewall_id` is unique. Rule and event rows reference it. |
| Ordered firewall rule (`firewall_rules.csv`) | `rule_id`, `firewall_id`, `acl_id`, `direction`, `sequence_number`, `source_cidr`, `destination_cidr`, `protocol`, destination port range, `action`, `enabled`, `business_justification`, `application_id`, `owner`, `created_date`, `last_review_date`, `temporary`, `expiration_date` | `rule_id` is unique; firewall, application, and optional `security_policy_id` are foreign keys. A sequence is unique within a firewall/ACL. |
| Network zone (`network_zones.csv`) | `zone_id`, `name`, `cidr`, `trust_level`, `description` | `zone_id` is unique. Assets and topology links reference zones. |
| Network topology (`network_topology.json`) | `schema_version`, `nodes[]`, `links[]` | Node IDs refer to firewall or zone IDs. Link IDs are unique and both endpoints must exist. |
| Asset (`assets.csv`) | `asset_id`, `name`, `zone_id`, `cidr`, `application_id`, `owner`, `criticality`, `status` | `asset_id` is unique; zone and application IDs are foreign keys. |
| Application (`applications.csv`) | `application_id`, `name`, `owner`, `criticality`, `data_classification`, `status` | `application_id` is unique; referenced by rules and assets. |
| Security policy (`security_policies.json`) | `policy_id`, `name`, `description`, `owner`, `status` | `policy_id` is unique; rule `security_policy_id` is optional and references it when present. |
| Historical rule usage (`rule_usage.parquet`) | `record_id`, `rule_id`, `firewall_id`, `observation_date`, `hits`, `telemetry_status` | One row per rule and observation date; rule and firewall IDs are foreign keys. |
| Change-management event (`change_event_log.parquet`) | `event_id`, `case_id`, `activity`, `timestamp`, `resource`, `firewall_id`, `rule_id` | Event and case IDs are stable; referenced firewall and rule IDs must exist. Events for a case are chronologically ordered. |
| Expected findings (`data/ground_truth/*_expected_findings.json`) | `dataset_id`, `assessment_date`, `categories`, `test_cases` | Each case uses stable rule IDs and a P01–P12 category; separate from operational records. |
| Unified assessment finding (future consumer contract) | `finding_id`, `category_id`, `status`, `severity`, `confidence`, `subject_ids[]`, `evidence[]`, `assessment_date`, `source_refs[]` | `finding_id` is stable for the assessment; subjects point to source entities. Evidence records should identify the input record and method. This phase defines the contract only; it does not produce detector findings. |

### Firewall rule field details

`direction` is `inbound` or `outbound`; `sequence_number` is an integer; source and
destination are strict IPv4 CIDRs. Supported protocols are `ip`, `tcp`, `udp`, and `icmp`.
`destination_port_start` and `destination_port_end` are both null when no destination-port
filter is specified; otherwise both are integers from 1 through 65535, inclusive, and the
protocol must be TCP or UDP. `action` is `permit` or `deny`. Boolean CSV values are `true`
or `false`. A temporary rule has an ISO `expiration_date`; non-temporary rules have no
expiration date. Empty owner or justification values are preserved as governance evidence,
not silently replaced.

### ACL semantics

The initial policy model is IPv4, ordered, first-match, and stateless. Rules are evaluated
in ascending sequence order within one firewall, ACL, and direction. The first matching
enabled rule determines the action. If no rule matches, behavior is **default deny**.
Rules in another ACL or direction do not participate in that evaluation. A narrower
overlap may be intentional; overlap alone is not proof of a defect.

The provisional IOS exporter can express supported addresses, protocols, actions, and
destination-port operators in named extended ACLs. The exporter does not attach ACLs to
interfaces and cannot express expiry semantics for temporary rules. Such rules are
reported as unsupported and omitted, rather than simplified. Every generated snapshot is
marked unverified until actually parsed by Batfish.

