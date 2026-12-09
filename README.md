# AWS Detection Automation

[![CI](https://github.com/daveruiz-sec/aws-detection-automation/actions/workflows/ci.yml/badge.svg)](https://github.com/daveruiz-sec/aws-detection-automation/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Turn AWS-native detection (CloudTrail, GuardDuty, Security Hub) into **actionable, routed alerts**, with
detection rules that are unit tested like code.

```
CloudTrail events ──► EventBridge rules (detections/eventbridge/*.json) ──► SNS page / ticket topics
GuardDuty + Security Hub ──► EventBridge ──► Lambda triage ──► score ─► page | ticket | digest | ignore
                                                         └──► optional guarded auto-remediation (S3 BPA)
```

## Why this exists

Enabling GuardDuty and Security Hub is easy; making their output reach the right person at the right urgency, without
alert fatigue, is the real work. This repo is a small, readable reference for that last mile:

* **Detection-as-code.** Each rule is a JSON EventBridge pattern with severity and MITRE ATT&CK metadata, plus
  positive and negative sample events. CI fails if a rule has no test events or stops matching them.
* **Transparent triage.** Findings are normalized from ASFF, scored by severity, active-threat indicators and account
  criticality, and routed by threshold. The logic is ~100 lines of pure Python and easy to tune.
* **Safe remediation.** The only auto-remediation shipped (re-enable S3 Block Public Access) is **dry-run by default**,
  honors an `allow-public=true` bucket tag, skips the bucket when those tags cannot be read, and never
  deletes anything.
* **Least privilege.** The Lambda role can publish to two topics and touch S3 public-access settings, nothing else.

## Detections

| Rule | Severity | MITRE ATT&CK |
|---|---|---|
| `root-account-usage` | HIGH | T1078.004 |
| `console-login-without-mfa` | HIGH | T1078.004 |
| `cloudtrail-tampering` | CRITICAL | T1562.008 |
| `guardduty-disabled` | CRITICAL | T1562.001 |
| `iam-access-key-created` | MEDIUM | T1098.001 |
| `admin-policy-attached` | HIGH | T1098 / T1548 |
| `scp-changed` | HIGH | T1562 |
| `s3-public-access-block-removed` | HIGH | T1530 |

Plus [Athena hunting queries](detections/queries) for retrospective analysis.

## Layout

```
detections/eventbridge/   EventBridge patterns (one rule per file, with metadata)
detections/queries/       Athena SQL over CloudTrail
src/triage/               asff.py (normalize) · policy.py (score and route) · remediations.py · handler.py
terraform/                SNS + KMS, Lambda, EventBridge rules (one per detection file)
tests/                    Unit tests, sample events (tests/events/<rule>/), sample ASFF findings
```

## Run the tests

```bash
pip install -r requirements-dev.txt
pytest
```

The tests use an in-repo EventBridge pattern matcher (`tests/pattern_match.py`) so rules are checked without AWS.
The matcher implements only the operators these rules use. Before deploying a changed rule, also run:

```bash
aws events test-event-pattern --event-pattern file://rule-pattern.json --event file://tests/events/<rule>/match-1.json
```

## Deploy

```bash
cd terraform
terraform init
terraform plan  -var-file=example.tfvars
terraform apply -var-file=example.tfvars
```

Prerequisites: CloudTrail management events on (EventBridge's default bus receives them), GuardDuty and Security Hub
enabled (see [`aws-security-guardrails`](https://github.com/daveruiz-sec/aws-security-guardrails) for a baseline).
Email subscriptions must be confirmed by the recipient. Start with `remediate = false`.

## Tuning

* Thresholds: `PAGE_THRESHOLD` / `TICKET_THRESHOLD` environment variables.
* Production accounts: `prod_account_ids` Terraform variable adds +10 to the score.
* Add a detection: copy a file in `detections/eventbridge/`, add `match-*.json` and `nomatch-*.json` samples under
  `tests/events/<rule>/`, run `pytest`.

## Limitations

* Single-account/region Terraform example; for an organization, deploy per account via StackSets or a delegated admin
  and aggregate findings in a Security Hub administrator account.
* Scores are heuristics, not risk quantification. Review routing after the first two weeks of real data.
* Sample events are synthetic and trimmed to the fields the rules use.

## License

[MIT](LICENSE)
