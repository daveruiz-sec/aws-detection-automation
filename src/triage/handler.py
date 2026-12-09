"""Lambda entry point: Security Hub findings (via EventBridge) -> scored, routed, optionally remediated."""

from __future__ import annotations

import json
import logging
import os

from .asff import Finding, findings_from_event
from .policy import Decision, Policy, decide
from .remediations import remediate_s3_public_access

LOG = logging.getLogger()
LOG.setLevel(logging.INFO)


def policy_from_env(env=os.environ) -> Policy:
    accounts = frozenset(a.strip() for a in env.get("PROD_ACCOUNT_IDS", "").split(",") if a.strip())
    return Policy(
        prod_accounts=accounts,
        page_threshold=int(env.get("PAGE_THRESHOLD", "80")),
        ticket_threshold=int(env.get("TICKET_THRESHOLD", "50")),
    )


def format_message(finding: Finding, decision: Decision) -> dict:
    return {
        "route": decision.route,
        "score": decision.score,
        "reasons": list(decision.reasons),
        "title": finding.title,
        "severity": finding.severity,
        "account": finding.account,
        "region": finding.region,
        "resource": f"{finding.resource_type}:{finding.resource_id}",
        "product": finding.product,
        "finding_id": finding.id,
    }


def handle(event: dict, *, sns=None, s3=None, env=os.environ) -> dict:
    """Process one EventBridge event. ``sns`` and ``s3`` are boto3 clients (injectable for tests)."""
    if sns is None or s3 is None:
        import boto3  # imported lazily so unit tests do not need AWS libraries

        sns = sns or boto3.client("sns")
        s3 = s3 or boto3.client("s3")

    policy = policy_from_env(env)
    topics = {"page": env.get("SNS_TOPIC_PAGE"), "ticket": env.get("SNS_TOPIC_TICKET")}
    remediate = env.get("REMEDIATE", "false").lower() == "true"

    summary = {"processed": 0, "routes": {}, "actions": []}
    for finding in findings_from_event(event):
        decision = decide(finding, policy)
        summary["processed"] += 1
        summary["routes"][decision.route] = summary["routes"].get(decision.route, 0) + 1
        LOG.info(json.dumps(format_message(finding, decision)))

        topic = topics.get(decision.route)
        if topic:
            sns.publish(
                TopicArn=topic,
                Subject=f"[{decision.route.upper()}] {finding.severity}: {finding.title}"[:100],
                Message=json.dumps(format_message(finding, decision), indent=2),
            )

        if decision.route != "ignore":
            action = remediate_s3_public_access(finding, s3, enabled=remediate)
            if action:
                summary["actions"].append(action.__dict__)
    return summary


def lambda_handler(event, _context):
    return handle(event)
