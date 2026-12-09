import json
from pathlib import Path

from triage.asff import findings_from_event
from triage.handler import handle, policy_from_env
from triage.policy import Policy, decide
from triage.remediations import bucket_name_from_arn

FINDINGS = Path(__file__).parent / "findings"


def load(name):
    return json.loads((FINDINGS / name).read_text())


class FakeSns:
    def __init__(self):
        self.published = []

    def publish(self, **kwargs):
        self.published.append(kwargs)


class FakeS3:
    def __init__(self, tags=None):
        self.tags = tags or []
        self.blocked = []

    def get_bucket_tagging(self, Bucket):
        return {"TagSet": self.tags}

    def put_public_access_block(self, Bucket, PublicAccessBlockConfiguration):
        self.blocked.append((Bucket, PublicAccessBlockConfiguration))


ENV = {"SNS_TOPIC_PAGE": "arn:page", "SNS_TOPIC_TICKET": "arn:ticket"}


def test_normalize_guardduty_finding():
    (finding,) = findings_from_event(load("guardduty-exfiltration.json"))
    assert finding.severity == "HIGH"
    assert finding.resource_type == "AwsEc2Instance"
    assert finding.is_actionable


def test_active_threat_in_prod_pages_with_capped_score():
    (finding,) = findings_from_event(load("guardduty-exfiltration.json"))
    decision = decide(finding, Policy(prod_accounts=frozenset({"111122223333"})))
    assert decision.route == "page"
    assert decision.score == 100


def test_thresholds_control_routing():
    (finding,) = findings_from_event(load("s3-public-bucket.json"))
    decision = decide(finding)
    assert decision.score == 80
    assert decision.route == "page"  # HIGH meets the default page threshold
    assert decide(finding, Policy(page_threshold=90)).route == "ticket"


def test_low_goes_to_digest_and_resolved_is_ignored():
    (low,) = findings_from_event(load("low-config.json"))
    assert decide(low).route == "digest"
    (done,) = findings_from_event(load("resolved.json"))
    assert decide(done).route == "ignore"


def test_handler_routes_to_sns_topics():
    sns = FakeSns()
    summary = handle(load("guardduty-exfiltration.json"), sns=sns, s3=FakeS3(), env=ENV)
    assert summary["routes"] == {"page": 1}
    assert sns.published[0]["TopicArn"] == "arn:page"
    assert "Credentials for instance role" in sns.published[0]["Subject"]
    assert json.loads(sns.published[0]["Message"])["severity"] == "HIGH"


def test_handler_digest_does_not_publish():
    sns = FakeSns()
    handle(load("low-config.json"), sns=sns, s3=FakeS3(), env=ENV)
    assert sns.published == []


def test_s3_remediation_is_dry_run_by_default():
    s3 = FakeS3()
    summary = handle(load("s3-public-bucket.json"), sns=FakeSns(), s3=s3, env=ENV)
    assert s3.blocked == []
    assert summary["actions"][0]["applied"] is False
    assert "dry-run" in summary["actions"][0]["detail"]


def test_s3_remediation_applies_when_enabled():
    s3 = FakeS3()
    summary = handle(load("s3-public-bucket.json"), sns=FakeSns(), s3=s3, env={**ENV, "REMEDIATE": "true"})
    assert s3.blocked[0][0] == "example-public-bucket"
    assert s3.blocked[0][1]["BlockPublicPolicy"] is True
    assert summary["actions"][0]["applied"] is True


def test_s3_remediation_respects_allow_public_tag():
    s3 = FakeS3(tags=[{"Key": "allow-public", "Value": "true"}])
    summary = handle(load("s3-public-bucket.json"), sns=FakeSns(), s3=s3, env={**ENV, "REMEDIATE": "true"})
    assert s3.blocked == []
    assert "allow-public" in summary["actions"][0]["detail"]


class TagLookupError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.response = {"Error": {"Code": code}}


class FakeS3TagError(FakeS3):
    def __init__(self, error):
        super().__init__()
        self.error = error

    def get_bucket_tagging(self, Bucket):
        raise self.error


def test_s3_remediation_treats_missing_tag_set_as_untagged():
    s3 = FakeS3TagError(TagLookupError("NoSuchTagSet"))
    summary = handle(load("s3-public-bucket.json"), sns=FakeSns(), s3=s3, env={**ENV, "REMEDIATE": "true"})
    assert s3.blocked[0][0] == "example-public-bucket"
    assert summary["actions"][0]["applied"] is True


def test_s3_remediation_skips_when_tag_lookup_fails():
    for error in (TagLookupError("AccessDenied"), TimeoutError("timed out")):
        s3 = FakeS3TagError(error)
        summary = handle(
            load("s3-public-bucket.json"), sns=FakeSns(), s3=s3, env={**ENV, "REMEDIATE": "true"}
        )
        assert s3.blocked == []
        assert summary["actions"][0]["applied"] is False
        assert "could not read bucket tags" in summary["actions"][0]["detail"]


def test_resolved_finding_triggers_nothing():
    s3 = FakeS3()
    summary = handle(load("resolved.json"), sns=FakeSns(), s3=s3, env={**ENV, "REMEDIATE": "true"})
    assert summary["actions"] == [] and s3.blocked == []


def test_bucket_arn_parsing_and_env_policy():
    assert bucket_name_from_arn("arn:aws:s3:::b/obj") == "b"
    assert bucket_name_from_arn("arn:aws-us-gov:s3:::gov-bucket") == "gov-bucket"
    assert bucket_name_from_arn("arn:aws:ec2:::x") is None
    policy = policy_from_env({"PROD_ACCOUNT_IDS": "1, 2", "PAGE_THRESHOLD": "70"})
    assert policy.prod_accounts == {"1", "2"} and policy.page_threshold == 70
