"""Opt-in, narrowly scoped automated remediation.

Only one remediation ships: re-enable S3 Block Public Access on a bucket that a
Security Hub control flagged. It is **dry-run unless REMEDIATE=true**, skips buckets
tagged ``allow-public=true``, skips the bucket when those tags cannot be read, and
never deletes data.
"""

from __future__ import annotations

from dataclasses import dataclass

from .asff import Finding

S3_PUBLIC_CONTROLS = ("S3.1", "S3.2", "S3.3", "S3.8", "S3.19")
BLOCK_ALL = {
    "BlockPublicAcls": True,
    "IgnorePublicAcls": True,
    "BlockPublicPolicy": True,
    "RestrictPublicBuckets": True,
}


@dataclass(frozen=True)
class Action:
    name: str
    target: str
    applied: bool
    detail: str


def bucket_name_from_arn(arn: str) -> str | None:
    prefix = "arn:aws:s3:::"
    for candidate in (prefix, "arn:aws-us-gov:s3:::"):
        if arn.startswith(candidate):
            return arn[len(candidate) :].split("/")[0] or None
    return None


def is_s3_public_finding(finding: Finding) -> bool:
    if finding.resource_type != "AwsS3Bucket":
        return False
    return any(
        finding.generator_id.endswith(f"/{control}") or finding.generator_id == control
        for control in S3_PUBLIC_CONTROLS
    )


def _error_code(exc: BaseException) -> str | None:
    response = getattr(exc, "response", None)
    if not isinstance(response, dict):
        return None
    error = response.get("Error")
    if not isinstance(error, dict):
        return None
    code = error.get("Code")
    return code if isinstance(code, str) else None


def bucket_tags(s3, bucket: str) -> dict[str, str] | None:
    """Return the bucket's tags.

    A bucket with no tag set is an empty dict. ``None`` means the tags could not
    be read, so an ``allow-public`` exemption cannot be ruled out.
    """
    try:
        tag_set = s3.get_bucket_tagging(Bucket=bucket).get("TagSet", [])
    except Exception as exc:
        if _error_code(exc) == "NoSuchTagSet":
            return {}
        return None
    return {tag["Key"]: tag["Value"] for tag in tag_set}


def remediate_s3_public_access(finding: Finding, s3, *, enabled: bool) -> Action | None:
    """Return the action taken (or that would be taken), or None if not applicable."""
    if not is_s3_public_finding(finding):
        return None
    bucket = bucket_name_from_arn(finding.resource_id)
    if not bucket:
        return Action("s3-block-public-access", finding.resource_id, False, "could not parse bucket name")

    tags = bucket_tags(s3, bucket)
    if tags is None:
        return Action(
            "s3-block-public-access",
            bucket,
            False,
            "skipped: could not read bucket tags to check allow-public",
        )
    if tags.get("allow-public") == "true":
        return Action("s3-block-public-access", bucket, False, "skipped: bucket tagged allow-public=true")

    if not enabled:
        return Action("s3-block-public-access", bucket, False, "dry-run: would enable Block Public Access")

    s3.put_public_access_block(Bucket=bucket, PublicAccessBlockConfiguration=BLOCK_ALL)
    return Action("s3-block-public-access", bucket, True, "Block Public Access enabled")
