data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}
data "aws_region" "current" {}

locals {
  account_id = data.aws_caller_identity.current.account_id
  partition  = data.aws_partition.current.partition
  region     = data.aws_region.current.region
  alert_topic_arns = [
    "arn:${local.partition}:sns:${local.region}:${local.account_id}:${var.name_prefix}-page",
    "arn:${local.partition}:sns:${local.region}:${local.account_id}:${var.name_prefix}-ticket",
  ]

  all_rules = {
    for f in fileset("${path.module}/../detections/eventbridge", "*.json") :
    trimsuffix(f, ".json") => jsondecode(file("${path.module}/../detections/eventbridge/${f}"))
  }
  # Ternary, not ||. Terraform before 1.12 evaluates both sides of ||, so
  # contains(null, ...) fails planning when detection_rules_enabled is unset.
  rules = {
    for name, rule in local.all_rules : name => rule
    if var.detection_rules_enabled == null ? true : contains(var.detection_rules_enabled, name)
  }
}

# ---------------------------------------------------------------------------
# Notification topics (encrypted with a customer managed key)
# ---------------------------------------------------------------------------
data "aws_iam_policy_document" "key" {
  statement {
    sid       = "AccountAdministration"
    actions   = ["kms:*"]
    resources = ["*"]
    principals {
      type        = "AWS"
      identifiers = ["arn:${local.partition}:iam::${local.account_id}:root"]
    }
  }

  statement {
    sid       = "AllowEventBridgeToPublishToEncryptedTopics"
    actions   = ["kms:Decrypt", "kms:GenerateDataKey*"]
    resources = ["*"]
    principals {
      type        = "Service"
      identifiers = ["events.amazonaws.com"]
    }
  }

  # Email and other subscriptions cannot be delivered until SNS itself can
  # encrypt stored messages and decrypt them. The topic ARN is built from the
  # name rather than the topic resource, which would cycle with this key.
  statement {
    sid       = "AllowSNSToUseAlertTopics"
    actions   = ["kms:Decrypt", "kms:GenerateDataKey*"]
    resources = ["*"]
    principals {
      type        = "Service"
      identifiers = ["sns.amazonaws.com"]
    }
    condition {
      test     = "ArnEquals"
      variable = "aws:SourceArn"
      values   = local.alert_topic_arns
    }
    condition {
      test     = "StringEquals"
      variable = "kms:EncryptionContext:aws:sns:topicArn"
      values   = local.alert_topic_arns
    }
  }
}

resource "aws_kms_key" "alerts" {
  description         = "${var.name_prefix} alert topics"
  enable_key_rotation = true
  policy              = data.aws_iam_policy_document.key.json
  tags                = var.tags
}

resource "aws_sns_topic" "page" {
  name              = "${var.name_prefix}-page"
  kms_master_key_id = aws_kms_key.alerts.id
  tags              = var.tags
}

resource "aws_sns_topic" "ticket" {
  name              = "${var.name_prefix}-ticket"
  kms_master_key_id = aws_kms_key.alerts.id
  tags              = var.tags
}

resource "aws_sns_topic_subscription" "page_email" {
  for_each  = toset(var.page_emails)
  topic_arn = aws_sns_topic.page.arn
  protocol  = "email"
  endpoint  = each.value
}

resource "aws_sns_topic_subscription" "ticket_email" {
  for_each  = toset(var.ticket_emails)
  topic_arn = aws_sns_topic.ticket.arn
  protocol  = "email"
  endpoint  = each.value
}

data "aws_iam_policy_document" "topic_publish" {
  for_each = {
    page   = aws_sns_topic.page.arn
    ticket = aws_sns_topic.ticket.arn
  }

  statement {
    sid       = "AllowEventBridgePublish"
    actions   = ["sns:Publish"]
    resources = [each.value]
    principals {
      type        = "Service"
      identifiers = ["events.amazonaws.com"]
    }
  }
}

resource "aws_sns_topic_policy" "page" {
  arn    = aws_sns_topic.page.arn
  policy = data.aws_iam_policy_document.topic_publish["page"].json
}

resource "aws_sns_topic_policy" "ticket" {
  arn    = aws_sns_topic.ticket.arn
  policy = data.aws_iam_policy_document.topic_publish["ticket"].json
}

# ---------------------------------------------------------------------------
# Triage Lambda for Security Hub findings
# ---------------------------------------------------------------------------
data "archive_file" "triage" {
  type        = "zip"
  source_dir  = "${path.module}/../src"
  output_path = "${path.module}/build/triage.zip"
  excludes    = ["__pycache__", "triage/__pycache__"]
}

resource "aws_cloudwatch_log_group" "triage" {
  name              = "/aws/lambda/${var.name_prefix}-triage"
  retention_in_days = var.log_retention_days
  tags              = var.tags
}

data "aws_iam_policy_document" "lambda_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "triage" {
  name               = "${var.name_prefix}-triage"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
  tags               = var.tags
}

data "aws_iam_policy_document" "triage" {
  statement {
    sid       = "WriteLogs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.triage.arn}:*"]
  }

  statement {
    sid       = "PublishAlerts"
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.page.arn, aws_sns_topic.ticket.arn]
  }

  statement {
    sid       = "UseAlertKey"
    actions   = ["kms:Decrypt", "kms:GenerateDataKey*"]
    resources = [aws_kms_key.alerts.arn]
  }

  statement {
    sid = "S3RemediationAndTagLookup"
    actions = [
      "s3:GetBucketTagging",
      "s3:PutBucketPublicAccessBlock",
    ]
    resources = ["arn:${local.partition}:s3:::*"]
  }
}

resource "aws_iam_role_policy" "triage" {
  role   = aws_iam_role.triage.id
  policy = data.aws_iam_policy_document.triage.json
}

resource "aws_lambda_function" "triage" {
  function_name    = "${var.name_prefix}-triage"
  role             = aws_iam_role.triage.arn
  runtime          = "python3.12"
  handler          = "triage.handler.lambda_handler"
  filename         = data.archive_file.triage.output_path
  source_code_hash = data.archive_file.triage.output_base64sha256
  timeout          = 30
  memory_size      = 128
  tags             = var.tags

  environment {
    variables = {
      SNS_TOPIC_PAGE   = aws_sns_topic.page.arn
      SNS_TOPIC_TICKET = aws_sns_topic.ticket.arn
      PROD_ACCOUNT_IDS = join(",", var.prod_account_ids)
      REMEDIATE        = tostring(var.remediate)
    }
  }

  depends_on = [aws_cloudwatch_log_group.triage]
}

resource "aws_cloudwatch_event_rule" "findings" {
  name        = "${var.name_prefix}-securityhub-findings"
  description = "New active HIGH/CRITICAL Security Hub findings"
  event_pattern = jsonencode({
    source        = ["aws.securityhub"]
    "detail-type" = ["Security Hub Findings - Imported"]
    detail = {
      findings = {
        Severity    = { Label = ["HIGH", "CRITICAL"] }
        Workflow    = { Status = ["NEW"] }
        RecordState = ["ACTIVE"]
      }
    }
  })
  tags = var.tags
}

resource "aws_cloudwatch_event_target" "findings" {
  rule = aws_cloudwatch_event_rule.findings.name
  arn  = aws_lambda_function.triage.arn
}

resource "aws_lambda_permission" "findings" {
  statement_id  = "AllowEventBridgeInvoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.triage.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.findings.arn
}

# ---------------------------------------------------------------------------
# CloudTrail-based detections (one EventBridge rule per detections/eventbridge/*.json)
# ---------------------------------------------------------------------------
resource "aws_cloudwatch_event_rule" "detection" {
  for_each = local.rules

  name          = "${var.name_prefix}-${each.key}"
  description   = "${each.value.description} (${each.value.mitre_attack})"
  event_pattern = jsonencode(each.value.pattern)
  tags          = merge(var.tags, { severity = each.value.severity })
}

resource "aws_cloudwatch_event_target" "detection" {
  for_each = local.rules

  rule = aws_cloudwatch_event_rule.detection[each.key].name
  arn  = contains(["CRITICAL", "HIGH"], each.value.severity) ? aws_sns_topic.page.arn : aws_sns_topic.ticket.arn

  input_transformer {
    input_paths = {
      account = "$.account"
      region  = "$.region"
      user    = "$.detail.userIdentity.arn"
      event   = "$.detail.eventName"
      time    = "$.time"
    }
    input_template = "\"[${each.value.severity}] ${each.key}: <event> by <user> in <account>/<region> at <time>\""
  }
}
