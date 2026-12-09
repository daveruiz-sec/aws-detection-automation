variable "name_prefix" {
  description = "Prefix for resource names."
  type        = string
  default     = "detect"
}

variable "prod_account_ids" {
  description = "Account IDs treated as production when scoring findings."
  type        = list(string)
  default     = []
}

variable "remediate" {
  description = "Enable automatic S3 Block Public Access remediation. Dry-run when false."
  type        = bool
  default     = false
}

variable "page_emails" {
  description = "Email addresses subscribed to the page topic (each must confirm the subscription)."
  type        = list(string)
  default     = []
}

variable "ticket_emails" {
  description = "Email addresses subscribed to the ticket topic."
  type        = list(string)
  default     = []
}

variable "detection_rules_enabled" {
  description = "Names of detections/eventbridge/*.json rules to deploy. Null deploys all of them."
  type        = list(string)
  default     = null
}

variable "log_retention_days" {
  type    = number
  default = 90
}

variable "tags" {
  type    = map(string)
  default = {}
}
