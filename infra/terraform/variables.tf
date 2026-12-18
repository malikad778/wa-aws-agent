variable "aws_region" {
  type    = string
  default = "ap-south-1"
}

variable "role_name" {
  type    = string
  default = "wa-aws-agent-role"
}

variable "create_audit_bucket" {
  type    = bool
  default = false
}

variable "audit_bucket_name" {
  type    = string
  default = "wa-aws-agent-audit-logs"
}
