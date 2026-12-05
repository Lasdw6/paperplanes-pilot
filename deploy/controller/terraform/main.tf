terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.0"
    }
  }
}

variable "setup" {
  description = "Public coordinates of the account owner's saved Paperplanes setup attempt."
  type = object({
    aws_account_id     = string
    region             = string
    attempt_id         = string
    external_id        = string
    verifier_role_arn  = string
    console_account_id = string
  })
}

variable "tags" {
  type    = map(string)
  default = {}
}

# Both entry points create the same named CloudFormation stack because the
# verifier authenticates its ARN, outputs and instance ID.
resource "aws_cloudformation_stack" "controller" {
  name          = "ppr-onboard-${var.setup.attempt_id}"
  template_body = file("${path.module}/../controller.json")
  policy_body   = file("${path.module}/../stack-policy.json")
  capabilities  = ["CAPABILITY_NAMED_IAM"]
  on_failure    = "DO_NOTHING"
  tags          = var.tags

  parameters = {
    ExpectedAccountId = var.setup.aws_account_id
    ExpectedRegion    = var.setup.region
    SetupAttemptId    = var.setup.attempt_id
    ExternalId        = var.setup.external_id
    VerifierRoleArn   = var.setup.verifier_role_arn
    ConsoleAccountId  = var.setup.console_account_id
  }
}

output "stack_arn" {
  value = aws_cloudformation_stack.controller.id
}

output "controller_instance_id" {
  value = aws_cloudformation_stack.controller.outputs["ControllerInstanceId"]
}
