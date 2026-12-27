variable "guided_backup" {
  type = object({
    bucket  = string
    account = string
    region  = string
  })
  default = null
}

locals {
  backup_arn       = var.guided_backup == null ? "" : "arn:${local.partition}:s3:::${var.guided_backup.bucket}"
  backup_namespace = var.guided_backup == null ? "" : "paperplanes/hosted/${var.guided_backup.account}/v1/"
  backup_files = var.guided_backup == null ? [] : [
    {
      path        = "/etc/paperplanes/pilot-backup.env"
      permissions = "0600"
      content     = <<-ENV
        PP_BACKUP_BUCKET=${var.guided_backup.bucket}
        PP_BACKUP_REGION=${var.guided_backup.region}
        PP_BACKUP_HOSTED_ACCOUNT=${var.guided_backup.account}
        PP_BACKUP_PREFIX=paperplanes
        PP_BACKUP_SSE=aes256
        PP_BACKUP_RETENTION_DAYS=7
        ENV
    },
    {
      path        = "/etc/systemd/system/paperplanes-node.service.d/90-pilot-backup.conf"
      permissions = "0644"
      content     = "[Service]\nEnvironmentFile=/etc/paperplanes/pilot-backup.env\n"
    }
  ]
}

resource "aws_iam_role_policy" "guided_backup" {
  count = var.guided_backup == null ? 0 : 1
  name  = "paperplanes-sandbox-backups"
  role  = aws_iam_role.host.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "s3:ListBucket"
      Resource  = local.backup_arn
      Condition = { StringLike = { "s3:prefix" = "${local.backup_namespace}*" } }
      }, {
      Effect   = "Allow"
      Action   = ["s3:GetObject", "s3:PutObject"]
      Resource = "${local.backup_arn}/${local.backup_namespace}*"
    }]
  })
}

resource "aws_vpc_endpoint" "guided_backup" {
  count             = var.guided_backup == null ? 0 : 1
  vpc_id            = aws_vpc.host[0].id
  service_name      = "com.amazonaws.${var.deployment.region}.s3"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = [aws_route_table.host[0].id]
  tags              = local.tags
}
