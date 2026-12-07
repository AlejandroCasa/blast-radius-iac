# Hybrid EKS stack: IRSA roles, workload identity targets, and data stores.
terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 5.0" }
  }
}

provider "aws" {
  region = "us-east-1"
}

variable "environment" {
  type    = string
  default = "prod"
}

locals {
  oidc_provider = "oidc.eks.us-east-1.amazonaws.com/id/EXAMPLE"
  common_tags   = { Environment = var.environment, Owner = "platform" }
}

data "aws_caller_identity" "current" {}

/*
 * IRSA role for the public orders API (exact ServiceAccount subject).
 */
resource "aws_iam_role" "orders_irsa" {
  name = "orders-irsa"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Federated = "arn:aws:iam::123456789012:oidc-provider/${local.oidc_provider}" }
      Action    = "sts:AssumeRoleWithWebIdentity"
      Condition = {
        StringEquals = {
          "${local.oidc_provider}:sub" = "system:serviceaccount:prod:orders-api"
        }
      }
    }]
  })
  tags = local.common_tags
}

// Batch role trusts every ServiceAccount in the batch namespace.
resource "aws_iam_role" "batch" {
  name               = "batch-runner"
  assume_role_policy = <<-EOF
    {
      "Version": "2012-10-17",
      "Statement": [{
        "Effect": "Allow",
        "Principal": {"Federated": "arn:aws:iam::123456789012:oidc-provider/eks"},
        "Action": "sts:AssumeRoleWithWebIdentity",
        "Condition": {"StringLike": {"eks:sub": "system:serviceaccount:batch:*"}}
      }]
    }
    EOF
}

resource "aws_iam_role_policy" "orders" {
  name = "orders-data-access"
  role = aws_iam_role.orders_irsa.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["s3:GetObject", "s3:PutObject"]
        Resource = ["${aws_s3_bucket.exports.arn}/*"]
      },
      {
        Effect   = "Allow"
        Action   = "secretsmanager:GetSecretValue"
        Resource = aws_secretsmanager_secret.db.arn
      },
    ]
  })
}

resource "aws_iam_role_policy" "batch" {
  name = "batch-read"
  role = aws_iam_role.batch.id
  policy = jsonencode({
    Statement = [{ Effect = "Allow", Action = "rds:*", Resource = "*" }]
  })
}

resource "aws_s3_bucket" "exports" {
  bucket = "acme-orders-exports"
  tags   = local.common_tags
}

resource "aws_s3_bucket_public_access_block" "exports" {
  bucket                  = aws_s3_bucket.exports.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_secretsmanager_secret" "db" {
  name = "prod/orders/db-credentials"
}

resource "aws_db_instance" "orders" {
  identifier          = "acme-orders-prod"
  engine              = "postgres"
  instance_class      = "db.m5.large"
  allocated_storage   = 100
  multi_az            = true
  publicly_accessible = false
  storage_encrypted   = true
  lifecycle {
    prevent_destroy = true
  }
}

resource "google_service_account" "reporting" {
  account_id   = "reporting"
  project      = "acme-analytics"
  display_name = "Reporting workload"
}

resource "azurerm_user_assigned_identity" "billing" {
  name                = "billing-identity"
  location            = "westeurope"
  resource_group_name = "rg-billing"
}

output "orders_role_arn" {
  value = aws_iam_role.orders_irsa.arn
}
