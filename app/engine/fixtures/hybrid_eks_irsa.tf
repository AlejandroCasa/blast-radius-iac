# Hybrid EKS IRSA sample: cloud layer behind two Kubernetes workloads.
#
# - orders-api is annotated with the exact IRSA role ARN (eks.amazonaws.com/role-arn).
# - report-runner is federated implicitly: the role trust policy admits every
#   ServiceAccount in the "analytics" namespace (StringLike wildcard).
terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = { source = "hashicorp/aws", version = "~> 5.0" }
  }
}

provider "aws" {
  region = "eu-west-1"
}

locals {
  oidc_provider = "oidc.eks.eu-west-1.amazonaws.com/id/C0FFEE0123456789"
  tags          = { Environment = "prod", Owner = "platform", Cluster = "checkout-eks" }
}

resource "aws_iam_role" "orders_irsa" {
  name = "checkout-orders-irsa"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Federated = "arn:aws:iam::210987654321:oidc-provider/${local.oidc_provider}" }
      Action    = "sts:AssumeRoleWithWebIdentity"
      Condition = {
        StringEquals = {
          "${local.oidc_provider}:sub" = "system:serviceaccount:checkout:orders-api"
        }
      }
    }]
  })
  tags = local.tags
}

resource "aws_iam_role_policy" "orders_data" {
  name = "orders-data-plane"
  role = aws_iam_role.orders_irsa.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"]
        Resource = ["${aws_s3_bucket.invoices.arn}/*"]
      },
      {
        Effect   = "Allow"
        Action   = "secretsmanager:GetSecretValue"
        Resource = aws_secretsmanager_secret.orders_db.arn
      },
      {
        Effect   = "Allow"
        Action   = "rds-db:connect"
        Resource = aws_db_instance.orders.arn
      },
    ]
  })
}

resource "aws_iam_role" "analytics_batch" {
  name               = "analytics-batch-runner"
  assume_role_policy = <<-EOF
    {
      "Version": "2012-10-17",
      "Statement": [{
        "Effect": "Allow",
        "Principal": {"Federated": "arn:aws:iam::210987654321:oidc-provider/eks"},
        "Action": "sts:AssumeRoleWithWebIdentity",
        "Condition": {"StringLike": {"eks:sub": "system:serviceaccount:analytics:*"}}
      }]
    }
    EOF
  tags               = local.tags
}

resource "aws_iam_role_policy" "analytics_read" {
  name = "analytics-read-everything"
  role = aws_iam_role.analytics_batch.id
  policy = jsonencode({
    Statement = [
      { Effect = "Allow", Action = ["s3:GetObject", "s3:ListBucket"], Resource = "*" },
      { Effect = "Allow", Action = "rds:*", Resource = "*" },
    ]
  })
}

resource "aws_s3_bucket" "invoices" {
  bucket = "acme-checkout-invoices"
  tags   = local.tags
}

resource "aws_s3_bucket_public_access_block" "invoices" {
  bucket                  = aws_s3_bucket.invoices.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_secretsmanager_secret" "orders_db" {
  name = "prod/checkout/orders-db-credentials"
}

resource "aws_db_instance" "orders" {
  identifier          = "acme-checkout-orders"
  engine              = "postgres"
  instance_class      = "db.m6g.large"
  allocated_storage   = 200
  multi_az            = true
  publicly_accessible = false
  storage_encrypted   = true
}
