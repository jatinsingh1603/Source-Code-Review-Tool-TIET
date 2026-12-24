# SKETCH - NOT VALIDATED. Hosted mode (#288): one CodeKavach server on AWS ECS Fargate, running
# the server image (deploy/docker/Dockerfile.server). Its engines (Opengrep, Bandit) may be hosted
# under deploy/docker/licences.toml; scan jobs run from the CLI use the `hosted` variant of the
# full image, which carries only components whose licence allows hosting. Written without
# terraform at hand: `terraform validate` has not been run on it, and it creates no TLS, DNS or
# backup. Read it as the shape of a deployment, not as something to apply.

terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

variable "region" {
  type    = string
  default = "ap-south-1"
}

variable "image" {
  description = "The server image, pinned by digest (ghcr.io/jatinsingh1603/codekavach@sha256:...)."
  type        = string
}

variable "vpc_id" {
  type = string
}

variable "private_subnet_ids" {
  type = list(string)
}

variable "provider_egress_cidrs" {
  description = "CIDRs of the one LLM provider the deployment may reach; empty keeps it offline."
  type        = list(string)
  default     = []
}

variable "admin_password_secret_arn" {
  description = "Secrets Manager secret holding CODEKAVACH_ADMIN_PASSWORD."
  type        = string
}

variable "vault_passphrase_secret_arn" {
  description = "Secrets Manager secret holding CODEKAVACH_SERVER_VAULT_PASSPHRASE."
  type        = string
}

variable "server_key_secret_arn" {
  description = "Secrets Manager secret holding CODEKAVACH_SERVER_KEY (64 hexadecimal characters)."
  type        = string
}

provider "aws" {
  region = var.region
}

resource "aws_ecs_cluster" "codekavach" {
  name = "codekavach"
}

# Scans and the pseudonym vault live in SQLite under /data, so the task needs a persistent volume.
resource "aws_efs_file_system" "data" {
  encrypted = true
}

resource "aws_security_group" "server" {
  name   = "codekavach-server"
  vpc_id = var.vpc_id

  ingress {
    description = "dashboard and API, from inside the VPC only (put a load balancer in front)"
    from_port   = 8080
    to_port     = 8080
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }

  egress {
    description = "EFS"
    from_port   = 2049
    to_port     = 2049
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }

  dynamic "egress" {
    for_each = length(var.provider_egress_cidrs) > 0 ? [1] : []
    content {
      description = "the one LLM provider named in the configuration"
      from_port   = 443
      to_port     = 443
      protocol    = "tcp"
      cidr_blocks = var.provider_egress_cidrs
    }
  }
}

resource "aws_ecs_task_definition" "server" {
  family                   = "codekavach-server"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = "2048"
  memory                   = "4096"

  volume {
    name = "data"
    efs_volume_configuration {
      file_system_id     = aws_efs_file_system.data.id
      transit_encryption = "ENABLED"
    }
  }

  container_definitions = jsonencode([{
    name                   = "server"
    image                  = var.image
    command                = ["serve", "--host", "0.0.0.0", "--port", "8080", "--data-dir", "/data"]
    readonlyRootFilesystem = true
    user                   = "10001"
    portMappings           = [{ containerPort = 8080 }]
    mountPoints            = [{ sourceVolume = "data", containerPath = "/data" }]
    environment = [
      { name = "DO_NOT_TRACK", value = "1" },
      { name = "CODEKAVACH_PRIVACY__VAULT__KEY_SOURCE", value = "passphrase" },
      { name = "CODEKAVACH_PRIVACY__VAULT__PASSPHRASE", value = "env:CODEKAVACH_SERVER_VAULT_PASSPHRASE" },
      { name = "CODEKAVACH_SERVER_REQUIRE_EXTERNAL_KEYS", value = "1" },
    ]
    secrets = [
      { name = "CODEKAVACH_ADMIN_PASSWORD", valueFrom = var.admin_password_secret_arn },
      { name = "CODEKAVACH_SERVER_VAULT_PASSPHRASE", valueFrom = var.vault_passphrase_secret_arn },
      { name = "CODEKAVACH_SERVER_KEY", valueFrom = var.server_key_secret_arn },
    ]
  }])
}

resource "aws_ecs_service" "server" {
  name            = "codekavach-server"
  cluster         = aws_ecs_cluster.codekavach.id
  task_definition = aws_ecs_task_definition.server.arn
  desired_count   = 1 # one process: API, dashboard and workers share one SQLite database
  launch_type     = "FARGATE"

  network_configuration {
    subnets          = var.private_subnet_ids
    security_groups  = [aws_security_group.server.id]
    assign_public_ip = false
  }
}
