terraform {
  required_version = ">= 1.0"
  
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
  
  backend "s3" {
    bucket = "cybersec-terraform-state"
    key    = "prod/terraform.tfstate"
    region = "us-east-1"
  }
}

provider "aws" {
  region = var.aws_region
}

# Variables
variable "aws_region" {
  description = "AWS region"
  default     = "us-east-1"
}

variable "environment" {
  description = "Environment name"
  default     = "production"
}

variable "project_name" {
  description = "Project name"
  default     = "cybersec-threat-detection"
}

# S3 Bucket for data storage
resource "aws_s3_bucket" "data_bucket" {
  bucket = "${var.project_name}-data-${var.environment}"
  
  tags = {
    Name        = "Cybersec Data Bucket"
    Environment = var.environment
  }
}

# S3 Bucket for ML models
resource "aws_s3_bucket" "models_bucket" {
  bucket = "${var.project_name}-models-${var.environment}"
  
  tags = {
    Name        = "Cybersec Models Bucket"
    Environment = var.environment
  }
}

# Lambda execution role
resource "aws_iam_role" "lambda_role" {
  name = "${var.project_name}-lambda-role"
  
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Action = "sts:AssumeRole"
      Effect = "Allow"
      Principal = {
        Service = "lambda.amazonaws.com"
      }
    }]
  })
}

# Lambda policy
resource "aws_iam_role_policy_attachment" "lambda_basic" {
  role       = aws_iam_role.lambda_role.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

# S3 Data Ingestion Lambda
resource "aws_lambda_function" "s3_ingestion" {
  filename      = "lambda_s3_ingestion.zip"
  function_name = "${var.project_name}-s3-ingestion"
  role          = aws_iam_role.lambda_role.arn
  handler       = "s3_data_ingestion.lambda_handler"
  runtime       = "python3.11"
  timeout       = 300
  memory_size   = 512
  
  environment {
    variables = {
      ENVIRONMENT = var.environment
    }
  }
  
  tags = {
    Name        = "S3 Data Ingestion"
    Environment = var.environment
  }
}

# Threat Response Lambda
resource "aws_lambda_function" "threat_response" {
  filename      = "lambda_threat_response.zip"
  function_name = "${var.project_name}-threat-response"
  role          = aws_iam_role.lambda_role.arn
  handler       = "threat_response.lambda_handler"
  runtime       = "python3.11"
  timeout       = 60
  memory_size   = 256
  
  environment {
    variables = {
      ENVIRONMENT = var.environment
    }
  }
  
  tags = {
    Name        = "Threat Response"
    Environment = var.environment
  }
}

# Security Group for EKS
resource "aws_security_group" "eks_sg" {
  name        = "${var.project_name}-eks-sg"
  description = "Security group for EKS cluster"
  vpc_id      = aws_vpc.main.id
  
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  
  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
  
  tags = {
    Name        = "EKS Security Group"
    Environment = var.environment
  }
}

# VPC
resource "aws_vpc" "main" {
  cidr_block           = "10.0.0.0/16"
  enable_dns_hostnames = true
  enable_dns_support   = true
  
  tags = {
    Name        = "${var.project_name}-vpc"
    Environment = var.environment
  }
}

# Outputs
output "data_bucket_name" {
  value = aws_s3_bucket.data_bucket.id
}

output "models_bucket_name" {
  value = aws_s3_bucket.models_bucket.id
}

output "vpc_id" {
  value = aws_vpc.main.id
}

