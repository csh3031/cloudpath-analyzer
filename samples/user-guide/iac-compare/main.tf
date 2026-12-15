terraform {
  required_providers {
    aws = { source = "hashicorp/aws" }
  }
}
resource "aws_vpc" "v" {
  cidr_block = "10.0.0.0/16"
}
