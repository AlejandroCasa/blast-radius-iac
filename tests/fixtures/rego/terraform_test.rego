package blastradius.terraform_test

import rego.v1

import data.blastradius.terraform

function_url(auth) := {"resource_changes": [{
	"address": "aws_lambda_function_url.api",
	"type": "aws_lambda_function_url",
	"change": {"after": {"authorization_type": auth}},
}]}

open_sg(cidr) := {"planned_values": {"root_module": {"resources": [{
	"address": "aws_security_group.db",
	"type": "aws_security_group",
	"values": {"ingress": [{"from_port": 5432, "cidr_blocks": [cidr]}]},
}]}}}

test_anonymous_function_url_is_denied if {
	denials := terraform.deny with input as function_url("NONE")
	denials == {"aws_lambda_function_url.api: Lambda Function URL must use AWS_IAM auth"}
}

test_iam_function_url_is_allowed if {
	denials := terraform.deny with input as function_url("AWS_IAM")
	count(denials) == 0
}

test_world_open_database_port_is_denied if {
	denials := terraform.deny with input as open_sg("0.0.0.0/0")
	denials == {"aws_security_group.db: ingress open to 0.0.0.0/0 on port 5432"}
}

test_private_cidr_is_allowed if {
	denials := terraform.deny with input as open_sg("10.0.0.0/16")
	count(denials) == 0
}
