package blastradius.ai_infra_test

import rego.v1

import data.blastradius.kubernetes
import data.blastradius.terraform

github_role(subject) := {"resource_changes": [{
	"address": "aws_iam_role.deploy",
	"type": "aws_iam_role",
	"change": {"after": {"assume_role_policy": json.marshal({"Statement": [{
		"Effect": "Allow",
		"Action": "sts:AssumeRoleWithWebIdentity",
		"Condition": {"StringLike": {"token.actions.githubusercontent.com:sub": subject}},
	}]})}},
}]}

state_bucket(controls) := {
	"resource_changes": [{
		"address": "aws_s3_bucket.state",
		"type": "aws_s3_bucket",
		"change": {"after": {"bucket": "acme-terraform-state"}},
	}],
	"configuration": {"root_module": {"resources": [control |
		some control_type in controls
		control := {"type": control_type, "expressions": {"bucket": {"references": ["aws_s3_bucket.state.id", "aws_s3_bucket.state"]}}}
	]}},
}

vertex_endpoint(public) := {"resource_changes": [{
	"address": "google_vertex_ai_index_endpoint.rag",
	"type": "google_vertex_ai_index_endpoint",
	"change": {"after": {"public_endpoint_enabled": public}},
}]}

gpu_deployment(replicas) := {
	"kind": "Deployment",
	"metadata": {"name": "llm"},
	"spec": {"replicas": replicas, "template": {"spec": {"containers": [{
		"name": "vllm",
		"resources": {"limits": {"nvidia.com/gpu": 4}},
	}]}}},
}

encryption_msg := "aws_s3_bucket.state: Terraform state bucket lacks SSE-KMS encryption"

versioning_msg := "aws_s3_bucket.state: Terraform state bucket must enable versioning"

test_wildcard_github_subject_is_denied if {
	denials := terraform.deny with input as github_role("repo:acme/*")
	denials == {"aws_iam_role.deploy: GitHub OIDC trust accepts wildcard subject repo:acme/*"}
}

test_pinned_github_subject_is_allowed if {
	denials := terraform.deny with input as github_role(["repo:acme/infra:environment:prod"])
	count(denials) == 0
}

test_state_bucket_without_controls_is_denied if {
	denials := terraform.deny with input as state_bucket([])
	encryption_msg in denials
	versioning_msg in denials
}

test_state_bucket_with_controls_is_allowed if {
	controls := ["aws_s3_bucket_server_side_encryption_configuration", "aws_s3_bucket_versioning"]
	denials := terraform.deny with input as state_bucket(controls)
	not encryption_msg in denials
	not versioning_msg in denials
}

test_public_vertex_endpoint_is_denied if {
	denials := terraform.deny with input as vertex_endpoint(true)
	denials == {"google_vertex_ai_index_endpoint.rag: Vertex AI vector endpoint is public"}
}

test_private_vertex_endpoint_is_allowed if {
	denials := terraform.deny with input as vertex_endpoint(false)
	count(denials) == 0
}

test_fixed_gpu_replicas_warn if {
	warnings := kubernetes.warn with input as gpu_deployment(6)
	warnings == {"Deployment/llm: 6 fixed GPU replicas; add an HPA or KEDA ScaledObject"}
}

test_two_gpu_replicas_are_allowed if {
	warnings := kubernetes.warn with input as gpu_deployment(2)
	count(warnings) == 0
}
