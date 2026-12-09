package blastradius.kubernetes_test

import rego.v1

import data.blastradius.kubernetes
import data.blastradius.kubernetes.combined

binding(role) := {
	"kind": "ClusterRoleBinding",
	"metadata": {"name": "app-binding"},
	"roleRef": {"name": role},
	"subjects": [{"kind": "ServiceAccount", "name": "app"}],
}

deployment := {
	"kind": "Deployment",
	"metadata": {"name": "api", "namespace": "shop"},
	"spec": {"template": {"spec": {
		"automountServiceAccountToken": false,
		"securityContext": {"runAsNonRoot": true},
		"containers": [{"name": "api", "securityContext": {"privileged": false}}],
	}}},
}

network_policy := {"kind": "NetworkPolicy", "metadata": {"name": "deny", "namespace": "shop"}}

test_cluster_admin_binding_is_denied if {
	denials := kubernetes.deny with input as binding("cluster-admin")
	denials == {"app-binding: binds cluster-admin to ServiceAccount app"}
}

test_scoped_binding_is_allowed if {
	denials := kubernetes.deny with input as binding("view")
	count(denials) == 0
}

test_hardened_deployment_is_allowed if {
	denials := kubernetes.deny with input as deployment
	count(denials) == 0
}

test_namespace_without_network_policy_is_denied if {
	denials := combined.deny with input as [{"path": "app.yaml", "contents": deployment}]
	denials == {"Deployment/api: no NetworkPolicy in namespace"}
}

test_namespace_with_network_policy_is_allowed if {
	documents := [
		{"path": "app.yaml", "contents": deployment},
		{"path": "netpol.yaml", "contents": network_policy},
	]
	denials := combined.deny with input as documents
	count(denials) == 0
}
