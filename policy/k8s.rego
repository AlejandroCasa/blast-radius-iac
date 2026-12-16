# BlastRadius-IaC deployment governance for Kubernetes workloads.
#
# Usage: conftest test k8s/ -p policy/
#
# Every container of every workload must run as non-root with a read-only
# root filesystem, no privilege escalation, all capabilities dropped,
# explicit CPU/memory limits, liveness/readiness probes, and a pinned
# (non-latest) image reference.
package main

import rego.v1

pod_kinds := {"Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job"}

pod_spec := input.spec if input.kind == "Pod"

pod_spec := input.spec.template.spec if input.kind in pod_kinds

pod_spec := input.spec.jobTemplate.spec.template.spec if input.kind == "CronJob"

workload := sprintf("%s/%s", [input.kind, input.metadata.name])

main_containers := object.get(pod_spec, "containers", [])

all_containers := array.concat(main_containers, object.get(pod_spec, "initContainers", []))

pod_context := object.get(pod_spec, "securityContext", {})

container_context(c) := object.get(c, "securityContext", {})

non_root(c) if {
	effective := object.get(container_context(c), "runAsNonRoot", object.get(pod_context, "runAsNonRoot", false))
	effective == true
	object.get(container_context(c), "runAsUser", object.get(pod_context, "runAsUser", -1)) != 0
}

deny contains msg if {
	some c in all_containers
	not non_root(c)
	msg := sprintf("%s: container %q must set runAsNonRoot: true and a non-zero runAsUser", [workload, c.name])
}

deny contains msg if {
	some c in all_containers
	object.get(container_context(c), "readOnlyRootFilesystem", false) != true
	msg := sprintf("%s: container %q must set readOnlyRootFilesystem: true", [workload, c.name])
}

deny contains msg if {
	some c in all_containers
	object.get(container_context(c), "allowPrivilegeEscalation", true) != false
	msg := sprintf("%s: container %q must set allowPrivilegeEscalation: false", [workload, c.name])
}

deny contains msg if {
	some c in all_containers
	object.get(container_context(c), "privileged", false) == true
	msg := sprintf("%s: container %q must not be privileged", [workload, c.name])
}

deny contains msg if {
	some c in all_containers
	not "ALL" in object.get(container_context(c), ["capabilities", "drop"], [])
	msg := sprintf("%s: container %q must drop ALL capabilities", [workload, c.name])
}

deny contains msg if {
	some c in all_containers
	some resource in ["cpu", "memory"]
	object.get(c, ["resources", "limits", resource], null) == null
	msg := sprintf("%s: container %q must set resources.limits.%s", [workload, c.name, resource])
}

deny contains msg if {
	some c in main_containers
	some probe in ["livenessProbe", "readinessProbe"]
	object.get(c, probe, null) == null
	msg := sprintf("%s: container %q must define a %s", [workload, c.name, probe])
}

deny contains msg if {
	some c in all_containers
	not pinned_image(c.image)
	msg := sprintf("%s: container %q image %q must use an explicit non-latest tag or digest", [workload, c.name, c.image])
}

pinned_image(image) if contains(image, "@sha256:")

pinned_image(image) if {
	not contains(image, "@")
	repository_tail := regex.replace(image, `^.*/`, "")
	parts := split(repository_tail, ":")
	count(parts) == 2
	parts[1] != ""
	parts[1] != "latest"
}
