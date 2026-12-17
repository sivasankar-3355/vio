# Kubernetes

Organizes a shared Kustomize base, a local Kind overlay, and a future EKS overlay. Native validating admission policies restrict worker Job templates, service accounts, images, volumes, and security settings. Default-deny network policies limit service communication, with additional egress controls where destination or hostname restrictions are required. The four planned namespaces and security controls are defined in [the architecture](../../ARCHITECTURE.md#kubernetes-and-container-architecture).

The Kind overlay provisions the [workload identity foundation](../../docs/workload-identity-bootstrap.md). The Vio namespaces enforce restricted Pod Security. Deployment-wide network policies and Vio worker admission controls are planned.

The [local issuer key mount check](overlays/kind/examples/issuer-key-mount.yaml) sits outside the overlay. The [issuer guide](../../apps/workload-identity-issuer/README.md#kind-key-provisioning) covers ephemeral Secret provisioning and cleanup. The check adds no runtime RBAC.

Module 4.5 adds an independently applied [OPA Kustomize deployment](../opa/README.md). It uses the existing OPA ServiceAccount and an OPA-specific deny-all NetworkPolicy. The identity overlay can still be applied by itself.

The [Istio Ambient guide](../istio/README.md) covers the separately installed Kind mesh, Calico chaining, confined infrastructure privileges and disposable connectivity tests. Keep application namespaces unenrolled until workload and policy review.
