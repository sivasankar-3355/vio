# Kubernetes

Organizes a shared Kustomize base, a local Kind overlay, and a future EKS overlay. Native validating admission policies restrict worker Job templates, service accounts, images, volumes, and security settings. Default-deny network policies limit service communication, with additional egress controls where destination or hostname restrictions are required. The four planned namespaces and security controls are defined in [the architecture](../../ARCHITECTURE.md#kubernetes-and-container-architecture).

The Kind overlay provisions the [workload identity foundation](../../docs/workload-identity-bootstrap.md). The Vio namespaces enforce restricted Pod Security. Deployment-wide network policies and Vio worker admission controls are planned.
