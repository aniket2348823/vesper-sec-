---
name: container-escape
description: "Authorized PaaS, container, and Kubernetes tenant-isolation auditing: Pod Security Standards, RBAC boundaries, NetworkPolicy egress controls, and CVE reference catalog."
---

# Authorized Container, PaaS & Kubernetes Tenant-Isolation Auditing

## 1. Scope, ROE & Non-Destructive Guardrails

- **Written authorization required.** Only audit container sandboxes, hosted CI runners, multi-tenant PaaS environments, or Kubernetes manifests/clusters explicitly listed in program scope.
- **Read-only boundary verification only.** Stop immediately upon confirming a real tenant-isolation or host-boundary misconfiguration (for example, static manifest review, `kubectl auth can-i --list`, or decoded Linux capability bitmasks). **Never** mount host filesystems, write SSH keys, modify cgroup `release_agent`, inject shellcode into host processes, load kernel modules, execute commands on sibling pods/nodes, push modified container images, or exfiltrate cluster/cloud credentials.
- **Auto-Reject Informative / OOS Filter:** Reject expected `root` inside single-tenant ephemeral microVM playgrounds where tenant root is documented as intended, local developer-only `docker-compose.yml` configs, and theoretical CVE version guesses without confirmed runtime exposure.
- **Mandatory Handoff:** Validate real cross-tenant or host-boundary impact via `bug-bounty-skills/core/poc-validator.md` (`fp-check`) before reporting via `bug-bounty-skills/core/report-generator.md`.

---

## 2. Container Runtime & Linux Isolation Audit Surfaces

### 2.1 High-Risk Container Configuration Signals (Read-Only Checks)
- **Container runtime socket exposure:** Mounting `/var/run/docker.sock`, `/run/containerd/containerd.sock`, or `/run/crio/crio.sock` into an untrusted tenant workload grants host-equivalent daemon control (`CWE-250`). Verify read-only via manifest inspection or `ls -la /var/run/docker.sock` inside authorized sandboxes.
- **Privileged mode & capability bitmasks:** Check `cat /proc/self/status | grep Cap` and decode with `capsh --decode=<hex>` (read-only). Flag `privileged: true` or overly broad capabilities:
  - `CAP_SYS_ADMIN`: Permits mount/namespace/BPF operations that weaken kernel isolation.
  - `CAP_SYS_PTRACE`: Allows process inspection across shared PID namespaces (`hostPID: true`).
  - `CAP_SYS_MODULE`: Allows kernel module loading — must never be granted to tenant containers.
  - `CAP_NET_ADMIN` / `CAP_NET_RAW`: Enables host network manipulation or spoofing when combined with `hostNetwork: true`.
  - `CAP_DAC_OVERRIDE` / `CAP_CHOWN` / `CAP_SETUID`: Bypasses discretionary file permissions inside mounted volumes.
- **Host namespace sharing & sensitive mounts:** Flag `hostPID: true`, `hostNetwork: true`, `hostIPC: true`, writable `hostPath` volumes (`/`, `/etc`, `/proc`, `/sys`, `/var/log`, `/dev`), missing `readOnlyRootFilesystem: true`, and absent `seccompProfile` (`RuntimeDefault`) or AppArmor/SELinux profiles.
- **Kernel & `/proc`/`/sys` exposure:** Confirm `/proc/sysrq-trigger`, `/sys/kernel/uevent_helper`, writable cgroup hierarchies, and raw host `/dev` block devices are masked/read-only inside untrusted containers.

### 2.2 Container Runtime CVE Verification Catalog
*Verify exact affected versions and patch commits against NVD before citing any CVE; never guess exploitability from a banner alone.*

| CVE | Runtime | Root Cause Class | NVD Reference |
|---|---|---|---|
| `CVE-2019-5736` | `runc` | Container binary overwrite via `/proc/self/exe` | https://nvd.nist.gov/vuln/detail/CVE-2019-5736 |
| `CVE-2022-0811` | `CRI-O` | Kernel sysctl injection via pod annotations (`cr8escape`) | https://nvd.nist.gov/vuln/detail/CVE-2022-0811 |
| `CVE-2022-23648` | `containerd` | Arbitrary host file read via malformed image volume config | https://nvd.nist.gov/vuln/detail/CVE-2022-23648 |
| `CVE-2024-21626` | `runc` | File descriptor leak (`WORKDIR /proc/self/fd/...`, Leaky Vessels) | https://nvd.nist.gov/vuln/detail/CVE-2024-21626 |
| `CVE-2024-23651` | `BuildKit` | Race condition in mount cache during container builds | https://nvd.nist.gov/vuln/detail/CVE-2024-23651 |
| `CVE-2024-23652` | `BuildKit` | Arbitrary host file deletion via build stub cleanup | https://nvd.nist.gov/vuln/detail/CVE-2024-23652 |
| `CVE-2024-23653` | `BuildKit` | `security.insecure` entitlement check bypass during build | https://nvd.nist.gov/vuln/detail/CVE-2024-23653 |

---

## 3. Kubernetes & Multi-Tenant Orchestrator Audit Surfaces

### 3.1 Service Account & RBAC Boundary Review (Read-Only)
- **Token automount hygiene:** Verify `automountServiceAccountToken: false` is set on pods that do not call the Kubernetes API, and check whether projected short-lived bound tokens are used instead of legacy non-expiring secrets.
- **Read-only permission audit:** Inside an authorized test context, query `SelfSubjectRulesReview` or run `kubectl auth can-i --list` (never create/modify `ClusterRoleBinding`, pods, or secrets).
- **High-risk RBAC grants to flag (`CWE-269`):**
  - `create`/`patch` on `pods`, `deployments`, `daemonsets`, or `cronjobs` (allows scheduling workloads with alternate ServiceAccounts or security contexts).
  - `bind` / `escalate` on `roles` or `clusterroles`, or `create` on `clusterrolebindings` / `rolebindings`.
  - `impersonate` on `users`, `groups`, or `serviceaccounts`.
  - `get`/`list`/`watch` on `secrets` across namespaces, or `create` on `pods/exec` and `pods/ephemeralcontainers`.

### 3.2 Control Plane, Admission & NetworkPolicy Posture
- **API Server, etcd & Kubelet exposure:** Verify anonymous auth (`--anonymous-auth=false`) is disabled on API Server and Kubelet (`:10250`), deprecated read-only port `:10255` is closed, `kubectl proxy` is not bound externally, and `etcd` (`:2379`) enforces mutual TLS + KMS encryption at rest (`EncryptionConfiguration`).
- **Pod Security Admission (PSA) & Policy Engines:** Check whether tenant namespaces enforce `pod-security.kubernetes.io/enforce: restricted` (or OPA Gatekeeper / Kyverno policies) across standard containers, `initContainers`, and `ephemeralContainers` without namespace exemptions.
- **NetworkPolicy & Egress Isolation:**
  - Verify default-deny ingress **and** egress `NetworkPolicy` exists per tenant namespace (without one, pods can reach sibling services across `*.svc.cluster.local`).
  - Verify pod egress to cloud instance metadata (`169.254.169.254`, `169.254.170.2`, `metadata.google.internal`) is blocked or restricted to IMDSv2 hop-limit `1` / Workload Identity.
  - Check service-mesh (Istio/Linkerd) strict `PeerAuthentication` (`STRICT` mTLS) so plaintext localhost/pod-IP bypasses are prevented.
- **Secrets hygiene:** Remember Kubernetes `Secret` objects are base64-encoded (not encrypted) unless etcd encryption at rest or an external KMS/Secrets Store CSI driver is enabled; audit `ConfigMaps` and pod `env` specs for plaintext credentials.

### 3.3 Container Image, Registry & Cloud Serverless Posture
- **Image layer & SBOM review (offline/read-only):** Inspect authorized images with `trivy image`, `syft`, and `dive` for hardcoded secrets, root `USER`, unpinned base digests, and critical CVEs.
- **Registry posture:** Verify registry v2 APIs (`/_catalog`, manifests) enforce authentication and least-privilege push ACLs (push access is supply-chain-equivalent and must be reported strictly from read-only permission evidence — never push modified images).
- **Cloud managed container checks (read-only configuration review):**
  - **AWS ECS/Fargate & EKS:** Verify task-role least privilege (`iam:PassRole` restrictions), IMDSv2 hop limit `1`, IRSA / EKS Pod Identity instead of node-role sharing, and ECR immutable tags.
  - **GCP GKE & Cloud Run:** Verify GKE Workload Identity Federation bindings, metadata concealment / GKE Metadata Server enforcement, and VPC Connector egress rules.
  - **Azure AKS & ACI:** Verify Azure Workload Identity bindings, RBAC integration, and private cluster/network isolation.

---

## 4. Self-Testing Static Kubernetes Manifest Auditor (Offline)

```python
import re

MANIFEST_RULES = [
    ("privileged-container", r"\bprivileged\s*:\s*true\b"),
    ("host-pid-shared", r"\bhostPID\s*:\s*true\b"),
    ("host-network-shared", r"\bhostNetwork\s*:\s*true\b"),
    ("host-ipc-shared", r"\bhostIPC\s*:\s*true\b"),
    ("docker-sock-mount", r"/var/run/docker\.sock\b"),
    ("hostpath-mount", r"\bhostPath\s*:"),
    ("cluster-admin-binding", r"\bname\s*:\s*cluster-admin\b"),
    ("allow-priv-escalation", r"\ballowPrivilegeEscalation\s*:\s*true\b"),
]

def audit_k8s_manifest(yaml_text: str) -> list[str]:
    return [rule for rule, pat in MANIFEST_RULES if re.search(pat, yaml_text)]

# Self-test fixtures (offline)
BAD_POD = """
apiVersion: v1
kind: Pod
spec:
  hostPID: true
  containers:
    - name: worker
      securityContext:
        privileged: true
      volumeMounts:
        - mountPath: /var/run/docker.sock
          name: sock
  volumes:
    - name: sock
      hostPath:
        path: /var/run/docker.sock
"""
GOOD_POD = """
apiVersion: v1
kind: Pod
spec:
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: true
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: worker
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop: ["ALL"]
"""
assert set(audit_k8s_manifest(BAD_POD)) == {
    "privileged-container",
    "host-pid-shared",
    "docker-sock-mount",
    "hostpath-mount",
}
assert audit_k8s_manifest(GOOD_POD) == []
```

Quick local grep on IaC/Helm charts:
```bash
grep -rnE 'privileged:\s*true|hostPID:\s*true|hostNetwork:\s*true|hostPath:|docker\.sock|cluster-admin' \
  ./k8s/ ./charts/
```

---

## 5. Worked Redacted Example & Restricted Remediation

- **Scenario:** Authorized multi-tenant CI sandbox audit reveals tenant job pods inherit a namespace without Pod Security Admission enforcement, mount default ServiceAccount tokens (`automountServiceAccountToken` unset), and lack egress `NetworkPolicy`, allowing read-only reachability to an internal staging metrics endpoint.
- **FP-Check (`core/poc-validator.md`):** Confirmed tenant boundary is explicitly in scope (not a single-tenant playground), verified cross-namespace reachability via one benign read-only HTTP `HEAD`, and stopped without accessing sibling secrets or modifying cluster state. Verdict: **`TRUE POSITIVE`**.
- **Concrete Remediation (Kubernetes Restricted Profile + Default-Deny NetworkPolicy):**
```yaml
apiVersion: v1
kind: Pod
spec:
  automountServiceAccountToken: false
  securityContext:
    runAsNonRoot: true
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: tenant-worker
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop: ["ALL"]
```

---

## 6. Output Format

### Environment & Isolation Profile
- **Runtime & Orchestrator:** Docker / containerd / CRI-O / gVisor / Kata; Kubernetes / EKS / GKE / AKS / ECS.
- **Security Context:** Capabilities (decoded), `runAsNonRoot`, `readOnlyRootFilesystem`, seccomp/AppArmor, PSA level.
- **RBAC & Network Posture:** ServiceAccount binding chain (`ServiceAccount -> RoleBinding -> Role`), NetworkPolicy coverage, IMDS egress controls.

### Verified Finding & Remediation
- **Class & CWE:** Misconfiguration vs. verified runtime CVE (`CWE-250` / `CWE-269` / `CWE-732`).
- **Read-Only Evidence:** Exact manifest lines, `kubectl auth can-i` output, or benign boundary proof (redacted).
- **Blast Radius:** Single pod / namespace / node / multi-tenant cluster / cloud IAM.
- **Remediation:** Exact Restricted Pod Security Context YAML, least-privilege RBAC diff, default-deny `NetworkPolicy`, and runtime upgrade version.

---

## 7. Formal Standards Mapping & Behavioral Rules

1. **Multi-tenant safety first.** Shared clusters host sibling workloads; use read-only posture checks and stop at minimal boundary proof.
2. **Distinguish misconfiguration from runtime CVEs.** Map root causes accurately (RBAC/PSA gap vs. unpatched `runc`/`containerd` version).
3. **Always map the complete RBAC chain** (`ServiceAccount -> RoleBinding/ClusterRoleBinding -> Role/ClusterRole -> Verb/Resource`) before estimating blast radius.
4. **Never rely on generic advice.** Deliver concrete Restricted PSA YAML, OPA/Kyverno rules, and NetworkPolicy manifests.
5. **Confirm via `fp-check`** (`bug-bounty-skills/core/poc-validator.md`) before reporting (`bug-bounty-skills/core/report-generator.md`).
- **Standards**: [NIST SP 800-190](https://csrc.nist.gov/pubs/sp/800/190/final), [Kubernetes Pod Security Standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/), [CIS Kubernetes Benchmark](https://www.cisecurity.org/benchmark/kubernetes), [OWASP Kubernetes Top 10](https://owasp.org/www-project-kubernetes-top-ten/), [CWE-250](https://cwe.mitre.org/data/definitions/250.html), [CWE-269](https://cwe.mitre.org/data/definitions/269.html), [CWE-732](https://cwe.mitre.org/data/definitions/732.html), [FIRST CVSS v4.0](https://www.first.org/cvss/v4.0/specification-document).

---
## Cross-Guide Ownership Boundary & Top-Hunter Triage Edge

- **Ownership Split:** Use **`on-demand/container-escape.md`** for container runtimes, Linux capabilities, Pod Security Standards, Kubernetes RBAC, and NetworkPolicy isolation. Hand off cloud-provider IAM policies, S3/GCS/Blob buckets, and account-level IMDSv2 posture to **`on-demand/cloud-exploitation.md`**.

| Check First (High-ROI / Low-Duplicate) | Skip or Deprioritize (Duplicate / N/A Trap) |
|---|---|
| Multi-tenant CI/PaaS sandboxes missing PSA `restricted`, egress `NetworkPolicy`, or `automountServiceAccountToken: false` | Single-tenant ephemeral playground microVMs where root inside the sandbox is intended |
| Over-privileged ServiceAccount RBAC chains (`create pods`, `impersonate`, cross-namespace `secrets`) verified via `kubectl auth can-i` | Local developer `docker-compose.yml` templates not deployed to production |
| Verified runtime CVE version mismatch backed by NVD advisory | Attempting live host filesystem mounts or sibling-tenant disruption (prohibited) |
