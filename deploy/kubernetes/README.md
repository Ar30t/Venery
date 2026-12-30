# Penthound on Kubernetes

> ⚠️ **DEPRECATED — superseded by the Helm chart at [`../helm/penthound`](../helm/penthound/README.md).**
> If the Helm release `penthound` manages your deployment, do **not** run `kubectl apply -k`
> here: it would fight Helm. These files are kept only as a rollback reference.
>
> The registry, hosts and node group in these files are placeholders. Replace them first.

Manifests deploy the **control plane** (`penthound-web`) with `PENTHOUND_RUNTIME_BACKEND=kubernetes`. Each scan spawns a sandbox **Pod** and **Service** in the same namespace; **Stop scan** deletes both (SIGTERM via Pod deletion grace period).

## Prerequisites

- EKS cluster with RBAC enabled
- Ingress controller (manifests assume `ingressClassName: traefik`)
- ECR repo reachable by the nodes (node role needs `AmazonEC2ContainerRegistryReadOnly`)
- `efs-sc` StorageClass present (control-plane PVC)

## Build images

Both images build for `linux/amd64`, push to ECR, and pin the manifests in one step
(run `aws login` first so the ECR push + manifest pin succeed):

```bash
make images-push          # or: bash scripts/build-push.sh
```

This pushes `…/penthound:web-<sha>` and `…/penthound:sandbox-<sha>` and rewrites the tags in
`deployment.yaml` (`image`) and `configmap.yaml` (`PENTHOUND_IMAGE`).

## Deploy

1. Create the namespace and the Secret out-of-band (secrets are never stored in git —
   see `secret.example.yaml`):

   ```bash
   kubectl create namespace venery
   kubectl -n venery create secret generic penthound-web \
     --from-literal=PENTHOUND_LLM='<litellm-model-id>' \
     --from-literal=LLM_API_KEY='<llm-api-key>' \
     --from-literal=PENTHOUND_GIT_PAT='<git-pat>'
   ```

   For DefectDojo, add `PENTHOUND_DEFECTDOJO_API_KEY` to the secret and set
   `PENTHOUND_DEFECTDOJO_ENABLED=1`, `PENTHOUND_DEFECTDOJO_URL`, `PENTHOUND_DEFECTDOJO_ENGAGEMENT_ID`
   in `configmap.yaml`.
2. Edit `ingress.yaml` host/TLS for your environment.
3. Apply:

```bash
kubectl apply -k deploy/kubernetes/
```

## Stop scan and sandbox lifecycle

The Web API `POST /api/scans/{id}/stop` calls `ScanManager.stop_scan()`, which invokes `cleanup_runtime(scan_id)` → `KubernetesRuntime.cleanup()` → **delete Pod and Service** for that scan only (other concurrent scans are unaffected). The scan thread `finally` block runs the same per-scan cleanup when a run completes or fails.

## Security notes

- Sign-in is **off until configured**: without it, anyone who can reach the ingress is a full admin. Set `PENTHOUND_ADMIN_API_KEY` or the `PENTHOUND_OIDC_*` variables before exposing the service (see `docs/configuration.md`).
- Sandbox Pods require `NET_ADMIN` and `NET_RAW`; relax Pod Security standards for the `venery` namespace or use a dedicated node pool.
- Review `networkpolicy.yaml` before production; sandbox egress is currently broad (`egress: - {}`).
- **DefectDojo:** the web pod must reach your DefectDojo HTTPS endpoint. `penthound-web` NetworkPolicy already allows egress TCP 443; ensure the DefectDojo host is reachable from the cluster (or add a more specific egress rule).
