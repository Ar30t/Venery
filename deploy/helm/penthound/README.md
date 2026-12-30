# penthound Helm chart

Self-contained Helm chart for the Venery / penthound control plane (web + per-scan
sandbox orchestration). Replaces the old `deploy/kubernetes/` kustomize manifests.

## Layout

- `values.yaml` — base defaults.
- `values-dev.yaml` — dev overlay.
- `values-staging.yaml`, `values-prod.yaml` — stubs; fill host/namespace/tag when live.

The registry, hosts and node groups are placeholders (`123456789012…`, `*.example.com`,
`dev-venery`). Set your own before deploying.

## Deploy

```sh
# Build + push images, then deploy (build-push.sh renders both web-<tag> and sandbox-<tag]):
AWS_REGION=<region> ECR_ACCOUNT=<account-id> DEPLOY=1 bash scripts/build-push.sh                 # or run the printed helm command

# Or deploy an existing tag directly:
helm upgrade --install penthound deploy/helm/penthound -n venery \
  -f deploy/helm/penthound/values-dev.yaml --set image.tag=<sha>
```

By default one `image.tag` drives **both** images: the container runs `<repo>:web-<tag>`,
and the ConfigMap `PENTHOUND_IMAGE` (per-scan sandbox) is `<repo>:sandbox-<tag>`.

### Deploy one image independently

`image.webTag` and `image.sandboxTag` override the shared `tag` per image (each falls
back to `tag` when empty), so you can ship web and sandbox on different tags:

```sh
# Web only — roll the control-plane container to a new tag; sandbox tag unchanged.
helm upgrade --install penthound deploy/helm/penthound -n venery \
  -f deploy/helm/penthound/values-dev.yaml --set image.webTag=<web-sha>

# Sandbox only — new per-scan sandbox image; the web pod is NOT rebuilt. The web pod
# still restarts (Recreate), but it comes back on the same web image.
helm upgrade --install penthound deploy/helm/penthound -n venery \
  -f deploy/helm/penthound/values-dev.yaml --set image.sandboxTag=<sandbox-sha>
```

Note: any `helm upgrade` re-renders the release and, because the web Deployment uses
`strategy: Recreate` on a single-writer EFS volume, restarts the web pod — which ends any
in-progress scan. A web-only or sandbox-only deploy changes *which* image(s) move, not
whether the pod restarts. A running sandbox pod is unaffected by a `sandboxTag` change;
only scans started after the upgrade use the new sandbox image.

## One-time cutover from kustomize

The first migration adopts the kustomize-created objects into a Helm release in place —
no recreation, zero downtime (pod template is byte-identical so no rollout). Done with:

```sh
helm upgrade --install penthound deploy/helm/penthound -n venery \
  -f deploy/helm/penthound/values-dev.yaml --set image.tag=<current sha> --take-ownership
```

`--take-ownership` lets Helm adopt resources that already exist without Helm metadata.

## Important notes

- **Ingress class is `kong` by default**, with no `tls` block (TLS terminates upstream).
  Set `ingress.className` for your controller, and `ingress.tlsSecret` only if this env's
  ingress must serve TLS itself.
- **Single writer / data safety.** Keep `replicaCount: 1` — SQLite (`venery.db`) over the
  EFS/NFS volume corrupts with concurrent writers. The data PVC and the empty `penthound-web`
  Secret carry `helm.sh/resource-policy: keep`, so `helm uninstall` never deletes them.
- **The `penthound-web` Secret** is created empty by the chart (envFrom needs it to exist) and
  preserves any out-of-band keys already present (lookup-guard). UI-managed credentials
  live in the EFS `cli-config.json`, never in this Secret (envFrom would shadow the UI).
- **Cluster-scoped singleton.** The `PriorityClass` is cluster-wide. Only the dev env
  creates it (`priorityClass.create`), so a second env on the same cluster won't collide.
- **New env bootstrap.** Set `namespace.create: true` so the namespace is created with the
  `pod-security.kubernetes.io/*: privileged` labels sandbox pods require.

## Rollback

```sh
helm history penthound -n venery
helm rollback penthound <revision> -n venery
```
