#!/usr/bin/env bash
#
# Migrate penthound-data from the zonal EBS volume to regional EFS (efs-sc).
#
# Why: EBS is single-AZ, so it pins the pod to one AZ. EFS is regional (multi-AZ) and
# ReadWriteMany, so the pod mounts it from a node in any AZ.
#
# Single writer only: this keeps replicas=1. SQLite (venery.db) over NFS is safe with
# one writer; concurrent writers corrupt it. Do NOT scale web >1 while it's on EFS.
#
# Kubectl-only (no AWS CLI): efs-sc dynamic provisioning + the copy Job are CSI/kubectl.
# The old EBS PVC/volume is left untouched as a point-in-time backup for rollback.
#
# Run from the repo root: bash scripts/migrate-penthound-data-to-efs.sh

set -euo pipefail

NS=venery
K=(kubectl -n "$NS")
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

log() { printf '\n==> %s\n' "$*"; }

log "Preflight: context + that the old EBS PVC still exists"
kubectl config current-context
"${K[@]}" get pvc penthound-data

log "1/6 Create the EFS PVC (does NOT disturb the running pod)"
"${K[@]}" apply -f deploy/kubernetes/pvc.yaml
"${K[@]}" get pvc penthound-data-efs

log "2/6 Scale penthound-web to 0 to release the RWO EBS volume"
"${K[@]}" scale deploy/penthound-web --replicas=0
"${K[@]}" wait --for=delete pod -l app.kubernetes.io/component=penthound-web --timeout=180s || true

log "3/6 Copy /data from EBS -> EFS"
"${K[@]}" delete job penthound-data-efs-copy --ignore-not-found
"${K[@]}" apply -f deploy/kubernetes/migrate-efs-copy-job.yaml
"${K[@]}" wait --for=condition=complete job/penthound-data-efs-copy --timeout=600s
"${K[@]}" logs job/penthound-data-efs-copy

log "4/6 Cut the Deployment over to the EFS PVC + scale back to 1"
# apply -k now renders the Deployment with claimName penthound-data-efs and no static EBS PV.
kubectl apply -k deploy/kubernetes
"${K[@]}" scale deploy/penthound-web --replicas=1
"${K[@]}" rollout status deploy/penthound-web --timeout=240s

log "5/6 Verify /data on EFS (must show the DBs + run dirs, and be WRITABLE)"
POD="$("${K[@]}" get pod -l app.kubernetes.io/component=penthound-web -o jsonpath='{.items[0].metadata.name}')"
"${K[@]}" exec "$POD" -- sh -c 'df -h /data; echo; ls -la /data; echo; ls -la /data/.penthound 2>/dev/null; echo; touch /data/.efs-write-test && rm -f /data/.efs-write-test && echo "WRITE OK" || echo "WRITE FAILED — check EFS access-point perms"'

log "6/6 Clean up the copy Job"
"${K[@]}" delete job penthound-data-efs-copy --ignore-not-found

cat <<EOF

Done. penthound-data is now on EFS (regional/RWX). replicas kept at 1.

BACKUP (retained, delete only once you're satisfied):
  the old EBS PVC 'penthound-data' and its Retain PV are untouched.
  kubectl -n $NS delete pvc penthound-data     # then the released EBS PV / EC2 volume

If step 5 printed "WRITE FAILED", the EFS access-point uid/gid doesn't grant the pod
write access — check the efs-sc access point (or provision one with the right POSIX user)
and re-roll the Deployment. If /data looks empty, the copy Job logs (step 3) show why.
EOF
