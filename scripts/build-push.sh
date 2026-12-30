#!/usr/bin/env bash
#
# Build and push the Venery control-plane + sandbox images to ECR for linux/amd64,
# then pin the deploy manifests to the immutable per-build tags just pushed.
#
# Usage:
#   aws login                 # ensure an active AWS session first
#   AWS_REGION=<region> ECR_ACCOUNT=<account-id> bash scripts/build-push.sh
#
# Optional env: AWS_PROFILE ECR_REPO TAG PLATFORM
#
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${REPO_ROOT}"

: "${AWS_REGION:?set AWS_REGION to your ECR region}"
: "${ECR_ACCOUNT:?set ECR_ACCOUNT to your AWS account ID}"
ECR_REPO="${ECR_REPO:-penthound}"
PLATFORM="${PLATFORM:-linux/amd64}"
TAG="${TAG:-$(git rev-parse --short HEAD)}"

REGISTRY="${ECR_ACCOUNT}.dkr.ecr.${AWS_REGION}.amazonaws.com"
WEB_IMAGE="${REGISTRY}/${ECR_REPO}:web-${TAG}"
SANDBOX_IMAGE="${REGISTRY}/${ECR_REPO}:sandbox-${TAG}"

# Helm deploy target. Set DEPLOY=1 to run the upgrade automatically after the push;
# otherwise the exact command is printed for you to run.
CHART_DIR="${CHART_DIR:-deploy/helm/penthound}"
HELM_RELEASE="${HELM_RELEASE:-penthound}"
K8S_NAMESPACE="${K8S_NAMESPACE:-venery}"
VALUES_FILE="${VALUES_FILE:-${CHART_DIR}/values-dev.yaml}"
DEPLOY="${DEPLOY:-0}"

echo "==> Logging in to ECR: ${REGISTRY}"
aws ecr get-login-password --region "${AWS_REGION}" \
  | docker login --username AWS --password-stdin "${REGISTRY}"

echo "==> Building control-plane (${PLATFORM}) -> ${WEB_IMAGE}"
docker buildx build --platform "${PLATFORM}" \
  -f Dockerfile \
  -t "${WEB_IMAGE}" --push .

echo "==> Building sandbox (${PLATFORM}) -> ${SANDBOX_IMAGE}"
#docker buildx build --platform "${PLATFORM}" \
#  -f containers/Dockerfile \
#  -t "${SANDBOX_IMAGE}" --push .

# Deploy via Helm. The image tag is passed to the chart (which renders both web-<tag>
# and sandbox-<tag>) — no manifest pinning/sed needed. Both images share this TAG.
HELM_CMD=(helm upgrade --install "${HELM_RELEASE}" "${CHART_DIR}"
  --namespace "${K8S_NAMESPACE}"
  --values "${VALUES_FILE}"
  --set "image.registry=${REGISTRY}"
  --set "image.tag=${TAG}")

if [[ "${DEPLOY}" == "1" ]]; then
  echo "==> Deploying with Helm (${HELM_RELEASE} -> ${K8S_NAMESPACE}, tag ${TAG})"
  "${HELM_CMD[@]}"
fi

cat <<EOF

==> Done.
  control-plane: ${WEB_IMAGE}
  sandbox:       ${SANDBOX_IMAGE}

Deploy (set DEPLOY=1 to run automatically):
  ${HELM_CMD[*]}

First-ever cutover from kustomize (adopt the existing objects into Helm), one time only:
  ${HELM_CMD[*]} --take-ownership
EOF
