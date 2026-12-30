#!/usr/bin/env bash
# Build and push to any registry reachable by the cluster nodes.
# Example: REGISTRY=registry.example.internal REPO=chatbot TAG=v1 ./build-and-push.sh
set -euo pipefail

if [[ -z "${REGISTRY:-}" ]]; then
  echo "Set REGISTRY to your container registry host (and optional path)." >&2
  exit 1
fi

REPO="${REPO:-chatbot}"
TAG="${TAG:-v1}"
PLATFORM="${PLATFORM:-linux/amd64}"
IMAGE="${REGISTRY%/}/${REPO}:${TAG}"

echo "Building ${IMAGE} for ${PLATFORM}"
docker buildx build \
  --platform "${PLATFORM}" \
  --tag "${IMAGE}" \
  --provenance=false \
  --push \
  .

echo "Pushed: ${IMAGE}"
echo "Set the Deployment image to ${IMAGE} before applying it."
