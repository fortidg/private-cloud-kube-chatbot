#!/usr/bin/env bash
# Generate a self-signed TLS certificate for the chatbot and load it into the
# chatbot-tls Secret, which an ingress controller can serve on port 443.
#
#   ./k8s/make-tls-cert.sh chat.example.internal
#
# Every argument becomes a Subject Alternative Name. Bare IPs are added as IP
# SANs, anything else as DNS SANs. Browsers ignore the legacy Common Name
# entirely, so a name that is not in the SAN list will not validate.
#
# Output goes to k8s/tls/ (gitignored). The key never leaves this machine and
# the cluster; nothing here is committed.
set -euo pipefail

NAMESPACE="${NAMESPACE:-chatbot}"
SECRET_NAME="${SECRET_NAME:-chatbot-tls}"
DAYS="${DAYS:-825}"

cd "$(dirname "$0")/.."
OUT_DIR="k8s/tls"
mkdir -p "$OUT_DIR"

names=("$@")
if [ ${#names[@]} -eq 0 ]; then
  echo "Usage: $0 <ingress-hostname-or-ip> [more names...]" >&2
  exit 1
fi

# Always usable from inside the cluster and from a local port-forward.
names+=("localhost" "127.0.0.1" "chatbot.${NAMESPACE}.svc.cluster.local")

san=""
primary=""
for n in "${names[@]}"; do
  if [[ "$n" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    san+="IP:$n,"
  else
    san+="DNS:$n,"
  fi
  [ -z "$primary" ] && primary="$n"
done
san="${san%,}"

echo "Subject Alternative Names: $san"

# RSA 2048 is widely supported by ingress controllers and browsers.
openssl req -x509 -newkey rsa:2048 -sha256 -nodes \
  -days "$DAYS" \
  -keyout "$OUT_DIR/tls.key" \
  -out "$OUT_DIR/tls.crt" \
  -subj "/CN=$primary/O=chatbot self-signed" \
  -addext "subjectAltName=$san" \
  -addext "basicConstraints=critical,CA:FALSE" \
  -addext "keyUsage=critical,digitalSignature,keyEncipherment" \
  -addext "extendedKeyUsage=serverAuth" \
  2>/dev/null

chmod 600 "$OUT_DIR/tls.key"

echo
openssl x509 -in "$OUT_DIR/tls.crt" -noout -subject -dates -ext subjectAltName
echo
echo "SHA-256 fingerprint (compare this with what your browser shows):"
openssl x509 -in "$OUT_DIR/tls.crt" -noout -fingerprint -sha256

# Recreate rather than patch: a stale key/cert mismatch is a confusing failure.
kubectl -n "$NAMESPACE" create secret tls "$SECRET_NAME" \
  --cert="$OUT_DIR/tls.crt" --key="$OUT_DIR/tls.key" \
  --dry-run=client -o yaml | kubectl apply -f -

echo
echo "Loaded into secret/$SECRET_NAME in namespace $NAMESPACE."
echo "The ingress controller should reload the updated certificate automatically."
