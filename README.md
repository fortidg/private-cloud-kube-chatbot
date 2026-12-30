# Kubernetes Chatbot

A Python chatbot with a web GUI that runs on a standard Kubernetes cluster, including private cloud clusters. It supports OpenAI-compatible LLM endpoints, remote MCP tools, administrator and viewer accounts, and streamed responses.

## Architecture

- One Deployment replica and one Uvicorn worker. LLM and MCP settings, sessions, and login throttling live in process memory, so replicas cannot safely share them.
- A namespaced ServiceAccount can read and update only the `chatbot-users` Secret. Account changes survive a pod restart. The app cannot edit the LLM settings Secret.
- A ClusterIP Service exposes port 80 inside the cluster. An optional Ingress provides private-network HTTPS access. No cloud load balancer or storage class is required.
- The container listens on port 8080, runs as uid 10001, and uses a read-only root filesystem.

GUI settings take effect immediately but revert to values in `chatbot-config` after a restart. To make a setting permanent, edit the Secret and run `kubectl -n chatbot rollout restart deploy/chatbot`.

## Deploy to a private cluster

Run these commands with a `kubectl` context for the intended private cluster. The workstation needs network access to the Kubernetes API, usually through the private network, VPN, or a bastion. Do not use an unrelated active context.

### 1. Build an image the nodes can pull

Check node architecture:

```bash
kubectl get nodes -o jsonpath='{.items[*].status.nodeInfo.architecture}'
```

Log in to your registry with `docker login`, then build and push. `REGISTRY` is the registry host, optionally followed by a project path. Set `PLATFORM=linux/arm64` for arm64 nodes; the default is `linux/amd64`.

```bash
REGISTRY=registry.example.internal REPO=chatbot TAG=v1 ./build-and-push.sh
```

Set `spec.template.spec.containers[0].image` in `k8s/deployment.yaml` to the printed image reference. The registry must be reachable and trusted by every node. If it requires credentials, create a pull Secret after creating the namespace:

```bash
kubectl apply -f k8s/namespace.yaml
kubectl -n chatbot create secret docker-registry registry-credentials \
  --docker-server=registry.example.internal \
  --docker-username='<username>' \
  --docker-password='<password>'
```

Uncomment `imagePullSecrets` in `k8s/deployment.yaml` for a private registry. Omit that block for an anonymous registry or an image already available on every node. A local development cluster may instead use its own image load command and set `imagePullPolicy` appropriately.

### 2. Configure credentials and accounts

```bash
cp k8s/secret.example.yaml k8s/secret.yaml
```

Edit `k8s/secret.yaml`: set a strong `APP_PASSWORD`, plus `LLM_BASE_URL`, `LLM_MODEL`, and `LLM_API_KEY` if needed. The endpoint can be an internal OpenAI-compatible `/v1` API. The GUI can also configure the LLM after first login, though GUI changes are not persistent. Keep `ALLOW_ANONYMOUS=false` on a reachable deployment.

Apply the namespace, configuration, and scoped RBAC. Create the user table **once**. Reapplying `k8s/users.yaml` later resets all accounts and passwords.

```bash
kubectl apply -f k8s/namespace.yaml
kubectl apply -f k8s/secret.yaml -f k8s/rbac.yaml
kubectl -n chatbot create secret generic chatbot-users --from-literal=users.json='[]'
kubectl apply -f k8s/deployment.yaml -f k8s/service.yaml
kubectl -n chatbot rollout status deploy/chatbot
```

On first boot, `APP_USERNAME` and `APP_PASSWORD` seed an admin into `chatbot-users`. Once accounts exist, changing those bootstrap variables does not reset a password. Use the GUI to manage accounts. Sessions are in memory, so a restart signs users out.

### 3. Choose how users connect

**Inside the cluster or through a port forward:** The Service is `chatbot.chatbot.svc.cluster.local:80`. For a workstation connection, run:

```bash
kubectl -n chatbot port-forward svc/chatbot 8080:80
```

Open `http://localhost:8080`. Port forwarding is intended for administrative access or development.

**Private-network HTTPS:** Install or select an ingress controller reachable from your private network. `k8s/ingress.yaml` is an example for ingress-nginx. Set `ingressClassName` to your controller, replace `chat.example.internal` in both the rule and TLS hosts with your private DNS name, and adjust or remove the nginx annotations for another controller. Point private DNS at the controller's private address. Ensure the controller does not expose the app publicly unless that is intended.

Create a TLS Secret containing a certificate valid for that hostname. You can use an internal CA certificate:

```bash
kubectl -n chatbot create secret tls chatbot-tls \
  --cert=fullchain.pem --key=privkey.pem \
  --dry-run=client -o yaml | kubectl apply -f -
kubectl apply -f k8s/ingress.yaml
```

For a lab, `./k8s/make-tls-cert.sh chat.example.internal` creates a self-signed certificate in `k8s/tls/` and applies it as `chatbot-tls`. Browsers will warn until that certificate is trusted. The script requires an explicit hostname or IP; it does not need a cloud load balancer address.

The ingress controller should terminate TLS, forward HTTP to the Service, and set `X-Forwarded-Proto` to the client scheme. The app uses that header to redirect HTTP to HTTPS, set secure session cookies, and send HSTS on HTTPS responses. Its `/healthz` and `/readyz` probes remain reachable over HTTP. The nginx example sets a 300-second response timeout and disables buffering so slow or streamed LLM responses are not cut off. Configure equivalent behavior in other controllers. Restrict who can reach the ingress with your network controls.

### 4. Check the deployment

```bash
kubectl -n chatbot get deploy,po,svc,ingress
kubectl -n chatbot logs deploy/chatbot
kubectl -n chatbot auth can-i patch secret/chatbot-users --as=system:serviceaccount:chatbot:chatbot
```

Open the configured URL and sign in as the bootstrap admin. `/healthz` checks the process; `/readyz` reports whether an LLM endpoint and model have been configured. The Deployment uses `/healthz` for readiness so the settings UI is available before LLM setup.

## Authentication and settings

Admins can change LLM, system prompt, and MCP settings and manage users. Viewers can chat and read settings, but cannot edit them. Any user can change their own password. Passwords are stored as scrypt hashes in the users Secret. The LLM API key and MCP header values are masked in the settings API.

To inspect the account table (hashes only):

```bash
kubectl -n chatbot get secret chatbot-users \
  -o jsonpath='{.data.users\.json}' | base64 -d
```

To intentionally reset all accounts, set `users.json` to `[]`, then restart. The next start seeds from `APP_USERNAME` and `APP_PASSWORD` again.

A private LLM endpoint with a self-signed certificate can be used with `LLM_VERIFY_TLS=false`, but this disables server identity verification for LLM traffic. Prefer installing a trusted certificate. MCP connections always verify TLS.

## Run locally

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
APP_USERNAME=admin APP_PASSWORD='a-long-local-password' .venv/bin/uvicorn app.main:app --port 8080
```

Open `http://localhost:8080`. Outside Kubernetes, accounts remain in memory. For local use only, `ALLOW_ANONYMOUS=true` skips login.

## Tests

```bash
.venv/bin/python tests/test_e2e.py
.venv/bin/python tests/test_auth.py
.venv/bin/python tests/test_users_secret.py
.venv/bin/python tests/test_https.py
.venv/bin/python tests/test_llm_tls.py
.venv/bin/python tests/test_oauth.py
```

## Troubleshooting

| Symptom | Check |
| --- | --- |
| `ImagePullBackOff` | Image reference, node registry access, registry CA trust, and `imagePullSecrets`. |
| `exec format error` | Image platform versus node architecture. |
| Ingress has no address | Ingress controller, ingress class, and private load balancer or routing setup. |
| HTTPS certificate warning | The certificate is trusted and its SAN includes the exact private DNS name. |
| Redirect loop | Ingress `X-Forwarded-Proto` behavior and `REDIRECT_TO_HTTPS`. |
| Login succeeds but cookie is lost | HTTPS and the forwarded scheme; `SESSION_COOKIE_SECURE` if your proxy cannot send the header. |
| Stream stops after a delay | Ingress read timeout and buffering settings. |
| User changes do not persist | `chatbot-users` Secret and the ServiceAccount RoleBinding. |
| LLM or MCP connection fails | Pod DNS, egress rules, endpoint URL, and TLS trust. |

The previous OKE release used the `oke-chatbot` namespace and Secret names. If migrating live accounts, copy the existing `users.json` data into the new `chatbot-users` Secret before starting this Deployment; otherwise it creates a fresh admin from the bootstrap credentials.
