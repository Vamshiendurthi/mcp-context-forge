# Build and Push Rust Core Image to OpenShift

## Prerequisites
- `oc` CLI logged in to your OpenShift cluster
- `colima` running on macOS
- Docker CLI configured to use Colima

---

## Step 0: Fix TLS Certificate (macOS + Colima)

The OpenShift internal registry uses a self-signed certificate. With Colima, the cert must be trusted **inside the Colima VM** (it runs a Linux VM via Lima) — trusting it on your Mac alone is not enough.

```bash
REGISTRY_URL="default-route-openshift-image-registry.apps.contextforge-p02-rocp01.cp.fyre.ibm.com"
```

### Step 0.1: Fetch the cert (on your Mac)

```bash
openssl s_client -showcerts -connect ${REGISTRY_URL}:443 </dev/null 2>/dev/null \
  | awk '/BEGIN CERTIFICATE/,/END CERTIFICATE/{ print }' > ~/openshift-registry.crt
```

Verify the cert was captured:
```bash
grep -c "BEGIN CERTIFICATE" ~/openshift-registry.crt
# Should be 1 or more — if 0, use the oc extract fallback below
```

**Fallback (more reliable for internal CAs):**
```bash
oc extract secret/router-certs-default -n openshift-ingress --to=/tmp/router-certs/ --confirm
cp /tmp/router-certs/tls.crt ~/openshift-registry.crt
```

### Step 0.2: Copy the cert into the Colima VM

```bash
colima ssh -- sudo mkdir -p /etc/docker/certs.d/${REGISTRY_URL}
cat ~/openshift-registry.crt | colima ssh -- sudo tee /etc/docker/certs.d/${REGISTRY_URL}/ca.crt
```

### Step 0.3: Add the cert to the VM's system CA store

```bash
cat ~/openshift-registry.crt | colima ssh -- sudo tee /usr/local/share/ca-certificates/openshift-registry.crt
colima ssh -- sudo update-ca-certificates
```

### Step 0.4: Restart the Docker daemon inside Colima

```bash
colima ssh -- sudo systemctl restart docker
```

---

## Step 1: Build the Image Locally

```bash
export RUST_MCP_MODE=full
make docker-prod-rust-no-cache
```

This builds `mcpgateway:latest` locally with Rust MCP runtime enabled.

---

## Step 2: Tag the Image for OpenShift Registry

```bash
REGISTRY_URL="default-route-openshift-image-registry.apps.contextforge-p02-rocp01.cp.fyre.ibm.com"

docker tag mcpgateway:latest ${REGISTRY_URL}/contextforge/mcpgateway:rust
```

---

## Step 3: Login to OpenShift Registry

```bash
TOKEN=$(oc whoami -t)
docker login -u $(oc whoami) -p ${TOKEN} ${REGISTRY_URL}
```

---

## Step 4: Pre-create the ImageStream

OpenShift's internal registry requires the `ImageStream` to exist before pushing. If it doesn't, the manifest write fails with a `500 Internal Server Error` even though all layers upload successfully.

```bash
oc create imagestream mcpgateway -n contextforge || true
```

---

## Step 5: Push the Image

```bash
docker push ${REGISTRY_URL}/contextforge/mcpgateway:rust
```

---

## Step 6: Verify the Image

```bash
oc get imagestream mcpgateway
oc describe imagestream mcpgateway
```

---

## Troubleshooting

| Error | Fix |
|-------|-----|
| `x509: certificate signed by unknown authority` | Re-run Step 0 — cert must be trusted **inside the Colima VM**, not just on the Mac host |
| `unauthorized: authentication required` | Re-run Step 3 — OpenShift token expired |
| Only 1 cert fetched in chain | Use Option B (`oc extract`) in Step 0 |
| `500 Internal Server Error` on manifest HEAD after layers push | Run Step 4 — ImageStream not pre-created in the namespace |
