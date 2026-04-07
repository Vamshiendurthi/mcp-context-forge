 Deployment Summary

  Ingress URL: https://contextforge.apps.contextforge-p02-rocp01.cp.fyre.ibm.com

  Traffic flow: HAProxy Route → nginx (ClusterIP) → mcpgateway (2 replicas) → pgbouncer → postgres

  All pods running:

  ┌─────────────────┬─────────────┬──────────────────────────────────────────┐
  │    Component    │   Status    │                  Image                   │
  ├─────────────────┼─────────────┼──────────────────────────────────────────┤
  │ nginx           │ 1/1 Running │ public.ecr.aws/nginx/nginx:stable-alpine │
  ├─────────────────┼─────────────┼──────────────────────────────────────────┤
  │ mcpgateway (×2) │ 1/1 Running │ ghcr.io/ibm/mcp-context-forge:latest     │
  ├─────────────────┼─────────────┼──────────────────────────────────────────┤
  │ pgbouncer       │ 1/1 Running │ edoburu/pgbouncer:latest                 │
  ├─────────────────┼─────────────┼──────────────────────────────────────────┤
  │ redis           │ 1/1 Running │ public.ecr.aws/bitnami/redis:latest      │
  ├─────────────────┼─────────────┼──────────────────────────────────────────┤
  │ postgres        │ 1/1 Running │ postgres:17                              │
  └─────────────────┴─────────────┴──────────────────────────────────────────┘

  Key issues resolved:
  1. Replaced private/non-existent mcpgateway/nginx-cache image with public.ecr.aws/nginx/nginx
  2. Replaced Docker-Hub-rate-limited redis:latest with ECR Public mirror
  3. Fixed pgbouncer permissions: custom SCC (anyuid via oc adm policy), runAsUser: 0, no seccompProfile (incompatible with anyuid)
  4. Synced migration job + gateway to both use pullPolicy: Always to avoid version skew

  Before going to production: Change BASIC_AUTH_PASSWORD, JWT_SECRET_KEY, AUTH_ENCRYPTION_SECRET, and PLATFORM_ADMIN_PASSWORD in values-openshift.yaml. Persistence (PV)
  can be attached to postgres and redis when ready.


  Test 
  export JWT_SECRET_KEY="replace-with-a-random-string-longer-than-32-bytes"
  export LOADTEST_HOST="https://contextforge.apps.contextforge-p02-rocp01.cp.fyre.ibm.com"
  export BASIC_AUTH_USER="admin"
  export BASIC_AUTH_PASSWORD="changeme"
  make load-test-ui