# Deploying on Oracle Cloud Always Free (Ampere A1)

This deployment is the same production stack as [production.md](production.md): Compose plus `docker-compose.prod.yml`, with Caddy and Let's Encrypt. On top of that, [`docker-compose.oracle.yml`](../docker-compose.oracle.yml) adds tuning for a small ARM server.

**Status:** the scripts and overlay are validated in CI (`docker compose config` and `bash -n`). **No Oracle deployment has been run yet.** Update this page with what actually happens on the first real deploy.

## Why A1, and what it costs

| | Always Free A1 (target) | Reference server (Hetzner CX42) |
|---|---|---|
| CPU | 2 OCPU (Ampere, arm64) | 8 vCPU (x86-64) |
| RAM | 12 GB | 16 GB |
| Price | Free, within the Always Free limits | Paid |

**Limits to check** against Oracle's current Always Free terms before creating anything:
- A1 compute totals 4 OCPU and 24 GB per tenancy. This setup uses half.
- Block storage is 200 GB in total.
- Oracle may **reclaim idle Always Free instances**, judged by low CPU, network and memory use over 7 days. A demo nobody visits can be stopped.

### Memory and CPU budget
- The whole stack measured about 3.9 GB when running, so 12 GB is plenty.
- **CPU is the constraint:** two cores have to boot eleven JVMs (9 services, Keycloak and OpenSearch).

### What the overlay changes, and why

| Change | Reason |
|---|---|
| `-XX:TieredStopAtLevel=1` on the 9 Spring services | Uses only the fast C1 JIT compiler. This cuts boot CPU and memory, at a cost in peak throughput a demo never needs |
| `start_period: 300s` on the services, Keycloak and OpenSearch | A slow cold boot is not marked unhealthy, which would stop the gateway and Caddy from starting |
| `mem_limit` on PostgreSQL (512 MB) and Redis (128 MB) | Every container now has a memory ceiling |
| json-file log rotation (10 MB × 3) on every container | Logs cannot fill the disk |

## 1. Create the instance (Oracle console)

1. Go to **Compute → Instances → Create instance**.
2. Choose the image **Canonical Ubuntu 24.04** (the aarch64 build is selected automatically for A1).
3. Choose the shape **VM.Standard.A1.Flex** with **2 OCPU / 12 GB**.
4. **Boot volume:** 100 GB. It holds images, PostgreSQL, Kafka and OpenSearch, and stays inside the 200 GB free total.
5. **Networking:** use a public subnet and assign a public IPv4 address.
6. **SSH key:** paste `~/.ssh/id_ed25519.pub`. Create one with `ssh-keygen -t ed25519` if needed.

If you see **"Out of host capacity"**: A1 capacity is often exhausted. Retry later, or try another availability domain. Do not upgrade the account to Pay-As-You-Go just to get capacity without deciding that deliberately, because it removes the free-only guarantee.

## 2. Open ports 80/443 in the VCN

Oracle filters traffic **twice**: once in the VCN security list (the cloud firewall) and once in the instance's own iptables rules. The bootstrap script handles iptables. The security list is done in the console:

1. Go to **Networking → Virtual cloud networks → (your VCN) → Security lists → Default**.
2. Add these ingress rules:

| Source | Protocol | Destination port |
|---|---|---|
| `0.0.0.0/0` | TCP | 80 |
| `0.0.0.0/0` | TCP | 443 |
| `0.0.0.0/0` | UDP | 443 (HTTP/3, optional) |

Port 22 is already allowed by default. Optionally, restrict it to your own IP.

## 3. Harden the server

```bash
ssh ubuntu@<ip> 'sudo bash -s' < infrastructure/deploy/oracle/bootstrap-oracle.sh
```

This produces the same end state as `bootstrap-server.sh`:
- Docker installed.
- A `siem` deploy user created with your SSH key.
- Key-only SSH, with root login disabled.
- fail2ban, unattended upgrades and 4 GB of swap.

The script opens 80/443 **inside Oracle's existing iptables rules** instead of enabling ufw, because the two firewalls conflict.

Check that it worked: `ssh siem@<ip> 'docker version && free -g && nproc'`.

## 4. Deploy

```bash
SIEM_COMPOSE_OVERLAY=docker-compose.oracle.yml infrastructure/deploy/deploy.sh <ip> [public-demo-password] [git-ref]
```

- Only committed content is deployed (`git archive` of the given ref), and the deployed SHA is written to `/opt/siem/DEPLOYED_SHA`.
- Secrets are generated on the server into `/opt/siem/.env` and never leave it.
- Images are **built on the server, one at a time**. On 2 OCPUs the first build takes a long time. Moving to CI-built multi-arch images is planned in [v3/ARCHITECTURE_DECISIONS.md](v3/ARCHITECTURE_DECISIONS.md) (ADR-015).
- After `up`, the JVMs need several minutes to become healthy. Caddy waits for them, so the site answers only when it is actually ready.

The site will be at `https://siem.<ip-with-dashes>.sslip.io`.

## 5. Seed demo data and smoke-test

```bash
export SIEM_PUBLIC_URL=https://siem.<ip-dashed>.sslip.io
export KEYCLOAK_URL=$SIEM_PUBLIC_URL/auth GATEWAY_URL=$SIEM_PUBLIC_URL
export SIEM_DEMO_PASSWORD="$(ssh siem@<ip> 'grep ^SIEM_DEMO_PASSWORD= /opt/siem/.env | cut -d= -f2')"
infrastructure/deploy/script-client.sh <ip> enable      # password-grant client is off in production
scripts/ingest-demo-events.sh && scripts/seed-demo-workflow.sh
SIEM_PUBLIC_DEMO_PASSWORD=<public-demo-password> infrastructure/deploy/smoke-test.sh "$SIEM_PUBLIC_URL"
infrastructure/deploy/script-client.sh <ip> disable
unset SIEM_DEMO_PASSWORD
```

`smoke-test.sh` checks the public URL end to end:
- **Edge:** HTTPS, the HTTP→HTTPS redirect, HSTS, a hidden `Server` header, and a hidden Keycloak admin console and master realm.
- **Auth and RBAC:** sign-in through Keycloak, and role checks (analyst denied the audit log, viewer cannot ingest).
- **Pipeline:** it ingests **one** clearly labelled synthetic event (source in TEST-NET-1 `192.0.2.0/24`, user `smoke-test`) and follows it through PostgreSQL, Kafka, detection, alerts, incident correlation, the audit log and OpenSearch.

It exits non-zero if any check fails. **Only call the deployment live after this passes.**

## Operating it

All operations go through the same Compose command, with the overlay included:

```bash
COMPOSE='docker compose -f docker-compose.yml -f docker-compose.prod.yml -f docker-compose.oracle.yml'
ssh siem@<ip> "cd /opt/siem && $COMPOSE ps"
ssh siem@<ip> "cd /opt/siem && $COMPOSE logs -f --tail 100 api-gateway"
ssh -N -L 13000:localhost:13000 -L 18088:localhost:18088 siem@<ip>   # Grafana / Keycloak admin
```

**To redeploy:** run the same `deploy.sh` command again. The server's `.env` and data volumes are kept.

## Known gaps (tracked in the V3 roadmap)

- **No automated backups yet.** PostgreSQL and OpenSearch live in Docker volumes on the boot volume. Until a backup job exists, you can take an Oracle boot-volume backup by hand (Block Storage → Boot volume → Create backup), but check that it fits within the free backup allowance.
- **ARM64 images:** every image runs on Apple Silicon locally, but the manifests should be confirmed with `docker manifest inspect <image>` before the first deploy.
- **A single VM is not highly available.** If the VM goes down, the site is down.
