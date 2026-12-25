# Plan: Bastion on AWS

Status: **proposed, Dec 25, 2026. Nothing has been created.** It replaces the Oracle VM as the
Phase 4 host ([plan.md](plan.md), section on phases).

| | Choice |
| --- | --- |
| Server | `t4g.small`: 2 Arm vCPUs, 2 GB of memory, Ubuntu 24.04 |
| Region | `us-east-2` (Ohio). Covered by the free trial |
| Network | IPv6 only, outbound only. No public IPv4, no open port, no NAT gateway |
| Storage | One encrypted 12 GB gp3 disk |
| Access | Tailscale, for you and for the Mac |
| Cost | **About $1 a month until Dec 31, 2027, then about $13** |

## What runs where

| Part | Where | Why |
| --- | --- | --- |
| bastiond, sensors, executor | Mac | They watch and change the Mac |
| Action gateway and its signing key | Mac | A stolen server then can't sign commands. Actions need the Mac awake anyway |
| Phoenix (agent traces) | Mac | It uses 435 MB of memory and a 1.4 GB image, too much for this server. Traces made while the Mac sleeps are lost |
| Core (agents), console, ntfy | AWS | Useful while the Mac sleeps |
| NATS, Postgres, new console, dead-man's switch, Scout | AWS | Added in Phase 4, one at a time |

The gateway and Phoenix rows differ from plan.md, which puts the whole stack on the VM.

## Storage: why 12 GB

Sizes marked * were measured on Dec 25, 2026. The others are estimates to check at gate 2.

| Item | GB |
| --- | --- |
| Ubuntu with updates | 2.8 |
| Docker and Tailscale | 0.4 |
| Bastion image, current and previous (0.47 each*) | 0.95 |
| ntfy (0.08*), NATS (0.04*), Postgres (0.43*) | 0.55 |
| New console, current and previous (Node base 0.23*) | 0.6 |
| Postgres data and its write log | 0.5 |
| NATS queue, capped | 0.25 |
| Container logs and system journal, capped | 0.5 |
| Swap file | 1.0 |
| **Normal use** | **7.6** |
| Room for an upgrade (packages, a new Postgres image) | 1.5 |
| **Peak** | **9.1** |

- **8 GB**, the Ubuntu image's minimum, would fail during an upgrade.
- **12 GB** is about 65% full normally and 80% at peak.
- Incidents barely matter: they average 4 KB*, so 50 a day is about 80 MB a year.
- An EBS disk can grow while running but can't shrink, so start small. Grow it if it stays above 80%.

This only holds with the limits in step 1: capped logs, a capped queue, two image versions, and
no image builds on the server.

## Memory

| Item | MB |
| --- | --- |
| Ubuntu, Docker, Tailscale | 400 |
| Core (128*), web (68*), ntfy (18*) | 215 |
| NATS, Postgres with small buffers | 180 |
| New console | 150 |
| More agents and Scout | 150 |
| **Total of 2,048** | **about 1,100** |

Set a memory limit on every container. If normal use passes 1.6 GB, move to `t4g.medium`
($24.53 a month, not covered by the free offer).

## Cost

| Item | Until Dec 31, 2027 | After |
| --- | --- | --- |
| `t4g.small`, $0.0168 an hour | $0 ([free trial](https://aws.amazon.com/ec2/faqs/), 750 hours a month) | $12.26 |
| 12 GB of gp3 at $0.08 | $0.96 | $0.96 |
| IPv6 and [egress-only gateway](https://docs.aws.amazon.com/vpc/latest/userguide/egress-only-internet-gateway.html) | $0 | $0 |
| Data out, under the free 100 GB a month | $0 | $0 |
| **Total** | **$0.96** | **$13.22** |

Model spend is separate and unchanged. Use CPU credit mode `standard`: the default, `unlimited`,
can bill for sustained CPU use even during the free trial.

## Things that would break without care

1. **Containers try IPv4 first.** On a Docker network with both, `api.anthropic.com` resolves to
   IPv4 before IPv6 (tested). On a server with a private IPv4 address those attempts could hang
   until they time out. So use an **IPv6-only subnet**, where they should fail at once, and turn
   on IPv6 for the Docker network. Gate 1 tests this.
2. **Some services have no IPv6:** the GitHub API, `github.com`, `ghcr.io`, abuse.ch and
   VirusTotal. Anthropic, Tailscale, Docker Hub, Ubuntu, PyPI, ntfy.sh, NVD, OSV, CISA and Have I
   Been Pwned do. Images therefore come from the Mac or Docker Hub, and the Mac fetches Scout's
   GitHub and abuse.ch data while awake and passes it on.
3. **A sleeping Mac would look like an outage.** The core pushes "analysis has stopped" after
   about 35 minutes without bastiond. Today both sleep together. On a server that would fire
   every night, so bastiond must report sleep first (step 1).
4. **Two cores must never run together.** Both would analyse, and pay for, each detection.
5. **The setup scripts assume everything is on the Mac.** Running `setup-phase3.sh` after the
   move would start a second core and point the console back at the Mac.
6. **Passkeys are tied to the host name.** The console moves to
   `https://bastion-vm.<tailnet>.ts.net`, so each device enrolls again.

## Steps

### 1. Prepare the repo (no AWS cost)

Each is a pull request with tests.

- [ ] **Sleep handling:** bastiond reports sleep, wake and a heartbeat. The core stays quiet
      while the Mac sleeps, and alerts after 15 minutes of silence without a sleep message. This
      is the dead-man's switch, moved to the front of Phase 4.
- [ ] **`deploy/docker-compose.aws.yml`:** core, web and ntfy only; an IPv6 network; the Mac's
      Tailscale address for the edge API, gateway and Phoenix; memory limits; logs capped at
      3 files of 10 MB.
- [ ] **Setup scripts:** a `BASTION_CORE_HOST` setting. When it names the server, the scripts
      update only the Mac's parts.
- [ ] **`deploy/aws/bastion.yaml`:** a CloudFormation template for everything in step 3.
- [ ] **`deploy/aws/cloud-init.yaml`:** Docker, Tailscale from its signed apt repository,
      automatic security updates, a 1 GB swap file, a 200 MB journal cap.
- [ ] **`scripts/deploy-aws.sh`:** builds on the Mac (also Arm), copies the image over
      Tailscale SSH, starts it, checks health, keeps one previous version for rollback.
- [ ] **`scripts/backup-aws.sh`:** a nightly copy of the server's data, encrypted, to the Mac.

### 2. Prepare Tailscale

- [ ] Tag the server `tag:bastion-vm`. Tagged devices don't need their login renewed.
- [ ] Replace the default allow-all rule. The server may reach **only** the Mac's edge API
      (8765), gateway (8788) and Phoenix (6006). Your own devices may reach the server's console,
      ntfy and SSH, and each other as today. Without this, a stolen server could reach everything
      on the Mac's tailnet address, T3 Code included.
- [ ] On the Mac, share those three ports with `tailscale serve --tcp`. They keep listening on
      127.0.0.1 only, and the edge API and gateway still require their tokens.
- [ ] Create an auth key: single use, pre-approved, tagged, expiring in 1 hour.

### 3. Create the server

- [ ] **Confirm the AWS account.** It must be yours to keep, not one managed by someone else, and it
      must allow EC2 in `us-east-2`.
- [ ] Set a $5 monthly budget with an email alert.
- [ ] Deploy the template in `us-east-2`. It creates:
  - a VPC with an IPv6 range, and an IPv6-only subnet with an egress-only gateway;
  - a security group with **no inbound rules**;
  - one `t4g.small`: `standard` CPU credits, no IAM role, termination protection, metadata over
    IPv6 with tokens required and a hop limit of 1, so containers can't read it;
  - one encrypted 12 GB gp3 disk that is kept if the server is deleted.
- [ ] When it appears in Tailscale, revoke the auth key: it stays readable in the server's metadata.

Dry runs on Dec 25, 2026 confirmed that the VPC, gateway and server requests are valid.

### 4. Gates before moving anything

| Gate | Pass |
| --- | --- |
| 1. Network | From inside a container: Anthropic, Docker Hub and ntfy.sh answer in under 2 seconds, and the Mac's edge API answers over Tailscale |
| 2. Size | Under 5 GB of disk and 800 MB of memory used, with core, web and ntfy running |
| 3. Closed | No public IPv4, no inbound rules, and the Mac's other ports refuse the server |
| 4. Restart | After a reboot everything returns by itself |
| 5. Phone | The console opens and a test push arrives with the Mac asleep |

Run gates 1 to 5 without the core's `run` command, so the Mac's core stays the only one working.

**If gate 1 fails,** first try an IPv6-only Docker network using the Mac's Tailscale IPv6 address.
The last resort is a public IPv4 address, about $3.65 a month.

### 5. Move

1. Stop the core and web containers on the Mac, then copy the core's database to the server.
2. Put the API key, edge token, gateway token and ntfy topic in the server's `.env` (mode 600).
   Use a **new Anthropic key** for the server, so either one can be revoked alone. The gateway's
   signing key stays on the Mac.
3. Start the core on the server and set `BASTION_CORE_HOST` on the Mac.
4. Point the executor at the new console address, then enroll each passkey again.
5. In the ntfy app, subscribe to the server's address.
6. Fire `./scripts/test-triggers.sh` and approve one test action from the phone.

**Rollback:** stop the server's core, copy its database back, clear `BASTION_CORE_HOST` and run
`./scripts/setup-phase3.sh`. The old passkeys work again at the old address. Keep the Mac's
containers and data for two weeks.

### 6. Finish Phase 4

In this order, checking disk and memory after each:

1. `vmstatus`, shown in the console instead of sent to Oracle's monitoring.
2. Postgres, then the move from SQLite.
3. NATS, with a 256 MB queue limit.
4. Scout and the remaining agents.
5. The new console.

### 7. Clean up

- [ ] Do one restore drill from a backup onto a fresh server.
- [ ] Disable the `oracle-provision` and `oracle-inspect` workflows, and mark
      [oracle-vm.md](oracle-vm.md) as retired.
- [ ] Update plan.md, architecture.md and the README.
- [ ] Set a reminder for **December 1, 2027**, before the free trial ends.

## If the server breaks

Rebuild it: deploy the template again, run `deploy-aws.sh`, restore last night's backup. Meanwhile
the Mac keeps recording detections, and they wait. An
[EC2 Instance Connect Endpoint](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/connect-with-ec2-instance-connect-endpoint.html)
supports IPv6 and can be added for emergency access if Tailscale itself fails to start.

## Decisions for Colin

1. **Which AWS account?** Recommended: a personal one that only you control.
2. **Keep the signing key on the Mac?** Recommended: yes.
3. **Keep Phoenix on the Mac?** Recommended: yes. Moving it needs `t4g.medium` and more disk.
