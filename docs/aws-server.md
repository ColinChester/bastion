# Bastion AWS server operations

The server runs `core`, `web`, and `ntfy` from `/opt/bastion` (mode 700) using
`deploy/docker-compose.aws.yml` and `/opt/bastion/.env` (mode 600). Access is
Tailscale SSH only as user `ubuntu`. Set `BASTION_CORE_HOST` in `deploy/.env`
or pass `--host bastion-vm.<tailnet>.ts.net`.

## Environment

`./scripts/deploy-aws.sh env` copies `BASTION_EDGE_TOKEN`,
`BASTION_PRESENCE_TOKEN`, `BASTION_GATEWAY_TOKEN`, `BASTION_NTFY_TOPIC`, and
`TZ` from `deploy/.env`, adds `BASTION_CONSOLE_URL`, `NTFY_BASE_URL`, and
`BASTION_MAC_IP6` and `BASTION_MAC_NAME` (this Mac on Tailscale), and prompts privately for a separate
`ANTHROPIC_API_KEY` (Return keeps the server's existing key). It never sends
`COMPOSE_PROFILES`, the Mac's API key, or anything from `.env.gateway`.

## Deploy and roll back

```sh
./scripts/deploy-aws.sh                 # build linux/arm64, stream, switch, check health
./scripts/deploy-aws.sh --allow-dirty   # allow uncommitted local changes
./scripts/deploy-aws.sh --start-core    # refuses if the Mac's core container is running
./scripts/deploy-aws.sh --rollback      # swap :current and :previous and check health
./scripts/deploy-aws.sh status          # images, containers, restarts, health, disk, memory
```

Normal deploys refuse a dirty checkout, stream `docker save | gzip` straight to
`docker load`, never start `core` unless it is already running on the server,
and roll back automatically if health checks fail. Only `bastion-core:current`
and `bastion-core:previous` are kept.

## Backups

```sh
./scripts/backup-aws.sh             # pull and verify one backup now
./scripts/backup-aws.sh --install   # launchd job nightly at 03:30 (runs on wake if missed)
./scripts/backup-aws.sh --status    # newest backup and age
./scripts/backup-aws.sh --restore-test FILE
./scripts/backup-aws.sh --uninstall # removes the schedule, keeps backup files
```

Backups use SQLite's backup API staged in `/data` (not `/tmp` tmpfs), verify
SHA-256 and `PRAGMA integrity_check`, and stay in
`~/Library/Application Support/Bastion/backups` (mode 700, files 600). Keep the
newest 14 daily and one per month for 6 months; older files are deleted only
after the new backup passes verification. A log warning and macOS notification
fire if the last good backup is older than 3 days.

## Manual restore

1. Verify the backup locally: `./scripts/backup-aws.sh --restore-test FILE`.
2. On the server, stop writers: `cd /opt/bastion && docker compose stop core web`.
3. Stream `FILE` into the `core-data` volume as `/data/core.db.new`, remove
   stale `/data/core.db-wal` and `/data/core.db-shm`, move `core.db.new` to
   `/data/core.db`, and ensure owner `10001:10001` (mode 600).
4. Start `web`, check `http://[::1]:8787/healthz`, then start `core` with
   `./scripts/deploy-aws.sh --start-core` once the Mac's core is confirmed stopped.
