# hafleet

Central monitoring of updates, vulnerabilities and backups for many Home
Assistant installations, on HAOS as well as on plain Linux hosts with Docker
or Podman.

A small agent on each host pushes a status report over HTTPS to a central
server. The server never connects to the hosts, so it works across NAT,
separate Tailscale tailnets and customer networks without any VPN.

> **Status:** milestone M1. Agents report packages, automatic updates,
> reboots, containers and backups; the portal shows an overview and a page
> per host. Alerts (M2), HA Core details (M3) and vulnerability scanning
> (M4) follow.

## Components

| Image | What |
| --- | --- |
| `ghcr.io/stamp/hafleet-server` | Server: API, SQLite storage, daily database backup |
| `ghcr.io/stamp/hafleet-agent` | Agent for Linux hosts with Docker or Podman |
| `ghcr.io/stamp/hafleet-agent-haos-{arch}` | Agent as a Home Assistant app |

## Running the server

```sh
cd deploy/server
cp .env.example .env   # set domains and HAFLEET_ADMIN_TOKEN
docker compose up -d
```

Create a site and an enrollment token for it:

```sh
docker compose exec hafleet hafleet-server site create familjen
docker compose exec hafleet hafleet-server token create -site 1
```

The token is single use and valid for 24 hours (`-ttl` to change).

### Server configuration

| Variable | Default | Description |
| --- | --- | --- |
| `HAFLEET_ADMIN_TOKEN` | – (required) | Bearer token for the admin API |
| `HAFLEET_LISTEN` | `:8080` | Listen address |
| `HAFLEET_DATABASE_PATH` | `/data/hafleet.db` | SQLite database file |
| `HAFLEET_AGENT_INTERVAL` | `15m` | Report interval handed to agents |
| `HAFLEET_REPORT_RETENTION` | `720h` | Report history to keep (the latest per host is always kept) |
| `HAFLEET_BACKUP_DIR` | `<db dir>/backup` | Daily `VACUUM INTO` backups; `off` disables |
| `HAFLEET_BACKUP_KEEP` | `14` | Number of backups to keep |
| `HAFLEET_LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error` |
| `HAFLEET_INSECURE_COOKIES` | `false` | Set `true` only to use the portal over plain HTTP for local testing |

Never copy the database file itself while the server runs; use the files in
the backup directory.

## Portal

Open the server URL and log in with `HAFLEET_ADMIN_TOKEN`. The overview
lists all hosts, worst first, with online, updates, backup and health
columns. Each host has a page with what needs attention, packages,
automatic update settings, versions, containers and backups.

## What the Linux agent checks

| Area | Source on the host (read-only) |
| --- | --- |
| Pending updates and security updates | `/var/lib/dpkg/status` and the apt lists in `/var/lib/apt/lists` (plain, gz or lz4); backports and other NotAutomatic archives are ignored, held and phased packages are counted separately |
| Package list age | `apt` list and periodic stamp times |
| Automatic updates | effective config from `/etc/apt/apt.conf.d/*` and `apt.conf`: unattended-upgrades on/off, automatic reboot and its time, allowed origins; apt timers; last run in `unattended-upgrades.log` |
| Reboot required | `/var/run/reboot-required` and `.pkgs` |
| Containers | Docker or Podman API through the socket proxy: image, digest, version label, restart policy, whether it starts again after a reboot (Podman: Quadlet/systemd units and `podman-restart.service`) |
| Backups | status files, see below |
| Host | hostname, OS release, kernel, uptime, free disk |

The agent never runs apt or changes anything on the host.

### Backup status files

Backup scripts report by writing a file per job to
`/var/lib/hafleet/backup.d/` on the host:

```sh
# simplest: the file's modification time is the last success
touch /var/lib/hafleet/backup.d/nas-rsync.ok

# or JSON with more detail
cat > /var/lib/hafleet/backup.d/restic.json <<JSON
{"name": "restic-volumes", "type": "restic", "location": "b2:ha-home",
 "offsite": true, "last_success": "$(date -Is)", "last_attempt_ok": true}
JSON
```

Mark backups stored away from the host with `"offsite": true`; the portal
warns when no offsite backup succeeded in the last 7 days.

## Installing an agent

### Linux with Docker

```sh
cd deploy/agent
cp .env.example .env   # HAFLEET_SERVER and ENROLL_TOKEN
docker compose up -d
```

The agent mounts the host's root file system read-only at `/host` and talks
to Docker only through a socket proxy that allows read requests.

### Linux with Podman

Enable the API socket (`systemctl enable --now podman.socket`) and use
`docker-compose.podman.yml`. For rootless Podman, point the proxy at
`/run/user/<uid>/podman/podman.sock` and enable lingering for the user.

### Home Assistant OS

1. Add `https://github.com/stamp/hafleet` as an app repository in Home Assistant.
2. Install **hafleet agent**.
3. Set `server` and `enroll_token` in the app configuration and start it.

### Agent configuration (Linux)

| Variable | Default | Description |
| --- | --- | --- |
| `HAFLEET_SERVER` | – | Server URL |
| `HAFLEET_ENROLL_TOKEN` | – | One-time token, only used until the agent is enrolled |
| `HAFLEET_STATE_DIR` | `/var/lib/hafleet-agent` | Where the host id and secret are stored |
| `HAFLEET_HOST_ROOT` | `/host` | Host root file system mount |
| `HAFLEET_INTERVAL` | from server | Override the report interval, e.g. `5m` |
| `DOCKER_HOST` | `unix:///var/run/docker.sock` | Docker/Podman API, normally `tcp://socket-proxy:2375` |
| `HAFLEET_BACKUP_STATUS_DIR` | `/var/lib/hafleet/backup.d` | Backup status files (host path) |
| `HAFLEET_LOG_LEVEL` | `info` | Log level |

`hafleet-agent -dump` prints the report it would send, without contacting
the server. `-once` sends one report and exits.

## What is collected

Versions, package and image names, update availability, backup times and
health status (free disk, Supervisor issues). No Home Assistant entity
states beyond update entities, no logs and no configuration. Secrets the
agent uses locally (HA token, restic password) are never sent.

## Security

- Enrollment tokens are single use, expire, and are stored hashed.
- Every agent request is signed with HMAC-SHA256 over method, path,
  timestamp and body; requests more than 5 minutes off are rejected.
- A host can be revoked: `POST /api/v1/hosts/{id}/revoke`.
- The agent is read-only. The server cannot run anything on the hosts.

## API

Agent endpoints (signed): `POST /api/v1/enroll` (token instead of
signature), `POST /api/v1/report`, `GET /api/v1/agent/config`.

Admin endpoints (`Authorization: Bearer $HAFLEET_ADMIN_TOKEN`):

| Method and path | Description |
| --- | --- |
| `GET /api/v1/sites` | List sites |
| `POST /api/v1/sites` | Create a site: `{"name": "familjen"}` |
| `POST /api/v1/sites/{id}/enroll-tokens` | Create a token: `{"ttl_hours": 24}` |
| `GET /api/v1/hosts` | List hosts with last seen time |
| `GET /api/v1/hosts/{id}/report` | Latest raw report |
| `POST /api/v1/hosts/{id}/revoke` | Revoke a host |

The report format is described in [docs/report-format.md](docs/report-format.md).

## Development

```sh
go mod tidy        # first time: fetches modernc.org/sqlite and writes go.sum
make test
make run-server    # local server on http://localhost:8080, database in ./tmp
make dump          # what the agent collects on this machine
```

Without network access to the Go module proxy, everything except the SQLite
store can be built and tested with `-tags nosqlite`.

## Releasing

```sh
scripts/release.sh 0.2.0
git push --follow-tags
```

The script sets the HA app version so Home Assistant offers the update. Pushes
to `main` publish images tagged `edge`; tags publish `X.Y.Z`, `X.Y` and
`latest`, signed with cosign and with SBOM and provenance attestations.
