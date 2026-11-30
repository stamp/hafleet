# hafleet

Central monitoring of updates, vulnerabilities and backups for many Home
Assistant installations, on HAOS as well as on plain Linux hosts with Docker
or Podman.

A small agent on each host pushes a status report over HTTPS to a central
server. The server never connects to the hosts, so it works across NAT,
separate Tailscale tailnets and customer networks without any VPN.

> **Status:** milestone M5, ready for rollout ([checklist](docs/rollout.md),
> [what is collected](docs/data-collected.md)). Agents report packages, automatic updates,
> reboots, containers, backups and Home Assistant itself; the server checks
> Home Assistant security advisories, scans host SBOMs and container images
> for vulnerabilities with Dependency-Track, turns problems into alerts and
> notifies by ntfy, e-mail, webhook or MQTT.

## Components

| Image | What |
| --- | --- |
| `ghcr.io/stamp/hafleet-server` | Server: API, SQLite storage, daily database backup |
| `ghcr.io/stamp/hafleet-agent` | Agent for Linux hosts with Docker or Podman |
| `ghcr.io/stamp/hafleet-agent-haos-{arch}` | Agent as a Home Assistant app |

## Running the server

The server can listen on two ports: `HAFLEET_LISTEN` serves everything,
and `HAFLEET_AGENT_LISTEN` serves only the agent API (`/api/v1/enroll`,
`report`, `agent/*`, `sbom`) and `/healthz`. The main port always includes the agent API as well, so if you want everything on the internet you can skip `HAFLEET_AGENT_LISTEN` and run a single listener. Otherwise expose only the agent port to
the internet and keep the portal internal. The example Caddyfile does
this: the agent domain proxies to port 8081, while the portal and
Dependency-Track answer only private networks and Tailscale by default; change that with `HAFLEET_PORTAL_ALLOW` in `.env` (`0.0.0.0/0 ::/0` opens it to everyone).

```sh
cd deploy/server
cp .env.example .env   # set domains and HAFLEET_ADMIN_TOKEN (openssl rand -base64 32)
docker compose up -d
```

Then open Dependency-Track once and change its default `admin`/`admin`
password. The compose file pins Dependency-Track 4.14: version 5 needs
PostgreSQL and does not upgrade in place.

Create a site and an enrollment token for it under **Sites** in the
portal. The token is shown once, together with the settings to paste into
the agent, and is single use. Unused tokens are listed per site and can be
deleted. The same works from the command line:

```sh
docker compose exec hafleet hafleet-server site create familjen
docker compose exec hafleet hafleet-server token create -site 1
```

The portal shows hosts by site name first, since the hostname is often
just `homeassistant`.

### Server configuration

| Variable | Default | Description |
| --- | --- | --- |
| `HAFLEET_ADMIN_TOKEN` | – (required) | Token for the portal and admin API, at least 32 characters |
| `HAFLEET_LISTEN` | `:8080` | Listen address for the portal, admin API and agent API |
| `HAFLEET_AGENT_LISTEN` | – | Optional second listener with only the agent API, e.g. `:8081` |
| `HAFLEET_DATABASE_PATH` | `/data/hafleet.db` | SQLite database file |
| `HAFLEET_AGENT_INTERVAL` | `15m` | Report interval handed to agents |
| `HAFLEET_REPORT_RETENTION` | `720h` | Report history to keep (the latest per host is always kept) |
| `HAFLEET_BACKUP_DIR` | `<db dir>/backup` | Daily `VACUUM INTO` backups; `off` disables |
| `HAFLEET_BACKUP_KEEP` | `14` | Number of backups to keep |
| `HAFLEET_LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error` |
| `HAFLEET_INSECURE_COOKIES` | `false` | `true` lets you log in over plain HTTP (local testing). Without it the browser drops the Secure session cookie on HTTP, and the login page says so |
| `HAFLEET_AGENT_URL` | `HAFLEET_PUBLIC_URL` | Server address shown in the agent settings next to a new enrollment token; set it when agents use a separate domain |
| `HAFLEET_TRUSTED_PROXIES` | – | Reverse proxies whose `X-Forwarded-For` is trusted, as CIDRs or `private`. Used for client addresses in logs and login limits |
| `HAFLEET_PUBLIC_URL` | – | The portal's URL, used for links in notifications |
| `HAFLEET_DIGEST_TIME` | `07:00` | Local time of the daily summary; `off` disables it |
| `HAFLEET_TIMEZONE` | `UTC` | Time zone for the digest, e.g. `Europe/Stockholm` |
| `HAFLEET_REGISTRY_CHECK` | on | `off` stops checking registries for newer images |
| `HAFLEET_REGISTRIES` | public registries | Registries the server may contact for image digests and scans, comma separated. Default: docker.io, ghcr.io, quay.io, lscr.io, gcr.io, registry.k8s.io, mcr.microsoft.com, public.ecr.aws, registry.gitlab.com, codeberg.org |
| `HAFLEET_DTRACK_URL` | – | Dependency-Track API server, e.g. `http://dtrack-api:8080` |
| `HAFLEET_DTRACK_API_KEY` | – | Dependency-Track API key (see Vulnerabilities) |
| `HAFLEET_GITHUB_TOKEN` | – | Optional token for GitHub advisory lookups |

Notification channels are enabled by setting their variables:

| Channel | Variables |
| --- | --- |
| ntfy | `HAFLEET_NTFY_URL` (topic URL, e.g. `https://ntfy.sh/my-topic`), `HAFLEET_NTFY_TOKEN` |
| E-mail | `HAFLEET_SMTP_HOST`, `HAFLEET_SMTP_PORT` (587 STARTTLS, 465 TLS), `HAFLEET_SMTP_USERNAME`, `HAFLEET_SMTP_PASSWORD`, `HAFLEET_EMAIL_FROM`, `HAFLEET_EMAIL_TO` (comma separated) |
| Webhook | `HAFLEET_WEBHOOK_URL`, `HAFLEET_WEBHOOK_SECRET` (sent as a bearer token) |
| MQTT | `HAFLEET_MQTT_URL` (`mqtt://user:pass@host:1883` or `mqtts://…`), `HAFLEET_MQTT_PREFIX` (default `hafleet`), `HAFLEET_MQTT_DISCOVERY` (default `true`), `HAFLEET_MQTT_DISCOVERY_PREFIX` (default `homeassistant`) |

Send a test notification to all channels with
`curl -X POST -H "Authorization: Bearer $HAFLEET_ADMIN_TOKEN" https://hafleet.example.se/api/v1/notify/test`.

Never copy the database file itself while the server runs; use the files in
the backup directory.

## Portal

Open the server URL and log in with `HAFLEET_ADMIN_TOKEN`. The overview
lists all hosts, worst first, with online, updates, backup and health
columns. Each host has a page with what needs attention, packages,
automatic update settings, versions, containers and backups.

## Alerts and notifications

Every check at warning or critical level opens an alert, and the alert
closes by itself when the problem is gone. The server re-evaluates all
hosts every 5 minutes (so silent agents are noticed) and after each report.

- **Critical** alerts notify immediately on all channels, and again when
  they are resolved.
- **Warnings** are collected in a daily summary.
- **Acknowledge** an alert in the portal to silence it until it escalates.
  **Snooze** silences it for a day or a week; a critical alert notifies
  again when the snooze ends.
- Pending security updates only alert after 7 days, since
  unattended-upgrades normally installs them within a day.

The server also checks, every 6 hours, the Home Assistant release feed
(to know the latest Core for HA Container hosts and warn when a host is
more than two monthly releases behind) and the registries of running
container images (to show when a tag points to a newer image).

## Vulnerabilities

Two sources, both turned into alerts:

- **Home Assistant security advisories.** The server reads the published
  GitHub Security Advisories of `home-assistant/core` and
  `home-assistant/supervisor` every 6 hours and raises a critical alert
  when an installed version is affected (high or critical severity).
  This needs no configuration; `HAFLEET_GITHUB_TOKEN` raises GitHub's rate
  limit.
- **Dependency-Track** (optional). With `HAFLEET_DTRACK_URL` and
  `HAFLEET_DTRACK_API_KEY` set:
  - Linux agents build an SBOM of the host with Syft once a day and send
    it to the server, which uploads it to Dependency-Track.
  - The server scans every running container image (and the HAOS Core and
    Supervisor images) with Syft straight from the registry, once per
    digest however many hosts run it, and uploads those SBOMs too.
  - Findings are fetched back every 6 hours. Critical findings open a
    critical alert, high ones a warning. Suppress false positives in
    Dependency-Track; they disappear from hafleet on the next refresh.

The API key needs the permissions `BOM_UPLOAD`, `PROJECT_CREATION_UPLOAD`,
`VIEW_PORTFOLIO` and `VIEW_VULNERABILITY`. Projects are named
`hafleet/host/<host id>` and `hafleet/image/<image>` (version = digest).
Host SBOMs leave out virtual file systems, container storage, home
directories, logs and caches; set `HAFLEET_HOST_SBOM=off` on an agent to
skip them.

### Thresholds per site

Defaults suit most installations. Override them per site; fields left out
keep the default:

```sh
curl -X PUT -H "Authorization: Bearer $HAFLEET_ADMIN_TOKEN" \
  https://hafleet.example.se/api/v1/sites/1/settings \
  -d '{"offline_crit": "6h", "ha_backup_max_age": "2d", "disk_warn_pct": 20}'
```

`GET` on the same URL shows the overrides, the effective values and the
defaults. Available fields: `offline_warn`, `offline_crit`,
`ha_backup_max_age`, `backup_max_age`, `offsite_max_age`,
`reboot_warn_after`, `apt_lists_max_age`, `eol_warn_before`,
`disk_warn_pct`, `disk_crit_pct`, `ha_behind_releases`,
`security_notify_after`. Durations accept `m`, `h` and `d`.

Home Assistant backups follow the automatic backup schedule set in Home
Assistant (agent 0.5 or later): with a weekly schedule the limit is a week
plus the grace that `ha_backup_max_age` allows beyond a day (2 h by
default), and the offsite limit stretches the same way. The Supervisor's
`no_current_backup` issue is ignored when Home Assistant reports its
backups, since the Supervisor does not see backups kept only by a cloud
backup location.

### MQTT and Home Assistant

With MQTT configured, every notification is published to
`hafleet/event` and each host keeps a retained state on
`hafleet/hosts/<host id>/state`:

```json
{"host_id": "h_…", "host": "homeassistant", "site": "Familjen", "kind": "haos",
 "level": "warn", "problem": "Low disk space (12% free)",
 "open_alerts": 2, "active_alerts": 1,
 "areas": {"online": "ok", "updates": "ok", "backup": "ok", "health": "warn"},
 "alerts": [{"id": 7, "key": "disk", "area": "health", "level": "warn",
             "title": "Low disk space (12% free)", "detail": "…",
             "opened_at": "…", "silenced": false}],
 "last_seen": "…", "url": "https://hafleet.example.se/hosts/h_…"}
```

`level`, `problem`, `active_alerts` and `areas` leave out alerts that are
acknowledged or snoozed in the portal; `alerts` lists every open alert.

Home Assistant MQTT discovery is on by default, so every host appears as
a device named after its site, e.g. *Familjen (homeassistant)*, with
these entities:

| Entity | Type | State |
| --- | --- | --- |
| Status | sensor, enum | `ok`, `info`, `warn` or `crit`; all of the state above as attributes |
| Active alerts | sensor | number of active alerts |
| Last seen | sensor, timestamp | last report from the agent |
| Online | binary sensor, connectivity | off when the host is overdue |
| Updates, Backup, Health | binary sensor, problem | on when that area has an active alert |

Online, Updates, Backup and Health carry their own area's alerts as
attributes: `site`, `host`, `url`, `level`, `problem` (the worst active
alert's title) and `alerts`.

A revoked host's entities are removed. Set `HAFLEET_MQTT_DISCOVERY=false`
to only publish the topics. An automation that notifies when an area gets
a problem:

```yaml
triggers:
  - trigger: state
    entity_id:
      - binary_sensor.familjen_homeassistant_backup
      - binary_sensor.familjen_homeassistant_updates
      - binary_sensor.familjen_homeassistant_health
    to: "on"
actions:
  - action: notify.mobile_app_phone
    data:
      title: "{{ state_attr(trigger.entity_id, 'site') }}: {{ state_attr(trigger.entity_id, 'problem') }}"
      message: >
        {% for a in state_attr(trigger.entity_id, 'alerts') if not a.silenced %}
        [{{ a.level }}] {{ a.title }}
        {% endfor %}
      data:
        url: "{{ state_attr(trigger.entity_id, 'url') }}"
```

## What the Linux agent checks

| Area | Source on the host (read-only) |
| --- | --- |
| Pending updates and security updates | `/var/lib/dpkg/status` and the apt lists in `/var/lib/apt/lists` (plain, gz or lz4); backports and other NotAutomatic archives are ignored, held and phased packages are counted separately |
| Package list age | `apt` list and periodic stamp times |
| Automatic updates | effective config from `/etc/apt/apt.conf.d/*` and `apt.conf`: unattended-upgrades on/off, automatic reboot and its time, allowed origins; apt timers; last run in `unattended-upgrades.log` |
| Reboot required | `/var/run/reboot-required` and `.pkgs` |
| Containers | Docker or Podman API through the socket proxy: image, digest, version label, restart policy, whether it starts again after a reboot (Podman: Quadlet/systemd units and `podman-restart.service`) |
| Backups | status files, see below |
| Home Assistant (optional) | Core WebSocket API with a long-lived token: version, update entities, backup schedule and locations, repairs |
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

### With an existing socket proxy

Any read-only Docker API proxy works; point `DOCKER_HOST` at it. With
[11notes/socket-proxy](https://github.com/11notes/docker-socket-proxy),
which serves a unix socket in a volume, owned by uid/gid 1000:

```yaml
  hafleet-agent:
    image: ghcr.io/stamp/hafleet-agent:latest
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    group_add: ["1000"] # the proxy socket's group (SOCKET_PROXY_GID)
    environment:
      HAFLEET_SERVER: ${HAFLEET_SERVER}
      HAFLEET_ENROLL_TOKEN: ${ENROLL_TOKEN}
      DOCKER_HOST: unix:///run/proxy/docker.sock
    volumes:
      - /:/host:ro
      - agent-state:/var/lib/hafleet-agent
      - socket-proxy.run:/run/proxy:ro
    depends_on:
      socket-proxy:
        condition: service_healthy
```

The agent runs without capabilities, so it needs the socket's group
rather than root's ability to override file permissions. If the proxy
runs in another compose project, declare its volume as `external`.

### Home Assistant OS

1. Add `https://github.com/stamp/hafleet` as an app repository in Home Assistant.
2. Install **hafleet agent**.
3. Set `server` and `enroll_token` in the app configuration and start it.

### Home Assistant Container

On a Linux host that runs Home Assistant in a container, give the agent a
long-lived access token (Home Assistant → your profile → Security →
Long-lived access tokens) and the URL it can reach Home Assistant on:

```sh
HA_URL=http://192.168.1.10:8123
HA_TOKEN=eyJ...
```

The agent then reads the same Home Assistant data as on HAOS: version,
update entities (ESPHome, HACS/Marketplace, integrations), backup status
with the configured backup locations, and open repairs. With
`network_mode: host` on Home Assistant, use the host's own IP address.

### Agent configuration (Linux)

| Variable | Default | Description |
| --- | --- | --- |
| `HAFLEET_SERVER` | – | Server URL |
| `HAFLEET_ENROLL_TOKEN` | – | One-time token, only used until the agent is enrolled |
| `HAFLEET_STATE_DIR` | `/var/lib/hafleet-agent` | Where the host id and secret are stored |
| `HAFLEET_HOST_ROOT` | `/host` | Host root file system mount |
| `HAFLEET_INTERVAL` | from server | Override the report interval, e.g. `5m` |
| `DOCKER_HOST` | `unix:///var/run/docker.sock` | Docker/Podman API, normally `tcp://socket-proxy:2375` |
| `HAFLEET_HA_URL` | – | Home Assistant Container base URL, e.g. `http://192.168.1.10:8123` |
| `HAFLEET_HA_TOKEN` | – | Long-lived access token for that Home Assistant |
| `HAFLEET_HOST_SBOM` | on | `off` stops the daily host SBOM |
| `HAFLEET_BACKUP_STATUS_DIR` | `/var/lib/hafleet/backup.d` | Backup status files (host path) |
| `HAFLEET_LOG_LEVEL` | `info` | Log level |

`hafleet-agent -dump` prints the report it would send, without contacting
the server. `-once` sends one report and exits.

## What is collected

Versions, package and image names, update availability, backup times and
locations, and health status (free disk, Supervisor issues, open repairs).
No Home Assistant entity states beyond update entities, no logs and no
configuration. Secrets the
agent uses locally (HA token, restic password) are never sent.

## Security

- Enrollment tokens are single use, expire, and are stored hashed.
- Every agent request is signed with HMAC-SHA256 over method, path,
  timestamp and body; requests more than 5 minutes off are rejected.
- Each agent rotates its secret every 30 days. The new secret is accepted
  alongside the old one until the agent first uses it, so a lost response
  cannot lock an agent out. Force a rotation with the button on the host
  page or `POST /api/v1/hosts/{id}/rotate`.
- A host can be revoked on its page or with `POST /api/v1/hosts/{id}/revoke`.
- The agent is read-only. The server cannot run anything on the hosts.
- Agent request bodies are only read after the host id and timestamp check
  out, and large uploads are limited in number, so the internet-facing
  agent port cannot be used to fill the server's memory.
- Image references come from agents, so the server only contacts the
  registries in `HAFLEET_REGISTRIES`, and never connects to loopback,
  private, link-local or Tailscale addresses for them.
- Ten failed logins or admin API calls from one address block it for
  15 minutes. Portal sessions last 7 days; "Log out everywhere" at the
  bottom of each page ends all of them. Changing `HAFLEET_ADMIN_TOKEN`
  does the same.
- The example Caddyfile sends HSTS. The Linux agent runs without
  capabilities and with `no-new-privileges`, but as root, so it can read
  root-owned files on the host (needed for backups and the host SBOM).
- Agent secrets are stored in the server database and its backups in
  plain text (HMAC needs them); treat `/data` as secret.
- Actions are pinned to commit SHAs and images to versions; Dependabot
  proposes updates.

## API

Agent endpoints (signed): `POST /api/v1/enroll` (token instead of
signature), `POST /api/v1/report`, `GET /api/v1/agent/config`.

Admin endpoints take `Authorization: Bearer $HAFLEET_ADMIN_TOKEN`, or the
portal session cookie. With the cookie you can open GET endpoints straight
in a logged-in browser, such as `/api/v1/hosts`; POST, PUT, PATCH and
DELETE with the cookie must come from the portal's own origin.

| Method and path | Description |
| --- | --- |
| `GET /api/v1/sites` | List sites |
| `POST /api/v1/sites` | Create a site: `{"name": "familjen"}` |
| `PATCH /api/v1/sites/{id}` | Rename a site: `{"name": "Mormor"}` |
| `GET /api/v1/sites/{id}/enroll-tokens` | Unused tokens (id is the token's SHA-256) |
| `POST /api/v1/sites/{id}/enroll-tokens` | Create a token: `{"ttl_hours": 24}` |
| `DELETE /api/v1/sites/{id}/enroll-tokens/{tid}` | Delete an unused token |
| `GET /api/v1/hosts` | List hosts with last seen time |
| `GET /api/v1/hosts/{id}/report` | Latest raw report |
| `POST /api/v1/hosts/{id}/revoke` | Revoke a host |
| `POST /api/v1/hosts/{id}/rotate` | Make the agent rotate its secret on its next report |
| `GET /api/v1/sites/{id}/settings` | Thresholds: overrides, effective, defaults |
| `PUT /api/v1/sites/{id}/settings` | Replace a site's threshold overrides |
| `GET /api/v1/alerts` | Open alerts (`?host=`, `?closed_since=7d`) |
| `POST /api/v1/alerts/{id}/ack` | Acknowledge (`unack` to undo) |
| `POST /api/v1/alerts/{id}/snooze` | Snooze: `{"duration": "1d"}` |
| `POST /api/v1/notify/test` | Send a test notification |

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
git tag v0.2.0
git push origin v0.2.0
```

That is all. Pushes to `main` publish images tagged `edge`; a tag publishes
`X.Y.Z`, `X.Y` and `latest`, signed with cosign and with SBOM and
provenance attestations. Once the images are pushed, the workflow sets the
version in `apps/haos/config.yaml` on `main` to the tag, adds the merged
PRs since the previous tag to `apps/haos/CHANGELOG.md` (what Home Assistant
shows for the update) and commits both, so Home Assistant offers the
update, and then creates the GitHub release.

Verify an image before deploying it:

```sh
cosign verify ghcr.io/stamp/hafleet-server:latest \
  --certificate-identity-regexp '^https://github.com/stamp/hafleet/\.github/workflows/release\.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

The first time an image is published, GitHub makes the package private.
Make each package public (Package settings → Change visibility) so Home
Assistant and the agents can pull without logging in.
