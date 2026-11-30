# Rolling out hafleet to a new host

A checklist for adding a customer, family member or your own home. It
takes about 15 minutes per host.

## Before you start

- The server runs and the portal is reachable over HTTPS.
- At least one notification channel works:
  `curl -X POST -H "Authorization: Bearer $TOKEN" https://hafleet.example.se/api/v1/notify/test`
- The images are public on ghcr.io (Packages → each package → Package
  settings → Change visibility). Home Assistant pulls the app image
  without logging in.

## 1. Create an onboarding link

In the portal: **+ Add host**, give it a name (*Familjen Andersson*) and
tags (*Kund*), and create the link. Or from the command line:

```sh
docker compose exec hafleet hafleet-server token create -name "Familjen Andersson" -tag Kund
```

The link works once, for 24 hours (`-ttl 72h` for longer). Create one per
host. Keep the portal page open: it shows the steps below with the link
filled in, and moves on when the agent reports.

## 2. Install the agent

### Home Assistant OS

1. Settings → Apps → App store → ⋮ → Repositories → add
   `https://github.com/stamp/hafleet`.
2. Install **hafleet agent**, paste the link into `enroll`, start it,
   and turn on **Start on boot** and **Watchdog**.
3. The log shows `enrolled` and then `report sent`.

### Linux with Docker or Podman

```sh
mkdir -p /opt/hafleet-agent && cd /opt/hafleet-agent
curl -fsSLO https://raw.githubusercontent.com/stamp/hafleet/main/deploy/agent/docker-compose.yml
cat > .env <<EOF
HAFLEET_ENROLL=<onboarding link>
# Home Assistant Container only:
HA_URL=http://<host ip>:8123
HA_TOKEN=<long-lived access token>
EOF
chmod 600 .env
docker compose up -d && docker compose logs -f hafleet-agent
```

For Podman, use `docker-compose.podman.yml` and enable `podman.socket`
first. The portal's **Docker** and **Podman** tabs offer the same compose
file with the link filled in. After the first successful report the link
can be removed from `.env`.

## 3. Report backups

Home Assistant backups are picked up automatically. For other backups,
end each backup script with a status file:

```sh
mkdir -p /var/lib/hafleet/backup.d
touch /var/lib/hafleet/backup.d/restic-volumes.ok
```

Mark offsite backups with a JSON file instead (see the README) so the
"no offsite backup" warning clears.

## 4. Check the host in the portal

- The host appears within a minute, with its name and tags.
- Go through **Needs attention**. Typical first findings:
  - automatic updates off → enable unattended-upgrades
  - automatic reboot on, but containers without a restart policy → add
    `restart: unless-stopped`
  - no offsite backup → add one, or raise `offsite_max_age` for its tag
- Acknowledge what you accept as is, so it stops showing up in the
  daily summary.

## 5. Tag thresholds (optional)

A cabin that is offline for days, or hosts with weekly backups outside
Home Assistant (Home Assistant's own schedule is picked up automatically):

```sh
curl -X PUT -H "Authorization: Bearer $TOKEN" \
  https://hafleet.example.se/api/v1/tags/<id>/settings \
  -d '{"offline_crit": "3d", "ha_backup_max_age": "8d"}'
```

## 6. Tell the owner

Give them [data-collected.md](data-collected.md), which says what the
agent sends and what it cannot do.

## Removing a host

Revoke it on its page in the portal (Agent → Revoke host), then remove
the app or `docker compose down -v` on the host. Revoking closes its
alerts and rejects any further reports.
