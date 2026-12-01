# Report format

Agents send a full snapshot of the host on every interval to
`POST /api/v1/report`. The Go types in
[`internal/report`](../internal/report/report.go) are the reference; a
complete example is in
[`internal/report/testdata/linux.json`](../internal/report/testdata/linux.json).

| Field | Description |
| --- | --- |
| `schema` | Schema version, currently `1` |
| `agent` | `kind` (`linux` or `haos`) and agent `version` |
| `host` | Hostname, OS, kernel, architecture, uptime |
| `collected_at` | When the snapshot was taken (RFC 3339) |
| `components[]` | Anything with a version: OS, kernel, apt package set, containers, HA Core, Supervisor, apps, update entities |
| `update_policy` | unattended-upgrades state, including automatic reboot, the `apt-daily-upgrade.timer` schedule (`schedule`, `random_delay_s`, `next_run`, `last_triggered`) (Linux) |
| `reboot_required` | Whether a reboot is pending, since when and for which packages |
| `backups[]` | Backup sources with last success, whether they are offsite, and `size_bytes` of the latest backup |
| `backup_locations[]` | Home Assistant backup locations (agent 0.5+): `id`, `name`, `offsite`, `automatic`, `count`, `total_bytes`, `latest`, `latest_bytes` |
| `health` | Free disk in percent, `disk_total_bytes` and `disk_free_bytes` (agent 0.5+), and Supervisor issues |
| `errors[]` | Collectors that failed; the rest of the report is still valid |

## Component types

| `type` | `name` | Notable fields |
| --- | --- | --- |
| `os` | `ubuntu`, `debian`, `haos` | `installed`, `latest` and `extra.board` (HAOS) |
| `kernel` | `linux` | `installed` |
| `os-package-set` | `apt` | `pending`, `pending_security`, `details` (security package names), `extra.held`, `extra.phased`, `extra.lists_updated`, `extra.security_since` (when the oldest pending security update was first seen) |
| `container-engine` | `docker`, `podman` | `installed`, `extra.rootless`, `extra.podman_restart_service`, `extra.quadlets` |
| `container` | container name | `image`, `digest`, `installed`, `extra.state`, `extra.restart_policy`, `extra.starts_on_boot`, `extra.compose_project` |
| `ha-core` | `core` | `installed`, `latest`, `update_available` |
| `ha-supervisor` | `supervisor` | as above |
| `ha-app` | app slug | as above, `extra.title`, `extra.state` |
| `ha-update-entity` | entity id | as above |

## Compatibility

New optional fields can be added within a schema version. The server accepts
reports from agents at least one minor version older than itself.
