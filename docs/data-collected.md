# What the hafleet agent collects

The hafleet agent watches the health of your Home Assistant installation
and the machine it runs on, so problems such as missing backups, pending
security updates or known vulnerabilities are noticed early. This page
describes exactly what it sends and what it cannot do.

## What is sent

Every 15 minutes, to one server run by the person who maintains your
installation:

| Area | Examples |
| --- | --- |
| Machine | Hostname, operating system and version, kernel, uptime, free disk space |
| Updates | How many system packages have updates, the names of packages with security updates, whether automatic updates and automatic restarts are on and when they run, whether a restart is needed |
| Home Assistant | Versions of Home Assistant, the Supervisor, the operating system and apps; update entities (for example ESPHome firmware) and whether updates are available; open repair notices |
| Containers | Name, image, version and whether each container starts again after a restart |
| Backups | When the last backup succeeded, whether the last attempt failed, where backups are stored (for example "local" or "Google Drive"), and how many and how large they are |

If vulnerability scanning is enabled, once a day the agent also sends a
list of the software packages installed on the machine (a "software bill
of materials") so they can be checked against known vulnerabilities.

## What is not sent

- No states of your devices, sensors, lights or locks, and no history.
- No automations, dashboards, configuration or secrets.
- No logs, files, photos, camera images or personal data.
- No location, and no information about the people in the home.
- Backup files themselves are never read or copied.

## What the agent cannot do

- It only reads. It cannot change settings, install updates, restart
  anything or run commands.
- It only connects outwards to the monitoring server. Nothing can connect
  to it, and no ports are opened in your network.
- On Linux machines it reads the file system read-only and talks to
  Docker or Podman through a filter that only allows reading container
  information.

## Security

- Every report is signed with a key unique to your machine. The key is
  replaced automatically every 30 days and can be revoked at any time.
- All traffic is encrypted (HTTPS).
- The agent is open source: <https://github.com/stamp/hafleet>. Its images
  are built from that code by GitHub Actions and cryptographically signed.

## Stopping it

Stop or uninstall the hafleet agent app in Home Assistant (or remove the
container on a Linux machine) at any time. Tell the person who maintains
your installation, so they can remove the machine from the monitoring as
well.
