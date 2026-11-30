# hafleet agent

Sends a status report about this Home Assistant installation to a
[hafleet](https://github.com/stamp/hafleet) server: versions and available
updates for OS, Core, Supervisor, apps and update entities (ESPHome,
Marketplace, integrations), the backup schedule with its last result and
backup locations, free disk space, Supervisor health issues and open
repairs.

The app only makes outbound HTTPS requests to the server. It does not need
any inbound access, port forwarding or VPN.

## Configuration

Create the host on hafleet's **Add a host** page and paste the onboarding
link it shows into `enroll`, then start the app.

| Option | Description |
| --- | --- |
| `enroll` | Onboarding link, e.g. `https://agents.hafleet.example.se/e/7Kq2…`. Used on the first start only |
| `server`, `enroll_token` | Instead of a link: the server URL and a one-time token (optional, hidden by default) |
| `interval_minutes` | Report interval in minutes. `0` uses the interval set on the server |
| `log_level` | `debug`, `info`, `warn` or `error` |

After the first successful start the agent stores its identity and the
server address in the app's data folder, and the link is no longer needed.

## What is sent

Only versions, app and update entity names, backup times and locations, and
health status. No entity states beyond update entities, no logs and no
configuration.
