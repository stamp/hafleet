# hafleet agent

Sends a status report about this Home Assistant installation to a
[hafleet](https://github.com/stamp/hafleet) server: versions and available
updates for OS, Core, Supervisor and apps, the latest full backup, free disk
space and Supervisor health issues.

The app only makes outbound HTTPS requests to the server. It does not need
any inbound access, port forwarding or VPN.

## Configuration

| Option | Description |
| --- | --- |
| `server` | URL of the hafleet server, e.g. `https://hafleet.example.se` |
| `enroll_token` | One-time token from the server, used on first start only |
| `interval_minutes` | Report interval in minutes. `0` uses the interval set on the server |
| `log_level` | `debug`, `info`, `warn` or `error` |

After the first successful start the agent stores its identity in the app's
data folder and the enrollment token is no longer needed.

## What is sent

Only versions, app names, backup times and health status. No entity states
beyond update entities, no logs and no configuration.
