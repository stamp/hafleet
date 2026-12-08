# Changelog

## 1.2.0

- Delay alerts until a problem has lasted an hour ([#24](https://github.com/stamp/hafleet/pull/24))
- Cover new GitHub workflows with Tracebit Community Edition Canaries ([#20](https://github.com/stamp/hafleet/pull/20))

## 1.1.0

- Reports the board, so unofficial builds such as haos-rockpi are compared with their own releases
- Backups per week as boxes with the size of each week's latest backup; shared schedule and size shown once
- Linux: reports the unattended-upgrades schedule and next run; security updates wait for it before warning

## 1.0.0

- Portal v2: tags, version and alert matrices, onboarding links, logo ([#18](https://github.com/stamp/hafleet/pull/18))

## 0.5.0

- New portal: fleet, version matrix, alert matrix and timelines, host page, onboarding links
- Hosts get a name and tags instead of a site
- Paste the onboarding link into `enroll`; `server` and `enroll_token` still work
- Reports free disk in GB and backup sizes per location
- App icon and logo ([#18](https://github.com/stamp/hafleet/pull/18))

## 0.4.3

- Changelog for the Home Assistant app ([#16](https://github.com/stamp/hafleet/pull/16))
- Acknowledged and snoozed alerts no longer colour the host ([#17](https://github.com/stamp/hafleet/pull/17))

## 0.4.2

- Follow Home Assistant's backup schedule; readable repairs ([#14](https://github.com/stamp/hafleet/pull/14))
- MQTT discovery: drop the overall Problem entity ([#15](https://github.com/stamp/hafleet/pull/15))

## 0.4.1

- Home Assistant MQTT discovery for host problem entities ([#13](https://github.com/stamp/hafleet/pull/13))

## 0.4.0

- Sites and enrollment tokens in the portal, cookie auth for the API ([#12](https://github.com/stamp/hafleet/pull/12))

## 0.3.0

- Security hardening from review ([#8](https://github.com/stamp/hafleet/pull/8))

## 0.2.0

- M4: vulnerabilities ([#6](https://github.com/stamp/hafleet/pull/6))
- M3: Home Assistant Core collector (to main) ([#5](https://github.com/stamp/hafleet/pull/5))
- M5: secret rotation and rollout docs ([#7](https://github.com/stamp/hafleet/pull/7))

## 0.1.0

- M0: server, agent, report schema, CI ([#1](https://github.com/stamp/hafleet/pull/1))
- M1: Linux agent collectors and portal ([#2](https://github.com/stamp/hafleet/pull/2))
- M2: rules, alerts and notifications ([#3](https://github.com/stamp/hafleet/pull/3))
