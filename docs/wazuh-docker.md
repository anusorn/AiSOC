# AiSOC and Wazuh in Docker

Wazuh 4.14 runs as its own Docker stack beside AiSOC. Wazuh collects events from
your machines and raises alerts. AiSOC reads those alerts, groups them, triages
them and runs playbooks. Once a person approves, AiSOC can also have Wazuh block
an address on the machines that run an agent. [The lab guide](soc-lab.md) covers
blocking, FortiGate logs, cve-mcp and small laptops.

```
 your machines                 compose project: aisoc-wazuh
 ┌─────────────┐   1514,1515   ┌──────────────────────────────────────────┐
 │ Wazuh agent ├──────────────>│ wazuh.manager ──> wazuh.indexer          │
 └─────────────┘               │                      ^     ^             │
 browser ──────127.0.0.1:8443─>│ wazuh.dashboard ─────┘     │             │
                               └────────────────────────────┼─────────────┘
                                network aisoc-siem          │ 9200, HTTPS
                               ┌────────────────────────────┼─────────────┐
 browser ──────127.0.0.1:3000─>│ web, api, agents, … ── connectors,actions│
                               └──────────────────────────────────────────┘
                                 compose project: aisoc
```

## Requirements

- A Linux x86-64 host. That is what this was tested on; Docker Desktop on a Mac
  or Windows PC should work but was not tried.
- Docker Engine 24 or later with Compose 2.24 or later, plus `git`, `make` and
  `python3`.
- 16 GB of memory for both stacks, and 60 GB of free disk. The first build uses
  about 35 GB.
- On Linux, `vm.max_map_count` of at least 262144:

  ```bash
  echo vm.max_map_count=262144 | sudo tee /etc/sysctl.d/99-wazuh.conf
  sudo sysctl --system
  ```

## Install

```bash
git clone -b fix/playbook-approval-triage-wazuh https://github.com/anusorn/AiSOC.git
cd AiSOC
make up-wazuh
```

That one command:

1. generates random passwords in `infra/compose/wazuh/.env`,
2. creates the network `aisoc-siem` and the volume `aisoc-wazuh-ca`,
3. starts Wazuh and waits until it is healthy,
4. builds AiSOC's images from this checkout, starts them, and prints the AiSOC
   administrator's password **once**,
5. registers a connector named "Wazuh (Docker)" in AiSOC.

Then prove the link. This sends twelve fake failed SSH logins into Wazuh and
waits for the alert to appear in AiSOC:

```bash
make wazuh-smoke
```

| Open | Address | Sign in |
| --- | --- | --- |
| AiSOC | http://localhost:3000 | `admin@aisoc.internal`, password printed by `make up-wazuh` |
| Wazuh | https://localhost:8443 | `admin`, `WAZUH_INDEXER_PASSWORD` in `infra/compose/wazuh/.env` |

The browser warns about Wazuh's certificate because this install made its own
certificate authority. Back up `infra/compose/wazuh/.env`; the passwords cannot
be recovered from the containers' data.

To set up one stack at a time, run `make wazuh-up`, then `make up`, then
`make wazuh-connect`.

## Networks and ports

| Network | Who is on it | Purpose |
| --- | --- | --- |
| `aisoc-wazuh_wazuh` | manager, indexer, dashboard | inside Wazuh |
| `aisoc-siem` | Wazuh's indexer and manager, AiSOC's `connectors` and `actions` | the link between the stacks |
| `aisoc_aisoc` | every AiSOC service | inside AiSOC |

Published on the host:

| Port | Service | Reachable from | Change with |
| --- | --- | --- | --- |
| 1514/tcp | agent events | other machines | `WAZUH_AGENT_BIND` |
| 1515/tcp | agent enrolment, needs a password | other machines | `WAZUH_AGENT_BIND` |
| 514/udp | syslog from firewalls, private addresses only | other machines | `WAZUH_SYSLOG_BIND`, `WAZUH_SYSLOG_PORT`, `WAZUH_SYSLOG_ALLOWED` |
| 8443/tcp | Wazuh dashboard | this machine only | `WAZUH_DASHBOARD_BIND`, `WAZUH_DASHBOARD_PORT` |
| 3000/tcp | AiSOC console | see `docker-compose.yml` | |
| 8000/tcp | AiSOC API | this machine only | |

Set the `WAZUH_*` variables in `infra/compose/wazuh/.env` and run
`make wazuh-up` again. The indexer (9200) and Wazuh's API (55000) are not
published: AiSOC reaches both over `aisoc-siem`, and nothing else needs
to. Limit 514, 1514 and 1515 to the networks your agents are on. Docker's published
ports bypass `ufw`, so use the `DOCKER-USER` chain, a firewall in front of the
host, or `WAZUH_AGENT_BIND=<one of this host's addresses>`.

If Docker's choice of subnet for `aisoc-siem` clashes with your LAN, choose it
before the first start: `AISOC_SIEM_SUBNET=10.99.0.0/24 make up-wazuh`.

## Add machines to Wazuh

Wazuh has little to report until an agent is installed somewhere. On Debian or
Ubuntu, with [Wazuh's 4.x package repository](https://documentation.wazuh.com/4.14/installation-guide/wazuh-agent/wazuh-agent-package-linux.html)
added:

```bash
sudo WAZUH_MANAGER=<address of the Docker host> \
     WAZUH_REGISTRATION_PASSWORD=<WAZUH_ENROLLMENT_PASSWORD from the .env> \
     apt-get install wazuh-agent=4.14.12-1
sudo systemctl enable --now wazuh-agent
echo "wazuh-agent hold" | sudo dpkg --set-selections   # no accidental upgrade
```

The agent must not be newer than the manager, so do not install a 5.x agent.
`make wazuh-status` shows the stack; the dashboard lists the agents.

## What AiSOC receives

The connector asks every 60 seconds for alerts of rule level 7 and up. To
receive more, or sooner:

```bash
make wazuh-connect ARGS="--min-level 5 --poll-seconds 30"
```

It signs in as `aisoc-reader`, which can read `wazuh-alerts-*` and nothing else,
and checks the indexer's certificate against this install's own CA. Blocks go
through a second account, `aisoc-responder`, which can list agents and send an
active response, and is refused everything else. Wazuh's configuration checks
are left out, because each new host raises a hundred or more of them.

## Day to day

| Command | What it does |
| --- | --- |
| `make wazuh-status`, `make status` | show the containers of each stack |
| `make wazuh-logs SERVICE=wazuh.manager` | follow one service's log |
| `make wazuh-down`, `make down` | stop a stack, keep its data |
| `make wazuh-up`, `make up` | start it again; `make up` also rebuilds after a code change |
| `make wazuh-clean` | delete Wazuh, its alerts, agent keys and passwords |

Use `make` rather than a bare `docker compose` for AiSOC. Without the overlay,
Compose recreates `connectors` off the shared network. By hand:

```bash
docker compose -f docker-compose.yml -f infra/compose/docker-compose.wazuh.yml up -d
```

**Disk.** Wazuh makes one alert index a day and never deletes any. Watch the
disk, and set a retention policy in the dashboard under Index Management.

**Upgrades.** `WAZUH_VERSION` in `infra/compose/wazuh/.env` selects another 4.14
release. Do not set 5.x: AiSOC's connector has not been tested with it.

## Troubleshooting

- **`make wazuh-up` stops at the indexer.** Read `make wazuh-logs
  SERVICE=wazuh.indexer`. `error setting rlimit` means the Docker daemon may not
  raise its file limit; `max virtual memory areas` means `vm.max_map_count`.
- **A port is already in use.** For 8443, set `WAZUH_DASHBOARD_PORT`. For 1514 or
  1515, another Wazuh manager is probably running on this host.
- **"AiSOC cannot reach Wazuh".** Run `make up`, so that `connectors` joins
  `aisoc-siem`, then `make wazuh-connect`.
- **Alerts show in Wazuh but not in AiSOC.** Check their level is 7 or higher,
  then `make logs SERVICE=connectors`.
- **"`.env` is missing but Wazuh's data is still here".** Restore the file from
  your backup. Without it, `make wazuh-clean` is the only way forward, and it
  deletes the data.
