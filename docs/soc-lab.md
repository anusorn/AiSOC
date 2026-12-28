# The lab: AiSOC, Wazuh, cve-mcp and a FortiGate

```
 FortiGate ──syslog 514/udp──> Wazuh ──alerts, 9200──> AiSOC ──> web console
 (or simulated)                  ^                       │  │
                                 │   "block this" 55000  │  └──> cve-mcp: how urgent is this CVE?
 hosts with a Wazuh agent <──────┴── after a person ─────┤
 FortiGate address group  <───────── approves ───────────┘
```

| Part | Does | Decides |
| --- | --- | --- |
| Wazuh | receives logs, matches rules, passes block orders to its agents | what counts as an alert |
| cve-mcp | answers questions about a CVE | nothing |
| AiSOC | shows alerts, triages, proposes a block | what to propose |
| You | approve or deny at `/responder/approvals` | whether it happens |

## Try it

Do the [requirements of the two stacks](wazuh-docker.md#requirements) first. Then:

```bash
git clone -b fix/playbook-approval-triage-wazuh https://github.com/anusorn/AiSOC.git
cd AiSOC
make up-soc          # Wazuh, AiSOC and cve-mcp, connected
make fortigate-sim   # a simulated FortiGate to block on
make demo-agent      # a small Linux container with a Wazuh agent to block on
make block-smoke     # attack log in, approval, block; prints PASS or FAIL
```

`make block-smoke` approves for you. To do it by hand, send a log and open
<http://localhost:3000/responder/approvals>:

```bash
make fortigate-logs ARGS="ips --ip 203.0.113.9"
```

Two requests appear after about a minute, one per place to block. Alerts are
under Alerts in the console.

## A small laptop

With all of the above running and idle, the containers used about 5 GB of memory
without the bundled AI model. The model needs about 3 GB more while it answers.
For 12 GB of memory or a slow disk:

```bash
cp .env.example .env
sed -i 's/^# AISOC_BUNDLED_LLM=1/AISOC_BUNDLED_LLM=0/' .env
AISOC_BUILD_ONE_BY_ONE=1 WAIT_SECONDS=1200 make up-soc
```

- `AISOC_BUNDLED_LLM=0` leaves the model out. Alerts, approvals and blocks work
  without one: triage falls back to rules. Deep investigation, the only part that
  asks cve-mcp, does not. To get it back, name a hosted model in `.env`
  (`AISOC_LLM_MODEL_FAST`, `AISOC_LLM_MODEL_DEEP` and its key).
- `AISOC_BUILD_ONE_BY_ONE=1` builds one image at a time. Slower, and it needs far
  less memory.
- `WAIT_SECONDS` is how long `make` waits for AiSOC to become healthy, 180 by
  default. If it still gives up, run the same command again: it continues.

## Wazuh's address

Other machines reach Wazuh at the address of the machine that runs Docker, not at
a container's address:

```bash
ip route get 1.1.1.1    # the address after "src"
```

Reserve it in your DHCP server so that it does not change.

| Port | For |
| --- | --- |
| 514/udp | syslog from the FortiGate |
| 1514/tcp, 1515/tcp | Wazuh agents |

## Connect a real FortiGate

[FortiGate: send logs to Wazuh, block from AiSOC](fortigate-block.md) has the
commands. Run `make fortigate-sim-down` and delete the simulated connector before
you add the real one, or a block may go to the wrong place.

## What a block covers

| | Wazuh | FortiGate |
| --- | --- | --- |
| Where | on each Linux machine that runs an agent | at the edge, for everything behind it |
| How long | 60 minutes, `WAZUH_BLOCK_SECONDS` | until somebody removes it |
| Undo early | on the machine itself, with `iptables -D` | remove the address from the group |

Wazuh protects nothing without an agent: not a printer, a phone, or the
FortiGate. Machines running Windows are listed as not covered.

After a Wazuh block, AiSOC names the machines that confirmed it, those that
failed, and those that did not answer in time. It does not rely on Wazuh's own
"Host Blocked" alert, which appears even on a machine where the firewall could
not be changed.

## Automatic requests

Linking Wazuh turns on the playbook `block-outside-ip-wazuh`, and the simulated
FortiGate adds `block-outside-ip-fortigate`. Both only ask. They run for alerts of medium
severity and up that name an outside address, and a repeat for the same address
does not open a second request. Set `AISOC_ALERT_PLAYBOOKS_ENABLED=0` in `.env`
and run `make up` to stop them.

## When something is missing

- **No alert.** Check that Wazuh got the log: `make wazuh-logs
  SERVICE=wazuh.manager`, then the dashboard. The FortiGate must use the
  `default` syslog format, and the rule's level must be 7 or higher.
- **An alert but no request.** The alert has no outside address, or is of low
  severity. `make logs SERVICE=agents` gives the reason.
- **"The firewall could not be changed".** The machine has no `iptables`, or the
  agent may not use it. Install it there.
- **"No active Linux agent".** Add one, or run `make demo-agent`.
- **A FortiGate request that fails.** Test the connector. The usual causes are a
  trusted host that is not this machine, and a renamed group.

## What was tested

On Linux x86-64 with 4 cores: Wazuh 4.14.12, AiSOC, cve-mcp and the simulated
FortiGate together; the whole path from a FortiGate log to both blocks; a real
Wazuh agent on Ubuntu, with and without a working `iptables`; approval in the
browser; AiSOC reading a CVE from cve-mcp.

Not tested: a real FortiGate, a hosted AI model, Docker Desktop, ARM, and other
Linux distributions with an agent.
