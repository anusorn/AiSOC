# FortiGate: send logs to Wazuh, block from AiSOC

Two separate settings on the FortiGate. Do the first alone to get alerts; add
the second when AiSOC should also be able to block.

Every name and address below is an example. `192.168.50.10` stands for the
machine that runs AiSOC and Wazuh, `internal` and `wan1` for your interfaces.
Never commit a real FortiGate configuration to this repository.

Take a backup before you start. The commands were run through a FortiOS 6.2 CLI
emulator, which checks syntax and which policy matches first. They have not
been run on a FortiGate.

## 1. Send logs to Wazuh

```
config log syslogd setting
    set status enable
    set server "192.168.50.10"
    set mode udp
    set port 514
end
```

Keep the format at its default (`default`). Wazuh does not decode CEF. If
`syslogd` already sends somewhere else, use `syslogd2`, `syslogd3` or `syslogd4`.

Test it from the FortiGate with `diagnose log test`, then look for the device
name in the Wazuh dashboard under Threat Hunting. Wazuh accepts syslog from
private addresses only; change `WAZUH_SYSLOG_ALLOWED` in
`infra/compose/wazuh/.env` if yours comes from elsewhere. UDP syslog is neither
encrypted nor authenticated, so keep it inside your own network.

What becomes an alert in AiSOC, with Wazuh's own rules and the default minimum
level of 7:

| FortiGate log | Wazuh rule | Alert in AiSOC |
| --- | --- | --- |
| IPS attack detected, not dropped | 81628, level 11 | yes |
| IPS attack dropped | 81629, level 6 | no, already stopped |
| Administrator login failures, 18 in 45 seconds | 81607, level 7 | yes |
| One failed administrator or SSL VPN login | 81606, 81614, level 4 | no |
| Virus blocked | 81639, level 6 | no |
| Traffic denied by a policy | 81618, level 1 | no |

`make wazuh-connect ARGS="--min-level 4"` lowers the limit, at the price of many
more alerts.

## 2. Let AiSOC block

AiSOC only adds and removes members of one address group. You create the group
and the deny policies that use it, once. AiSOC never touches a policy.

**The group.** It cannot be empty, so it starts with an address no packet has.

```
config firewall address
    edit "aisoc-none"
        set subnet 0.0.0.0 255.255.255.255
    next
end
config firewall addrgrp
    edit "aisoc-blocked"
        set member "aisoc-none"
    next
end
```

**Traffic to the FortiGate itself**: its administration page, VPN and ping.
Firewall policies do not cover it; a local-in policy does.

```
config firewall local-in-policy
    edit 0
        set intf "wan1"
        set srcaddr "aisoc-blocked"
        set dstaddr "all"
        set service "ALL"
        set schedule "always"
        set action deny
    next
end
```

**Your machines reaching the blocked address.** This stops an infected machine
from calling out.

```
config firewall policy
    edit 0
        set name "aisoc-block-out"
        set srcintf "internal"
        set dstintf "wan1"
        set srcaddr "all"
        set dstaddr "aisoc-blocked"
        set action deny
        set schedule "always"
        set service "ALL"
        set logtraffic all
    next
end
```

**Order matters.** FortiOS uses the first policy that matches, and a new one goes
last. Find its number with `show firewall policy`, then move it above the policy
that allows the traffic. If the new one is 2 and the allow policy is 1:

```
config firewall policy
    move 2 before 1
end
```

**Only if you publish servers through a virtual IP**, add the same policy from
`wan1` to `internal` with `srcaddr "aisoc-blocked"`, `dstaddr "all"` and
`set match-vip enable`, above the policy that allows the visitors in.

**The API account.** It can edit address objects and nothing else, and only from
the AiSOC machine.

```
config system accprofile
    edit "aisoc-address-only"
        set fwgrp custom
        config fwgrp-permission
            set address read-write
        end
    next
end
config system api-user
    edit "aisoc"
        set accprofile "aisoc-address-only"
        set vdom "root"
        config trusthost
            edit 1
                set ipv4-trusthost 192.168.50.10 255.255.255.255
            next
        end
    next
end
execute api-user generate-key aisoc
```

The last command prints the token once.

**AiSOC.** It refuses to call private addresses that are not listed, and asks for
FortiGate blocks only when that playbook is on. In `.env`, with your FortiGate's
address, then `make up`:

```
AISOC_SSRF_ALLOW_HOSTS=192.168.50.1
AISOC_ALERT_PLAYBOOKS_LIVE=block-outside-ip-wazuh,block-outside-ip-fortigate
```

Then open Connectors in AiSOC, add
**Fortinet FortiGate**, and enter the management address, the token and the group
name. The test reads the group, so it fails if any of the three is wrong. Set the
connector's credential role to *response*.

AiSOC checks the FortiGate's certificate. Install one it can verify; turning the
check off is for a lab.

## How a block happens

1. An alert of medium severity or higher arrives with an outside address.
   Private addresses are never proposed.
2. AiSOC opens a request at `/responder/approvals`. Nothing has changed yet.
3. A person approves. AiSOC adds the address to `aisoc-blocked`.
4. The address stays blocked until somebody removes it, on the FortiGate or with
   AiSOC's `allow_ip` action.

Read the address before you approve. An office, a customer or a large cloud
service can appear in an attack log too, and blocking your own public address
locks you out from outside. A connection that is already open may continue until
its session ends; `diagnose sys session clear` after `diagnose sys session
filter src <address>` ends it.

## References

- [Configure syslog on FortiGate](https://community.fortinet.com/fortigate-3/technical-tip-how-to-configure-syslog-on-fortigate-177925)
- [Local-in policy](https://docs.fortinet.com/document/fortigate/7.6.5/administration-guide/363127)
- [Create a REST API administrator](https://community.fortinet.com/fortigate-3/technical-tip-how-to-create-a-rest-api-admin-user-and-assign-it-to-an-admin-profile-130221)
- [`config system accprofile`](https://docs.fortinet.com/document/fortigate/7.4.2/cli-reference/3620)
