#!/usr/bin/env bash
# Enrols with the manager on the first start, then runs the agent.
set -euo pipefail

config=/var/ossec/etc/ossec.conf
sed -i \
  -e "s#CHANGE_MANAGER_IP#$WAZUH_MANAGER#; s#CHANGE_ENROLL_IP#$WAZUH_MANAGER#" \
  -e "s#CHANGE_MANAGER_PORT#1514#; s#CHANGE_ENROLL_PORT#1515#" \
  -e "s#CHANGE_AGENT_NAME#$(hostname)#; s#CHANGE_AGENT_GROUP#default#" "$config"
printf '%s\n' "$WAZUH_ENROLLMENT_PASSWORD" > /var/ossec/etc/authd.pass
chown root:wazuh /var/ossec/etc/authd.pass
chmod 0640 /var/ossec/etc/authd.pass

rm -f /var/ossec/var/run/*.pid
trap '/var/ossec/bin/wazuh-control stop; exit 0' TERM INT
/var/ossec/bin/wazuh-control start
tail -F /var/ossec/logs/ossec.log &
wait
