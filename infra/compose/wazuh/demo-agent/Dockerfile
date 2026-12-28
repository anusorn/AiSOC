# Wazuh's own agent image has no iptables, so an agent running in it can receive
# a block but not apply one. This is the same agent on Ubuntu, with iptables.
ARG WAZUH_VERSION=4.14.12
FROM wazuh/wazuh-agent:${WAZUH_VERSION} AS agent

FROM ubuntu:24.04
RUN apt-get update \
  && apt-get install -y --no-install-recommends iptables procps \
  && rm -rf /var/lib/apt/lists/* \
  && groupadd --system wazuh \
  && useradd --system --gid wazuh --home-dir /var/ossec --shell /usr/sbin/nologin wazuh
COPY --from=agent /var/ossec /var/ossec
# COPY keeps the other image's numeric owners, which mean nothing here.
COPY start.sh /start.sh
RUN find /var/ossec \! -group root -exec chgrp -h wazuh {} + && find /var/ossec \! -user root -exec chown -h wazuh {} +
CMD ["bash", "/start.sh"]
