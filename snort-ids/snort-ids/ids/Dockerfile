FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN echo "snort snort/address_range string any" | debconf-set-selections && \
    echo "snort snort/interface string eth0" | debconf-set-selections && \
    apt-get update && apt-get install -y --no-install-recommends snort && \
    rm -rf /var/lib/apt/lists/*
COPY config/snort.conf /etc/snort/snort.conf
COPY rules/local.rules /etc/snort/rules/local.rules
COPY ids/entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh
ENTRYPOINT ["/entrypoint.sh"]
