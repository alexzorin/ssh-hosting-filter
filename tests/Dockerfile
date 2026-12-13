ARG DEBIAN=bookworm
FROM debian:${DEBIAN}-slim
ENV container=docker
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl iproute2 nftables openssl python3 systemd-sysv \
    && rm -f /usr/sbin/policy-rc.d \
    && ln -s /dev/null /etc/systemd/system/systemd-modules-load.service \
    && rm -rf /var/lib/apt/lists/*
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
