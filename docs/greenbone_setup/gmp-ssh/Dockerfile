FROM alpine:3.20

RUN apk add --no-cache openssh-server shadow socat \
  && mkdir -p /run/sshd

COPY sshd_config /etc/ssh/sshd_config
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
COPY gmp-shell.sh /usr/local/bin/gmp-shell.sh

RUN chmod 0755 /usr/local/bin/entrypoint.sh /usr/local/bin/gmp-shell.sh

EXPOSE 22

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
