# Tor for the Nostracles' peer API (build step 3, part C): one onion service per Nostracle and a
# SOCKS port for their calls to peers. No port is published on the host.
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends tor && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /var/lib/tor && chown debian-tor:debian-tor /var/lib/tor && chmod 0700 /var/lib/tor
COPY torrc /etc/tor/torrc
USER debian-tor
VOLUME /var/lib/tor
ENTRYPOINT ["tor", "-f", "/etc/tor/torrc"]
