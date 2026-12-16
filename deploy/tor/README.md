# Peer API over Tor

Build step 3, part C (`drafts/part-c-design.md`, sections 5 and 6). Each Nostracle serves a
signed HTTP API to its peers. Peers reach it only through an onion service, so no port is
forwarded and the home IP stays hidden.

## Setup

1. Start Tor and the Nostracles on the `peerapi` network:

       docker compose -f docker-compose.yml -f deploy/docker-compose.peer-api.yml up -d --build

2. Read each onion address that Tor created:

       docker exec nostracle-tor cat /var/lib/tor/nostracle-1/hostname

   Likewise `nostracle-2` and `nostracle-3`.

3. In each Nostracle's `config.toml` (`runtime/`, `runtime-2/` and `runtime-3/`), add:

       [peer_api]
       listen = "0.0.0.0:8790"
       onion_address = "http://<its hostname>"
       tor_socks = "socks5h://172.30.90.10:9050"

4. Recreate the Nostracles so they read it:

       docker compose -f docker-compose.yml -f deploy/docker-compose.peer-api.yml up -d --force-recreate nostracle nostracle-2 nostracle-3

At start, each Nostracle publishes its onion address in a `kind: 30078` event (`d` =
`p2pfiat-peer-api`).

## Notes

- **Keys.** The onion keys live in the `tor-data` volume. Keep it: if the volume is lost, the
  addresses change. Peers then pick up the new ones from the next address event.
- **Port 8790.** Never publish it on the host. It is meant only for Tor on the `peerapi` network.
- **Check.** `docker logs nostracle-tor` shows `Bootstrapped 100% (done)`, and each
  Nostracle logs `peer api listening on 0.0.0.0:8790` and `peer api address ... accepted by N
  relays`.
