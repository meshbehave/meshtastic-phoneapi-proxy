# phoneapi-proxy

A TCP proxy in front of the meshtasticd PhoneAPI. It lets read-only clients
(a channel-load sampler, a second dashboard) watch the node without kicking
the one client that is allowed to write.

- `4403` is read-write with one client. A new client force-closes the old one, as the firmware does.
- `4404` is read-only with many clients. Nobody gets kicked.
- The proxy is the only client of meshtasticd (default `127.0.0.1:14403`).

The proxy keeps no cache. A downstream `want_config_id` is forwarded upstream
and the dump is routed to the requester only.

```
phoneapi-proxy --upstream 127.0.0.1:14403 --rw 0.0.0.0:4403 --ro 0.0.0.0:4404 \
               [--idle-timeout-secs 900] [--upstream-heartbeat-secs 30] [--max-ro 16]
```

Behavior worth knowing:

- Read-only clients cannot transmit. Every `packet` they send is dropped.
- Both ports answer a downstream heartbeat locally, so a heartbeat never reaches the radio.
  The exception is heartbeat nonce 1 from the read-write client, which the firmware uses to broadcast NodeInfo.
- After a client's handshake (any `want_config_id` except 69420) meshtasticd replays its position, telemetry and
  node-status databases to that connection. For 30 s after the `config_complete_id` the proxy sends the packets
  that match the replay's shape (see `src/replay.rs`) to the requester only. Live packets still go to every ready client.
- A client that sends no frame for 15 minutes is closed (`--idle-timeout-secs`).
- The proxy sends its own heartbeat upstream every 30 s. If nothing at all arrives from the upstream for
  3 heartbeat intervals, it closes every client and reconnects with backoff.
- meshtasticd must listen on a different port than the proxy. Set `General.APIPort: 14403` in its `config.yaml`.
  meshtasticd binds all interfaces, so keep `14403` closed in the firewall.

## Build

```
cargo build --release     # target/release/phoneapi-proxy
```

Release binaries for armhf (Raspberry Pi 2 and newer, 32-bit userland) and x86_64 are on the
[Releases](../../releases) page, with a `SHA256SUMS` file.

## Install

`bin/install-phoneapi-proxy.sh` downloads a release, checks its sha256, installs
`/usr/local/bin/phoneapi-proxy` atomically (one previous copy is kept as `phoneapi-proxy.prev`), and installs
`deploy/phoneapi-proxy.service` from the same tag. It does not start the service.

```
bash install-phoneapi-proxy.sh --tag v0.2.0 --dry-run   # download and verify only
sudo bash install-phoneapi-proxy.sh --tag v0.2.0 --yes
sudo systemctl enable --now phoneapi-proxy
```

Open `4404/tcp` in the firewall for the read-only clients you trust.

## Rollback

```
sudo bash install-phoneapi-proxy.sh --rollback     # restore phoneapi-proxy.prev
sudo bash install-phoneapi-proxy.sh --uninstall    # remove the binary and the unit
```

To go back to a bare meshtasticd, stop the proxy (`sudo systemctl disable --now phoneapi-proxy`), set
`General.APIPort` back to `4403` and restart meshtasticd.

## Develop

```
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```
