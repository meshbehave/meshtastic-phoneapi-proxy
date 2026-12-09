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

## Develop

```
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```
