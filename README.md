# wg-manager

Web UI for managing the peers of one WireGuard hub (hub-and-spoke, roughly 20–50 peers).

It manages **peers only**. It does not create `wg0`, and it does not touch the firewall, NAT, DNS or TLS.

## What it does

- Adds, enables/disables, rotates and deletes peers, applying changes to the live interface via netlink without dropping other tunnels. The database is the source of truth and is re-applied on startup and every 30 s (so a `wg-quick down/up` does not lose peers).
- Two key modes per peer:
  - **Client-generated (default):** the user makes the key pair in their WireGuard app and only submits the public key, either pasted by an admin or through a single-use, 72-hour invite link. The manager never sees the private key.
  - **Server-generated:** the manager creates the key pair and shows the config and a QR code once. The private key is not stored.
- Allocates VPN addresses, renders client configs with per-peer routes (only the server, the VPN subnet, everything, or custom CIDRs), and shows last handshake and traffic.

The hub always restricts a peer to its own `/32`. What a peer can *reach* is decided by your firewall rules, not by the client config.

## Setup

1. Create the interface once (example `/etc/wireguard/wg0.conf`, no `[Peer]` blocks):

   ```ini
   [Interface]
   Address = 10.8.0.1/24
   ListenPort = 51820
   PrivateKey = <server private key>
   ```

   `wg-quick up wg0`, and enable IP forwarding plus firewall/NAT rules if peers should reach anything beyond the hub.

2. Configure: copy `config.example.toml` to `/etc/wg-manager/config.toml`. `subnet` must match the interface address; the first host (`.1`) is reserved for the hub.

3. Create an admin (password of at least 12 characters; reads stdin when it is not a terminal):

   ```sh
   wg-manager -c /etc/wg-manager/config.toml create-admin yourname
   ```

4. Run it. `deploy/wg-manager.service` runs it as an unprivileged user with only `CAP_NET_ADMIN`.

5. Open the UI, go to **Settings** and set the public endpoint (`host:port`), then add peers.

## Reaching the UI and invite links

Keep the admin UI on localhost or the VPN address (`listen`) and reach it over the VPN or an SSH tunnel. It uses `HttpOnly`/`SameSite=Strict` cookies but is plain HTTP; put a TLS proxy in front if it leaves a trusted network.

A new user has no VPN yet, so invite links must be reachable without it. Set `invite_listen` (for example `0.0.0.0:8081`) and `public_url`: that address then serves only `/invite/...`, and the admin UI stays private. Without `invite_listen` the invite pages are served on the admin address.

## Notes

- Disabling or deleting a peer removes it from the interface immediately. Re-enabling takes effect as soon as the client retries its handshake, usually within about 15 s; toggling the tunnel in the client app is instant.
- Peers are devices, not users. There is no SSO, mesh, multi-hub support, or metrics history.

## Development

```sh
cargo test
unshare -Urn cargo test   # also runs the test that drives a real kernel WireGuard interface
```

The WireGuard backend is behind the `WireGuard` trait (`src/wg.rs`), so the web flows are tested against a mock.
