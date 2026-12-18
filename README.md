# wg-manager

Web UI for managing the peers of one WireGuard hub (hub-and-spoke, roughly 20–50 peers).

It manages **peers only**. It does not create `wg0`, and it does not touch the firewall, NAT, DNS or TLS.

## Groups, resources and enforcement

Access is decided on the server, so changing someone's team never needs a new client config.

- **Resource**: something that can be reached, e.g. `db-staging = 10.20.1.5 tcp/5432` (an IPv4 address or CIDR, optional protocol and ports).
- **Group**: a team. It is granted a set of resources.
- **Peer**: a member of any number of groups and gets the union of their resources. Moving a peer to another team is one edit; onboarding is choosing its groups.

The manager owns one nftables table, `inet wgmgr`, and rebuilds it atomically from the database after every change (and checks it every 30 s). Traffic from peers is **default deny**: it is forwarded only if a rule of one of the peer's groups allows it. Packets from peers are matched against the current rules with no conntrack shortcut, so removing a peer from a group, deleting it, or disabling it also cuts connections that are already open. Deleting a peer also removes it from the WireGuard interface, so a leftover config file on a former user's laptop cannot connect at all.

Client configs are static: every client routes the same **networks routed through the VPN** (Settings), for example the networks your servers live in. Keep that list broad and stable; the firewall decides who may actually reach what. Resources outside that list are flagged because clients would not send that traffic into the tunnel.

Requirements and limits:

- Reaching servers behind the hub needs `net.ipv4.ip_forward=1` on the hub. The manager never changes this itself; the Groups and Settings pages show whether forwarding is on, and whether the firewall rules are loaded. With forwarding off the rules are in place but peers cannot reach anything behind the hub.
- Masquerade (NAT) is on by default so destinations see the hub's address and need no route back to the VPN subnet. It can be switched off in Settings if your network already routes the VPN subnet to the hub.
- Groups control traffic *through* the hub. Services on the hub itself (SSH, this admin UI) are not filtered by groups and rely on their own authentication.
- IPv4 only. Needs the `nft` binary (package `nftables`) and `CAP_NET_ADMIN`, which the systemd unit already grants.

## Users and roles

People who sign in to the manager are separate from VPN peers.

| Role | Can |
|---|---|
| **viewer** | look at everything except settings, users and the audit log |
| **operator** | manage peers (add, disable, delete, rotate keys, invite links, details) and decide who is in which group |
| **admin** | everything, including groups and what they may reach, resources, settings, users and the audit log |

- Admins add users on the **Users** page. The manager generates a password (or takes one you type), shows it once, and the user must choose their own at first sign-in. Disabling, deleting, resetting a password or changing a role takes effect immediately and signs the user out.
- You cannot disable, demote, delete or reset your own account, and the last active admin is protected.
- Passwords need at least 12 characters. Five wrong attempts lock the username and the client address for five minutes; unknown usernames and wrong passwords look identical.
- Everyone can change their password and sign out other sessions under **Account**. Changing a password signs out the other sessions.
- Important actions (sign-ins, peer, group, resource, settings and user changes) are written to the **Audit** log, which only admins can read. Passwords are never logged.
- The first admin is created from the command line, which also resets an existing admin's password:

  ```sh
  wg-manager -c /etc/wg-manager/config.toml create-admin <username>
  ```

## Peer details

Each peer has a name, optional notes and an optional end date. At the end of that day (UTC) the peer is removed from the WireGuard interface and the firewall automatically (checked every 30 s); clearing the date restores access. The peer list can be searched and filtered, and refreshes itself.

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

## Deploying from git

On the server, clone the repository once (a public repo needs no key; a private one needs a read-only deploy key) and use the deploy script from then on:

```sh
git clone https://github.com/<you>/<repo>.git ~/wg-manager
~/wg-manager/deploy/deploy.sh --dry-run   # what would change
~/wg-manager/deploy/deploy.sh             # pull, build, back up, install, restart, verify
```

The script fetches `origin/main` (and refuses a diverged history), builds with `--locked` while the old version keeps running, then stops the service, backs up the database and binary to `backup-<timestamp>` under the state directory, installs, starts, and waits for `/healthz`. If the new version is not healthy it puts the old binary and database back and exits non-zero. It records which commit is really installed, so running it again after a failure retries instead of claiming everything is up to date. The five newest backups are kept. Requires the Rust toolchain (`rustup`) for the user that runs it.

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
