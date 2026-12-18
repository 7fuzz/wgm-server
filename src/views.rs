use std::{collections::HashMap, time::Duration};

use maud::{DOCTYPE, Html, html};

use crate::{
    domain::peer::{KeyMode, Peer, PeerStatus},
    web::NewPeerForm,
    wg::PeerStats,
};

const CSS: &str = r#"
:root { --bg:#fff; --fg:#1b1f24; --muted:#667085; --line:#e4e7ec; --accent:#2457d6; --bad:#b42318; --good:#067647; --card:#f8f9fb; }
@media (prefers-color-scheme: dark) { :root { --bg:#14171c; --fg:#e8eaee; --muted:#98a2b3; --line:#2b313a; --accent:#7ba2ff; --bad:#f97066; --good:#47cd89; --card:#1b2027; } }
* { box-sizing: border-box; }
body { margin:0; background:var(--bg); color:var(--fg); font:15px/1.5 system-ui,sans-serif; }
main { max-width:960px; margin:0 auto; padding:16px; }
nav { display:flex; gap:16px; align-items:center; padding:12px 16px; border-bottom:1px solid var(--line); }
nav a { color:var(--fg); text-decoration:none; } nav .spacer { flex:1; }
h1 { font-size:22px; margin:16px 0; } h2 { font-size:17px; margin:24px 0 8px; }
a { color:var(--accent); }
table { width:100%; border-collapse:collapse; } th,td { text-align:left; padding:8px; border-bottom:1px solid var(--line); vertical-align:top; }
th { color:var(--muted); font-weight:500; font-size:13px; }
.table-wrap { overflow-x:auto; }
.badge { padding:2px 8px; border-radius:99px; font-size:12px; border:1px solid var(--line); }
.online { color:var(--good); } .offline,.pending,.disabled { color:var(--muted); }
form.stack { display:grid; gap:12px; max-width:520px; } label { display:grid; gap:4px; font-weight:500; }
input,select,textarea { font:inherit; padding:8px; border:1px solid var(--line); border-radius:6px; background:var(--bg); color:var(--fg); width:100%; }
textarea { font-family:ui-monospace,monospace; font-size:13px; }
button,.button { font:inherit; padding:8px 14px; border-radius:6px; border:1px solid var(--line); background:var(--card); color:var(--fg); cursor:pointer; text-decoration:none; display:inline-block; }
button.primary { background:var(--accent); color:#fff; border-color:var(--accent); } button.danger { color:var(--bad); }
.actions { display:flex; gap:8px; flex-wrap:wrap; margin:12px 0; } .actions form { margin:0; }
.error { color:var(--bad); } .notice { background:var(--card); border:1px solid var(--line); padding:10px 12px; border-radius:6px; margin:12px 0; }
pre { background:var(--card); border:1px solid var(--line); padding:12px; border-radius:6px; overflow-x:auto; font-size:13px; }
code { font-family:ui-monospace,monospace; font-size:13px; word-break:break-all; }
dl { display:grid; grid-template-columns:max-content 1fr; gap:6px 16px; } dt { color:var(--muted); } dd { margin:0; }
.qr svg { width:240px; height:240px; background:#fff; padding:8px; border-radius:6px; }
.hint { color:var(--muted); font-size:13px; }
"#;

pub struct PeerRow {
    pub peer: Peer,
    pub stats: Option<PeerStats>,
}

pub fn layout(title: &str, signed_in: bool, body: Html) -> Html {
    html! {
        (DOCTYPE)
        html lang="en" {
            head {
                meta charset="utf-8";
                meta name="viewport" content="width=device-width, initial-scale=1";
                title { (title) " · wg-manager" }
                style { (Html::from_already_escaped_const(CSS)) }
            }
            body {
                @if signed_in {
                    nav {
                        a href="/" { strong { "wg-manager" } }
                        a href="/peers/new" { "Add peer" }
                        a href="/settings" { "Settings" }
                        span class="spacer" {}
                        form method="post" action="/logout" { button { "Sign out" } }
                    }
                }
                main { (body) }
            }
        }
    }
}

pub fn message_page(title: &str, text: &str) -> Html {
    layout(title, false, html! { h1 { (title) } p { (text) } })
}

pub fn login_page(error: Option<&str>, no_admin: bool) -> Html {
    layout(
        "Sign in",
        false,
        html! {
            h1 { "Sign in" }
            @if no_admin {
                p class="notice" { "No admin exists yet. Run " code { "wg-manager create-admin <username>" } " on the server." }
            }
            @if let Some(error) = error { p class="error" { (error) } }
            form class="stack" method="post" action="/login" {
                label { "Username" input name="username" autocomplete="username" required autofocus; }
                label { "Password" input type="password" name="password" autocomplete="current-password" required; }
                button class="primary" { "Sign in" }
            }
        },
    )
}

fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 4] = ["B", "KiB", "MiB", "GiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

fn format_ago(elapsed: Duration) -> String {
    match elapsed.as_secs() {
        s if s < 60 => format!("{s}s ago"),
        s if s < 3600 => format!("{}m ago", s / 60),
        s if s < 86_400 => format!("{}h ago", s / 3600),
        s => format!("{}d ago", s / 86_400),
    }
}

const ONLINE_WINDOW: Duration = Duration::from_secs(180);

fn handshake_age(stats: Option<&PeerStats>) -> Option<Duration> {
    stats?.last_handshake?.elapsed().ok()
}

pub fn status_label(peer: &Peer, stats: Option<&PeerStats>) -> (&'static str, &'static str) {
    match peer.status() {
        PeerStatus::Pending => ("pending", "waiting for public key"),
        PeerStatus::Disabled => ("disabled", "disabled"),
        PeerStatus::Active => match handshake_age(stats) {
            Some(age) if age < ONLINE_WINDOW => ("online", "online"),
            Some(_) => ("offline", "offline"),
            None => ("offline", "never connected"),
        },
    }
}

fn handshake_text(stats: Option<&PeerStats>) -> String {
    handshake_age(stats).map_or_else(|| "—".into(), format_ago)
}

fn traffic_text(stats: Option<&PeerStats>) -> String {
    stats.map_or_else(
        || "—".into(),
        |s| {
            format!(
                "↓ {} · ↑ {}",
                format_bytes(s.rx_bytes),
                format_bytes(s.tx_bytes)
            )
        },
    )
}

pub fn peers_page(rows: &[PeerRow], notice: Option<&str>) -> Html {
    layout(
        "Peers",
        true,
        html! {
            h1 { "Peers" }
            @if let Some(notice) = notice { p class="notice" { (notice) } }
            @if rows.is_empty() {
                p { "No peers yet. " a href="/peers/new" { "Add the first one." } }
            } @else {
                div class="table-wrap" { table {
                    thead { tr { th { "Name" } th { "IP" } th { "Status" } th { "Last handshake" } th { "Traffic" } } }
                    tbody {
                        @for row in rows {
                            @let (class, label) = status_label(&row.peer, row.stats.as_ref());
                            tr {
                                td { a href=(format!("/peers/{}", row.peer.id)) { (row.peer.name) } }
                                td { code { (row.peer.ip) } }
                                td { span class=(format!("badge {class}")) { (label) } }
                                td { (handshake_text(row.stats.as_ref())) }
                                td { (traffic_text(row.stats.as_ref())) }
                            }
                        }
                    }
                } }
            }
        },
    )
}

fn selected(current: &str, value: &str) -> bool {
    current == value
}

pub fn new_peer_page(error: Option<&str>, form: &NewPeerForm) -> Html {
    let mode = if form.mode.is_empty() {
        "client"
    } else {
        &form.mode
    };
    let preset = if form.preset.is_empty() {
        "ssh"
    } else {
        &form.preset
    };
    layout(
        "Add peer",
        true,
        html! {
            h1 { "Add peer" }
            @if let Some(error) = error { p class="error" { (error) } }
            form class="stack" method="post" action="/peers" {
                label { "Name" input name="name" value=(form.name) required maxlength="32" placeholder="alice-laptop"; }
                label { "Key mode"
                    select name="mode" {
                        option value="client" selected[selected(mode, "client")] { "Client generates its own key (recommended)" }
                        option value="server" selected[selected(mode, "server")] { "Generate the key here (shown once)" }
                    }
                }
                label { "Client's public key (optional)"
                    input name="public_key" value=(form.public_key) placeholder="leave empty to create an invite link" autocomplete="off";
                    span class="hint" { "Only used in client mode. Without it the peer stays pending and you get an invite link." }
                }
                label { "What can this peer reach?"
                    select name="preset" {
                        option value="ssh" selected[selected(preset, "ssh")] { "Only the server (SSH and private services on it)" }
                        option value="subnet" selected[selected(preset, "subnet")] { "The whole VPN subnet" }
                        option value="full" selected[selected(preset, "full")] { "Everything (full tunnel)" }
                        option value="custom" selected[selected(preset, "custom")] { "Custom networks" }
                    }
                }
                label { "Custom networks"
                    input name="custom" value=(form.custom) placeholder="10.8.0.0/24, 192.168.50.0/24";
                    span class="hint" { "Comma-separated CIDRs. Only used with the custom option." }
                }
                button class="primary" { "Create peer" }
            }
        },
    )
}

pub struct ConfigView {
    pub text: String,
}

pub fn peer_page(
    row: &PeerRow,
    config: Option<&ConfigView>,
    needs_settings: bool,
    notice: Option<&str>,
) -> Html {
    let peer = &row.peer;
    let (class, label) = status_label(peer, row.stats.as_ref());
    let base = format!("/peers/{}", peer.id);
    let confirm_delete = format!(
        "return confirm('Delete {}? This revokes its access.')",
        peer.name.replace('\'', "")
    );
    layout(
        &peer.name,
        true,
        html! {
            h1 { (peer.name) " " span class=(format!("badge {class}")) { (label) } }
            @if let Some(notice) = notice { p class="notice" { (notice) } }
            dl {
                dt { "VPN address" } dd { code { (peer.ip) } }
                dt { "Key mode" } dd { (match peer.key_mode { KeyMode::Client => "client-generated", KeyMode::Server => "server-generated" }) }
                dt { "Public key" } dd { @if let Some(key) = &peer.public_key { code { (key) } } @else { "not set yet" } }
                dt { "Routes through VPN" } dd { code { (peer.allowed_ips) } }
                dt { "Last handshake" } dd { (handshake_text(row.stats.as_ref())) }
                dt { "Traffic" } dd { (traffic_text(row.stats.as_ref())) }
                dt { "Created" } dd { (peer.created_at.format("%Y-%m-%d %H:%M UTC")) }
            }
            div class="actions" {
                @if peer.public_key.is_some() {
                    form method="post" action=(format!("{base}/{}", if peer.enabled { "disable" } else { "enable" })) {
                        button { (if peer.enabled { "Disable" } else { "Enable" }) }
                    }
                }
                @if peer.key_mode == KeyMode::Client && peer.public_key.is_none() {
                    form method="post" action=(format!("{base}/invite")) { button class="primary" { "New invite link" } }
                }
                @if peer.public_key.is_some() {
                    form method="post" action=(format!("{base}/rotate")) { button { "Rotate key" } }
                }
                form method="post" action=(format!("{base}/delete")) onsubmit=(confirm_delete) { button class="danger" { "Delete" } }
            }
            @if peer.key_mode == KeyMode::Client {
                h2 { "Set public key" }
                form class="stack" method="post" action=(format!("{base}/key")) {
                    label { "Public key" input name="public_key" required autocomplete="off"; }
                    button { "Save key" }
                }
            }
            @if needs_settings {
                p class="notice" { "Set the server endpoint in " a href="/settings" { "Settings" } " to get client configs." }
            }
            @if let Some(config) = config {
                h2 { "Client config" }
                p class="hint" { "Everything except the private key, which stays on the client. Paste it into a tunnel created in the WireGuard app." }
                pre { (config.text) }
                p { a class="button" href=(format!("{base}/config.conf")) { "Download .conf" } }
            }
        },
    )
}

pub fn secret_config_page(title: &str, peer: &Peer, config_text: &str, qr: Option<&str>) -> Html {
    layout(
        title,
        true,
        html! {
            h1 { (title) }
            p class="notice" { "The private key is shown only now and is not stored. Hand this config to the user, then leave this page." }
            @if let Some(svg) = qr { div class="qr" { (Html::from_already_escaped(svg.to_string())) } }
            pre { (config_text) }
            p { a class="button" href=(format!("/peers/{}", peer.id)) { "Go to peer" } }
        },
    )
}

pub fn invite_created_page(peer: &Peer, link: &str) -> Html {
    layout(
        "Invite link",
        true,
        html! {
            h1 { "Invite for " (peer.name) }
            p { "Send this link to the user. It works once and expires in 72 hours. It is shown only now." }
            pre { (link) }
            p { a class="button" href=(format!("/peers/{}", peer.id)) { "Go to peer" } }
        },
    )
}

pub struct SettingsView<'a> {
    pub values: &'a HashMap<String, String>,
    pub server_public_key: Option<&'a str>,
    pub subnet: String,
}

pub fn settings_page(view: &SettingsView, error: Option<&str>, saved: bool) -> Html {
    let value = |key: &str| view.values.get(key).map_or("", String::as_str);
    layout(
        "Settings",
        true,
        html! {
            h1 { "Settings" }
            @if saved { p class="notice" { "Saved." } }
            @if let Some(error) = error { p class="error" { (error) } }
            dl {
                dt { "VPN subnet" } dd { code { (view.subnet) } }
                dt { "Server public key" } dd { @if let Some(key) = view.server_public_key { code { (key) } } @else { "unavailable — is the interface up?" } }
            }
            form class="stack" method="post" action="/settings" {
                label { "Server endpoint" input name="endpoint" value=(value("endpoint")) placeholder="vpn.example.com:51820" required;
                    span class="hint" { "Public host:port that clients connect to." } }
                label { "DNS (optional)" input name="dns" value=(value("dns")) placeholder="10.8.0.1"; }
                label { "MTU (optional)" input name="mtu" value=(value("mtu")) placeholder="1420"; }
                label { "Keepalive seconds" input name="keepalive" value=(if value("keepalive").is_empty() { "25" } else { value("keepalive") }) required;
                    span class="hint" { "0 disables it. 25 keeps NAT mappings alive." } }
                button class="primary" { "Save" }
            }
        },
    )
}

pub fn invite_form_page(peer_name: &str, error: Option<&str>) -> Html {
    layout(
        "Join the VPN",
        false,
        html! {
            h1 { "Join the VPN" }
            p { "This invite is for " strong { (peer_name) } "." }
            ol {
                li { "Install the WireGuard app from " a href="https://www.wireguard.com/install/" { "wireguard.com/install" } "." }
                li { "In the app, add an empty tunnel (Windows/macOS: “Add empty tunnel”, mobile: “Create from scratch”). It generates a key pair and shows the " strong { "public key" } "." }
                li { "Paste that public key below. Never share the private key." }
            }
            @if let Some(error) = error { p class="error" { (error) } }
            form class="stack" method="post" {
                label { "Your public key" input name="public_key" required autocomplete="off" autofocus; }
                button class="primary" { "Register" }
            }
        },
    )
}

pub fn invite_done_page(config_text: &str) -> Html {
    layout(
        "You're registered",
        false,
        html! {
            h1 { "You're registered" }
            p { "In your WireGuard tunnel, keep the private key the app generated and replace the rest with the following. Then activate the tunnel." }
            pre { (config_text) }
            p class="hint" { "Linux: save it as /etc/wireguard/wg0.conf, put your private key on the PrivateKey line, then run " code { "wg-quick up wg0" } "." }
        },
    )
}
