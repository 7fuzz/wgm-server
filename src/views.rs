use std::{collections::HashMap, time::Duration};

use maud::{DOCTYPE, Html, html};

use crate::{
    access_store::{Group, GroupSummary},
    domain::{
        access::Resource,
        allowed_ips::AllowedIps,
        peer::{KeyMode, Peer, PeerStatus},
        user::Role,
    },
    users::{AuditEntry, User},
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
[hidden] { display:none !important; }
.toolbar { display:flex; gap:8px; flex-wrap:wrap; align-items:center; margin:12px 0; }
.toolbar input[type=search] { flex:1; min-width:200px; width:auto; }
.toolbar select { width:auto; }
.toolbar label.check { margin-left:auto; }
.summary { color:var(--muted); margin:4px 0; }
.summary .ok { color:var(--good); }
button.copy { font-size:13px; padding:3px 10px; margin-bottom:4px; }
td .note { display:block; color:var(--muted); font-size:13px; }
fieldset.checks { border:1px solid var(--line); border-radius:6px; padding:10px 12px; display:grid; gap:6px; }
fieldset.checks legend { font-weight:500; padding:0 6px; }
label.check { display:flex; gap:8px; align-items:flex-start; font-weight:400; }
label.check input { width:auto; margin-top:4px; }
"#;

#[derive(Clone)]
pub struct Viewer {
    pub username: String,
    pub role: Role,
}

tokio::task_local! {
    // Set by the web layer around each request so pages can hide what the signed-in user may not do.
    // Rendering outside a request (tests) sees everything; the server enforces roles regardless.
    pub static VIEWER: Option<Viewer>;
}

fn current_viewer() -> Option<Viewer> {
    VIEWER.try_with(Clone::clone).ok().flatten()
}

fn role_or_admin() -> Role {
    current_viewer().map_or(Role::Admin, |v| v.role)
}

pub fn can_operate() -> bool {
    role_or_admin().can_operate()
}

pub fn is_admin() -> bool {
    role_or_admin().is_admin()
}

fn format_time(rfc3339: &str) -> String {
    chrono::DateTime::parse_from_rfc3339(rfc3339)
        .map(|t| {
            t.with_timezone(&chrono::Utc)
                .format("%Y-%m-%d %H:%M UTC")
                .to_string()
        })
        .unwrap_or_else(|_| rfc3339.to_string())
}

const COPY_JS: &str = r#"
document.querySelectorAll('pre').forEach(function (pre) {
  var button = document.createElement('button');
  button.type = 'button'; button.className = 'copy'; button.textContent = 'Copy';
  button.addEventListener('click', function () {
    var text = pre.innerText;
    function done() { button.textContent = 'Copied'; setTimeout(function () { button.textContent = 'Copy'; }, 1500); }
    if (navigator.clipboard && window.isSecureContext) { navigator.clipboard.writeText(text).then(done); return; }
    var area = document.createElement('textarea');
    area.value = text; area.style.position = 'fixed'; area.style.opacity = '0';
    document.body.appendChild(area); area.select();
    try { document.execCommand('copy'); done(); } catch (e) {}
    document.body.removeChild(area);
  });
  pre.parentNode.insertBefore(button, pre);
});
"#;

const PEERS_JS: &str = r#"
(function () {
  var filter = document.getElementById('peer-filter');
  var status = document.getElementById('peer-status');
  var live = document.getElementById('peer-live');
  var table = document.getElementById('peer-table');
  var empty = document.getElementById('peer-empty');
  if (!filter || !table) return;
  function apply() {
    var q = filter.value.trim().toLowerCase(), s = status.value, shown = 0;
    table.querySelectorAll('tbody tr').forEach(function (row) {
      var ok = (!s || row.dataset.status === s) && (!q || row.dataset.search.indexOf(q) !== -1);
      row.hidden = !ok; if (ok) shown++;
    });
    empty.hidden = shown !== 0;
  }
  filter.addEventListener('input', apply);
  status.addEventListener('change', apply);
  try { live.checked = localStorage.getItem('wg-live') !== '0'; } catch (e) {}
  live.addEventListener('change', function () { try { localStorage.setItem('wg-live', live.checked ? '1' : '0'); } catch (e) {} });
  setInterval(function () {
    if (!live.checked || document.hidden) return;
    fetch(location.href, { credentials: 'same-origin' })
      .then(function (r) { return r.ok ? r.text() : null; })
      .then(function (html) {
        if (!html) return;
        var doc = new DOMParser().parseFromString(html, 'text/html');
        var fresh = doc.getElementById('peer-table'), summary = doc.getElementById('peer-summary');
        if (fresh) { table.innerHTML = fresh.innerHTML; apply(); }
        if (summary) document.getElementById('peer-summary').innerHTML = summary.innerHTML;
      }).catch(function () {});
  }, 10000);
  apply();
})();
"#;

pub struct PeerRow {
    pub peer: Peer,
    pub stats: Option<PeerStats>,
    pub groups: Vec<String>,
}

pub struct FirewallStatus {
    pub loaded: bool,
    pub error: Option<String>,
    pub forwarding: Option<bool>,
}

pub struct PeerAccess {
    pub groups: Vec<Group>,
    pub selected: Vec<i64>,
    pub effective: Vec<(String, Resource)>,
    pub client_routes: String,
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
                        a href="/groups" { "Groups" }
                        a href="/resources" { "Resources" }
                        @if can_operate() { a href="/peers/new" { "Add peer" } }
                        @if is_admin() {
                            a href="/users" { "Users" }
                            a href="/audit" { "Audit" }
                            a href="/settings" { "Settings" }
                        }
                        span class="spacer" {}
                        @if let Some(me) = current_viewer() { a href="/account" { (me.username) " · " (me.role.as_str()) } }
                        form method="post" action="/logout" { button { "Sign out" } }
                    }
                }
                main { (body) }
                script { (Html::from_already_escaped_const(COPY_JS)) }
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
        PeerStatus::Expired => ("disabled", "expired"),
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
    let count = |class: &str| {
        rows.iter()
            .filter(|r| status_label(&r.peer, r.stats.as_ref()).0 == class)
            .count()
    };
    layout(
        "Peers",
        true,
        html! {
            h1 { "Peers" }
            @if let Some(notice) = notice { p class="notice" { (notice) } }
            @if rows.is_empty() {
                p { "No peers yet." @if can_operate() { " " a href="/peers/new" { "Add the first one." } } }
            } @else {
                p id="peer-summary" class="summary" {
                    (rows.len()) " peers · " span class="ok" { (count("online")) " online" } " · "
                    (count("offline")) " offline · " (count("pending")) " pending · " (count("disabled")) " disabled"
                }
                div class="toolbar" {
                    input id="peer-filter" type="search" placeholder="Search name, IP, group or notes" autocomplete="off";
                    select id="peer-status" aria-label="Status" {
                        option value="" { "All statuses" }
                        option value="online" { "Online" }
                        option value="offline" { "Offline" }
                        option value="pending" { "Pending" }
                        option value="disabled" { "Disabled or expired" }
                    }
                    label class="check" { input type="checkbox" id="peer-live" checked; span { "Live refresh" } }
                }
                div id="peer-table" class="table-wrap" { table {
                    thead { tr { th { "Name" } th { "IP" } th { "Groups" } th { "Status" } th { "Last handshake" } th { "Traffic" } } }
                    tbody {
                        @for row in rows {
                            @let (class, label) = status_label(&row.peer, row.stats.as_ref());
                            @let search = format!("{} {} {} {}", row.peer.name, row.peer.ip, row.groups.join(" "), row.peer.notes).to_lowercase();
                            tr data-status=(class) data-search=(search) {
                                td {
                                    a href=(format!("/peers/{}", row.peer.id)) { (row.peer.name) }
                                    @if !row.peer.notes.is_empty() { span class="note" { (row.peer.notes) } }
                                }
                                td { code { (row.peer.ip) } }
                                td { @if row.groups.is_empty() { span class="hint" { "none" } } @else { (row.groups.join(", ")) } }
                                td { span class=(format!("badge {class}")) { (label) } }
                                td { (handshake_text(row.stats.as_ref())) }
                                td { (traffic_text(row.stats.as_ref())) }
                            }
                        }
                    }
                } }
                p id="peer-empty" class="hint" hidden { "No peers match." }
                script { (Html::from_already_escaped_const(PEERS_JS)) }
            }
        },
    )
}

fn selected(current: &str, value: &str) -> bool {
    current == value
}

pub struct BulkSecret {
    pub name: String,
    pub ip: std::net::Ipv4Addr,
    pub config_text: String,
    pub qr_svg: Option<String>,
    pub conf_href: String,
    pub png_href: Option<String>,
}

pub fn bulk_peers_secret_page(items: &[BulkSecret], zip_href: Option<&str>) -> Html {
    layout(
        "Peers created",
        true,
        html! {
            h1 { (items.len()) " peers created" }
            p class="notice" { "The private keys are shown only now and are not stored. Hand each config to its user, or download everything once, then leave this page." }
            @if let Some(href) = zip_href {
                div class="actions" { a class="button" href=(href) download="peer-configs.zip" { "Download all (.zip: .conf and QR PNG)" } }
            }
            @for item in items {
                h2 { (item.name) " " code { (item.ip) } }
                div class="actions" {
                    a class="button" href=(item.conf_href) download=(format!("{}.conf", item.name)) { "Download .conf" }
                    @if let Some(png) = &item.png_href {
                        a class="button" href=(png) download=(format!("{}-qr.png", item.name)) { "Download QR (PNG)" }
                    }
                }
                details {
                    summary { "Show QR code and config" }
                    @if let Some(svg) = &item.qr_svg { div class="qr" { (Html::from_already_escaped(svg.clone())) } }
                    pre { (item.config_text) }
                }
            }
            p { a class="button" href="/" { "Done" } }
        },
    )
}

pub struct BulkInvite {
    pub name: String,
    pub ip: std::net::Ipv4Addr,
    pub link: Option<String>,
}

pub fn bulk_peers_invites_page(items: &[BulkInvite], csv_href: &str) -> Html {
    let pending = items.iter().filter(|i| i.link.is_some()).count();
    let csv: String = items
        .iter()
        .map(|i| format!("{},{},{}\n", i.name, i.ip, i.link.as_deref().unwrap_or("")))
        .collect();
    layout(
        "Peers created",
        true,
        html! {
            h1 { (items.len()) " peers created" }
            @if pending > 0 {
                p class="notice" { (pending) " invite link(s) below work once and expire in 72 hours. They are shown only now." }
                div class="actions" { a class="button" href=(csv_href) download="invites.csv" { "Download CSV" } }
            }
            div class="table-wrap" { table {
                thead { tr { th { "Peer" } th { "VPN address" } th { "Invite link" } } }
                tbody { @for item in items { tr {
                    td { (item.name) } td { code { (item.ip) } }
                    td { @match &item.link { Some(link) => code { (link) }, None => span class="hint" { "public key registered, nothing to send" } } }
                } } }
            } }
            @if pending > 0 { h2 { "As CSV" } pre { "name,address,invite_link\n" (csv) } }
            p { a class="button" href="/" { "Done" } }
        },
    )
}

pub fn bulk_peers_page(
    errors: &[String],
    form: &crate::web::BulkPeersForm,
    groups: &[Group],
) -> Html {
    let mode = if form.mode.is_empty() {
        "client"
    } else {
        &form.mode
    };
    layout(
        "Add many peers",
        true,
        html! {
            h1 { "Add many peers" }
            p class="hint" { a href="/peers/new" { "← Add a single peer" } }
            @if !errors.is_empty() {
                div class="error" {
                    p { strong { "Nothing was created." } " Fix these and submit again:" }
                    ul { @for e in errors { li { (e) } } }
                }
            }
            form class="stack" method="post" action="/peers/bulk" {
                label { "Key mode"
                    select name="mode" {
                        option value="client" selected[mode == "client"] { "Clients generate their own keys (invite links, or a public key per line)" }
                        option value="server" selected[mode == "server"] { "Generate the keys here (configs and QR codes shown once)" }
                    }
                }
                label { "Peers, one per line"
                    textarea name="names" rows="8" placeholder="alice-laptop\nbob-phone\ncarol-mac,<her public key>\n# lines starting with # are ignored" { (form.names) }
                    span class="hint" { "Format: " code { "name" } ", or " code { "name,public_key" } " in client mode. Up to 50 at once. Either all are created or none." }
                }
                (group_checkboxes(groups, &form.group, "Groups for all of them", "Applied to every peer in the list. You can change a single peer later."))
                label { "Notes (optional)" input name="notes" value=(form.notes) maxlength="200" placeholder="who they are, which team"; }
                label { "Access ends (optional)" input type="date" name="expires" value=(form.expires);
                    span class="hint" { "For temporary access: all of them are removed automatically at the end of this day (UTC)." } }
                button class="primary" { "Create peers" }
            }
        },
    )
}

pub fn new_peer_page(error: Option<&str>, form: &NewPeerForm, groups: &[Group]) -> Html {
    let mode = if form.mode.is_empty() {
        "client"
    } else {
        &form.mode
    };
    layout(
        "Add peer",
        true,
        html! {
            h1 { "Add peer" }
            p class="hint" { a href="/peers/bulk" { "Add many peers at once →" } }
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
                (group_checkboxes(groups, &form.group, "Groups", "What this peer may reach is decided by its groups. You can change them later without touching the client."))
                label { "Notes (optional)" input name="notes" value=(form.notes) maxlength="200" placeholder="whose device, which team"; }
                label { "Access ends (optional)" input type="date" name="expires" value=(form.expires);
                    span class="hint" { "For contractors and temporary access: the peer is removed automatically at the end of this day (UTC)." } }
                button class="primary" { "Create peer" }
            }
        },
    )
}

fn group_checkboxes(groups: &[Group], selected: &[i64], title: &str, hint: &str) -> Html {
    html! {
        fieldset class="checks" {
            legend { (title) }
            @if groups.is_empty() {
                span class="hint" { "No groups yet. " a href="/groups" { "Create one" } " to grant access." }
            }
            @for group in groups {
                label class="check" {
                    input type="checkbox" name="group" value=(group.id) checked[selected.contains(&group.id)];
                    span { strong { (group.name) } @if !group.description.is_empty() { " — " span class="hint" { (group.description) } } }
                }
            }
            span class="hint" { (hint) }
        }
    }
}

fn describe_resource(resource: &Resource) -> String {
    let mut text = resource.destination.to_string();
    match (resource.protocol.as_str(), &resource.ports) {
        ("any", _) => {}
        (protocol, Some(ports)) => text.push_str(&format!("  {protocol}/{ports}")),
        (protocol, None) => text.push_str(&format!("  {protocol}")),
    }
    text
}

pub fn status_panel(status: &FirewallStatus) -> Html {
    html! {
        @if let Some(error) = &status.error {
            p class="error" { "Firewall rules could not be applied, so access is NOT being enforced: " (error) }
        } @else if !status.loaded {
            p class="notice" { "Firewall rules are not loaded yet." }
        }
        @if status.forwarding == Some(false) {
            p class="notice" {
                "IP forwarding is OFF on this server, so peers cannot reach anything behind it yet. Enable it with "
                code { "sudo sysctl -w net.ipv4.ip_forward=1" }
                " (and persist it in /etc/sysctl.d) when you are ready. The firewall rules above are already in place and default-deny."
            }
        }
        @if status.error.is_none() && status.loaded {
            p class="hint" { "Enforcement: active (default deny for traffic coming from VPN peers)." }
        }
    }
}

pub struct ResourceForm<'a> {
    pub name: &'a str,
    pub destination: &'a str,
    pub protocol: &'a str,
    pub ports: &'a str,
}

fn resource_fields(form: &ResourceForm) -> Html {
    let protocol = if form.protocol.is_empty() {
        "any"
    } else {
        form.protocol
    };
    html! {
        label { "Name" input name="name" value=(form.name) required maxlength="48" placeholder="db-staging"; }
        label { "Destination (IP or CIDR)" input name="destination" value=(form.destination) required placeholder="10.20.1.5 or 10.20.0.0/16"; }
        label { "Protocol"
            select name="protocol" {
                @for p in ["any", "tcp", "udp", "icmp"] { option value=(p) selected[protocol == p] { (p) } }
            }
        }
        label { "Ports (tcp/udp only, optional)" input name="ports" value=(form.ports) placeholder="22, 5432, 8000-8100";
            span class="hint" { "Empty means every port." } }
    }
}

pub fn resources_page(
    resources: &[Resource],
    usage: &std::collections::HashMap<i64, Vec<String>>,
    served: Option<&AllowedIps>,
    error: Option<&str>,
    form: &ResourceForm,
) -> Html {
    let uncovered: Vec<&Resource> = served
        .map(|served| {
            resources
                .iter()
                .filter(|r| {
                    !served
                        .nets()
                        .iter()
                        .any(|n| n.contains(&ipnet::IpNet::V4(r.destination)))
                })
                .collect()
        })
        .unwrap_or_default();
    layout(
        "Resources",
        true,
        html! {
            h1 { "Resources" }
            p class="hint" { "A resource is something a group may reach: a server, or a network, optionally limited to a protocol and ports." }
            @if served.is_none() {
                p class="notice" { "Set “Networks routed through the VPN” in " a href="/settings" { "Settings" } ". Clients only send traffic to those networks into the tunnel." }
            }
            @if !uncovered.is_empty() {
                p class="notice" { "Not inside the routed networks, so clients will not send this traffic into the tunnel: "
                    @for r in &uncovered { code { (r.destination) } " " } }
            }
            @if resources.is_empty() { p { "No resources yet." } } @else {
                div class="table-wrap" { table {
                    thead { tr { th { "Name" } th { "Destination" } th { "Used by groups" } th {} } }
                    tbody { @for r in resources { tr {
                        td { @if is_admin() { a href=(format!("/resources/{}", r.id)) { (r.name) } } @else { (r.name) } }
                        td { code { (describe_resource(r)) } }
                        td { @match usage.get(&r.id) { Some(names) => (names.join(", ")), None => span class="hint" { "unused" } } }
                        td { @if is_admin() { form method="post" action=(format!("/resources/{}/delete", r.id)) onsubmit="return confirm('Delete this resource? Groups lose this access.')" { button class="danger" { "Delete" } } } }
                    } } }
                } }
            }
            @if is_admin() {
                h2 { "Add resource" }
                @if let Some(error) = error { p class="error" { (error) } }
                form class="stack" method="post" action="/resources" {
                    (resource_fields(form))
                    button class="primary" { "Add resource" }
                }
            }
        },
    )
}

pub fn resource_edit_page(id: i64, error: Option<&str>, form: &ResourceForm) -> Html {
    layout(
        "Edit resource",
        true,
        html! {
            h1 { "Edit resource" }
            @if let Some(error) = error { p class="error" { (error) } }
            form class="stack" method="post" action=(format!("/resources/{id}")) {
                (resource_fields(form))
                div class="actions" { button class="primary" { "Save" } a class="button" href="/resources" { "Back" } }
            }
        },
    )
}

pub fn groups_page(groups: &[GroupSummary], status: &FirewallStatus, error: Option<&str>) -> Html {
    layout(
        "Groups",
        true,
        html! {
            h1 { "Groups" }
            p class="hint" { "A group is a team. Its resources are what its members may reach. A peer can be in several groups and gets the union." }
            (status_panel(status))
            @if groups.is_empty() { p { "No groups yet." } } @else {
                div class="table-wrap" { table {
                    thead { tr { th { "Group" } th { "Members" } th { "Resources" } } }
                    tbody { @for g in groups { tr {
                        td { a href=(format!("/groups/{}", g.group.id)) { (g.group.name) } @if !g.group.description.is_empty() { " " span class="hint" { (g.group.description) } } }
                        td { (g.members) } td { (g.resources) }
                    } } }
                } }
            }
            @if is_admin() {
                h2 { "Add group" }
                @if let Some(error) = error { p class="error" { (error) } }
                form class="stack" method="post" action="/groups" {
                    label { "Name" input name="name" required maxlength="48" placeholder="team-backend"; }
                    label { "Description (optional)" input name="description" maxlength="120"; }
                    button class="primary" { "Add group" }
                }
            }
        },
    )
}

pub struct GroupDetail<'a> {
    pub group: &'a Group,
    pub resources: &'a [Resource],
    pub selected_resources: &'a [i64],
    pub peers: &'a [Peer],
    pub members: &'a [i64],
}

pub fn group_page(detail: &GroupDetail, error: Option<&str>, notice: Option<&str>) -> Html {
    let group = detail.group;
    let admin = is_admin();
    let operator = can_operate();
    let member_names: Vec<&str> = detail
        .peers
        .iter()
        .filter(|p| detail.members.contains(&p.id))
        .map(|p| p.name.as_str())
        .collect();
    layout(
        &group.name,
        true,
        html! {
            h1 { (group.name) }
            @if let Some(notice) = notice { p class="notice" { (notice) } }
            @if let Some(error) = error { p class="error" { (error) } }
            @if operator {
                form class="stack" method="post" action=(format!("/groups/{}", group.id)) {
                    @if admin {
                        label { "Name" input name="name" value=(group.name) required maxlength="48"; }
                        label { "Description" input name="description" value=(group.description) maxlength="120"; }
                        fieldset class="checks" {
                            legend { "Resources this group may reach" }
                            @if detail.resources.is_empty() { span class="hint" { "No resources yet. " a href="/resources" { "Add some." } } }
                            @for r in detail.resources {
                                label class="check" { input type="checkbox" name="resource" value=(r.id) checked[detail.selected_resources.contains(&r.id)];
                                    span { strong { (r.name) } " " code { (describe_resource(r)) } } }
                            }
                        }
                    } @else {
                        p class="hint" { "As an operator you can change who is in this group. Admins change what it may reach." }
                        ul { @for r in detail.resources.iter().filter(|r| detail.selected_resources.contains(&r.id)) { li { strong { (r.name) } " " code { (describe_resource(r)) } } } }
                    }
                    fieldset class="checks" {
                        legend { "Members" }
                        @if detail.peers.is_empty() { span class="hint" { "No peers yet." } }
                        @for p in detail.peers {
                            label class="check" { input type="checkbox" name="member" value=(p.id) checked[detail.members.contains(&p.id)];
                                span { strong { (p.name) } " " code { (p.ip) } } }
                        }
                    }
                    button class="primary" { "Save group" }
                }
            } @else {
                @if !group.description.is_empty() { p class="hint" { (group.description) } }
                h2 { "May reach" }
                ul { @for r in detail.resources.iter().filter(|r| detail.selected_resources.contains(&r.id)) { li { strong { (r.name) } " " code { (describe_resource(r)) } } } }
                h2 { "Members" }
                p { @if member_names.is_empty() { span class="hint" { "none" } } @else { (member_names.join(", ")) } }
            }
            @if admin {
                div class="actions" {
                    form method="post" action=(format!("/groups/{}/delete", group.id)) onsubmit="return confirm('Delete this group? Its members lose the access it gave.')" {
                        button class="danger" { "Delete group" }
                    }
                }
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
    access: &PeerAccess,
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
                dt { "Client routes" } dd { code { (access.client_routes) } }
                dt { "Last handshake" } dd { (handshake_text(row.stats.as_ref())) }
                dt { "Traffic" } dd { (traffic_text(row.stats.as_ref())) }
                @if !peer.notes.is_empty() { dt { "Notes" } dd { (peer.notes) } }
                @if let Some(expires) = peer.expires_at { dt { "Access ends" } dd { (expires.format("%Y-%m-%d %H:%M UTC")) @if peer.is_expired_at(chrono::Utc::now()) { " " span class="badge disabled" { "expired" } } } }
                dt { "Created" } dd { (peer.created_at.format("%Y-%m-%d %H:%M UTC")) }
            }
            @if can_operate() {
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
            }
            @if can_operate() {
                h2 { "Details" }
                form class="stack" method="post" action=(format!("{base}/details")) {
                    label { "Name" input name="name" value=(peer.name) required maxlength="32"; }
                    label { "Notes" input name="notes" value=(peer.notes) maxlength="200" placeholder="whose device, which team"; }
                    label { "Access ends (optional)" input type="date" name="expires" value=(peer.expires_at.map(|t| t.format("%Y-%m-%d").to_string()).unwrap_or_default());
                        span class="hint" { "Access is removed automatically at the end of this day (UTC). Clear the date to keep access open-ended." } }
                    button { "Save details" }
                }
            }
            h2 { "Groups and access" }
            @if can_operate() {
                form class="stack" method="post" action=(format!("{base}/groups")) {
                    (group_checkboxes(&access.groups, &access.selected, "Member of", "Changing groups takes effect on the server immediately. The client config does not change."))
                    button { "Save groups" }
                }
            } @else {
                p { "Member of: " (access.groups.iter().filter(|g| access.selected.contains(&g.id)).map(|g| g.name.as_str()).collect::<Vec<_>>().join(", ")) }
            }
            @if access.effective.is_empty() {
                p class="notice" { "This peer is in no group with resources, so it can reach nothing beyond the VPN itself." }
            } @else {
                div class="table-wrap" { table {
                    thead { tr { th { "Via group" } th { "Resource" } th { "Allowed" } } }
                    tbody { @for (group, r) in &access.effective { tr { td { (group) } td { (r.name) } td { code { (describe_resource(r)) } } } } }
                } }
            }
            @if can_operate() && peer.key_mode == KeyMode::Client {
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

pub struct SecretDownloads {
    pub conf_href: String,
    pub conf_name: String,
    pub png_href: Option<String>,
    pub png_name: String,
}

pub fn secret_config_page(
    title: &str,
    peer: &Peer,
    config_text: &str,
    qr: Option<&str>,
    downloads: &SecretDownloads,
) -> Html {
    layout(
        title,
        true,
        html! {
            h1 { (title) }
            p class="notice" { "The private key is shown only now and is not stored. Hand this config to the user, then leave this page." }
            @if let Some(svg) = qr { div class="qr" { (Html::from_already_escaped(svg.to_string())) } }
            div class="actions" {
                a class="button" href=(downloads.conf_href) download=(downloads.conf_name) { "Download .conf" }
                @if let Some(png) = &downloads.png_href {
                    a class="button" href=(png) download=(downloads.png_name) { "Download QR (PNG)" }
                }
            }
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
    pub firewall: FirewallStatus,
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
                label { "Networks routed through the VPN" input name="served_networks" value=(value("served_networks")) placeholder="10.11.0.0/22, 203.0.113.0/24";
                    span class="hint" { "Sent to every client as the routes into the tunnel. Keep it stable: who may actually reach what is decided by groups on the server, so changing a team never needs a new client config." } }
                label class="check" { input type="checkbox" name="nat" checked[value("nat") != "0"];
                    span { "Masquerade (NAT) traffic from peers leaving this server, so destinations see this server's address" } }
                button class="primary" { "Save" }
            }
            h2 { "Access enforcement" }
            (status_panel(&view.firewall))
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

pub struct UserForm<'a> {
    pub username: &'a str,
    pub role: &'a str,
}

fn user_status(user: &User) -> (&'static str, &'static str) {
    if user.disabled {
        ("disabled", "disabled")
    } else if user.must_change_password {
        ("pending", "must set password")
    } else {
        ("online", "active")
    }
}

pub struct BulkView<'a> {
    pub text: &'a str,
    pub role: &'a str,
    pub errors: &'a [String],
}

pub fn users_page(
    users: &[User],
    me: i64,
    error: Option<&str>,
    form: &UserForm,
    bulk: &BulkView,
) -> Html {
    let role = if form.role.is_empty() {
        "operator"
    } else {
        form.role
    };
    layout(
        "Users",
        true,
        html! {
            h1 { "Users" }
            p class="hint" { "People who can sign in to this manager. This is separate from VPN peers." }
            div class="table-wrap" { table {
                thead { tr { th { "User" } th { "Role" } th { "Status" } th { "Last sign-in" } } }
                tbody { @for u in users {
                    @let (class, label) = user_status(u);
                    tr {
                        td { a href=(format!("/users/{}", u.id)) { (u.username) } @if u.id == me { " " span class="hint" { "(you)" } } }
                        td { (u.role.as_str()) }
                        td { span class=(format!("badge {class}")) { (label) } }
                        td { (u.last_login_at.as_deref().map_or("never".to_string(), format_time)) }
                    }
                } }
            } }
            h2 { "Add user" }
            @if let Some(error) = error { p class="error" { (error) } }
            form class="stack" method="post" action="/users" {
                label { "Username" input name="username" value=(form.username) required maxlength="32" autocomplete="off" placeholder="alice"; }
                label { "Role"
                    select name="role" { @for r in Role::ALL { option value=(r.as_str()) selected[role == r.as_str()] { (r.as_str()) " — " (r.description()) } } }
                }
                label { "Initial password (optional)" input name="password" type="password" autocomplete="new-password";
                    span class="hint" { "Leave empty to generate one. Either way the user must choose a new password at first sign-in." } }
                button class="primary" { "Add user" }
            }
            h2 { "Add several users" }
            @if !bulk.errors.is_empty() {
                div class="error" {
                    p { strong { "Nothing was created." } " Fix these lines and submit again:" }
                    ul { @for e in bulk.errors { li { (e) } } }
                }
            }
            form class="stack" method="post" action="/users/bulk" {
                label { "Users, one per line"
                    textarea name="names" rows="8" placeholder="alice\nbob,viewer\ncarol,operator\n# lines starting with # are ignored" { (bulk.text) }
                    span class="hint" { "Format: " code { "username" } " or " code { "username,role" } ". Up to 50 at once. Either all are created or none." }
                }
                label { "Role for lines without one"
                    select name="role" { @for r in Role::ALL { option value=(r.as_str()) selected[(if bulk.role.is_empty() { "viewer" } else { bulk.role }) == r.as_str()] { (r.as_str()) " — " (r.description()) } } }
                }
                span class="hint" { "Passwords are generated, shown once on the next page, and each user must choose their own at first sign-in." }
                button class="primary" { "Create users" }
            }
        },
    )
}

pub fn bulk_credentials_page(created: &[(String, Role, String)], csv_href: &str) -> Html {
    let csv: String = created
        .iter()
        .map(|(u, r, p)| format!("{u},{},{p}\n", r.as_str()))
        .collect();
    layout(
        "Users created",
        true,
        html! {
            h1 { (created.len()) " users created" }
            p class="notice" { "These passwords are shown only now. Hand each one to its user securely; they must choose a new password at first sign-in." }
            div class="actions" { a class="button" href=(csv_href) download="new-users.csv" { "Download CSV" } }
            div class="table-wrap" { table {
                thead { tr { th { "Username" } th { "Role" } th { "Temporary password" } } }
                tbody { @for (username, role, password) in created { tr { td { (username) } td { (role.as_str()) } td { code { (password) } } } } }
            } }
            h2 { "As CSV" }
            pre { "username,role,password\n" (csv) }
            p { a class="button" href="/users" { "Done" } }
        },
    )
}

pub fn user_page(
    user: &User,
    me: i64,
    last_admin: bool,
    error: Option<&str>,
    notice: Option<&str>,
) -> Html {
    let is_me = user.id == me;
    let protected = is_me || (last_admin && user.role.is_admin() && !user.disabled);
    let base = format!("/users/{}", user.id);
    let (class, label) = user_status(user);
    layout(
        &user.username,
        true,
        html! {
            h1 { (user.username) " " span class=(format!("badge {class}")) { (label) } }
            @if let Some(notice) = notice { p class="notice" { (notice) } }
            @if let Some(error) = error { p class="error" { (error) } }
            dl {
                dt { "Role" } dd { (user.role.as_str()) " — " (user.role.description()) }
                dt { "Created" } dd { (format_time(&user.created_at)) }
                dt { "Last sign-in" } dd { (user.last_login_at.as_deref().map_or("never".to_string(), format_time)) }
            }
            @if is_me {
                p class="notice" { "This is your own account. Ask another admin to change your role or disable it. Change your password under " a href="/account" { "Account" } "." }
            } @else if protected {
                p class="notice" { "This is the only active admin, so it cannot be demoted, disabled or deleted." }
            }
            @if !protected {
                h2 { "Role" }
                form class="stack" method="post" action=(format!("{base}/role")) {
                    select name="role" { @for r in Role::ALL { option value=(r.as_str()) selected[user.role == r] { (r.as_str()) " — " (r.description()) } } }
                    button { "Change role" }
                }
                div class="actions" {
                    form method="post" action=(format!("{base}/{}", if user.disabled { "enable" } else { "disable" })) { button { (if user.disabled { "Enable" } else { "Disable" }) } }
                    form method="post" action=(format!("{base}/delete")) onsubmit="return confirm('Delete this user? This cannot be undone.')" { button class="danger" { "Delete" } }
                }
            }
            @if !is_me {
                h2 { "Password" }
                form method="post" action=(format!("{base}/reset-password")) onsubmit="return confirm('Generate a new password? The user is signed out everywhere.')" {
                    button { "Reset password" }
                }
            }
            p { a class="button" href="/users" { "Back to users" } }
        },
    )
}

pub fn credentials_page(title: &str, username: &str, password: &str, back: &str) -> Html {
    layout(
        title,
        true,
        html! {
            h1 { (title) }
            p class="notice" { "This password is shown only now. Give it to " strong { (username) } " securely; they must choose a new one at first sign-in." }
            dl { dt { "Username" } dd { code { (username) } } dt { "Password" } dd { code { (password) } } }
            p { a class="button" href=(back) { "Done" } }
        },
    )
}

pub fn account_page(user: &User, error: Option<&str>, notice: Option<&str>) -> Html {
    layout(
        "Account",
        true,
        html! {
            h1 { "Account" }
            @if user.must_change_password { p class="notice" { "You must choose a new password before continuing." } }
            @if let Some(notice) = notice { p class="notice" { (notice) } }
            @if let Some(error) = error { p class="error" { (error) } }
            dl {
                dt { "Username" } dd { (user.username) }
                dt { "Role" } dd { (user.role.as_str()) " — " (user.role.description()) }
                dt { "Last sign-in" } dd { (user.last_login_at.as_deref().map_or("never".to_string(), format_time)) }
            }
            h2 { "Change password" }
            form class="stack" method="post" action="/account/password" {
                label { "Current password" input type="password" name="current_password" autocomplete="current-password" required; }
                label { "New password" input type="password" name="new_password" autocomplete="new-password" required minlength="12";
                    span class="hint" { "At least 12 characters." } }
                label { "Repeat new password" input type="password" name="confirm_password" autocomplete="new-password" required; }
                button class="primary" { "Change password" }
            }
            h2 { "Sessions" }
            form method="post" action="/account/sessions/revoke" {
                button { "Sign out everywhere else" }
            }
        },
    )
}

pub fn audit_page(entries: &[AuditEntry]) -> Html {
    layout(
        "Audit log",
        true,
        html! {
            h1 { "Audit log" }
            p class="hint" { "The most recent " (entries.len()) " actions." }
            @if entries.is_empty() { p { "Nothing recorded yet." } } @else {
                div class="table-wrap" { table {
                    thead { tr { th { "When" } th { "Who" } th { "Action" } th { "Target" } th { "Details" } } }
                    tbody { @for e in entries { tr {
                        td { (format_time(&e.at)) } td { (e.actor) } td { code { (e.action) } } td { (e.target) } td { span class="hint" { (e.detail) } }
                    } } }
                } }
            }
        },
    )
}
