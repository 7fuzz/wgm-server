use std::{collections::HashMap, sync::Arc, time::Duration};

use axum::{
    Form, Router,
    extract::{FromRequestParts, Path, Request, State},
    http::{
        HeaderValue, StatusCode,
        header::{CONTENT_DISPOSITION, CONTENT_TYPE, HOST, ORIGIN, SET_COOKIE},
        request::Parts,
    },
    middleware::{self, Next},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
};
use ipnet::Ipv4Net;
use maud::Html;
use serde::Deserialize;
use sqlx::SqlitePool;

use crate::{
    access_store::{self, AccessError, Group},
    auth::{self, SESSION_COOKIE, SESSION_TTL, Sessions},
    domain::access::{self, NewResource},
    domain::{
        key::{PublicKey, generate_keypair},
        peer::{KeyMode, Peer},
    },
    firewall::{self, Firewall},
    render::{self, ClientConfig, ClientSettings, PRIVATE_KEY_PLACEHOLDER, Preset},
    store::{self, NewPeer, StoreError},
    views::{self, ConfigView, GroupDetail, PeerAccess, PeerRow, ResourceForm, SettingsView},
    wg::{self, PeerStats, WireGuard},
};

#[derive(Default)]
pub struct FirewallState {
    last_hash: std::sync::Mutex<Option<u64>>,
    error: std::sync::Mutex<Option<String>>,
}

#[derive(Clone)]
pub struct AppState {
    pub pool: SqlitePool,
    pub wg: Arc<dyn WireGuard>,
    pub firewall: Arc<dyn Firewall>,
    pub firewall_state: Arc<FirewallState>,
    pub interface: Arc<str>,
    pub subnet: Ipv4Net,
    pub invite_base_url: Arc<str>,
    pub sessions: Arc<Sessions>,
}

impl AppState {
    pub async fn reconcile(&self) -> anyhow::Result<()> {
        wg::reconcile(self.wg.clone(), store::desired_peers(&self.pool).await?).await?;
        self.reconcile_firewall().await;
        Ok(())
    }

    async fn reconcile_firewall(&self) {
        let outcome = self.try_reconcile_firewall().await;
        if let Err(error) = &outcome {
            tracing::warn!("firewall: {error:#}");
        }
        *self.firewall_state.error.lock().unwrap() = outcome.err().map(|e| format!("{e:#}"));
    }

    async fn try_reconcile_firewall(&self) -> anyhow::Result<()> {
        use std::hash::{DefaultHasher, Hash, Hasher};

        let settings = store::load_settings(&self.pool).await?;
        let nat = settings.get("nat").is_none_or(|v| v != "0");
        let model =
            access_store::firewall_model(&self.pool, &self.interface, self.subnet, nat).await?;
        let ruleset = firewall::render(&model).map_err(anyhow::Error::msg)?;
        let mut hasher = DefaultHasher::new();
        ruleset.hash(&mut hasher);
        let hash = hasher.finish();

        let firewall = self.firewall.clone();
        let loaded = {
            let firewall = firewall.clone();
            tokio::task::spawn_blocking(move || firewall.is_loaded()).await?
        };
        let unchanged = *self.firewall_state.last_hash.lock().unwrap() == Some(hash);
        if loaded && unchanged {
            return Ok(());
        }
        tokio::task::spawn_blocking(move || firewall.apply(&ruleset)).await??;
        *self.firewall_state.last_hash.lock().unwrap() = Some(hash);
        tracing::info!("firewall rules applied");
        Ok(())
    }

    async fn firewall_status(&self) -> views::FirewallStatus {
        let firewall = self.firewall.clone();
        let loaded = tokio::task::spawn_blocking(move || firewall.is_loaded())
            .await
            .unwrap_or(false);
        views::FirewallStatus {
            loaded,
            error: self.firewall_state.error.lock().unwrap().clone(),
            forwarding: firewall::forwarding_enabled(),
        }
    }

    async fn server_public_key(&self) -> Option<String> {
        let wg = self.wg.clone();
        tokio::task::spawn_blocking(move || wg.server_public_key())
            .await
            .ok()?
            .inspect_err(|e| tracing::warn!("reading server public key: {e}"))
            .ok()
    }

    async fn live_stats(&self) -> HashMap<String, PeerStats> {
        let wg = self.wg.clone();
        let peers = tokio::task::spawn_blocking(move || wg.live_peers()).await;
        match peers {
            Ok(Ok(peers)) => peers.into_iter().map(|p| (p.public_key, p.stats)).collect(),
            Ok(Err(e)) => {
                tracing::warn!("reading live peers: {e}");
                HashMap::new()
            }
            Err(e) => {
                tracing::warn!("reading live peers: {e}");
                HashMap::new()
            }
        }
    }

    async fn client_context(&self) -> anyhow::Result<Option<(ClientSettings, String)>> {
        let settings = ClientSettings::from_map(&store::load_settings(&self.pool).await?);
        let key = self.server_public_key().await;
        Ok(settings.zip(key))
    }

    async fn row(&self, peer: Peer) -> PeerRow {
        let stats = self.live_stats().await;
        let stats = peer
            .public_key
            .as_ref()
            .and_then(|k| stats.get(&k.to_string()).cloned());
        let groups = access_store::group_names_by_peer(&self.pool)
            .await
            .map(|mut by_peer| by_peer.remove(&peer.id).unwrap_or_default())
            .unwrap_or_default();
        PeerRow {
            peer,
            stats,
            groups,
        }
    }
}

pub struct AppError(anyhow::Error);

impl<E: Into<anyhow::Error>> From<E> for AppError {
    fn from(error: E) -> Self {
        Self(error.into())
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        tracing::error!("request failed: {:#}", self.0);
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            views::message_page("Something went wrong", "See the server log for details."),
        )
            .into_response()
    }
}

type HandlerResult = Result<Response, AppError>;

fn page(markup: Html) -> Response {
    markup.into_response()
}

fn page_with_status(status: StatusCode, markup: Html) -> Response {
    (status, markup).into_response()
}

fn not_found() -> Response {
    page_with_status(
        StatusCode::NOT_FOUND,
        views::message_page("Not found", "That page does not exist."),
    )
}

fn redirect(to: &str) -> Response {
    Redirect::to(to).into_response()
}

pub struct Admin;

impl FromRequestParts<AppState> for Admin {
    type Rejection = Redirect;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Redirect> {
        auth::cookie_value(&parts.headers, SESSION_COOKIE)
            .is_some_and(|token| state.sessions.is_valid(&token))
            .then_some(Admin)
            .ok_or(Redirect::to("/login"))
    }
}

async fn reject_cross_origin_posts(request: Request, next: Next) -> Response {
    if request.method() == axum::http::Method::POST {
        let headers = request.headers();
        if let Some(origin) = headers.get(ORIGIN) {
            let host = headers.get(HOST).and_then(|h| h.to_str().ok());
            let origin_host = origin
                .to_str()
                .ok()
                .and_then(|o| o.split_once("://"))
                .map(|(_, rest)| rest);
            if host.is_none() || origin_host != host {
                return (StatusCode::FORBIDDEN, "cross-origin request rejected").into_response();
            }
        }
    }
    next.run(request).await
}

pub fn admin_router(state: AppState, with_invites: bool) -> Router {
    let router = Router::new()
        .route("/login", get(login_form).post(login))
        .route("/logout", post(logout))
        .route("/", get(index))
        .route("/peers", post(create_peer))
        .route("/peers/new", get(new_peer_form))
        .route("/peers/{id}", get(peer_detail))
        .route("/peers/{id}/config.conf", get(download_config))
        .route("/peers/{id}/enable", post(enable_peer))
        .route("/peers/{id}/disable", post(disable_peer))
        .route("/peers/{id}/delete", post(delete_peer))
        .route("/peers/{id}/invite", post(new_invite))
        .route("/peers/{id}/rotate", post(rotate_key))
        .route("/peers/{id}/key", post(set_key))
        .route("/peers/{id}/groups", post(set_peer_groups))
        .route("/groups", get(groups_list).post(create_group))
        .route("/groups/{id}", get(group_detail).post(save_group))
        .route("/groups/{id}/delete", post(delete_group))
        .route("/resources", get(resources_list).post(create_resource))
        .route("/resources/{id}", get(resource_edit).post(save_resource))
        .route("/resources/{id}/delete", post(delete_resource))
        .route("/settings", get(settings_form).post(save_settings))
        .route("/healthz", get(|| async { "ok" }));
    let router = if with_invites {
        router.merge(invite_routes())
    } else {
        router
    };
    router
        .layer(middleware::from_fn(reject_cross_origin_posts))
        .with_state(state)
}

pub fn invite_router(state: AppState) -> Router {
    invite_routes()
        .route("/healthz", get(|| async { "ok" }))
        .layer(middleware::from_fn(reject_cross_origin_posts))
        .with_state(state)
}

fn invite_routes() -> Router<AppState> {
    Router::new().route("/invite/{token}", get(invite_form).post(invite_submit))
}

#[derive(Deserialize)]
struct LoginForm {
    username: String,
    password: String,
}

async fn login_form(State(state): State<AppState>) -> HandlerResult {
    let no_admin = store::admin_count(&state.pool).await? == 0;
    Ok(page(views::login_page(None, no_admin)))
}

async fn login(State(state): State<AppState>, Form(form): Form<LoginForm>) -> HandlerResult {
    let stored = store::admin_password_hash(&state.pool, &form.username).await?;
    let password = form.password;
    let valid = match stored {
        Some(hash) => {
            tokio::task::spawn_blocking(move || auth::verify_password(&password, &hash)).await?
        }
        None => false,
    };
    if !valid {
        tokio::time::sleep(Duration::from_millis(500)).await;
        return Ok(page_with_status(
            StatusCode::UNAUTHORIZED,
            views::login_page(Some("Wrong username or password."), false),
        ));
    }
    let token = state.sessions.create();
    let cookie = format!(
        "{SESSION_COOKIE}={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={}",
        SESSION_TTL.as_secs()
    );
    let mut response = redirect("/");
    response
        .headers_mut()
        .insert(SET_COOKIE, HeaderValue::from_str(&cookie)?);
    Ok(response)
}

async fn logout(State(state): State<AppState>, headers: axum::http::HeaderMap) -> HandlerResult {
    if let Some(token) = auth::cookie_value(&headers, SESSION_COOKIE) {
        state.sessions.revoke(&token);
    }
    let mut response = redirect("/login");
    let expired = format!("{SESSION_COOKIE}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0");
    response
        .headers_mut()
        .insert(SET_COOKIE, HeaderValue::from_str(&expired)?);
    Ok(response)
}

async fn index(State(state): State<AppState>, _: Admin) -> HandlerResult {
    let peers = store::list_peers(&state.pool).await?;
    let stats = state.live_stats().await;
    let mut groups = access_store::group_names_by_peer(&state.pool).await?;
    let rows: Vec<PeerRow> = peers
        .into_iter()
        .map(|peer| {
            let stats = peer
                .public_key
                .as_ref()
                .and_then(|k| stats.get(&k.to_string()).cloned());
            let groups = groups.remove(&peer.id).unwrap_or_default();
            PeerRow {
                peer,
                stats,
                groups,
            }
        })
        .collect();
    Ok(page(views::peers_page(&rows, None)))
}

#[derive(Deserialize, Default)]
pub struct NewPeerForm {
    pub name: String,
    #[serde(default)]
    pub mode: String,
    #[serde(default)]
    pub preset: String,
    #[serde(default)]
    pub custom: String,
    #[serde(default)]
    pub public_key: String,
    #[serde(default)]
    pub group: Vec<i64>,
}

async fn all_groups(state: &AppState) -> Result<Vec<Group>, AppError> {
    Ok(access_store::list_groups(&state.pool)
        .await?
        .into_iter()
        .map(|summary| summary.group)
        .collect())
}

fn known_ids(wanted: &[i64], existing: impl Iterator<Item = i64>) -> Vec<i64> {
    let existing: Vec<i64> = existing.collect();
    let mut ids: Vec<i64> = wanted
        .iter()
        .copied()
        .filter(|id| existing.contains(id))
        .collect();
    ids.sort_unstable();
    ids.dedup();
    ids
}

async fn new_peer_form(State(state): State<AppState>, _: Admin) -> HandlerResult {
    let groups = all_groups(&state).await?;
    Ok(page(views::new_peer_page(
        None,
        &NewPeerForm::default(),
        &groups,
    )))
}

fn valid_peer_name(name: &str) -> bool {
    (1..=32).contains(&name.len())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

fn form_error(form: &NewPeerForm, message: &str, groups: &[Group]) -> Response {
    page_with_status(
        StatusCode::BAD_REQUEST,
        views::new_peer_page(Some(message), form, groups),
    )
}

async fn create_peer(
    State(state): State<AppState>,
    _: Admin,
    axum_extra::extract::Form(mut form): axum_extra::extract::Form<NewPeerForm>,
) -> HandlerResult {
    let groups = all_groups(&state).await?;
    form.name = form.name.trim().to_string();
    if !valid_peer_name(&form.name) {
        return Ok(form_error(
            &form,
            "Name must be 1–32 characters: letters, digits, '-', '_' or '.'.",
            &groups,
        ));
    }
    let Some(preset) = Preset::from_form(if form.preset.is_empty() {
        "ssh"
    } else {
        &form.preset
    }) else {
        return Ok(form_error(
            &form,
            "Choose what the peer can reach.",
            &groups,
        ));
    };
    let allowed_ips = match preset.allowed_ips(state.subnet, &form.custom) {
        Ok(ips) => ips,
        Err(e) => return Ok(form_error(&form, &format!("Custom networks: {e}"), &groups)),
    };
    let Ok(key_mode) = form.mode.parse::<KeyMode>() else {
        return Ok(form_error(&form, "Choose a key mode.", &groups));
    };

    let supplied_key = match (key_mode, form.public_key.trim()) {
        (KeyMode::Client, key) if !key.is_empty() => match key.parse::<PublicKey>() {
            Ok(key) => Some(key),
            Err(e) => return Ok(form_error(&form, &format!("Public key: {e}"), &groups)),
        },
        _ => None,
    };
    let context = state.client_context().await?;
    if key_mode == KeyMode::Server && context.is_none() {
        return Ok(form_error(
            &form,
            "Set the server endpoint in Settings before generating configs.",
            &groups,
        ));
    }

    let keypair = (key_mode == KeyMode::Server).then(generate_keypair);
    let public_key = keypair.as_ref().map(|k| k.public.clone()).or(supplied_key);
    let new = NewPeer {
        name: form.name.clone(),
        allowed_ips,
        key_mode,
        public_key,
    };
    let peer = match store::create_peer(&state.pool, state.subnet, new).await {
        Ok(peer) => peer,
        Err(e @ (StoreError::NameTaken | StoreError::KeyTaken | StoreError::SubnetFull)) => {
            return Ok(form_error(&form, &e.to_string(), &groups));
        }
        Err(e) => return Err(e.into()),
    };
    let group_ids = known_ids(&form.group, groups.iter().map(|g| g.id));
    access_store::set_peer_groups(&state.pool, peer.id, &group_ids).await?;
    state.reconcile().await?;

    if let (Some(keypair), Some((settings, server_key))) = (keypair, context) {
        return Ok(secret_config_response(
            "Peer created",
            &peer,
            &keypair.private,
            &settings,
            &server_key,
        ));
    }
    if peer.public_key.is_some() {
        return Ok(redirect(&format!("/peers/{}", peer.id)));
    }
    invite_response(&state, &peer).await
}

fn secret_config_response(
    title: &str,
    peer: &Peer,
    private_key: &str,
    settings: &ClientSettings,
    server_key: &str,
) -> Response {
    let text = render::client_config(&ClientConfig {
        private_key,
        address: peer.ip,
        server_public_key: server_key,
        allowed_ips: settings.allowed_ips_for(&peer.allowed_ips),
        settings,
    });
    let qr = render::qr_svg(&text);
    page(views::secret_config_page(title, peer, &text, qr.as_deref()))
}

async fn invite_response(state: &AppState, peer: &Peer) -> HandlerResult {
    let invite = store::create_invite(&state.pool, peer.id).await?;
    let link = format!("{}/invite/{}", state.invite_base_url, invite.token);
    Ok(page(views::invite_created_page(peer, &link)))
}

async fn load_peer(state: &AppState, id: i64) -> Result<Option<Peer>, AppError> {
    Ok(store::get_peer(&state.pool, id).await?)
}

async fn config_view(
    state: &AppState,
    peer: &Peer,
) -> Result<(Option<ConfigView>, bool), AppError> {
    if peer.key_mode != KeyMode::Client || peer.public_key.is_none() {
        return Ok((None, false));
    }
    Ok(match state.client_context().await? {
        Some((settings, server_key)) => {
            let text = render::client_config(&ClientConfig {
                private_key: PRIVATE_KEY_PLACEHOLDER,
                address: peer.ip,
                server_public_key: &server_key,
                allowed_ips: settings.allowed_ips_for(&peer.allowed_ips),
                settings: &settings,
            });
            (Some(ConfigView { text }), false)
        }
        None => (None, true),
    })
}

async fn peer_access(state: &AppState, peer: &Peer) -> Result<PeerAccess, AppError> {
    let settings = store::load_settings(&state.pool).await?;
    let served = ClientSettings::from_map(&settings).and_then(|s| s.served);
    Ok(PeerAccess {
        groups: all_groups(state).await?,
        selected: access_store::peer_group_ids(&state.pool, peer.id).await?,
        effective: access_store::effective_access(&state.pool, peer.id).await?,
        client_routes: served.map_or_else(|| peer.allowed_ips.to_string(), |s| s.to_string()),
    })
}

async fn peer_detail(
    State(state): State<AppState>,
    _: Admin,
    Path(id): Path<i64>,
) -> HandlerResult {
    let Some(peer) = load_peer(&state, id).await? else {
        return Ok(not_found());
    };
    let (config, needs_settings) = config_view(&state, &peer).await?;
    let access = peer_access(&state, &peer).await?;
    let row = state.row(peer).await;
    Ok(page(views::peer_page(
        &row,
        config.as_ref(),
        needs_settings,
        None,
        &access,
    )))
}

async fn download_config(
    State(state): State<AppState>,
    _: Admin,
    Path(id): Path<i64>,
) -> HandlerResult {
    let Some(peer) = load_peer(&state, id).await? else {
        return Ok(not_found());
    };
    let (Some(config), _) = config_view(&state, &peer).await? else {
        return Ok(not_found());
    };
    let disposition = format!("attachment; filename=\"{}.conf\"", peer.name);
    Ok((
        [
            (CONTENT_TYPE, "text/plain; charset=utf-8".to_string()),
            (CONTENT_DISPOSITION, disposition),
        ],
        config.text,
    )
        .into_response())
}

async fn enable_peer(state: State<AppState>, admin: Admin, id: Path<i64>) -> HandlerResult {
    set_enabled(state, admin, id, true).await
}

async fn disable_peer(state: State<AppState>, admin: Admin, id: Path<i64>) -> HandlerResult {
    set_enabled(state, admin, id, false).await
}

async fn set_enabled(
    State(state): State<AppState>,
    _: Admin,
    Path(id): Path<i64>,
    enabled: bool,
) -> HandlerResult {
    store::set_enabled(&state.pool, id, enabled).await?;
    state.reconcile().await?;
    Ok(redirect(&format!("/peers/{id}")))
}

async fn delete_peer(
    State(state): State<AppState>,
    _: Admin,
    Path(id): Path<i64>,
) -> HandlerResult {
    store::delete_peer(&state.pool, id).await?;
    state.reconcile().await?;
    Ok(redirect("/"))
}

async fn new_invite(State(state): State<AppState>, _: Admin, Path(id): Path<i64>) -> HandlerResult {
    match load_peer(&state, id).await? {
        Some(peer) if peer.key_mode == KeyMode::Client && peer.public_key.is_none() => {
            invite_response(&state, &peer).await
        }
        Some(_) => Ok(redirect(&format!("/peers/{id}"))),
        None => Ok(not_found()),
    }
}

async fn rotate_key(State(state): State<AppState>, _: Admin, Path(id): Path<i64>) -> HandlerResult {
    let Some(peer) = load_peer(&state, id).await? else {
        return Ok(not_found());
    };
    match peer.key_mode {
        KeyMode::Server => {
            let Some((settings, server_key)) = state.client_context().await? else {
                return Ok(redirect(&format!("/peers/{id}")));
            };
            let keypair = generate_keypair();
            store::set_public_key(&state.pool, id, Some(&keypair.public)).await?;
            state.reconcile().await?;
            Ok(secret_config_response(
                "New key generated",
                &peer,
                &keypair.private,
                &settings,
                &server_key,
            ))
        }
        KeyMode::Client => {
            store::set_public_key(&state.pool, id, None).await?;
            state.reconcile().await?;
            invite_response(&state, &peer).await
        }
    }
}

async fn peer_error(state: &AppState, peer: Peer, message: String) -> HandlerResult {
    let (config, needs_settings) = config_view(state, &peer).await?;
    let access = peer_access(state, &peer).await?;
    let row = state.row(peer).await;
    Ok(page_with_status(
        StatusCode::BAD_REQUEST,
        views::peer_page(
            &row,
            config.as_ref(),
            needs_settings,
            Some(&message),
            &access,
        ),
    ))
}

#[derive(Deserialize)]
struct KeyForm {
    public_key: String,
}

async fn set_key(
    State(state): State<AppState>,
    _: Admin,
    Path(id): Path<i64>,
    Form(form): Form<KeyForm>,
) -> HandlerResult {
    let Some(peer) = load_peer(&state, id).await? else {
        return Ok(not_found());
    };
    if peer.key_mode != KeyMode::Client {
        return Ok(redirect(&format!("/peers/{id}")));
    }
    let key = match form.public_key.parse::<PublicKey>() {
        Ok(key) => key,
        Err(e) => return peer_error(&state, peer, format!("Public key: {e}")).await,
    };
    match store::set_public_key(&state.pool, id, Some(&key)).await {
        Ok(()) => {}
        Err(e @ StoreError::KeyTaken) => return peer_error(&state, peer, e.to_string()).await,
        Err(e) => return Err(e.into()),
    }
    store::clear_invite(&state.pool, id).await?;
    state.reconcile().await?;
    Ok(redirect(&format!("/peers/{id}")))
}

async fn settings_response(
    state: &AppState,
    values: &HashMap<String, String>,
    status: StatusCode,
    error: Option<&str>,
    saved: bool,
) -> HandlerResult {
    let server_key = state.server_public_key().await;
    let view = SettingsView {
        values,
        server_public_key: server_key.as_deref(),
        subnet: state.subnet.to_string(),
        firewall: state.firewall_status().await,
    };
    Ok(page_with_status(
        status,
        views::settings_page(&view, error, saved),
    ))
}

async fn settings_form(State(state): State<AppState>, _: Admin) -> HandlerResult {
    let values = store::load_settings(&state.pool).await?;
    settings_response(&state, &values, StatusCode::OK, None, false).await
}

#[derive(Deserialize)]
struct SettingsForm {
    endpoint: String,
    #[serde(default)]
    dns: String,
    #[serde(default)]
    mtu: String,
    keepalive: String,
    #[serde(default)]
    served_networks: String,
    nat: Option<String>,
}

fn validate_settings(form: &SettingsForm) -> Result<(), String> {
    let endpoint = form.endpoint.trim();
    let valid_endpoint = endpoint
        .rsplit_once(':')
        .is_some_and(|(host, port)| !host.is_empty() && port.parse::<u16>().is_ok());
    if !valid_endpoint {
        return Err("Endpoint must look like host:port.".into());
    }
    let mtu = form.mtu.trim();
    if !mtu.is_empty() && !mtu.parse::<u16>().is_ok_and(|m| (576..=9000).contains(&m)) {
        return Err("MTU must be a number between 576 and 9000.".into());
    }
    if form.keepalive.trim().parse::<u16>().is_err() {
        return Err("Keepalive must be a number of seconds.".into());
    }
    let served = form.served_networks.trim();
    if !served.is_empty() {
        let parsed = served
            .parse::<crate::domain::allowed_ips::AllowedIps>()
            .map_err(|e| format!("Routed networks: {e}"))?;
        if parsed.nets().iter().any(|n| n.prefix_len() == 0) {
            return Err("Routed networks cannot include a default route (0.0.0.0/0).".into());
        }
    }
    Ok(())
}

async fn save_settings(
    State(state): State<AppState>,
    _: Admin,
    Form(form): Form<SettingsForm>,
) -> HandlerResult {
    let nat = if form.nat.is_some() { "1" } else { "0" };
    if let Err(message) = validate_settings(&form) {
        let values = HashMap::from([
            ("endpoint".to_string(), form.endpoint.clone()),
            ("dns".to_string(), form.dns.clone()),
            ("mtu".to_string(), form.mtu.clone()),
            ("keepalive".to_string(), form.keepalive.clone()),
            ("served_networks".to_string(), form.served_networks.clone()),
            ("nat".to_string(), nat.to_string()),
        ]);
        return settings_response(
            &state,
            &values,
            StatusCode::BAD_REQUEST,
            Some(&message),
            false,
        )
        .await;
    }
    let optional = |value: &str| {
        Some(value.trim())
            .filter(|v| !v.is_empty())
            .map(str::to_string)
    };
    store::save_setting(&state.pool, "endpoint", Some(form.endpoint.trim())).await?;
    store::save_setting(&state.pool, "dns", optional(&form.dns).as_deref()).await?;
    store::save_setting(&state.pool, "mtu", optional(&form.mtu).as_deref()).await?;
    store::save_setting(&state.pool, "keepalive", Some(form.keepalive.trim())).await?;
    store::save_setting(
        &state.pool,
        "served_networks",
        optional(&form.served_networks).as_deref(),
    )
    .await?;
    store::save_setting(&state.pool, "nat", Some(nat)).await?;
    state.reconcile().await?;

    let values = store::load_settings(&state.pool).await?;
    settings_response(&state, &values, StatusCode::OK, None, true).await
}

#[derive(Deserialize, Default)]
struct GroupsForm {
    #[serde(default)]
    group: Vec<i64>,
}

async fn set_peer_groups(
    State(state): State<AppState>,
    _: Admin,
    Path(id): Path<i64>,
    axum_extra::extract::Form(form): axum_extra::extract::Form<GroupsForm>,
) -> HandlerResult {
    if load_peer(&state, id).await?.is_none() {
        return Ok(not_found());
    }
    let ids = known_ids(&form.group, all_groups(&state).await?.iter().map(|g| g.id));
    access_store::set_peer_groups(&state.pool, id, &ids).await?;
    state.reconcile().await?;
    Ok(redirect(&format!("/peers/{id}")))
}

#[derive(Deserialize, Default)]
struct ResourceData {
    #[serde(default)]
    name: String,
    #[serde(default)]
    destination: String,
    #[serde(default)]
    protocol: String,
    #[serde(default)]
    ports: String,
}

impl ResourceData {
    fn form(&self) -> ResourceForm<'_> {
        ResourceForm {
            name: &self.name,
            destination: &self.destination,
            protocol: &self.protocol,
            ports: &self.ports,
        }
    }
}

async fn served_networks(
    state: &AppState,
) -> Result<Option<crate::domain::allowed_ips::AllowedIps>, AppError> {
    let settings = store::load_settings(&state.pool).await?;
    Ok(ClientSettings::from_map(&settings).and_then(|s| s.served))
}

async fn resources_response(
    state: &AppState,
    status: StatusCode,
    error: Option<&str>,
    data: &ResourceData,
) -> HandlerResult {
    let resources = access_store::list_resources(&state.pool).await?;
    let usage = access_store::resource_usage(&state.pool).await?;
    let served = served_networks(state).await?;
    Ok(page_with_status(
        status,
        views::resources_page(&resources, &usage, served.as_ref(), error, &data.form()),
    ))
}

async fn resources_list(State(state): State<AppState>, _: Admin) -> HandlerResult {
    resources_response(&state, StatusCode::OK, None, &ResourceData::default()).await
}

async fn create_resource(
    State(state): State<AppState>,
    _: Admin,
    Form(data): Form<ResourceData>,
) -> HandlerResult {
    let new = match NewResource::parse(&data.name, &data.destination, &data.protocol, &data.ports) {
        Ok(new) => new,
        Err(message) => {
            return resources_response(&state, StatusCode::BAD_REQUEST, Some(&message), &data)
                .await;
        }
    };
    match access_store::create_resource(&state.pool, &new).await {
        Ok(_) => Ok(redirect("/resources")),
        Err(AccessError::NameTaken) => {
            resources_response(
                &state,
                StatusCode::BAD_REQUEST,
                Some("A resource with that name already exists."),
                &data,
            )
            .await
        }
        Err(e) => Err(e.into()),
    }
}

async fn resource_edit(
    State(state): State<AppState>,
    _: Admin,
    Path(id): Path<i64>,
) -> HandlerResult {
    let Some(resource) = access_store::get_resource(&state.pool, id).await? else {
        return Ok(not_found());
    };
    let data = ResourceData {
        name: resource.name,
        destination: resource.destination.to_string(),
        protocol: resource.protocol.as_str().to_string(),
        ports: resource.ports.map(|p| p.to_string()).unwrap_or_default(),
    };
    Ok(page(views::resource_edit_page(id, None, &data.form())))
}

async fn save_resource(
    State(state): State<AppState>,
    _: Admin,
    Path(id): Path<i64>,
    Form(data): Form<ResourceData>,
) -> HandlerResult {
    let retry = |message: &str| {
        page_with_status(
            StatusCode::BAD_REQUEST,
            views::resource_edit_page(id, Some(message), &data.form()),
        )
    };
    let new = match NewResource::parse(&data.name, &data.destination, &data.protocol, &data.ports) {
        Ok(new) => new,
        Err(message) => return Ok(retry(&message)),
    };
    match access_store::update_resource(&state.pool, id, &new).await {
        Ok(()) => {}
        Err(AccessError::NameTaken) => {
            return Ok(retry("A resource with that name already exists."));
        }
        Err(e) => return Err(e.into()),
    }
    state.reconcile().await?;
    Ok(redirect("/resources"))
}

async fn delete_resource(
    State(state): State<AppState>,
    _: Admin,
    Path(id): Path<i64>,
) -> HandlerResult {
    access_store::delete_resource(&state.pool, id).await?;
    state.reconcile().await?;
    Ok(redirect("/resources"))
}

async fn groups_response(
    state: &AppState,
    status: StatusCode,
    error: Option<&str>,
) -> HandlerResult {
    let groups = access_store::list_groups(&state.pool).await?;
    Ok(page_with_status(
        status,
        views::groups_page(&groups, &state.firewall_status().await, error),
    ))
}

async fn groups_list(State(state): State<AppState>, _: Admin) -> HandlerResult {
    groups_response(&state, StatusCode::OK, None).await
}

#[derive(Deserialize)]
struct NewGroupForm {
    name: String,
    #[serde(default)]
    description: String,
}

async fn create_group(
    State(state): State<AppState>,
    _: Admin,
    Form(form): Form<NewGroupForm>,
) -> HandlerResult {
    let name = form.name.trim();
    if !access::valid_name(name) {
        let message = format!("Name must be {}.", access::NAME_RULE);
        return groups_response(&state, StatusCode::BAD_REQUEST, Some(&message)).await;
    }
    match access_store::create_group(&state.pool, name, form.description.trim()).await {
        Ok(id) => Ok(redirect(&format!("/groups/{id}"))),
        Err(AccessError::NameTaken) => {
            groups_response(
                &state,
                StatusCode::BAD_REQUEST,
                Some("A group with that name already exists."),
            )
            .await
        }
        Err(e) => Err(e.into()),
    }
}

async fn group_response(
    state: &AppState,
    group: &Group,
    status: StatusCode,
    error: Option<&str>,
    notice: Option<&str>,
) -> HandlerResult {
    let resources = access_store::list_resources(&state.pool).await?;
    let selected_resources = access_store::group_resource_ids(&state.pool, group.id).await?;
    let peers = store::list_peers(&state.pool).await?;
    let members = access_store::group_member_ids(&state.pool, group.id).await?;
    let detail = GroupDetail {
        group,
        resources: &resources,
        selected_resources: &selected_resources,
        peers: &peers,
        members: &members,
    };
    Ok(page_with_status(
        status,
        views::group_page(&detail, error, notice),
    ))
}

async fn group_detail(
    State(state): State<AppState>,
    _: Admin,
    Path(id): Path<i64>,
) -> HandlerResult {
    let Some(group) = access_store::get_group(&state.pool, id).await? else {
        return Ok(not_found());
    };
    group_response(&state, &group, StatusCode::OK, None, None).await
}

#[derive(Deserialize, Default)]
struct GroupForm {
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    resource: Vec<i64>,
    #[serde(default)]
    member: Vec<i64>,
}

async fn save_group(
    State(state): State<AppState>,
    _: Admin,
    Path(id): Path<i64>,
    axum_extra::extract::Form(form): axum_extra::extract::Form<GroupForm>,
) -> HandlerResult {
    let Some(mut group) = access_store::get_group(&state.pool, id).await? else {
        return Ok(not_found());
    };
    let name = form.name.trim();
    if !access::valid_name(name) {
        let message = format!("Name must be {}.", access::NAME_RULE);
        return group_response(
            &state,
            &group,
            StatusCode::BAD_REQUEST,
            Some(&message),
            None,
        )
        .await;
    }
    match access_store::update_group(&state.pool, id, name, form.description.trim()).await {
        Ok(()) => {}
        Err(AccessError::NameTaken) => {
            return group_response(
                &state,
                &group,
                StatusCode::BAD_REQUEST,
                Some("A group with that name already exists."),
                None,
            )
            .await;
        }
        Err(e) => return Err(e.into()),
    }
    let resource_ids = known_ids(
        &form.resource,
        access_store::list_resources(&state.pool)
            .await?
            .iter()
            .map(|r| r.id),
    );
    let member_ids = known_ids(
        &form.member,
        store::list_peers(&state.pool).await?.iter().map(|p| p.id),
    );
    access_store::set_group_resources(&state.pool, id, &resource_ids).await?;
    access_store::set_group_members(&state.pool, id, &member_ids).await?;
    state.reconcile().await?;

    group.name = name.to_string();
    group.description = form.description.trim().to_string();
    group_response(
        &state,
        &group,
        StatusCode::OK,
        None,
        Some("Saved. The server firewall is updated."),
    )
    .await
}

async fn delete_group(
    State(state): State<AppState>,
    _: Admin,
    Path(id): Path<i64>,
) -> HandlerResult {
    access_store::delete_group(&state.pool, id).await?;
    state.reconcile().await?;
    Ok(redirect("/groups"))
}

async fn invite_form(State(state): State<AppState>, Path(token): Path<String>) -> HandlerResult {
    match store::peer_for_invite(&state.pool, &token).await? {
        Some(peer) => Ok(page(views::invite_form_page(&peer.name, None))),
        None => Ok(invalid_invite()),
    }
}

fn invalid_invite() -> Response {
    page_with_status(
        StatusCode::NOT_FOUND,
        views::message_page(
            "Invite not valid",
            "This invite link is invalid, already used, or expired. Ask for a new one.",
        ),
    )
}

async fn invite_submit(
    State(state): State<AppState>,
    Path(token): Path<String>,
    Form(form): Form<KeyForm>,
) -> HandlerResult {
    let Some(peer) = store::peer_for_invite(&state.pool, &token).await? else {
        return Ok(invalid_invite());
    };
    let retry = |message: String| {
        page_with_status(
            StatusCode::BAD_REQUEST,
            views::invite_form_page(&peer.name, Some(&message)),
        )
    };

    let key = match form.public_key.parse::<PublicKey>() {
        Ok(key) => key,
        Err(e) => return Ok(retry(format!("That doesn't look like a public key: {e}"))),
    };
    match store::set_public_key(&state.pool, peer.id, Some(&key)).await {
        Ok(()) => {}
        Err(e @ StoreError::KeyTaken) => return Ok(retry(e.to_string())),
        Err(e) => return Err(e.into()),
    }
    store::clear_invite(&state.pool, peer.id).await?;
    state.reconcile().await?;

    let Some((settings, server_key)) = state.client_context().await? else {
        return Ok(page_with_status(
            StatusCode::SERVICE_UNAVAILABLE,
            views::message_page(
                "Almost there",
                "Your key is registered, but the server is not fully configured yet. Ask your admin for the config.",
            ),
        ));
    };
    let text = render::client_config(&ClientConfig {
        private_key: PRIVATE_KEY_PLACEHOLDER,
        address: peer.ip,
        server_public_key: &server_key,
        allowed_ips: settings.allowed_ips_for(&peer.allowed_ips),
        settings: &settings,
    });
    Ok(page(views::invite_done_page(&text)))
}

#[cfg(test)]
mod tests {
    use axum::{
        body::Body,
        http::{Request, header::COOKIE},
    };
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    use super::*;
    use crate::{db, wg::mock::MockWireGuard};

    struct Harness {
        _dir: tempfile::TempDir,
        state: AppState,
        wg: Arc<MockWireGuard>,
        firewall: Arc<crate::firewall::mock::MockFirewall>,
        cookie: String,
    }

    impl Harness {
        async fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let pool = db::connect(&dir.path().join("test.db")).await.unwrap();
            store::create_admin(
                &pool,
                "admin",
                &auth::hash_password("correct horse battery").unwrap(),
            )
            .await
            .unwrap();
            let wg = Arc::new(MockWireGuard::default());
            let firewall = Arc::new(crate::firewall::mock::MockFirewall::default());
            let state = AppState {
                pool,
                wg: wg.clone(),
                firewall: firewall.clone(),
                firewall_state: Arc::default(),
                interface: "wg0".into(),
                subnet: "10.8.0.0/24".parse().unwrap(),
                invite_base_url: "http://invite.test".into(),
                sessions: Arc::default(),
            };
            let mut harness = Self {
                _dir: dir,
                state,
                wg,
                firewall,
                cookie: String::new(),
            };
            harness.cookie = harness.login().await;
            harness
        }

        async fn send(
            &self,
            request: Request<Body>,
        ) -> (StatusCode, axum::http::HeaderMap, String) {
            let response = admin_router(self.state.clone(), true)
                .oneshot(request)
                .await
                .unwrap();
            let (parts, body) = response.into_parts();
            let bytes = body.collect().await.unwrap().to_bytes();
            (
                parts.status,
                parts.headers,
                String::from_utf8_lossy(&bytes).into_owned(),
            )
        }

        fn post(&self, uri: &str, form: &str, cookie: Option<&str>) -> Request<Body> {
            let mut builder =
                Request::post(uri).header(CONTENT_TYPE, "application/x-www-form-urlencoded");
            if let Some(cookie) = cookie {
                builder = builder.header(COOKIE, cookie);
            }
            builder.body(Body::from(form.to_string())).unwrap()
        }

        async fn login(&self) -> String {
            let request = self.post(
                "/login",
                "username=admin&password=correct+horse+battery",
                None,
            );
            let (status, headers, _) = self.send(request).await;
            assert_eq!(status, StatusCode::SEE_OTHER);
            let set_cookie = headers.get(SET_COOKIE).unwrap().to_str().unwrap();
            set_cookie.split(';').next().unwrap().to_string()
        }

        async fn admin_post(
            &self,
            uri: &str,
            form: &str,
        ) -> (StatusCode, axum::http::HeaderMap, String) {
            self.send(self.post(uri, form, Some(&self.cookie))).await
        }

        async fn configure_endpoint(&self) {
            let (status, _, _) = self
                .admin_post(
                    "/settings",
                    "endpoint=vpn.test%3A51820&dns=&mtu=&keepalive=25",
                )
                .await;
            assert_eq!(status, StatusCode::OK);
        }

        fn ruleset(&self) -> String {
            self.firewall
                .applied
                .lock()
                .unwrap()
                .last()
                .cloned()
                .unwrap_or_default()
        }

        fn new_key() -> String {
            generate_keypair()
                .public
                .to_string()
                .replace('+', "%2B")
                .replace('/', "%2F")
                .replace('=', "%3D")
        }

        async fn add_peer(&self, name: &str, groups: &[i64]) {
            let groups: String = groups.iter().map(|g| format!("&group={g}")).collect();
            let form = format!(
                "name={name}&mode=client&custom=&public_key={}{groups}",
                Self::new_key()
            );
            let (status, _, body) = self.admin_post("/peers", &form).await;
            assert_eq!(status, StatusCode::SEE_OTHER, "{body}");
        }

        async fn add_resource(&self, name: &str, destination: &str, protocol: &str, ports: &str) {
            let form =
                format!("name={name}&destination={destination}&protocol={protocol}&ports={ports}");
            let (status, _, body) = self.admin_post("/resources", &form).await;
            assert_eq!(status, StatusCode::SEE_OTHER, "{body}");
        }

        async fn add_group(&self, name: &str) {
            let (status, _, body) = self
                .admin_post("/groups", &format!("name={name}&description="))
                .await;
            assert_eq!(status, StatusCode::SEE_OTHER, "{body}");
        }

        async fn get(&self, uri: &str) -> (StatusCode, String) {
            let request = Request::get(uri)
                .header(COOKIE, &self.cookie)
                .body(Body::empty())
                .unwrap();
            let (status, _, body) = self.send(request).await;
            (status, body)
        }

        fn live_ips(&self) -> Vec<String> {
            self.wg
                .peers
                .lock()
                .unwrap()
                .values()
                .map(ToString::to_string)
                .collect()
        }
    }

    #[tokio::test]
    async fn pages_require_a_session() {
        let harness = Harness::new().await;
        let (status, headers, _) = harness
            .send(Request::get("/").body(Body::empty()).unwrap())
            .await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        assert_eq!(headers.get("location").unwrap(), "/login");

        let (status, _, _) = harness
            .send(harness.post("/peers/1/delete", "", None))
            .await;
        assert_eq!(status, StatusCode::SEE_OTHER);
    }

    #[tokio::test]
    async fn wrong_password_is_rejected() {
        let harness = Harness::new().await;
        let (status, headers, _) = harness
            .send(harness.post("/login", "username=admin&password=nope", None))
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(headers.get(SET_COOKIE).is_none());
    }

    #[tokio::test]
    async fn cross_origin_posts_are_rejected() {
        let harness = Harness::new().await;
        let request = Request::post("/logout")
            .header(COOKIE, &harness.cookie)
            .header(HOST, "vpn-admin.test")
            .header(ORIGIN, "http://evil.test")
            .body(Body::empty())
            .unwrap();
        let (status, _, _) = harness.send(request).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn peer_with_a_key_is_applied_then_removed_when_disabled() {
        let harness = Harness::new().await;
        harness.configure_endpoint().await;
        let key = generate_keypair()
            .public
            .to_string()
            .replace('+', "%2B")
            .replace('/', "%2F")
            .replace('=', "%3D");

        let form = format!("name=alice&mode=client&preset=ssh&custom=&public_key={key}");
        let (status, _, _) = harness.admin_post("/peers", &form).await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        assert_eq!(harness.live_ips(), ["10.8.0.2"]);

        harness.admin_post("/peers/1/disable", "").await;
        assert!(harness.live_ips().is_empty());
        harness.admin_post("/peers/1/enable", "").await;
        assert_eq!(harness.live_ips(), ["10.8.0.2"]);
        harness.admin_post("/peers/1/delete", "").await;
        assert!(harness.live_ips().is_empty());
    }

    #[tokio::test]
    async fn server_generated_peer_shows_its_private_key_once() {
        let harness = Harness::new().await;
        let (status, _, body) = harness
            .admin_post(
                "/peers",
                "name=bob&mode=server&preset=subnet&custom=&public_key=",
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body.contains("Set the server endpoint"));

        harness.configure_endpoint().await;
        let (status, _, body) = harness
            .admin_post(
                "/peers",
                "name=bob&mode=server&preset=subnet&custom=&public_key=",
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains("PrivateKey = "));
        assert!(!body.contains(PRIVATE_KEY_PLACEHOLDER_ESCAPED));
        assert_eq!(harness.live_ips(), ["10.8.0.2"]);

        let (_, _, detail) = harness
            .send(
                Request::get("/peers/1")
                    .header(COOKIE, &harness.cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
        assert!(!detail.contains("PrivateKey"));
        let (status, _, _) = harness
            .send(
                Request::get("/peers/1/config.conf")
                    .header(COOKIE, &harness.cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    const PRIVATE_KEY_PLACEHOLDER_ESCAPED: &str = "&lt;paste your private key here&gt;";

    #[tokio::test]
    async fn invite_registers_a_key_once() {
        let harness = Harness::new().await;
        harness.configure_endpoint().await;
        let (_, _, body) = harness
            .admin_post(
                "/peers",
                "name=carol&mode=client&preset=full&custom=&public_key=",
            )
            .await;
        let token = body
            .split("/invite/")
            .nth(1)
            .unwrap()
            .split('<')
            .next()
            .unwrap()
            .to_string();
        assert!(harness.live_ips().is_empty());

        let key = generate_keypair()
            .public
            .to_string()
            .replace('+', "%2B")
            .replace('/', "%2F")
            .replace('=', "%3D");
        let uri = format!("/invite/{token}");
        let (status, _, _) = harness
            .send(Request::get(&uri).body(Body::empty()).unwrap())
            .await;
        assert_eq!(status, StatusCode::OK);

        let (status, _, body) = harness
            .send(harness.post(&uri, "public_key=garbage", None))
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body.contains("public key"));

        let (status, _, body) = harness
            .send(harness.post(&uri, &format!("public_key={key}"), None))
            .await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains("AllowedIPs = 0.0.0.0/0, ::/0"));
        assert_eq!(harness.live_ips(), ["10.8.0.2"]);

        let (status, _, _) = harness
            .send(harness.post(&uri, &format!("public_key={key}"), None))
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn invalid_peer_input_is_rejected_without_creating_peers() {
        let harness = Harness::new().await;
        for form in [
            "name=bad+name%21&mode=client&preset=ssh&custom=&public_key=",
            "name=ok&mode=client&preset=custom&custom=nope&public_key=",
            "name=ok&mode=client&preset=ssh&custom=&public_key=notakey",
        ] {
            let (status, _, _) = harness.admin_post("/peers", form).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{form}");
        }
        assert!(
            store::list_peers(&harness.state.pool)
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn groups_grant_access_and_every_change_reaches_the_firewall() {
        let h = Harness::new().await;
        h.configure_endpoint().await;
        h.add_resource("db", "10.20.1.5", "tcp", "5432").await;
        h.add_group("team-a").await;
        let (status, _, _) = h
            .admin_post("/groups/1", "name=team-a&description=&resource=1")
            .await;
        assert_eq!(status, StatusCode::OK);

        h.add_peer("alice", &[1]).await;
        h.add_peer("bob", &[]).await;
        let rules = h.ruleset();
        assert!(
            rules.contains("ip saddr @g1 ip daddr 10.20.1.5/32 tcp dport { 5432 } accept"),
            "{rules}"
        );
        assert!(
            rules.contains("elements = { 10.8.0.2 }"),
            "only alice is in the group: {rules}"
        );

        let (status, _, _) = h.admin_post("/peers/2/groups", "group=1").await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        assert!(
            h.ruleset().contains("elements = { 10.8.0.2, 10.8.0.3 }"),
            "moving bob into the team is one edit"
        );

        let (status, _, _) = h.admin_post("/peers/1/delete", "").await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        let rules = h.ruleset();
        assert!(
            rules.contains("elements = { 10.8.0.3 }"),
            "a resigned peer is gone from the firewall: {rules}"
        );
        assert_eq!(
            h.live_ips(),
            ["10.8.0.3"],
            "and from the WireGuard interface"
        );

        h.admin_post("/peers/2/disable", "").await;
        assert!(
            !h.ruleset().contains("set g1"),
            "a disabled peer keeps no access"
        );
    }

    #[tokio::test]
    async fn a_peer_in_several_groups_gets_the_union() {
        let h = Harness::new().await;
        h.add_resource("db", "10.20.1.5", "tcp", "5432").await;
        h.add_resource("cache", "10.20.1.6", "tcp", "6379").await;
        h.add_group("backend").await;
        h.add_group("data").await;
        h.admin_post("/groups/1", "name=backend&description=&resource=1")
            .await;
        h.admin_post("/groups/2", "name=data&description=&resource=2")
            .await;
        h.add_peer("manager", &[1, 2]).await;

        let rules = h.ruleset();
        assert!(rules.contains("ip saddr @g1 ip daddr 10.20.1.5/32"));
        assert!(rules.contains("ip saddr @g2 ip daddr 10.20.1.6/32"));
        let (_, page) = h.get("/peers/1").await;
        assert!(
            page.contains("db") && page.contains("cache"),
            "the peer page lists the effective access"
        );
    }

    #[tokio::test]
    async fn changing_teams_never_changes_the_client_config() {
        let h = Harness::new().await;
        let (status, _, _) = h
            .admin_post("/settings", "endpoint=vpn.test%3A51820&dns=&mtu=&keepalive=25&served_networks=10.11.0.0%2F22&nat=on")
            .await;
        assert_eq!(status, StatusCode::OK);
        h.add_resource("db", "10.11.0.5", "tcp", "5432").await;
        h.add_group("team-a").await;
        h.add_peer("alice", &[]).await;

        let (_, before) = h.get("/peers/1/config.conf").await;
        assert!(before.contains("AllowedIPs = 10.11.0.0/22"), "{before}");
        h.admin_post("/groups/1", "name=team-a&description=&resource=1&member=1")
            .await;
        h.admin_post("/peers/1/groups", "").await;
        let (_, after) = h.get("/peers/1/config.conf").await;
        assert_eq!(before, after);
    }

    #[tokio::test]
    async fn nat_can_be_switched_off() {
        let h = Harness::new().await;
        h.configure_endpoint().await;
        h.admin_post(
            "/settings",
            "endpoint=vpn.test%3A51820&dns=&mtu=&keepalive=25&served_networks=",
        )
        .await;
        assert!(!h.ruleset().contains("masquerade"));
        h.admin_post(
            "/settings",
            "endpoint=vpn.test%3A51820&dns=&mtu=&keepalive=25&served_networks=&nat=on",
        )
        .await;
        assert!(h.ruleset().contains("masquerade"));
    }

    #[tokio::test]
    async fn a_failing_firewall_is_reported_loudly() {
        let h = Harness::new().await;
        h.add_group("team-a").await;
        *h.firewall.fail.lock().unwrap() = true;
        h.add_resource("db", "10.20.1.5", "any", "").await;
        h.admin_post("/groups/1", "name=team-a&description=&resource=1")
            .await;
        let (_, page) = h.get("/groups").await;
        assert!(page.contains("access is NOT being enforced"), "{page}");

        *h.firewall.fail.lock().unwrap() = false;
        h.admin_post("/groups/1", "name=team-a&description=&resource=1")
            .await;
        let (_, page) = h.get("/groups").await;
        assert!(!page.contains("access is NOT being enforced"));
    }

    #[tokio::test]
    async fn resource_and_group_input_is_validated() {
        let h = Harness::new().await;
        for form in [
            "name=bad+name&destination=10.0.0.1&protocol=any&ports=",
            "name=x&destination=nope&protocol=any&ports=",
            "name=x&destination=10.0.0.1&protocol=icmp&ports=80",
            "name=x&destination=10.0.0.1&protocol=tcp&ports=99999",
            "name=x&destination=fd00%3A%3A1&protocol=any&ports=",
        ] {
            let (status, _, _) = h.admin_post("/resources", form).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{form}");
        }
        h.add_resource("ok", "10.0.0.1", "any", "").await;
        let (status, _, body) = h
            .admin_post(
                "/resources",
                "name=ok&destination=10.0.0.2&protocol=any&ports=",
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body.contains("already exists"));

        let (status, _, _) = h.admin_post("/groups", "name=bad+name&description=").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        h.add_group("team-a").await;
        let (status, _, _) = h.admin_post("/groups", "name=team-a&description=").await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "duplicate group names are refused"
        );
    }

    #[tokio::test]
    async fn unknown_group_ids_are_ignored_and_pages_require_a_session() {
        let h = Harness::new().await;
        h.add_peer("alice", &[999]).await;
        let (_, page) = h.get("/peers/1").await;
        assert!(page.contains("in no group"), "{page}");

        for uri in ["/groups", "/resources", "/groups/1", "/resources/1"] {
            let (status, headers, _) = h.send(Request::get(uri).body(Body::empty()).unwrap()).await;
            assert_eq!(status, StatusCode::SEE_OTHER, "{uri}");
            assert_eq!(headers.get("location").unwrap(), "/login");
        }
        let (status, _, _) = h.send(h.post("/groups/1/delete", "", None)).await;
        assert_eq!(status, StatusCode::SEE_OTHER);
    }

    #[tokio::test]
    async fn deleting_a_group_or_resource_removes_the_access_it_gave() {
        let h = Harness::new().await;
        h.add_resource("db", "10.20.1.5", "any", "").await;
        h.add_group("team-a").await;
        h.admin_post("/groups/1", "name=team-a&description=&resource=1")
            .await;
        h.add_peer("alice", &[1]).await;
        assert!(h.ruleset().contains("ip daddr 10.20.1.5/32"));

        h.admin_post("/resources/1/delete", "").await;
        assert!(!h.ruleset().contains("10.20.1.5"), "{}", h.ruleset());
        h.admin_post("/groups/1/delete", "").await;
        assert!(!h.ruleset().contains("set g1"));
    }
}
