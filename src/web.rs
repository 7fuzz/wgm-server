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
    auth::{self, SESSION_COOKIE, SESSION_TTL, Sessions},
    domain::{
        key::{PublicKey, generate_keypair},
        peer::{KeyMode, Peer},
    },
    render::{self, ClientConfig, ClientSettings, PRIVATE_KEY_PLACEHOLDER, Preset},
    store::{self, NewPeer, StoreError},
    views::{self, ConfigView, PeerRow, SettingsView},
    wg::{self, PeerStats, WireGuard},
};

#[derive(Clone)]
pub struct AppState {
    pub pool: SqlitePool,
    pub wg: Arc<dyn WireGuard>,
    pub subnet: Ipv4Net,
    pub invite_base_url: Arc<str>,
    pub sessions: Arc<Sessions>,
}

impl AppState {
    pub async fn reconcile(&self) -> anyhow::Result<()> {
        wg::reconcile(self.wg.clone(), store::desired_peers(&self.pool).await?).await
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
        PeerRow { peer, stats }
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
    let rows: Vec<PeerRow> = peers
        .into_iter()
        .map(|peer| {
            let stats = peer
                .public_key
                .as_ref()
                .and_then(|k| stats.get(&k.to_string()).cloned());
            PeerRow { peer, stats }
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
}

async fn new_peer_form(_: Admin) -> HandlerResult {
    Ok(page(views::new_peer_page(None, &NewPeerForm::default())))
}

fn valid_peer_name(name: &str) -> bool {
    (1..=32).contains(&name.len())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

fn form_error(form: &NewPeerForm, message: &str) -> Response {
    page_with_status(
        StatusCode::BAD_REQUEST,
        views::new_peer_page(Some(message), form),
    )
}

async fn create_peer(
    State(state): State<AppState>,
    _: Admin,
    Form(mut form): Form<NewPeerForm>,
) -> HandlerResult {
    form.name = form.name.trim().to_string();
    if !valid_peer_name(&form.name) {
        return Ok(form_error(
            &form,
            "Name must be 1–32 characters: letters, digits, '-', '_' or '.'.",
        ));
    }
    let Some(preset) = Preset::from_form(&form.preset) else {
        return Ok(form_error(&form, "Choose what the peer can reach."));
    };
    let allowed_ips = match preset.allowed_ips(state.subnet, &form.custom) {
        Ok(ips) => ips,
        Err(e) => return Ok(form_error(&form, &format!("Custom networks: {e}"))),
    };
    let Ok(key_mode) = form.mode.parse::<KeyMode>() else {
        return Ok(form_error(&form, "Choose a key mode."));
    };

    let supplied_key = match (key_mode, form.public_key.trim()) {
        (KeyMode::Client, key) if !key.is_empty() => match key.parse::<PublicKey>() {
            Ok(key) => Some(key),
            Err(e) => return Ok(form_error(&form, &format!("Public key: {e}"))),
        },
        _ => None,
    };
    let context = state.client_context().await?;
    if key_mode == KeyMode::Server && context.is_none() {
        return Ok(form_error(
            &form,
            "Set the server endpoint in Settings before generating configs.",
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
            return Ok(form_error(&form, &e.to_string()));
        }
        Err(e) => return Err(e.into()),
    };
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
        allowed_ips: &peer.allowed_ips,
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
                allowed_ips: &peer.allowed_ips,
                settings: &settings,
            });
            (Some(ConfigView { text }), false)
        }
        None => (None, true),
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
    let row = state.row(peer).await;
    Ok(page(views::peer_page(
        &row,
        config.as_ref(),
        needs_settings,
        None,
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
    let row = state.row(peer).await;
    Ok(page_with_status(
        StatusCode::BAD_REQUEST,
        views::peer_page(&row, config.as_ref(), needs_settings, Some(&message)),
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

async fn settings_view_data(
    state: &AppState,
) -> anyhow::Result<(HashMap<String, String>, Option<String>)> {
    Ok((
        store::load_settings(&state.pool).await?,
        state.server_public_key().await,
    ))
}

async fn settings_form(State(state): State<AppState>, _: Admin) -> HandlerResult {
    let (values, server_key) = settings_view_data(&state).await?;
    let view = SettingsView {
        values: &values,
        server_public_key: server_key.as_deref(),
        subnet: state.subnet.to_string(),
    };
    Ok(page(views::settings_page(&view, None, false)))
}

#[derive(Deserialize)]
struct SettingsForm {
    endpoint: String,
    #[serde(default)]
    dns: String,
    #[serde(default)]
    mtu: String,
    keepalive: String,
}

fn validate_settings(form: &SettingsForm) -> Result<(), &'static str> {
    let endpoint = form.endpoint.trim();
    let valid_endpoint = endpoint
        .rsplit_once(':')
        .is_some_and(|(host, port)| !host.is_empty() && port.parse::<u16>().is_ok());
    if !valid_endpoint {
        return Err("Endpoint must look like host:port.");
    }
    let mtu = form.mtu.trim();
    if !mtu.is_empty() && !mtu.parse::<u16>().is_ok_and(|m| (576..=9000).contains(&m)) {
        return Err("MTU must be a number between 576 and 9000.");
    }
    if form.keepalive.trim().parse::<u16>().is_err() {
        return Err("Keepalive must be a number of seconds.");
    }
    Ok(())
}

async fn save_settings(
    State(state): State<AppState>,
    _: Admin,
    Form(form): Form<SettingsForm>,
) -> HandlerResult {
    if let Err(message) = validate_settings(&form) {
        let values = HashMap::from([
            ("endpoint".to_string(), form.endpoint.clone()),
            ("dns".to_string(), form.dns.clone()),
            ("mtu".to_string(), form.mtu.clone()),
            ("keepalive".to_string(), form.keepalive.clone()),
        ]);
        let server_key = state.server_public_key().await;
        let view = SettingsView {
            values: &values,
            server_public_key: server_key.as_deref(),
            subnet: state.subnet.to_string(),
        };
        return Ok(page_with_status(
            StatusCode::BAD_REQUEST,
            views::settings_page(&view, Some(message), false),
        ));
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

    let (values, server_key) = settings_view_data(&state).await?;
    let view = SettingsView {
        values: &values,
        server_public_key: server_key.as_deref(),
        subnet: state.subnet.to_string(),
    };
    Ok(page(views::settings_page(&view, None, true)))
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
        allowed_ips: &peer.allowed_ips,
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
            let state = AppState {
                pool,
                wg: wg.clone(),
                subnet: "10.8.0.0/24".parse().unwrap(),
                invite_base_url: "http://invite.test".into(),
                sessions: Arc::default(),
            };
            let mut harness = Self {
                _dir: dir,
                state,
                wg,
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
}
