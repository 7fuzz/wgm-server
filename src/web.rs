use std::{collections::HashMap, convert::Infallible, net::SocketAddr, sync::Arc, time::Duration};

use axum::{
    Form, Router,
    extract::{ConnectInfo, FromRequestParts, Path, Request, State},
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
    domain::{
        access::{self, NewResource},
        user::{self, Role},
    },
    domain::{
        key::{PublicKey, generate_keypair},
        peer::{KeyMode, Peer, valid_peer_name},
    },
    firewall::{self, Firewall},
    render::{self, ClientConfig, ClientSettings, PRIVATE_KEY_PLACEHOLDER, Preset},
    store::{self, NewPeer, StoreError},
    users::{self, User},
    views::{
        self, BulkInvite, BulkSecret, ConfigView, GroupDetail, PeerAccess, PeerRow, ResourceForm,
        SettingsView,
    },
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
    pub login_guard: Arc<auth::LoginGuard>,
}

impl AppState {
    async fn audit(&self, user: &CurrentUser, action: &str, target: &str, detail: &str) {
        users::record_audit(&self.pool, &user.username, action, target, detail).await;
    }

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

#[derive(Clone, Debug)]
pub struct CurrentUser {
    pub id: i64,
    pub username: String,
    pub role: Role,
    pub must_change_password: bool,
    pub token: String,
}

async fn load_session_user(state: &AppState, token: &str) -> Option<CurrentUser> {
    let id = state.sessions.user_id(token)?;
    let user = users::get_user(&state.pool, id).await.ok()??;
    if user.disabled {
        state.sessions.revoke(token);
        return None;
    }
    Some(CurrentUser {
        id: user.id,
        username: user.username,
        role: user.role,
        must_change_password: user.must_change_password,
        token: token.to_string(),
    })
}

/// Resolves the signed-in user once per request and lets pages know who is looking.
async fn identify(State(state): State<AppState>, mut request: Request, next: Next) -> Response {
    let user = match auth::cookie_value(request.headers(), SESSION_COOKIE) {
        Some(token) => load_session_user(&state, &token).await,
        None => None,
    };
    let viewer = user.as_ref().map(|u| views::Viewer {
        username: u.username.clone(),
        role: u.role,
    });
    if let Some(user) = user {
        request.extensions_mut().insert(user);
    }
    views::VIEWER.scope(viewer, next.run(request)).await
}

fn forbidden() -> Response {
    page_with_status(
        StatusCode::FORBIDDEN,
        views::message_page(
            "Not allowed",
            "Your role does not allow this. Ask an admin if you need access.",
        ),
    )
}

fn authorize(
    parts: &Parts,
    need: Role,
    enforce_password_change: bool,
) -> Result<CurrentUser, Response> {
    let Some(user) = parts.extensions.get::<CurrentUser>().cloned() else {
        return Err(redirect("/login"));
    };
    if enforce_password_change && user.must_change_password {
        return Err(redirect("/account"));
    }
    if user.role < need {
        return Err(forbidden());
    }
    Ok(user)
}

macro_rules! role_extractor {
    ($(#[$doc:meta])* $name:ident, $role:expr, $enforce:expr) => {
        $(#[$doc])*
        #[allow(dead_code)]
        pub struct $name(pub CurrentUser);

        impl FromRequestParts<AppState> for $name {
            type Rejection = Response;

            async fn from_request_parts(parts: &mut Parts, _: &AppState) -> Result<Self, Response> {
                authorize(parts, $role, $enforce).map(Self)
            }
        }
    };
}

role_extractor!(
    /// Any signed-in user, even one who still has to choose a new password.
    Signed, Role::Viewer, false);
role_extractor!(
    /// Any signed-in user (read access).
    Member, Role::Viewer, true);
role_extractor!(
    /// Operators and admins: manage peers and group membership.
    Operator, Role::Operator, true);
role_extractor!(
    /// Admins only: groups, resources, settings and users.
    Admin, Role::Admin, true);

pub struct ClientIp(pub String);

impl<S: Send + Sync> FromRequestParts<S> for ClientIp {
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Infallible> {
        Ok(Self(
            parts
                .extensions
                .get::<ConnectInfo<SocketAddr>>()
                .map_or_else(|| "unknown".to_string(), |info| info.0.ip().to_string()),
        ))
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
        .route("/peers/bulk", get(bulk_peers_form).post(bulk_create_peers))
        .route("/peers/{id}", get(peer_detail))
        .route("/peers/{id}/config.conf", get(download_config))
        .route("/peers/{id}/enable", post(enable_peer))
        .route("/peers/{id}/disable", post(disable_peer))
        .route("/peers/{id}/delete", post(delete_peer))
        .route("/peers/{id}/invite", post(new_invite))
        .route("/peers/{id}/rotate", post(rotate_key))
        .route("/peers/{id}/key", post(set_key))
        .route("/peers/{id}/groups", post(set_peer_groups))
        .route("/peers/{id}/details", post(update_details))
        .route("/groups", get(groups_list).post(create_group))
        .route("/groups/{id}", get(group_detail).post(save_group))
        .route("/groups/{id}/delete", post(delete_group))
        .route("/resources", get(resources_list).post(create_resource))
        .route("/resources/{id}", get(resource_edit).post(save_resource))
        .route("/resources/{id}/delete", post(delete_resource))
        .route("/settings", get(settings_form).post(save_settings))
        .route("/account", get(account))
        .route("/account/password", post(change_password))
        .route("/account/sessions/revoke", post(revoke_other_sessions))
        .route("/users", get(users_list).post(create_user))
        .route("/users/bulk", post(bulk_create_users))
        .route("/users/{id}", get(user_detail))
        .route("/users/{id}/role", post(change_role))
        .route("/users/{id}/disable", post(disable_user))
        .route("/users/{id}/enable", post(enable_user))
        .route("/users/{id}/reset-password", post(reset_password))
        .route("/users/{id}/delete", post(delete_user))
        .route("/audit", get(audit_log))
        .route("/healthz", get(|| async { "ok" }));
    let router = if with_invites {
        router.merge(invite_routes())
    } else {
        router
    };
    router
        .layer(middleware::from_fn_with_state(state.clone(), identify))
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
    let no_users = users::count_users(&state.pool).await? == 0;
    Ok(page(views::login_page(None, no_users)))
}

async fn login(
    State(state): State<AppState>,
    ClientIp(ip): ClientIp,
    Form(form): Form<LoginForm>,
) -> HandlerResult {
    static DUMMY_HASH: std::sync::OnceLock<String> = std::sync::OnceLock::new();

    let username = user::normalize_username(&form.username);
    let user_key = format!("user:{username}");
    let ip_key = format!("ip:{ip}");
    if let Err(wait) = state.login_guard.check(&[&user_key, &ip_key]) {
        let minutes = wait.as_secs().div_ceil(60).max(1);
        return Ok(page_with_status(
            StatusCode::TOO_MANY_REQUESTS,
            views::login_page(
                Some(&format!(
                    "Too many failed attempts. Try again in {minutes} minute(s)."
                )),
                false,
            ),
        ));
    }

    let found = users::find_auth(&state.pool, &username).await?;
    // Always verify against some hash so unknown usernames cost the same as wrong passwords.
    let hash = found.as_ref().map_or_else(
        || {
            DUMMY_HASH
                .get_or_init(|| {
                    auth::hash_password("timing-equalizer-password").unwrap_or_default()
                })
                .clone()
        },
        |f| f.password_hash.clone(),
    );
    let password = form.password;
    let password_ok =
        tokio::task::spawn_blocking(move || auth::verify_password(&password, &hash)).await?;
    let account = found
        .filter(|f| password_ok && !f.user.disabled)
        .map(|f| f.user);

    let Some(account) = account else {
        state.login_guard.failure(&[&user_key, &ip_key]);
        users::record_audit(
            &state.pool,
            &username,
            "login.failed",
            &username,
            &format!("from {ip}"),
        )
        .await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        return Ok(page_with_status(
            StatusCode::UNAUTHORIZED,
            views::login_page(Some("Wrong username or password."), false),
        ));
    };

    state.login_guard.success(&user_key);
    users::touch_login(&state.pool, account.id).await?;
    users::record_audit(
        &state.pool,
        &account.username,
        "login",
        &account.username,
        &format!("from {ip}"),
    )
    .await;
    let token = state.sessions.create(account.id);
    let cookie = format!(
        "{SESSION_COOKIE}={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={}",
        SESSION_TTL.as_secs()
    );
    let mut response = redirect(if account.must_change_password {
        "/account"
    } else {
        "/"
    });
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

async fn index(State(state): State<AppState>, _: Member) -> HandlerResult {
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
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub expires: String,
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

const MAX_NOTES: usize = 200;

/// An expiry date means the end of that day, UTC.
fn parse_expiry(text: &str) -> Result<Option<chrono::DateTime<chrono::Utc>>, String> {
    let text = text.trim();
    if text.is_empty() {
        return Ok(None);
    }
    chrono::NaiveDate::parse_from_str(text, "%Y-%m-%d")
        .ok()
        .and_then(|date| date.and_hms_opt(23, 59, 59))
        .map(|time| Some(time.and_utc()))
        .ok_or_else(|| "Access end must be a date like 2026-12-31.".to_string())
}

fn check_details(
    notes: &str,
    expires: &str,
) -> Result<Option<chrono::DateTime<chrono::Utc>>, String> {
    if notes.chars().count() > MAX_NOTES {
        return Err(format!("Notes can be at most {MAX_NOTES} characters."));
    }
    parse_expiry(expires)
}

#[derive(Deserialize, Default)]
pub struct BulkPeersForm {
    #[serde(default)]
    pub names: String,
    #[serde(default)]
    pub mode: String,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub expires: String,
    #[serde(default)]
    pub group: Vec<i64>,
}

async fn bulk_peers_response(
    state: &AppState,
    status: StatusCode,
    errors: &[String],
    form: &BulkPeersForm,
) -> HandlerResult {
    let groups = all_groups(state).await?;
    Ok(page_with_status(
        status,
        views::bulk_peers_page(errors, form, &groups),
    ))
}

async fn bulk_peers_form(State(state): State<AppState>, _: Operator) -> HandlerResult {
    bulk_peers_response(&state, StatusCode::OK, &[], &BulkPeersForm::default()).await
}

async fn bulk_reject(state: &AppState, form: &BulkPeersForm, errors: Vec<String>) -> HandlerResult {
    bulk_peers_response(state, StatusCode::BAD_REQUEST, &errors, form).await
}

async fn bulk_create_peers(
    State(state): State<AppState>,
    Operator(user): Operator,
    axum_extra::extract::Form(form): axum_extra::extract::Form<BulkPeersForm>,
) -> HandlerResult {
    use crate::{domain::peer::parse_bulk_peers, store::BulkPeer};
    use base64::{Engine, engine::general_purpose::STANDARD};

    let key_mode = if form.mode == "server" {
        KeyMode::Server
    } else {
        KeyMode::Client
    };
    let expiry = match check_details(form.notes.trim(), &form.expires) {
        Ok(expiry) => expiry,
        Err(message) => return bulk_reject(&state, &form, vec![message]).await,
    };
    let entries = match parse_bulk_peers(&form.names, key_mode == KeyMode::Client) {
        Ok(entries) => entries,
        Err(errors) => return bulk_reject(&state, &form, errors).await,
    };
    let context = state.client_context().await?;
    if key_mode == KeyMode::Server && context.is_none() {
        return bulk_reject(
            &state,
            &form,
            vec!["Set the server endpoint in Settings before generating configs.".into()],
        )
        .await;
    }

    let existing = store::list_peers(&state.pool).await?;
    let mut clashes = Vec::new();
    for entry in &entries {
        if existing.iter().any(|p| p.name == entry.name) {
            clashes.push(format!(
                "Line {}: a peer named '{}' already exists.",
                entry.line, entry.name
            ));
        }
        if let Some(key) = &entry.public_key
            && existing.iter().any(|p| p.public_key.as_ref() == Some(key))
        {
            clashes.push(format!(
                "Line {}: that public key already belongs to another peer.",
                entry.line
            ));
        }
    }
    if !clashes.is_empty() {
        return bulk_reject(&state, &form, clashes).await;
    }

    let allowed_ips = Preset::SshOnly
        .allowed_ips(state.subnet, "")
        .map_err(anyhow::Error::msg)?;
    let groups = all_groups(&state).await?;
    let group_ids = known_ids(&form.group, groups.iter().map(|g| g.id));

    // Keep the secrets (private keys, invite tokens) next to each peer until the page is rendered.
    let mut private_keys: Vec<Option<String>> = Vec::new();
    let mut tokens: Vec<Option<String>> = Vec::new();
    let mut batch = Vec::new();
    for entry in &entries {
        let (public_key, private_key) = if key_mode == KeyMode::Server {
            let pair = generate_keypair();
            (Some(pair.public), Some(pair.private))
        } else {
            (entry.public_key.clone(), None)
        };
        let invite = (public_key.is_none()).then(store::new_invite);
        tokens.push(invite.as_ref().map(|i| i.token.clone()));
        private_keys.push(private_key);
        batch.push(BulkPeer {
            peer: NewPeer {
                name: entry.name.clone(),
                allowed_ips: allowed_ips.clone(),
                key_mode,
                public_key,
            },
            invite,
        });
    }

    let created = match store::create_peers(
        &state.pool,
        state.subnet,
        batch,
        form.notes.trim(),
        expiry,
        &group_ids,
    )
    .await
    {
        Ok(created) => created,
        Err(e @ (StoreError::NameTaken | StoreError::KeyTaken | StoreError::SubnetFull)) => {
            return bulk_reject(&state, &form, vec![format!("{e}. Nothing was created.")]).await;
        }
        Err(e) => return Err(e.into()),
    };
    state.reconcile().await?;
    for peer in &created {
        state
            .audit(
                &user,
                "peer.create",
                &peer.name,
                &format!("{key_mode} key, {} group(s), bulk", group_ids.len()),
            )
            .await;
    }
    state
        .audit(
            &user,
            "peer.bulk_create",
            "",
            &format!("{} peers", created.len()),
        )
        .await;

    if let Some((settings, server_key)) = context.filter(|_| key_mode == KeyMode::Server) {
        let mut secrets = Vec::new();
        let mut files = Vec::new();
        for (peer, private_key) in created.iter().zip(&private_keys) {
            let text = render::client_config(&ClientConfig {
                private_key: private_key.as_deref().unwrap_or_default(),
                address: peer.ip,
                server_public_key: &server_key,
                allowed_ips: settings.allowed_ips_for(&peer.allowed_ips),
                settings: &settings,
            });
            let png = render::qr_png(&text);
            files.push((format!("{}.conf", peer.name), text.clone().into_bytes()));
            if let Some(png) = &png {
                files.push((format!("{}-qr.png", peer.name), png.clone()));
            }
            secrets.push(BulkSecret {
                name: peer.name.clone(),
                ip: peer.ip,
                qr_svg: render::qr_svg(&text),
                conf_href: format!(
                    "data:text/plain;charset=utf-8,{}",
                    render::percent_encode(&text)
                ),
                png_href: png.map(|png| format!("data:image/png;base64,{}", STANDARD.encode(png))),
                config_text: text,
            });
        }
        let zip_href = render::zip_files(&files)
            .map(|zip| format!("data:application/zip;base64,{}", STANDARD.encode(zip)));
        return Ok(page(views::bulk_peers_secret_page(
            &secrets,
            zip_href.as_deref(),
        )));
    }

    let items: Vec<BulkInvite> = created
        .iter()
        .zip(&tokens)
        .map(|(peer, token)| BulkInvite {
            name: peer.name.clone(),
            ip: peer.ip,
            link: token
                .as_ref()
                .map(|t| format!("{}/invite/{t}", state.invite_base_url)),
        })
        .collect();
    let csv: String = items
        .iter()
        .map(|i| format!("{},{},{}\n", i.name, i.ip, i.link.as_deref().unwrap_or("")))
        .collect();
    let csv_href = format!(
        "data:text/csv;charset=utf-8,{}",
        render::percent_encode(&format!("name,address,invite_link\n{csv}"))
    );
    Ok(page(views::bulk_peers_invites_page(&items, &csv_href)))
}

async fn new_peer_form(State(state): State<AppState>, _: Operator) -> HandlerResult {
    let groups = all_groups(&state).await?;
    Ok(page(views::new_peer_page(
        None,
        &NewPeerForm::default(),
        &groups,
    )))
}

fn form_error(form: &NewPeerForm, message: &str, groups: &[Group]) -> Response {
    page_with_status(
        StatusCode::BAD_REQUEST,
        views::new_peer_page(Some(message), form, groups),
    )
}

async fn create_peer(
    State(state): State<AppState>,
    Operator(user): Operator,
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
    let expiry = match check_details(form.notes.trim(), &form.expires) {
        Ok(expiry) => expiry,
        Err(message) => return Ok(form_error(&form, &message, &groups)),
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
    if !form.notes.trim().is_empty() || expiry.is_some() {
        store::update_peer_details(&state.pool, peer.id, &peer.name, form.notes.trim(), expiry)
            .await?;
    }
    state.reconcile().await?;
    state
        .audit(
            &user,
            "peer.create",
            &peer.name,
            &format!("{key_mode} key, {} group(s)", group_ids.len()),
        )
        .await;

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
    let downloads = views::SecretDownloads {
        conf_href: format!(
            "data:text/plain;charset=utf-8,{}",
            render::percent_encode(&text)
        ),
        conf_name: format!("{}.conf", peer.name),
        png_href: render::qr_png(&text).map(|png| {
            use base64::{Engine, engine::general_purpose::STANDARD};
            format!("data:image/png;base64,{}", STANDARD.encode(png))
        }),
        png_name: format!("{}-qr.png", peer.name),
    };
    page(views::secret_config_page(
        title,
        peer,
        &text,
        qr.as_deref(),
        &downloads,
    ))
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
    _: Member,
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
    _: Member,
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

async fn enable_peer(state: State<AppState>, op: Operator, id: Path<i64>) -> HandlerResult {
    set_enabled(state, op, id, true).await
}

async fn disable_peer(state: State<AppState>, op: Operator, id: Path<i64>) -> HandlerResult {
    set_enabled(state, op, id, false).await
}

async fn peer_name(state: &AppState, id: i64) -> String {
    store::get_peer(&state.pool, id)
        .await
        .ok()
        .flatten()
        .map_or_else(|| format!("#{id}"), |p| p.name)
}

async fn set_enabled(
    State(state): State<AppState>,
    Operator(user): Operator,
    Path(id): Path<i64>,
    enabled: bool,
) -> HandlerResult {
    let name = peer_name(&state, id).await;
    store::set_enabled(&state.pool, id, enabled).await?;
    state.reconcile().await?;
    state
        .audit(
            &user,
            if enabled {
                "peer.enable"
            } else {
                "peer.disable"
            },
            &name,
            "",
        )
        .await;
    Ok(redirect(&format!("/peers/{id}")))
}

async fn delete_peer(
    State(state): State<AppState>,
    Operator(user): Operator,
    Path(id): Path<i64>,
) -> HandlerResult {
    let name = peer_name(&state, id).await;
    store::delete_peer(&state.pool, id).await?;
    state.reconcile().await?;
    state.audit(&user, "peer.delete", &name, "").await;
    Ok(redirect("/"))
}

async fn new_invite(
    State(state): State<AppState>,
    Operator(user): Operator,
    Path(id): Path<i64>,
) -> HandlerResult {
    match load_peer(&state, id).await? {
        Some(peer) if peer.key_mode == KeyMode::Client && peer.public_key.is_none() => {
            state.audit(&user, "peer.invite", &peer.name, "").await;
            invite_response(&state, &peer).await
        }
        Some(_) => Ok(redirect(&format!("/peers/{id}"))),
        None => Ok(not_found()),
    }
}

async fn rotate_key(
    State(state): State<AppState>,
    Operator(user): Operator,
    Path(id): Path<i64>,
) -> HandlerResult {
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
            state
                .audit(&user, "peer.rotate", &peer.name, "server-generated")
                .await;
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
            state
                .audit(
                    &user,
                    "peer.rotate",
                    &peer.name,
                    "client key cleared, new invite",
                )
                .await;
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
    Operator(user): Operator,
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
    state.audit(&user, "peer.set_key", &peer.name, "").await;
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
    Admin(user): Admin,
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
    state.audit(&user, "settings.update", "", "").await;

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
    Operator(user): Operator,
    Path(id): Path<i64>,
    axum_extra::extract::Form(form): axum_extra::extract::Form<GroupsForm>,
) -> HandlerResult {
    let Some(peer) = load_peer(&state, id).await? else {
        return Ok(not_found());
    };
    let groups = all_groups(&state).await?;
    let ids = known_ids(&form.group, groups.iter().map(|g| g.id));
    access_store::set_peer_groups(&state.pool, id, &ids).await?;
    state.reconcile().await?;
    let names: Vec<&str> = groups
        .iter()
        .filter(|g| ids.contains(&g.id))
        .map(|g| g.name.as_str())
        .collect();
    state
        .audit(&user, "peer.groups", &peer.name, &names.join(", "))
        .await;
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

async fn resources_list(State(state): State<AppState>, _: Member) -> HandlerResult {
    resources_response(&state, StatusCode::OK, None, &ResourceData::default()).await
}

async fn create_resource(
    State(state): State<AppState>,
    Admin(user): Admin,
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
        Ok(_) => {
            state
                .audit(
                    &user,
                    "resource.create",
                    &new.name,
                    &new.destination.to_string(),
                )
                .await;
            Ok(redirect("/resources"))
        }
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
    Admin(user): Admin,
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
    state
        .audit(
            &user,
            "resource.update",
            &new.name,
            &new.destination.to_string(),
        )
        .await;
    Ok(redirect("/resources"))
}

async fn delete_resource(
    State(state): State<AppState>,
    Admin(user): Admin,
    Path(id): Path<i64>,
) -> HandlerResult {
    let name = access_store::get_resource(&state.pool, id)
        .await?
        .map_or_else(|| format!("#{id}"), |r| r.name);
    access_store::delete_resource(&state.pool, id).await?;
    state.reconcile().await?;
    state.audit(&user, "resource.delete", &name, "").await;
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

async fn groups_list(State(state): State<AppState>, _: Member) -> HandlerResult {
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
    Admin(user): Admin,
    Form(form): Form<NewGroupForm>,
) -> HandlerResult {
    let name = form.name.trim();
    if !access::valid_name(name) {
        let message = format!("Name must be {}.", access::NAME_RULE);
        return groups_response(&state, StatusCode::BAD_REQUEST, Some(&message)).await;
    }
    match access_store::create_group(&state.pool, name, form.description.trim()).await {
        Ok(id) => {
            state.audit(&user, "group.create", name, "").await;
            Ok(redirect(&format!("/groups/{id}")))
        }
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
    _: Member,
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
    Operator(user): Operator,
    Path(id): Path<i64>,
    axum_extra::extract::Form(form): axum_extra::extract::Form<GroupForm>,
) -> HandlerResult {
    let Some(mut group) = access_store::get_group(&state.pool, id).await? else {
        return Ok(not_found());
    };
    let member_ids = known_ids(
        &form.member,
        store::list_peers(&state.pool).await?.iter().map(|p| p.id),
    );

    // Operators change who is in a group; only admins change what the group is or may reach.
    if user.role.is_admin() {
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
        access_store::set_group_resources(&state.pool, id, &resource_ids).await?;
        group.name = name.to_string();
        group.description = form.description.trim().to_string();
    }
    access_store::set_group_members(&state.pool, id, &member_ids).await?;
    state.reconcile().await?;
    state
        .audit(
            &user,
            "group.update",
            &group.name,
            &format!("{} member(s)", member_ids.len()),
        )
        .await;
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
    Admin(user): Admin,
    Path(id): Path<i64>,
) -> HandlerResult {
    let name = access_store::get_group(&state.pool, id)
        .await?
        .map_or_else(|| format!("#{id}"), |g| g.name);
    access_store::delete_group(&state.pool, id).await?;
    state.reconcile().await?;
    state.audit(&user, "group.delete", &name, "").await;
    Ok(redirect("/groups"))
}

#[derive(Deserialize)]
struct DetailsForm {
    name: String,
    #[serde(default)]
    notes: String,
    #[serde(default)]
    expires: String,
}

async fn update_details(
    State(state): State<AppState>,
    Operator(user): Operator,
    Path(id): Path<i64>,
    Form(form): Form<DetailsForm>,
) -> HandlerResult {
    let Some(peer) = load_peer(&state, id).await? else {
        return Ok(not_found());
    };
    let name = form.name.trim();
    if !valid_peer_name(name) {
        return peer_error(
            &state,
            peer,
            "Name must be 1–32 characters: letters, digits, '-', '_' or '.'.".into(),
        )
        .await;
    }
    let expiry = match check_details(form.notes.trim(), &form.expires) {
        Ok(expiry) => expiry,
        Err(message) => return peer_error(&state, peer, message).await,
    };
    match store::update_peer_details(&state.pool, id, name, form.notes.trim(), expiry).await {
        Ok(()) => {}
        Err(StoreError::NameTaken) => {
            return peer_error(&state, peer, "A peer with this name already exists.".into()).await;
        }
        Err(e) => return Err(e.into()),
    }
    state.reconcile().await?;
    let detail = match expiry {
        Some(expiry) => format!("access ends {}", expiry.format("%Y-%m-%d")),
        None => "no expiry".to_string(),
    };
    let target = if name == peer.name {
        name.to_string()
    } else {
        format!("{} -> {name}", peer.name)
    };
    state.audit(&user, "peer.update", &target, &detail).await;
    Ok(redirect(&format!("/peers/{id}")))
}

async fn account_response(
    state: &AppState,
    user: &CurrentUser,
    status: StatusCode,
    error: Option<&str>,
    notice: Option<&str>,
) -> HandlerResult {
    let Some(full) = users::get_user(&state.pool, user.id).await? else {
        return Ok(redirect("/login"));
    };
    Ok(page_with_status(
        status,
        views::account_page(&full, error, notice),
    ))
}

async fn account(State(state): State<AppState>, Signed(user): Signed) -> HandlerResult {
    account_response(&state, &user, StatusCode::OK, None, None).await
}

#[derive(Deserialize)]
struct PasswordForm {
    current_password: String,
    new_password: String,
    confirm_password: String,
}

async fn change_password(
    State(state): State<AppState>,
    Signed(user): Signed,
    Form(form): Form<PasswordForm>,
) -> HandlerResult {
    let guard_key = format!("pw:{}", user.id);
    if state.login_guard.check(&[&guard_key]).is_err() {
        return account_response(
            &state,
            &user,
            StatusCode::TOO_MANY_REQUESTS,
            Some("Too many failed attempts. Try again in a few minutes."),
            None,
        )
        .await;
    }
    let Some(account) = users::find_auth(&state.pool, &user.username).await? else {
        return Ok(redirect("/login"));
    };
    let current = form.current_password.clone();
    let hash = account.password_hash.clone();
    if !tokio::task::spawn_blocking(move || auth::verify_password(&current, &hash)).await? {
        state.login_guard.failure(&[&guard_key]);
        return account_response(
            &state,
            &user,
            StatusCode::BAD_REQUEST,
            Some("The current password is wrong."),
            None,
        )
        .await;
    }
    if form.new_password != form.confirm_password {
        return account_response(
            &state,
            &user,
            StatusCode::BAD_REQUEST,
            Some("The new passwords do not match."),
            None,
        )
        .await;
    }
    if form.new_password == form.current_password {
        return account_response(
            &state,
            &user,
            StatusCode::BAD_REQUEST,
            Some("The new password must be different from the current one."),
            None,
        )
        .await;
    }
    if let Err(message) = user::validate_password(&form.new_password, &user.username) {
        return account_response(&state, &user, StatusCode::BAD_REQUEST, Some(&message), None)
            .await;
    }
    let new_password = form.new_password;
    let new_hash =
        tokio::task::spawn_blocking(move || auth::hash_password(&new_password)).await??;
    users::set_password(&state.pool, user.id, &new_hash, false).await?;
    state.login_guard.success(&guard_key);
    state.sessions.revoke_user(user.id, Some(&user.token));
    state
        .audit(&user, "account.password", &user.username, "")
        .await;
    account_response(
        &state,
        &user,
        StatusCode::OK,
        None,
        Some("Password changed. Other sessions were signed out."),
    )
    .await
}

async fn revoke_other_sessions(
    State(state): State<AppState>,
    Signed(user): Signed,
) -> HandlerResult {
    state.sessions.revoke_user(user.id, Some(&user.token));
    state
        .audit(&user, "account.sessions_revoked", &user.username, "")
        .await;
    account_response(
        &state,
        &user,
        StatusCode::OK,
        None,
        Some("Signed out everywhere else."),
    )
    .await
}

#[derive(Deserialize, Default)]
struct NewUserForm {
    #[serde(default)]
    username: String,
    #[serde(default)]
    role: String,
    #[serde(default)]
    password: String,
}

async fn users_response(
    state: &AppState,
    me: &CurrentUser,
    status: StatusCode,
    error: Option<&str>,
    form: &NewUserForm,
) -> HandlerResult {
    users_response_with(state, me, status, error, form, &BulkInput::default(), &[]).await
}

#[derive(Deserialize, Default)]
struct BulkInput {
    #[serde(default)]
    names: String,
    #[serde(default)]
    role: String,
}

async fn users_response_with(
    state: &AppState,
    me: &CurrentUser,
    status: StatusCode,
    error: Option<&str>,
    form: &NewUserForm,
    bulk: &BulkInput,
    bulk_errors: &[String],
) -> HandlerResult {
    let all = users::list_users(&state.pool).await?;
    let view = views::UserForm {
        username: &form.username,
        role: &form.role,
    };
    let bulk_view = views::BulkView {
        text: &bulk.names,
        role: &bulk.role,
        errors: bulk_errors,
    };
    Ok(page_with_status(
        status,
        views::users_page(&all, me.id, error, &view, &bulk_view),
    ))
}

async fn bulk_create_users(
    State(state): State<AppState>,
    Admin(me): Admin,
    Form(form): Form<BulkInput>,
) -> HandlerResult {
    let reject = |errors: Vec<String>| {
        let state = state.clone();
        let me = me.clone();
        let input = BulkInput {
            names: form.names.clone(),
            role: form.role.clone(),
        };
        async move {
            users_response_with(
                &state,
                &me,
                StatusCode::BAD_REQUEST,
                None,
                &NewUserForm::default(),
                &input,
                &errors,
            )
            .await
        }
    };

    let default_role = form.role.parse::<Role>().unwrap_or(Role::Viewer);
    let entries = match user::parse_bulk(&form.names, default_role) {
        Ok(entries) => entries,
        Err(errors) => return reject(errors).await,
    };
    let existing: Vec<String> = users::list_users(&state.pool)
        .await?
        .into_iter()
        .map(|u| u.username)
        .collect();
    let clashes: Vec<String> = entries
        .iter()
        .filter(|e| existing.contains(&e.username))
        .map(|e| format!("Line {}: '{}' already exists.", e.line, e.username))
        .collect();
    if !clashes.is_empty() {
        return reject(clashes).await;
    }

    let prepared = tokio::task::spawn_blocking(move || {
        entries
            .into_iter()
            .map(|entry| {
                let password = user::generate_password();
                auth::hash_password(&password)
                    .map(|hash| (entry.username, entry.role, password, hash))
            })
            .collect::<anyhow::Result<Vec<_>>>()
    })
    .await??;
    let rows: Vec<(String, String, Role)> = prepared
        .iter()
        .map(|(username, role, _, hash)| (username.clone(), hash.clone(), *role))
        .collect();
    match users::create_users(&state.pool, &rows).await {
        Ok(()) => {}
        Err(users::UserError::NameTaken) => {
            return reject(vec![
                "One of those usernames was taken a moment ago; nothing was created.".into(),
            ])
            .await;
        }
        Err(e) => return Err(e.into()),
    }

    let created: Vec<(String, Role, String)> = prepared
        .into_iter()
        .map(|(username, role, password, _)| (username, role, password))
        .collect();
    for (username, role, _) in &created {
        state
            .audit(&me, "user.create", username, &format!("{role}, bulk"))
            .await;
    }
    state
        .audit(
            &me,
            "user.bulk_create",
            "",
            &format!("{} users", created.len()),
        )
        .await;

    let csv: String = created
        .iter()
        .map(|(u, r, p)| format!("{u},{r},{p}\n"))
        .collect();
    let csv_href = format!(
        "data:text/csv;charset=utf-8,{}",
        render::percent_encode(&format!("username,role,password\n{csv}"))
    );
    Ok(page(views::bulk_credentials_page(&created, &csv_href)))
}

async fn users_list(State(state): State<AppState>, Admin(me): Admin) -> HandlerResult {
    users_response(&state, &me, StatusCode::OK, None, &NewUserForm::default()).await
}

async fn create_user(
    State(state): State<AppState>,
    Admin(me): Admin,
    Form(mut form): Form<NewUserForm>,
) -> HandlerResult {
    form.username = user::normalize_username(&form.username);
    let reject = |message: String| (StatusCode::BAD_REQUEST, message);
    let checked = (|| {
        user::validate_username(&form.username).map_err(reject)?;
        let role = form.role.parse::<Role>().map_err(reject)?;
        let password = if form.password.is_empty() {
            user::generate_password()
        } else {
            user::validate_password(&form.password, &form.username).map_err(reject)?;
            form.password.clone()
        };
        Ok::<_, (StatusCode, String)>((role, password))
    })();
    let (role, password) = match checked {
        Ok(ok) => ok,
        Err((status, message)) => {
            return users_response(&state, &me, status, Some(&message), &form).await;
        }
    };
    let to_hash = password.clone();
    let hash = tokio::task::spawn_blocking(move || auth::hash_password(&to_hash)).await??;
    match users::create_user(&state.pool, &form.username, &hash, role, true).await {
        Ok(_) => {}
        Err(users::UserError::NameTaken) => {
            return users_response(
                &state,
                &me,
                StatusCode::BAD_REQUEST,
                Some("That username is already taken."),
                &form,
            )
            .await;
        }
        Err(e) => return Err(e.into()),
    }
    state
        .audit(&me, "user.create", &form.username, role.as_str())
        .await;
    Ok(page(views::credentials_page(
        "User created",
        &form.username,
        &password,
        "/users",
    )))
}

async fn user_response(
    state: &AppState,
    me: &CurrentUser,
    target: &User,
    status: StatusCode,
    error: Option<&str>,
    notice: Option<&str>,
) -> HandlerResult {
    let last_admin = users::active_admin_count(&state.pool).await? <= 1;
    Ok(page_with_status(
        status,
        views::user_page(target, me.id, last_admin, error, notice),
    ))
}

async fn user_detail(
    State(state): State<AppState>,
    Admin(me): Admin,
    Path(id): Path<i64>,
) -> HandlerResult {
    match users::get_user(&state.pool, id).await? {
        Some(target) => user_response(&state, &me, &target, StatusCode::OK, None, None).await,
        None => Ok(not_found()),
    }
}

/// The signed-in admin and the last active admin can never be demoted, disabled or deleted.
async fn is_protected(state: &AppState, me: &CurrentUser, target: &User) -> Result<bool, AppError> {
    let last_admin = users::active_admin_count(&state.pool).await? <= 1;
    Ok(target.id == me.id || (last_admin && target.role.is_admin() && !target.disabled))
}

const PROTECTED_MESSAGE: &str = "That would lock out the only active admin or your own account.";

#[derive(Deserialize)]
struct RoleForm {
    role: String,
}

async fn change_role(
    State(state): State<AppState>,
    Admin(me): Admin,
    Path(id): Path<i64>,
    Form(form): Form<RoleForm>,
) -> HandlerResult {
    let Some(target) = users::get_user(&state.pool, id).await? else {
        return Ok(not_found());
    };
    if is_protected(&state, &me, &target).await? {
        return user_response(
            &state,
            &me,
            &target,
            StatusCode::BAD_REQUEST,
            Some(PROTECTED_MESSAGE),
            None,
        )
        .await;
    }
    let Ok(role) = form.role.parse::<Role>() else {
        return user_response(
            &state,
            &me,
            &target,
            StatusCode::BAD_REQUEST,
            Some("Unknown role."),
            None,
        )
        .await;
    };
    users::set_role(&state.pool, id, role).await?;
    state
        .audit(
            &me,
            "user.role",
            &target.username,
            &format!("{} -> {}", target.role, role),
        )
        .await;
    Ok(redirect(&format!("/users/{id}")))
}

async fn disable_user(
    State(state): State<AppState>,
    Admin(me): Admin,
    Path(id): Path<i64>,
) -> HandlerResult {
    let Some(target) = users::get_user(&state.pool, id).await? else {
        return Ok(not_found());
    };
    if is_protected(&state, &me, &target).await? {
        return user_response(
            &state,
            &me,
            &target,
            StatusCode::BAD_REQUEST,
            Some(PROTECTED_MESSAGE),
            None,
        )
        .await;
    }
    users::set_disabled(&state.pool, id, true).await?;
    state.sessions.revoke_user(id, None);
    state.audit(&me, "user.disable", &target.username, "").await;
    Ok(redirect(&format!("/users/{id}")))
}

async fn enable_user(
    State(state): State<AppState>,
    Admin(me): Admin,
    Path(id): Path<i64>,
) -> HandlerResult {
    let Some(target) = users::get_user(&state.pool, id).await? else {
        return Ok(not_found());
    };
    users::set_disabled(&state.pool, id, false).await?;
    state.audit(&me, "user.enable", &target.username, "").await;
    Ok(redirect(&format!("/users/{id}")))
}

async fn reset_password(
    State(state): State<AppState>,
    Admin(me): Admin,
    Path(id): Path<i64>,
) -> HandlerResult {
    let Some(target) = users::get_user(&state.pool, id).await? else {
        return Ok(not_found());
    };
    if target.id == me.id {
        return user_response(
            &state,
            &me,
            &target,
            StatusCode::BAD_REQUEST,
            Some("Change your own password under Account."),
            None,
        )
        .await;
    }
    let password = user::generate_password();
    let to_hash = password.clone();
    let hash = tokio::task::spawn_blocking(move || auth::hash_password(&to_hash)).await??;
    users::set_password(&state.pool, id, &hash, true).await?;
    state.sessions.revoke_user(id, None);
    state
        .audit(&me, "user.reset_password", &target.username, "")
        .await;
    Ok(page(views::credentials_page(
        "Password reset",
        &target.username,
        &password,
        &format!("/users/{id}"),
    )))
}

async fn delete_user(
    State(state): State<AppState>,
    Admin(me): Admin,
    Path(id): Path<i64>,
) -> HandlerResult {
    let Some(target) = users::get_user(&state.pool, id).await? else {
        return Ok(not_found());
    };
    if is_protected(&state, &me, &target).await? {
        return user_response(
            &state,
            &me,
            &target,
            StatusCode::BAD_REQUEST,
            Some(PROTECTED_MESSAGE),
            None,
        )
        .await;
    }
    users::delete_user(&state.pool, id).await?;
    state.sessions.revoke_user(id, None);
    state.audit(&me, "user.delete", &target.username, "").await;
    Ok(redirect("/users"))
}

async fn audit_log(State(state): State<AppState>, _: Admin) -> HandlerResult {
    Ok(page(views::audit_page(
        &users::recent_audit(&state.pool, 200).await?,
    )))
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

    const TEST_PASSWORD: &str = "correct-horse-battery";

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
            users::create_user(
                &pool,
                "admin",
                &auth::hash_password("correct horse battery").unwrap(),
                Role::Admin,
                false,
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
                login_guard: Arc::default(),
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

        async fn add_user(&self, username: &str, role: Role) -> i64 {
            let hash = auth::hash_password(TEST_PASSWORD).unwrap();
            users::create_user(&self.state.pool, username, &hash, role, false)
                .await
                .unwrap()
        }

        fn login_request(&self, ip: Option<&str>, username: &str, password: &str) -> Request<Body> {
            let mut builder =
                Request::post("/login").header(CONTENT_TYPE, "application/x-www-form-urlencoded");
            if let Some(ip) = ip {
                let addr = SocketAddr::new(ip.parse().unwrap(), 4000);
                builder = builder.extension(ConnectInfo::<SocketAddr>(addr));
            }
            builder
                .body(Body::from(format!(
                    "username={username}&password={password}"
                )))
                .unwrap()
        }

        async fn try_login(
            &self,
            ip: Option<&str>,
            username: &str,
            password: &str,
        ) -> Result<String, (StatusCode, String)> {
            let (status, headers, body) =
                self.send(self.login_request(ip, username, password)).await;
            match headers.get(SET_COOKIE) {
                Some(cookie) if status == StatusCode::SEE_OTHER => Ok(cookie
                    .to_str()
                    .unwrap()
                    .split(';')
                    .next()
                    .unwrap()
                    .to_string()),
                _ => Err((status, body)),
            }
        }

        async fn login_as(&self, username: &str, password: &str) -> String {
            self.try_login(None, username, password)
                .await
                .unwrap_or_else(|e| panic!("login failed: {e:?}"))
        }

        async fn as_user(&self, username: &str, role: Role) -> String {
            self.add_user(username, role).await;
            self.login_as(username, TEST_PASSWORD).await
        }

        async fn get_as(&self, cookie: &str, uri: &str) -> (StatusCode, String) {
            let request = Request::get(uri)
                .header(COOKIE, cookie)
                .body(Body::empty())
                .unwrap();
            let (status, _, body) = self.send(request).await;
            (status, body)
        }

        async fn post_as(
            &self,
            cookie: &str,
            uri: &str,
            form: &str,
        ) -> (StatusCode, axum::http::HeaderMap, String) {
            self.send(self.post(uri, form, Some(cookie))).await
        }

        fn live_ips(&self) -> Vec<String> {
            let mut ips: Vec<String> = self
                .wg
                .peers
                .lock()
                .unwrap()
                .values()
                .map(ToString::to_string)
                .collect();
            ips.sort();
            ips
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
        assert!(body.contains("download=\"bob.conf\"") && body.contains("download=\"bob-qr.png\""));
        assert!(
            body.contains("href=\"data:image/png;base64,iVBORw0KGgo"),
            "the QR code can be downloaded as a PNG"
        );
        let encoded = body
            .split("href=\"data:text/plain;charset=utf-8,")
            .nth(1)
            .and_then(|rest| rest.split('"').next())
            .expect("a .conf download link");
        let decoded = {
            let bytes = encoded.as_bytes();
            let mut out = Vec::new();
            let mut i = 0;
            while i < bytes.len() {
                if bytes[i] == b'%' {
                    out.push(u8::from_str_radix(&encoded[i + 1..i + 3], 16).unwrap());
                    i += 3;
                } else {
                    out.push(bytes[i]);
                    i += 1;
                }
            }
            String::from_utf8(out).unwrap()
        };
        assert!(
            decoded.starts_with("[Interface]\nPrivateKey = ") && decoded.contains("[Peer]"),
            "{decoded}"
        );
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

    #[tokio::test]
    async fn viewers_can_look_but_never_change_anything() {
        let h = Harness::new().await;
        h.configure_endpoint().await;
        h.add_resource("db", "10.20.1.5", "tcp", "5432").await;
        h.add_group("team-a").await;
        h.add_peer("alice", &[]).await;
        let viewer = h.as_user("vera", Role::Viewer).await;

        for uri in [
            "/",
            "/groups",
            "/groups/1",
            "/resources",
            "/peers/1",
            "/account",
        ] {
            assert_eq!(h.get_as(&viewer, uri).await.0, StatusCode::OK, "{uri}");
        }
        for uri in [
            "/peers/new",
            "/users",
            "/audit",
            "/settings",
            "/resources/1",
        ] {
            assert_eq!(
                h.get_as(&viewer, uri).await.0,
                StatusCode::FORBIDDEN,
                "{uri}"
            );
        }
        let (_, page) = h.get_as(&viewer, "/peers/1").await;
        assert!(
            !page.contains("/peers/1/delete") && !page.contains("Save groups"),
            "buttons are hidden"
        );
        for (uri, form) in [
            ("/peers", "name=x&mode=client"),
            ("/peers/1/delete", ""),
            ("/peers/1/disable", ""),
            ("/peers/1/groups", "group=1"),
            ("/groups", "name=g&description="),
            ("/groups/1", "name=team-a&member=1"),
            ("/groups/1/delete", ""),
            (
                "/resources",
                "name=r&destination=10.0.0.1&protocol=any&ports=",
            ),
            ("/resources/1/delete", ""),
            ("/settings", "endpoint=a%3A1&keepalive=25"),
            ("/users", "username=zed&role=admin"),
        ] {
            assert_eq!(
                h.post_as(&viewer, uri, form).await.0,
                StatusCode::FORBIDDEN,
                "{uri}"
            );
        }
        assert_eq!(h.live_ips().len(), 1, "only alice, who existed before");
        assert_eq!(store::list_peers(&h.state.pool).await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn operators_manage_peers_but_not_access_definitions_users_or_settings() {
        let h = Harness::new().await;
        h.configure_endpoint().await;
        h.add_resource("db", "10.20.1.5", "tcp", "5432").await;
        h.add_group("team-a").await;
        h.admin_post("/groups/1", "name=team-a&description=&resource=1")
            .await;
        let op = h.as_user("olga", Role::Operator).await;

        let form = format!(
            "name=carol&mode=client&custom=&public_key={}&group=1",
            Harness::new_key()
        );
        assert_eq!(
            h.post_as(&op, "/peers", &form).await.0,
            StatusCode::SEE_OTHER
        );
        assert!(
            h.ruleset().contains("elements = { 10.8.0.2 }"),
            "operators can put a peer in a group"
        );
        assert_eq!(
            h.post_as(&op, "/peers/1/disable", "").await.0,
            StatusCode::SEE_OTHER
        );
        assert_eq!(
            h.post_as(&op, "/peers/1/enable", "").await.0,
            StatusCode::SEE_OTHER
        );

        for (uri, form) in [
            ("/groups", "name=g&description="),
            ("/groups/1/delete", ""),
            (
                "/resources",
                "name=r&destination=10.0.0.1&protocol=any&ports=",
            ),
            ("/resources/1/delete", ""),
            ("/settings", "endpoint=a%3A1&keepalive=25"),
            ("/users", "username=zed&role=admin"),
        ] {
            assert_eq!(
                h.post_as(&op, uri, form).await.0,
                StatusCode::FORBIDDEN,
                "{uri}"
            );
        }
        for uri in ["/users", "/audit", "/settings"] {
            assert_eq!(h.get_as(&op, uri).await.0, StatusCode::FORBIDDEN, "{uri}");
        }
    }

    #[tokio::test]
    async fn an_operator_saving_a_group_only_changes_its_members() {
        let h = Harness::new().await;
        h.add_resource("db", "10.20.1.5", "tcp", "5432").await;
        h.add_group("team-a").await;
        h.admin_post("/groups/1", "name=team-a&description=original&resource=1")
            .await;
        h.add_peer("alice", &[]).await;
        let op = h.as_user("olga", Role::Operator).await;

        let (status, _, _) = h
            .post_as(&op, "/groups/1", "name=hacked&description=x&member=1")
            .await;
        assert_eq!(status, StatusCode::OK);
        let group = access_store::get_group(&h.state.pool, 1)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            (group.name.as_str(), group.description.as_str()),
            ("team-a", "original")
        );
        assert_eq!(
            access_store::group_resource_ids(&h.state.pool, 1)
                .await
                .unwrap(),
            [1],
            "resources untouched"
        );
        assert_eq!(
            access_store::group_member_ids(&h.state.pool, 1)
                .await
                .unwrap(),
            [1]
        );
        assert!(
            h.ruleset().contains("ip saddr @g1 ip daddr 10.20.1.5/32"),
            "access survives the edit"
        );
    }

    fn generated_password(body: &str) -> String {
        body.split("<code>")
            .nth(2)
            .unwrap()
            .split("</code>")
            .next()
            .unwrap()
            .to_string()
    }

    #[tokio::test]
    async fn new_users_get_a_generated_password_and_must_choose_their_own() {
        let h = Harness::new().await;
        let (status, _, body) = h
            .admin_post("/users", "username=Bob&role=operator&password=")
            .await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains("shown only now"));
        let temporary = generated_password(&body);

        let cookie = h.login_as("bob", &temporary).await;
        let (status, headers, _) = h.post_as(&cookie, "/peers/1/disable", "").await;
        assert_eq!(
            (status, headers.get("location").unwrap().to_str().unwrap()),
            (StatusCode::SEE_OTHER, "/account")
        );
        for uri in ["/", "/groups", "/peers/new"] {
            let request = Request::get(uri)
                .header(COOKIE, &cookie)
                .body(Body::empty())
                .unwrap();
            let (status, headers, _) = h.send(request).await;
            assert_eq!(status, StatusCode::SEE_OTHER, "{uri}");
            assert_eq!(headers.get("location").unwrap(), "/account");
        }
        assert_eq!(
            h.get_as(&cookie, "/account").await.0,
            StatusCode::OK,
            "the account page stays reachable"
        );

        let wrong = h.post_as(&cookie, "/account/password", "current_password=nope&new_password=a-brand-new-pass&confirm_password=a-brand-new-pass").await;
        assert_eq!(wrong.0, StatusCode::BAD_REQUEST);
        let mismatch = format!(
            "current_password={temporary}&new_password=a-brand-new-pass&confirm_password=different-pass-1"
        );
        assert_eq!(
            h.post_as(&cookie, "/account/password", &mismatch).await.0,
            StatusCode::BAD_REQUEST
        );
        let weak =
            format!("current_password={temporary}&new_password=short&confirm_password=short");
        assert_eq!(
            h.post_as(&cookie, "/account/password", &weak).await.0,
            StatusCode::BAD_REQUEST
        );
        let same = format!(
            "current_password={temporary}&new_password={temporary}&confirm_password={temporary}"
        );
        assert_eq!(
            h.post_as(&cookie, "/account/password", &same).await.0,
            StatusCode::BAD_REQUEST
        );

        let good = format!(
            "current_password={temporary}&new_password=a-brand-new-pass&confirm_password=a-brand-new-pass"
        );
        assert_eq!(
            h.post_as(&cookie, "/account/password", &good).await.0,
            StatusCode::OK
        );
        assert_eq!(
            h.get_as(&cookie, "/").await.0,
            StatusCode::OK,
            "no longer forced to change"
        );
        assert!(
            h.try_login(None, "bob", &temporary).await.is_err(),
            "the temporary password is dead"
        );
        h.login_as("bob", "a-brand-new-pass").await;
    }

    #[tokio::test]
    async fn user_creation_is_validated() {
        let h = Harness::new().await;
        for form in [
            "username=ab&role=viewer&password=",
            "username=Bad+Name&role=viewer&password=",
            "username=okay&role=root&password=",
            "username=okay&role=viewer&password=short",
        ] {
            assert_eq!(
                h.admin_post("/users", form).await.0,
                StatusCode::BAD_REQUEST,
                "{form}"
            );
        }
        assert_eq!(
            h.admin_post("/users", "username=okay&role=viewer&password=")
                .await
                .0,
            StatusCode::OK
        );
        let (status, _, body) = h
            .admin_post("/users", "username=OKAY&role=admin&password=")
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(
            body.contains("already taken"),
            "usernames are unique ignoring case"
        );
        assert_eq!(users::count_users(&h.state.pool).await.unwrap(), 2);
    }

    #[tokio::test]
    async fn admins_cannot_lock_themselves_out() {
        let h = Harness::new().await;
        for uri in [
            "/users/1/disable",
            "/users/1/delete",
            "/users/1/reset-password",
        ] {
            assert_eq!(
                h.admin_post(uri, "").await.0,
                StatusCode::BAD_REQUEST,
                "{uri}"
            );
        }
        assert_eq!(
            h.admin_post("/users/1/role", "role=viewer").await.0,
            StatusCode::BAD_REQUEST
        );
        let me = users::get_user(&h.state.pool, 1).await.unwrap().unwrap();
        assert_eq!((me.role, me.disabled), (Role::Admin, false));
        assert_eq!(h.get("/users").await.0, StatusCode::OK, "still signed in");
    }

    #[tokio::test]
    async fn disabling_removing_or_resetting_a_user_ends_their_sessions_at_once() {
        let h = Harness::new().await;
        let bob_id = h.add_user("bob", Role::Operator).await;
        let bob = h.login_as("bob", TEST_PASSWORD).await;
        assert_eq!(h.get_as(&bob, "/").await.0, StatusCode::OK);

        h.admin_post(&format!("/users/{bob_id}/disable"), "").await;
        let request = Request::get("/")
            .header(COOKIE, &bob)
            .body(Body::empty())
            .unwrap();
        let (status, headers, _) = h.send(request).await;
        assert_eq!(
            (status, headers.get("location").unwrap().to_str().unwrap()),
            (StatusCode::SEE_OTHER, "/login")
        );
        let (status, body) = h.try_login(None, "bob", TEST_PASSWORD).await.unwrap_err();
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(
            body.contains("Wrong username or password"),
            "a disabled account looks like a wrong password"
        );

        h.admin_post(&format!("/users/{bob_id}/enable"), "").await;
        let bob = h.login_as("bob", TEST_PASSWORD).await;
        let (status, _, body) = h
            .admin_post(&format!("/users/{bob_id}/reset-password"), "")
            .await;
        assert_eq!(status, StatusCode::OK);
        let reset = generated_password(&body);
        assert_eq!(
            h.get_as(&bob, "/").await.0,
            StatusCode::SEE_OTHER,
            "reset signs the user out"
        );
        assert!(h.try_login(None, "bob", TEST_PASSWORD).await.is_err());
        h.login_as("bob", &reset).await;

        let bob = h.login_as("bob", &reset).await;
        h.admin_post(&format!("/users/{bob_id}/delete"), "").await;
        assert_eq!(h.get_as(&bob, "/account").await.0, StatusCode::SEE_OTHER);
        assert_eq!(users::count_users(&h.state.pool).await.unwrap(), 1);
    }

    #[tokio::test]
    async fn role_changes_apply_immediately_and_other_admins_can_manage_admins() {
        let h = Harness::new().await;
        let carol_id = h.add_user("carol", Role::Admin).await;
        let carol = h.login_as("carol", TEST_PASSWORD).await;
        assert_eq!(h.get_as(&carol, "/users").await.0, StatusCode::OK);

        h.admin_post(&format!("/users/{carol_id}/role"), "role=viewer")
            .await;
        assert_eq!(
            h.get_as(&carol, "/users").await.0,
            StatusCode::FORBIDDEN,
            "demotion takes effect without signing in again"
        );
        assert_eq!(h.get_as(&carol, "/").await.0, StatusCode::OK);
        let (status, _, _) = h.post_as(&carol, "/users/1/disable", "").await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "a demoted admin cannot lock the others out"
        );
        assert_eq!(
            h.admin_post(&format!("/users/{carol_id}/role"), "role=nonsense")
                .await
                .0,
            StatusCode::BAD_REQUEST
        );
    }

    #[tokio::test]
    async fn repeated_wrong_passwords_lock_the_account_and_the_address() {
        let h = Harness::new().await;
        h.add_user("bob", Role::Operator).await;
        for _ in 0..5 {
            let (status, _) = h
                .try_login(Some("203.0.113.7"), "bob", "wrong-password-1")
                .await
                .unwrap_err();
            assert_eq!(status, StatusCode::UNAUTHORIZED);
        }
        let (status, body) = h
            .try_login(Some("203.0.113.7"), "bob", TEST_PASSWORD)
            .await
            .unwrap_err();
        assert_eq!(
            status,
            StatusCode::TOO_MANY_REQUESTS,
            "even the right password is refused while locked"
        );
        assert!(body.contains("Too many failed attempts"));
        let (status, _) = h
            .try_login(Some("198.51.100.9"), "bob", TEST_PASSWORD)
            .await
            .unwrap_err();
        assert_eq!(
            status,
            StatusCode::TOO_MANY_REQUESTS,
            "the account stays locked from another address"
        );
        h.try_login(Some("198.51.100.9"), "admin", "correct horse battery")
            .await
            .expect("other accounts are unaffected from another address");
        let (status, _) = h
            .try_login(Some("203.0.113.7"), "admin", "correct horse battery")
            .await
            .unwrap_err();
        assert_eq!(
            status,
            StatusCode::TOO_MANY_REQUESTS,
            "the address is locked for everyone"
        );
    }

    #[tokio::test]
    async fn unknown_users_and_wrong_passwords_are_indistinguishable() {
        let h = Harness::new().await;
        h.add_user("bob", Role::Viewer).await;
        let wrong = h
            .try_login(Some("192.0.2.1"), "bob", "not-the-password")
            .await
            .unwrap_err();
        let unknown = h
            .try_login(Some("192.0.2.2"), "nobody", "not-the-password")
            .await
            .unwrap_err();
        assert_eq!(wrong.0, unknown.0);
        assert_eq!(wrong.1, unknown.1);
    }

    #[tokio::test]
    async fn changing_a_password_signs_out_other_sessions_only() {
        let h = Harness::new().await;
        let first = h.login_as("admin", "correct horse battery").await;
        let second = h.login_as("admin", "correct horse battery").await;
        let form = "current_password=correct+horse+battery&new_password=another-long-passphrase&confirm_password=another-long-passphrase";
        let (status, _, _) = h.post_as(&first, "/account/password", form).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            h.get_as(&first, "/account").await.0,
            StatusCode::OK,
            "the session that changed it stays"
        );
        assert_eq!(
            h.get_as(&second, "/account").await.0,
            StatusCode::SEE_OTHER,
            "other sessions are gone"
        );

        let third = h.login_as("admin", "another-long-passphrase").await;
        let fourth = h.login_as("admin", "another-long-passphrase").await;
        let (status, _, _) = h.post_as(&third, "/account/sessions/revoke", "").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(h.get_as(&third, "/account").await.0, StatusCode::OK);
        assert_eq!(h.get_as(&fourth, "/account").await.0, StatusCode::SEE_OTHER);
    }

    #[tokio::test]
    async fn important_actions_are_audited_and_only_admins_can_read_the_log() {
        let h = Harness::new().await;
        h.configure_endpoint().await;
        h.add_peer("alice", &[]).await;
        h.admin_post("/peers/1/disable", "").await;
        h.admin_post("/users", "username=bob&role=viewer&password=")
            .await;
        let _ = h
            .try_login(Some("192.0.2.5"), "mallory", "guess-guess-guess")
            .await;

        let (status, log) = h.get("/audit").await;
        assert_eq!(status, StatusCode::OK);
        for expected in [
            "peer.create",
            "alice",
            "peer.disable",
            "user.create",
            "bob",
            "login.failed",
            "mallory",
            "settings.update",
        ] {
            assert!(
                log.contains(expected),
                "missing {expected} in the audit log"
            );
        }
        let viewer = h.as_user("vera", Role::Viewer).await;
        assert_eq!(h.get_as(&viewer, "/audit").await.0, StatusCode::FORBIDDEN);
        assert!(
            !log.contains("guess-guess-guess"),
            "passwords are never logged"
        );
    }

    #[tokio::test]
    async fn the_navigation_matches_the_role() {
        let h = Harness::new().await;
        let (_, admin_page) = h.get("/").await;
        for link in ["/users", "/audit", "/settings", "/peers/new"] {
            assert!(
                admin_page.contains(&format!("href=\"{link}\"")),
                "admin sees {link}"
            );
        }
        let viewer = h.as_user("vera", Role::Viewer).await;
        let (_, page) = h.get_as(&viewer, "/").await;
        for link in ["/users", "/audit", "/settings", "/peers/new"] {
            assert!(
                !page.contains(&format!("href=\"{link}\"")),
                "viewer must not see {link}"
            );
        }
        assert!(page.contains("vera"), "the signed-in user is shown");
    }

    #[tokio::test]
    async fn peer_details_can_be_edited_and_are_validated() {
        let h = Harness::new().await;
        h.add_peer("alice", &[]).await;
        h.add_peer("bob", &[]).await;

        let (status, _, _) = h
            .admin_post(
                "/peers/1/details",
                "name=alice2&notes=Alice%27s+laptop&expires=",
            )
            .await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        let (_, page) = h.get("/peers/1").await;
        assert!(
            page.contains("alice2") && page.contains("Alice's laptop"),
            "{page}"
        );
        let (_, list) = h.get("/").await;
        assert!(
            list.contains("data-search=\"alice2 10.8.0.2  alice's laptop\""),
            "notes are searchable: {list}"
        );
        assert!(list.contains("peer-filter") && list.contains("peer-summary"));

        let too_long = "x".repeat(201);
        for form in [
            "name=bob&notes=&expires=".to_string(),
            "name=bad+name%21&notes=&expires=".to_string(),
            format!("name=alice2&notes={too_long}&expires="),
            "name=alice2&notes=&expires=31%2F12%2F2026".to_string(),
        ] {
            assert_eq!(
                h.admin_post("/peers/1/details", &form).await.0,
                StatusCode::BAD_REQUEST,
                "{form}"
            );
        }
        let viewer = h.as_user("vera", Role::Viewer).await;
        assert_eq!(
            h.post_as(&viewer, "/peers/1/details", "name=x").await.0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            store::get_peer(&h.state.pool, 1)
                .await
                .unwrap()
                .unwrap()
                .name,
            "alice2",
            "failed edits changed nothing"
        );
    }

    #[tokio::test]
    async fn expired_peers_lose_their_access_without_anyone_deleting_them() {
        let h = Harness::new().await;
        h.add_resource("db", "10.20.1.5", "tcp", "5432").await;
        h.add_group("contractors").await;
        h.admin_post("/groups/1", "name=contractors&description=&resource=1")
            .await;
        h.add_peer("temp", &[1]).await;
        assert_eq!(h.live_ips(), ["10.8.0.2"]);
        assert!(h.ruleset().contains("elements = { 10.8.0.2 }"));

        h.admin_post(
            "/peers/1/details",
            "name=temp&notes=Contractor&expires=2000-01-01",
        )
        .await;
        assert!(
            h.live_ips().is_empty(),
            "removed from the WireGuard interface"
        );
        assert!(!h.ruleset().contains("set g1"), "and from the firewall");
        let (_, list) = h.get("/").await;
        assert!(
            list.contains("expired") && list.contains("data-status=\"disabled\""),
            "{list}"
        );

        h.admin_post("/peers/1/details", "name=temp&notes=Contractor&expires=")
            .await;
        assert_eq!(
            h.live_ips(),
            ["10.8.0.2"],
            "clearing the date restores access"
        );

        h.admin_post("/peers/1/details", "name=temp&notes=&expires=2999-12-31")
            .await;
        assert_eq!(
            h.live_ips(),
            ["10.8.0.2"],
            "a future date keeps access for now"
        );
        let (_, page) = h.get("/peers/1").await;
        assert!(page.contains("2999-12-31 23:59 UTC"));
    }

    #[tokio::test]
    async fn notes_and_an_end_date_can_be_set_when_creating_a_peer() {
        let h = Harness::new().await;
        let form = format!(
            "name=temp&mode=client&custom=&public_key={}&notes=Ana%27s+phone&expires=2999-01-31",
            Harness::new_key()
        );
        assert_eq!(h.admin_post("/peers", &form).await.0, StatusCode::SEE_OTHER);
        let peer = store::get_peer(&h.state.pool, 1).await.unwrap().unwrap();
        assert_eq!(peer.notes, "Ana's phone");
        assert_eq!(
            peer.expires_at.unwrap().format("%Y-%m-%d").to_string(),
            "2999-01-31"
        );
        let bad = format!(
            "name=other&mode=client&custom=&public_key={}&expires=soon",
            Harness::new_key()
        );
        assert_eq!(
            h.admin_post("/peers", &bad).await.0,
            StatusCode::BAD_REQUEST
        );
    }

    #[tokio::test]
    async fn free_text_is_always_escaped() {
        let h = Harness::new().await;
        h.add_peer("alice", &[]).await;
        h.add_group("team-a").await;
        let attack =
            "%22%3E%3Cscript%3Ealert(1)%3C%2Fscript%3E%3Cimg+src%3Dx+onerror%3Dalert(2)%3E";
        h.admin_post(
            "/peers/1/details",
            &format!("name=alice&notes={attack}&expires="),
        )
        .await;
        h.admin_post("/groups/1", &format!("name=team-a&description={attack}"))
            .await;

        for uri in ["/", "/peers/1", "/groups", "/groups/1"] {
            let (_, page) = h.get(uri).await;
            assert!(
                !page.contains("<script>alert"),
                "{uri} must not reflect a script tag"
            );
            assert!(
                !page.contains("<img src=x"),
                "{uri} must not reflect an img tag"
            );
            assert!(
                page.contains("&lt;script&gt;alert(1)&lt;/script&gt;"),
                "{uri} shows the text escaped"
            );
        }
    }

    #[tokio::test]
    async fn several_users_can_be_created_at_once() {
        let h = Harness::new().await;
        let names = "# new hires\nAlice\nbob,viewer\ncarol;admin";
        let (status, _, body) = h
            .admin_post(
                "/users/bulk",
                &format!("role=operator&names={}", render::percent_encode(names)),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(body.contains("3 users created") && body.contains("shown only now"));

        let created = users::list_users(&h.state.pool).await.unwrap();
        let roles: Vec<_> = created
            .iter()
            .filter(|u| u.username != "admin")
            .map(|u| (u.username.as_str(), u.role))
            .collect();
        assert_eq!(
            roles,
            [
                ("alice", Role::Operator),
                ("bob", Role::Viewer),
                ("carol", Role::Admin)
            ]
        );
        assert!(
            created
                .iter()
                .filter(|u| u.username != "admin")
                .all(|u| u.must_change_password)
        );

        let csv_link = body
            .split("href=\"data:text/csv;charset=utf-8,")
            .nth(1)
            .and_then(|r| r.split('"').next())
            .expect("csv link");
        assert!(
            csv_link.starts_with("username%2Crole%2Cpassword%0A"),
            "{csv_link}"
        );
        assert!(body.contains("download=\"new-users.csv\""));

        // The shown passwords are the real ones: each user can sign in with theirs and must then change it.
        for (name, role) in [("alice", "operator"), ("bob", "viewer"), ("carol", "admin")] {
            let marker = format!("<td>{name}</td><td>{role}</td><td><code>");
            let password = body
                .split(&marker)
                .nth(1)
                .and_then(|r| r.split("</code>").next())
                .expect("password");
            let cookie = h.login_as(name, password).await;
            let (status, headers, _) = h
                .send(
                    Request::get("/")
                        .header(COOKIE, &cookie)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await;
            assert_eq!(
                (status, headers.get("location").unwrap().to_str().unwrap()),
                (StatusCode::SEE_OTHER, "/account")
            );
        }
        let (_, log) = h.get("/audit").await;
        assert!(
            log.contains("user.bulk_create")
                && log.contains("3 users")
                && log.contains("operator, bulk")
        );
    }

    #[tokio::test]
    async fn a_bad_line_creates_nobody_and_keeps_what_was_typed() {
        let h = Harness::new().await;
        let names = "alice\nx\nbob,root\nalice";
        let (status, _, body) = h
            .admin_post(
                "/users/bulk",
                &format!("role=viewer&names={}", render::percent_encode(names)),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        for expected in [
            "Nothing was created",
            "Line 2",
            "Line 3",
            "not a role",
            "already listed on line 1",
        ] {
            assert!(body.contains(expected), "missing {expected}");
        }
        assert!(
            body.contains("bob,root"),
            "the text stays in the box so it can be fixed"
        );
        assert_eq!(
            users::count_users(&h.state.pool).await.unwrap(),
            1,
            "only the admin exists"
        );
    }

    #[tokio::test]
    async fn existing_usernames_block_the_whole_batch() {
        let h = Harness::new().await;
        h.add_user("bob", Role::Viewer).await;
        let (status, _, body) = h
            .admin_post(
                "/users/bulk",
                &format!("role=viewer&names={}", render::percent_encode("fresh\nBOB")),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(
            body.contains("Line 2: &#39;bob&#39; already exists")
                || body.contains("Line 2: 'bob' already exists"),
            "{body}"
        );
        assert!(
            users::find_auth(&h.state.pool, "fresh")
                .await
                .unwrap()
                .is_none(),
            "nothing was created"
        );
    }

    #[tokio::test]
    async fn bulk_creation_is_for_admins_only() {
        let h = Harness::new().await;
        let op = h.as_user("olga", Role::Operator).await;
        let viewer = h.as_user("vera", Role::Viewer).await;
        for cookie in [&op, &viewer] {
            let (status, _, _) = h
                .post_as(cookie, "/users/bulk", "role=admin&names=mallory")
                .await;
            assert_eq!(status, StatusCode::FORBIDDEN);
        }
        assert!(
            users::find_auth(&h.state.pool, "mallory")
                .await
                .unwrap()
                .is_none()
        );
        let (_, page) = h.get("/users").await;
        assert!(page.contains("Add several users"));
    }

    fn page_between<'a>(body: &'a str, start: &str, end: &str) -> &'a str {
        body.split(start)
            .nth(1)
            .and_then(|rest| rest.split(end).next())
            .unwrap_or_else(|| panic!("no {start} in the page"))
    }

    #[tokio::test]
    async fn many_peers_with_generated_keys_get_configs_a_zip_and_their_access() {
        use base64::{Engine, engine::general_purpose::STANDARD};

        let h = Harness::new().await;
        h.configure_endpoint().await;
        h.add_resource("db", "10.20.1.5", "tcp", "5432").await;
        h.add_group("team-a").await;
        h.admin_post("/groups/1", "name=team-a&description=&resource=1")
            .await;

        let names = render::percent_encode("alice-laptop\nbob-phone\n# a comment\ncarol-mac");
        let form = format!("mode=server&names={names}&group=1&notes=New+hires&expires=2999-12-31");
        let (status, _, body) = h.admin_post("/peers/bulk", &form).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(body.contains("3 peers created") && body.contains("shown only now"));
        for name in ["alice-laptop", "bob-phone", "carol-mac"] {
            assert!(
                body.contains(&format!("download=\"{name}.conf\"")),
                "{name}"
            );
        }

        let zip_b64 = page_between(&body, "href=\"data:application/zip;base64,", "\"");
        let bytes = STANDARD.decode(zip_b64).unwrap();
        let mut archive = zip::ZipArchive::new(std::io::Cursor::new(bytes)).unwrap();
        assert_eq!(archive.len(), 6, "a .conf and a QR PNG per peer");
        let mut conf = String::new();
        std::io::Read::read_to_string(&mut archive.by_name("bob-phone.conf").unwrap(), &mut conf)
            .unwrap();
        assert!(
            conf.contains("PrivateKey = ") && conf.contains("Address = 10.8.0.3/32"),
            "{conf}"
        );
        let mut png = Vec::new();
        std::io::Read::read_to_end(&mut archive.by_name("bob-phone-qr.png").unwrap(), &mut png)
            .unwrap();
        assert_eq!(&png[..4], b"\x89PNG");

        assert_eq!(
            h.live_ips(),
            ["10.8.0.2", "10.8.0.3", "10.8.0.4"],
            "all three are on the interface"
        );
        assert!(
            h.ruleset()
                .contains("elements = { 10.8.0.2, 10.8.0.3, 10.8.0.4 }"),
            "and in the group"
        );
        let peer = store::get_peer(&h.state.pool, 1).await.unwrap().unwrap();
        assert_eq!(
            (peer.notes.as_str(), peer.expires_at.is_some()),
            ("New hires", true)
        );
        let (_, detail) = h.get("/peers/1").await;
        assert!(
            !detail.contains("PrivateKey"),
            "private keys are never stored"
        );
        let (_, log) = h.get("/audit").await;
        assert!(log.contains("peer.bulk_create") && log.contains("3 peers"));
    }

    #[tokio::test]
    async fn many_peers_in_client_mode_get_invite_links_or_their_own_keys() {
        let h = Harness::new().await;
        h.configure_endpoint().await;
        let key = Harness::new_key();
        let input = format!("{}{}", render::percent_encode("alice\ncarol,"), key);
        let (status, _, body) = h
            .admin_post("/peers/bulk", &format!("mode=client&names={input}"))
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(
            body.contains("2 peers created") && body.contains("1 invite link(s)"),
            "{body}"
        );

        let link = page_between(&body, "http://invite.test", "</code>");
        assert!(link.starts_with("/invite/"));
        let (status, page) = h.get(link).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        assert!(page.contains("alice"), "the invite is for the pending peer");
        assert!(
            body.contains("public key registered"),
            "carol needs nothing sent"
        );
        assert!(body.contains("download=\"invites.csv\""));

        assert_eq!(
            h.live_ips(),
            ["10.8.0.3"],
            "only carol, who supplied a key, is live; alice waits for her invite"
        );
        let (_, list) = h.get("/").await;
        assert!(list.contains("waiting for public key"));
    }

    #[tokio::test]
    async fn one_bad_line_creates_no_peers_at_all() {
        let h = Harness::new().await;
        h.configure_endpoint().await;
        h.add_peer("existing", &[]).await;
        let taken_key = store::get_peer(&h.state.pool, 1)
            .await
            .unwrap()
            .unwrap()
            .public_key
            .unwrap()
            .to_string();

        let input = format!("fresh\nexisting\nbad!name\nreused,{taken_key}\nfine");
        let (status, _, body) = h
            .admin_post(
                "/peers/bulk",
                &format!("mode=client&names={}", render::percent_encode(&input)),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body.contains("Nothing was created"));
        assert!(
            body.contains("Line 3") && body.contains("name must be"),
            "{body}"
        );
        assert!(
            body.contains("fresh\nexisting"),
            "what was typed stays in the box"
        );
        assert_eq!(
            store::list_peers(&h.state.pool).await.unwrap().len(),
            1,
            "only the existing peer"
        );

        let input = render::percent_encode("fresh\nexisting");
        let (status, _, body) = h
            .admin_post("/peers/bulk", &format!("mode=client&names={input}"))
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(
            body.contains("Line 2") && body.contains("already exists"),
            "{body}"
        );
        let (status, _, body) = h
            .admin_post(
                "/peers/bulk",
                &format!(
                    "mode=client&names={taken}",
                    taken = render::percent_encode(&format!("reused,{taken_key}"))
                ),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body.contains("already belongs to another peer"), "{body}");
    }

    #[tokio::test]
    async fn generated_keys_need_the_server_endpoint_and_refuse_supplied_keys() {
        let h = Harness::new().await;
        let (status, _, body) = h.admin_post("/peers/bulk", "mode=server&names=alice").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body.contains("Set the server endpoint"));

        h.configure_endpoint().await;
        let with_key = render::percent_encode(&format!("alice,{}", generate_keypair().public));
        let (status, _, body) = h
            .admin_post("/peers/bulk", &format!("mode=server&names={with_key}"))
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body.contains("only be given in client mode"));
        assert_eq!(store::list_peers(&h.state.pool).await.unwrap().len(), 0);

        let (status, _, body) = h
            .admin_post("/peers/bulk", "mode=client&names=a&expires=soon")
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(body.contains("Access end must be a date"));
    }

    #[tokio::test]
    async fn bulk_peer_creation_is_for_operators_and_admins() {
        let h = Harness::new().await;
        let viewer = h.as_user("vera", Role::Viewer).await;
        let op = h.as_user("olga", Role::Operator).await;
        assert_eq!(
            h.get_as(&viewer, "/peers/bulk").await.0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            h.post_as(&viewer, "/peers/bulk", "mode=client&names=mallory")
                .await
                .0,
            StatusCode::FORBIDDEN
        );
        assert!(store::list_peers(&h.state.pool).await.unwrap().is_empty());

        assert_eq!(h.get_as(&op, "/peers/bulk").await.0, StatusCode::OK);
        assert_eq!(
            h.post_as(&op, "/peers/bulk", "mode=client&names=olga-team1")
                .await
                .0,
            StatusCode::OK
        );
        let (_, page) = h.get("/peers/new").await;
        assert!(
            page.contains("/peers/bulk"),
            "the single-peer page links to the bulk page"
        );
    }
}
