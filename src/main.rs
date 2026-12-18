mod access_store;
mod auth;
mod config;
mod db;
mod domain;
mod firewall;
mod render;
mod store;
mod views;
mod web;
mod wg;

use std::{path::PathBuf, sync::Arc, time::Duration};

use anyhow::Context;
use config::Config;
use web::AppState;

enum Command {
    Serve { config: PathBuf },
    CreateAdmin { config: PathBuf, username: String },
}

const USAGE: &str = "usage: wg-manager [-c config.toml] [serve | create-admin <username>]";

impl Command {
    fn parse(mut args: impl Iterator<Item = String>) -> Result<Self, String> {
        let mut config = PathBuf::from("config.toml");
        let mut positional = Vec::new();
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "-c" | "--config" => config = args.next().ok_or("--config needs a path")?.into(),
                _ => positional.push(arg),
            }
        }
        match positional.as_slice() {
            [] => Ok(Self::Serve { config }),
            [cmd] if cmd == "serve" => Ok(Self::Serve { config }),
            [cmd, username] if cmd == "create-admin" => Ok(Self::CreateAdmin {
                config,
                username: username.clone(),
            }),
            _ => Err(USAGE.into()),
        }
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt::init();

    match Command::parse(std::env::args().skip(1)).map_err(anyhow::Error::msg)? {
        Command::Serve { config } => serve(Config::load(&config)?).await,
        Command::CreateAdmin { config, username } => {
            create_admin(Config::load(&config)?, &username).await
        }
    }
}

fn read_new_password(username: &str) -> anyhow::Result<String> {
    use std::io::IsTerminal;

    if !std::io::stdin().is_terminal() {
        let mut line = String::new();
        std::io::stdin().read_line(&mut line)?;
        return Ok(line.trim_end_matches(['\r', '\n']).to_string());
    }
    let password = rpassword::prompt_password(format!("Password for {username}: "))?;
    anyhow::ensure!(
        password == rpassword::prompt_password("Repeat password: ")?,
        "passwords do not match"
    );
    Ok(password)
}

async fn create_admin(config: Config, username: &str) -> anyhow::Result<()> {
    let password = read_new_password(username)?;
    anyhow::ensure!(
        password.len() >= 12,
        "password must be at least 12 characters"
    );

    let pool = db::connect(&config.server.database).await?;
    store::create_admin(&pool, username, &auth::hash_password(&password)?).await?;
    println!("Admin '{username}' saved.");
    Ok(())
}

async fn serve(config: Config) -> anyhow::Result<()> {
    let pool = db::connect(&config.server.database).await?;
    let wg: Arc<dyn wg::WireGuard> =
        Arc::new(wg::KernelWireGuard::new(&config.wireguard.interface)?);
    let state = AppState {
        pool,
        wg,
        firewall: Arc::new(firewall::Nft),
        firewall_state: Arc::default(),
        interface: config.wireguard.interface.as_str().into(),
        subnet: config.wireguard.subnet,
        invite_base_url: config.server.invite_base_url().into(),
        sessions: Arc::default(),
    };

    state.reconcile().await.with_context(|| {
        format!(
            "applying peers to interface {} (does it exist, and do we have CAP_NET_ADMIN?)",
            config.wireguard.interface
        )
    })?;
    tokio::spawn(reconcile_periodically(state.clone()));

    let separate_invites = config.server.invite_listen.is_some();
    let admin = web::admin_router(state.clone(), !separate_invites);
    let admin_listener = tokio::net::TcpListener::bind(config.server.listen).await?;
    tracing::info!(listen = %config.server.listen, "admin UI ready");

    let invite_server = async {
        match config.server.invite_listen {
            Some(addr) => {
                let listener = tokio::net::TcpListener::bind(addr).await?;
                tracing::info!(listen = %addr, "invite pages ready");
                axum::serve(listener, web::invite_router(state.clone()))
                    .with_graceful_shutdown(shutdown())
                    .await?;
            }
            None => std::future::pending::<()>().await,
        }
        anyhow::Ok(())
    };
    let admin_server = async {
        axum::serve(admin_listener, admin)
            .with_graceful_shutdown(shutdown())
            .await?;
        anyhow::Ok(())
    };
    tokio::select! {
        result = admin_server => result,
        result = invite_server => result,
    }
}

async fn reconcile_periodically(state: AppState) {
    let mut interval = tokio::time::interval(Duration::from_secs(30));
    loop {
        interval.tick().await;
        if let Err(e) = state.reconcile().await {
            tracing::warn!("periodic reconcile failed: {e:#}");
        }
    }
}

async fn shutdown() {
    let _ = tokio::signal::ctrl_c().await;
}
