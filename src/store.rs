use std::{collections::HashMap, net::Ipv4Addr};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Duration, Utc};
use ipnet::Ipv4Net;
use sha2::{Digest, Sha256};
use sqlx::{Row, SqlitePool, sqlite::SqliteRow};

use crate::{
    domain::{
        allowed_ips::AllowedIps,
        ipam,
        key::PublicKey,
        peer::{KeyMode, Peer},
    },
    wg::DesiredPeer,
};

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("a peer with this name already exists")]
    NameTaken,
    #[error("this public key is already used by another peer")]
    KeyTaken,
    #[error("no free addresses left in the VPN subnet")]
    SubnetFull,
    #[error(transparent)]
    Db(#[from] sqlx::Error),
}

pub struct NewPeer {
    pub name: String,
    pub allowed_ips: AllowedIps,
    pub key_mode: KeyMode,
    pub public_key: Option<PublicKey>,
}

macro_rules! select_peer {
    ($tail:literal) => {
        concat!(
            "SELECT id, name, public_key, ip, allowed_ips, key_mode, enabled, created_at, notes, expires_at, invite_expires_at FROM peers ",
            $tail
        )
    };
}

fn decode_error(message: impl Into<String>) -> sqlx::Error {
    sqlx::Error::Decode(message.into().into())
}

fn peer_from_row(row: &SqliteRow) -> Result<Peer, sqlx::Error> {
    let public_key: Option<String> = row.try_get("public_key")?;
    let ip: String = row.try_get("ip")?;
    let allowed_ips: String = row.try_get("allowed_ips")?;
    let key_mode: String = row.try_get("key_mode")?;
    Ok(Peer {
        id: row.try_get("id")?,
        name: row.try_get("name")?,
        public_key: public_key
            .map(|key| {
                key.parse()
                    .map_err(|e| decode_error(format!("stored public key: {e}")))
            })
            .transpose()?,
        ip: ip
            .parse()
            .map_err(|_| decode_error(format!("stored ip '{ip}'")))?,
        allowed_ips: allowed_ips
            .parse()
            .map_err(|e| decode_error(format!("stored allowed ips: {e}")))?,
        key_mode: key_mode.parse().map_err(decode_error)?,
        enabled: row.try_get("enabled")?,
        notes: row.try_get("notes")?,
        expires_at: row
            .try_get::<Option<String>, _>("expires_at")?
            .map(|text| {
                DateTime::parse_from_rfc3339(&text)
                    .map(|t| t.with_timezone(&Utc))
                    .map_err(|_| decode_error(format!("stored expiry '{text}'")))
            })
            .transpose()?,
        created_at: row.try_get::<DateTime<Utc>, _>("created_at")?,
    })
}

fn unique_violation_target(error: &sqlx::Error) -> Option<String> {
    let db = error.as_database_error()?;
    db.is_unique_violation().then(|| db.message().to_string())
}

pub async fn create_peer(
    pool: &SqlitePool,
    subnet: Ipv4Net,
    new: NewPeer,
) -> Result<Peer, StoreError> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let used: Vec<String> = sqlx::query_scalar("SELECT ip FROM peers")
        .fetch_all(&mut *tx)
        .await?;
    let used: Vec<Ipv4Addr> = used.iter().filter_map(|ip| ip.parse().ok()).collect();
    let ip = ipam::next_free(subnet, &used).ok_or(StoreError::SubnetFull)?;

    let inserted = sqlx::query_scalar::<_, i64>(
        "INSERT INTO peers (name, public_key, ip, allowed_ips, key_mode) VALUES (?, ?, ?, ?, ?) RETURNING id",
    )
    .bind(&new.name)
    .bind(new.public_key.as_ref().map(ToString::to_string))
    .bind(ip.to_string())
    .bind(new.allowed_ips.to_string())
    .bind(new.key_mode.as_str())
    .fetch_one(&mut *tx)
    .await;
    let id = inserted.map_err(map_unique_violation)?;
    tx.commit().await?;
    Ok(get_peer(pool, id).await?.expect("peer was just inserted"))
}

pub struct BulkPeer {
    pub peer: NewPeer,
    pub invite: Option<InviteSecret>,
}

/// Creates every peer, with its address, groups, notes, expiry and invite, or none of them.
pub async fn create_peers(
    pool: &SqlitePool,
    subnet: Ipv4Net,
    batch: Vec<BulkPeer>,
    notes: &str,
    expires_at: Option<DateTime<Utc>>,
    group_ids: &[i64],
) -> Result<Vec<Peer>, StoreError> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let used: Vec<String> = sqlx::query_scalar("SELECT ip FROM peers")
        .fetch_all(&mut *tx)
        .await?;
    let mut used: Vec<Ipv4Addr> = used.iter().filter_map(|ip| ip.parse().ok()).collect();

    let mut ids = Vec::with_capacity(batch.len());
    for BulkPeer { peer, invite } in batch {
        let ip = ipam::next_free(subnet, &used).ok_or(StoreError::SubnetFull)?;
        used.push(ip);
        let id = sqlx::query_scalar::<_, i64>(
            "INSERT INTO peers (name, public_key, ip, allowed_ips, key_mode, notes, expires_at, invite_token_hash, invite_expires_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING id",
        )
        .bind(&peer.name)
        .bind(peer.public_key.as_ref().map(ToString::to_string))
        .bind(ip.to_string())
        .bind(peer.allowed_ips.to_string())
        .bind(peer.key_mode.as_str())
        .bind(notes)
        .bind(expires_at.map(timestamp))
        .bind(invite.as_ref().map(|i| i.hash.clone()))
        .bind(invite.as_ref().map(|i| i.expires_at.clone()))
        .fetch_one(&mut *tx)
        .await
        .map_err(map_unique_violation)?;
        for group_id in group_ids {
            sqlx::query("INSERT OR IGNORE INTO peer_groups (peer_id, group_id) VALUES (?, ?)")
                .bind(id)
                .bind(group_id)
                .execute(&mut *tx)
                .await?;
        }
        ids.push(id);
    }
    tx.commit().await?;

    let mut created = Vec::with_capacity(ids.len());
    for id in ids {
        created.push(get_peer(pool, id).await?.expect("peer was just inserted"));
    }
    Ok(created)
}

fn map_unique_violation(error: sqlx::Error) -> StoreError {
    match unique_violation_target(&error) {
        Some(message) if message.contains("peers.name") => StoreError::NameTaken,
        Some(message) if message.contains("peers.public_key") => StoreError::KeyTaken,
        _ => StoreError::Db(error),
    }
}

pub async fn list_peers(pool: &SqlitePool) -> Result<Vec<Peer>, sqlx::Error> {
    sqlx::query(select_peer!("ORDER BY id"))
        .try_map(|row: SqliteRow| peer_from_row(&row))
        .fetch_all(pool)
        .await
}

pub async fn get_peer(pool: &SqlitePool, id: i64) -> Result<Option<Peer>, sqlx::Error> {
    sqlx::query(select_peer!("WHERE id = ?"))
        .bind(id)
        .try_map(|row: SqliteRow| peer_from_row(&row))
        .fetch_optional(pool)
        .await
}

pub async fn set_public_key(
    pool: &SqlitePool,
    id: i64,
    key: Option<&PublicKey>,
) -> Result<(), StoreError> {
    sqlx::query("UPDATE peers SET public_key = ? WHERE id = ?")
        .bind(key.map(ToString::to_string))
        .bind(id)
        .execute(pool)
        .await
        .map_err(map_unique_violation)?;
    Ok(())
}

pub async fn set_enabled(pool: &SqlitePool, id: i64, enabled: bool) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE peers SET enabled = ? WHERE id = ?")
        .bind(enabled)
        .bind(id)
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn delete_peer(pool: &SqlitePool, id: i64) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM peers WHERE id = ?")
        .bind(id)
        .execute(pool)
        .await?;
    Ok(())
}

/// Fixed-width UTC timestamps compare correctly as text in SQL.
pub fn timestamp(time: DateTime<Utc>) -> String {
    time.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

pub async fn update_peer_details(
    pool: &SqlitePool,
    id: i64,
    name: &str,
    notes: &str,
    expires_at: Option<DateTime<Utc>>,
) -> Result<(), StoreError> {
    sqlx::query("UPDATE peers SET name = ?, notes = ?, expires_at = ? WHERE id = ?")
        .bind(name)
        .bind(notes)
        .bind(expires_at.map(timestamp))
        .bind(id)
        .execute(pool)
        .await
        .map_err(map_unique_violation)?;
    Ok(())
}

pub async fn desired_peers(pool: &SqlitePool) -> Result<Vec<DesiredPeer>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT public_key, ip FROM peers WHERE enabled = 1 AND public_key IS NOT NULL \
         AND (expires_at IS NULL OR expires_at > ?)",
    )
    .bind(timestamp(Utc::now()))
    .fetch_all(pool)
    .await?;
    rows.iter()
        .map(|row| {
            let ip: String = row.try_get("ip")?;
            Ok(DesiredPeer {
                public_key: row.try_get("public_key")?,
                ip: ip
                    .parse()
                    .map_err(|_| decode_error(format!("stored ip '{ip}'")))?,
            })
        })
        .collect()
}

const INVITE_TTL_HOURS: i64 = 72;

pub struct Invite {
    pub token: String,
}

fn hash_token(token: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(token.as_bytes()))
}

/// A fresh invite: the token goes to the user, only its hash is stored.
pub struct InviteSecret {
    pub token: String,
    hash: String,
    expires_at: String,
}

pub fn new_invite() -> InviteSecret {
    let token = URL_SAFE_NO_PAD.encode(rand::random::<[u8; 24]>());
    InviteSecret {
        hash: hash_token(&token),
        expires_at: (Utc::now() + Duration::hours(INVITE_TTL_HOURS)).to_rfc3339(),
        token,
    }
}

pub async fn create_invite(pool: &SqlitePool, peer_id: i64) -> Result<Invite, sqlx::Error> {
    let invite = new_invite();
    sqlx::query("UPDATE peers SET invite_token_hash = ?, invite_expires_at = ? WHERE id = ?")
        .bind(&invite.hash)
        .bind(&invite.expires_at)
        .bind(peer_id)
        .execute(pool)
        .await?;
    Ok(Invite {
        token: invite.token,
    })
}

pub async fn peer_for_invite(pool: &SqlitePool, token: &str) -> Result<Option<Peer>, sqlx::Error> {
    let row = sqlx::query(select_peer!("WHERE invite_token_hash = ?"))
        .bind(hash_token(token))
        .fetch_optional(pool)
        .await?;
    let Some(row) = row else { return Ok(None) };
    let expires: Option<String> = row.try_get("invite_expires_at")?;
    let still_valid = expires
        .and_then(|e| DateTime::parse_from_rfc3339(&e).ok())
        .is_some_and(|e| e > Utc::now());
    if !still_valid {
        return Ok(None);
    }
    Ok(Some(peer_from_row(&row)?))
}

pub async fn clear_invite(pool: &SqlitePool, peer_id: i64) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE peers SET invite_token_hash = NULL, invite_expires_at = NULL WHERE id = ?")
        .bind(peer_id)
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn load_settings(pool: &SqlitePool) -> Result<HashMap<String, String>, sqlx::Error> {
    let rows = sqlx::query("SELECT key, value FROM settings")
        .fetch_all(pool)
        .await?;
    rows.iter()
        .map(|row| Ok((row.try_get("key")?, row.try_get("value")?)))
        .collect()
}

pub async fn save_setting(
    pool: &SqlitePool,
    key: &str,
    value: Option<&str>,
) -> Result<(), sqlx::Error> {
    match value {
        Some(value) => {
            sqlx::query("INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
                .bind(key)
                .bind(value)
                .execute(pool)
                .await?;
        }
        None => {
            sqlx::query("DELETE FROM settings WHERE key = ?")
                .bind(key)
                .execute(pool)
                .await?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{db, domain::key::generate_keypair};

    async fn test_pool() -> (tempfile::TempDir, SqlitePool) {
        let dir = tempfile::tempdir().unwrap();
        let pool = db::connect(&dir.path().join("test.db")).await.unwrap();
        (dir, pool)
    }

    fn subnet() -> Ipv4Net {
        "10.8.0.0/29".parse().unwrap()
    }

    fn new_peer(name: &str, key: Option<PublicKey>) -> NewPeer {
        NewPeer {
            name: name.into(),
            allowed_ips: "10.8.0.1/32".parse().unwrap(),
            key_mode: KeyMode::Client,
            public_key: key,
        }
    }

    #[tokio::test]
    async fn allocates_sequential_addresses_and_round_trips() {
        let (_dir, pool) = test_pool().await;
        let key = generate_keypair().public;
        let a = create_peer(&pool, subnet(), new_peer("a", Some(key.clone())))
            .await
            .unwrap();
        let b = create_peer(&pool, subnet(), new_peer("b", None))
            .await
            .unwrap();
        assert_eq!(a.ip.to_string(), "10.8.0.2");
        assert_eq!(b.ip.to_string(), "10.8.0.3");
        assert_eq!(a.public_key, Some(key));
        assert!(b.public_key.is_none());
        assert_eq!(list_peers(&pool).await.unwrap().len(), 2);
    }

    #[tokio::test]
    async fn reuses_the_address_of_a_deleted_peer() {
        let (_dir, pool) = test_pool().await;
        let a = create_peer(&pool, subnet(), new_peer("a", None))
            .await
            .unwrap();
        delete_peer(&pool, a.id).await.unwrap();
        let b = create_peer(&pool, subnet(), new_peer("b", None))
            .await
            .unwrap();
        assert_eq!(b.ip, a.ip);
    }

    #[tokio::test]
    async fn rejects_duplicate_names_and_keys() {
        let (_dir, pool) = test_pool().await;
        let key = generate_keypair().public;
        create_peer(&pool, subnet(), new_peer("a", Some(key.clone())))
            .await
            .unwrap();
        assert!(matches!(
            create_peer(&pool, subnet(), new_peer("a", None)).await,
            Err(StoreError::NameTaken)
        ));
        assert!(matches!(
            create_peer(&pool, subnet(), new_peer("b", Some(key))).await,
            Err(StoreError::KeyTaken)
        ));
    }

    #[tokio::test]
    async fn reports_a_full_subnet() {
        let (_dir, pool) = test_pool().await;
        let tiny: Ipv4Net = "10.8.0.0/30".parse().unwrap();
        create_peer(&pool, tiny, new_peer("a", None)).await.unwrap();
        assert!(matches!(
            create_peer(&pool, tiny, new_peer("b", None)).await,
            Err(StoreError::SubnetFull)
        ));
    }

    #[tokio::test]
    async fn only_enabled_peers_with_keys_are_desired() {
        let (_dir, pool) = test_pool().await;
        let active = create_peer(
            &pool,
            subnet(),
            new_peer("active", Some(generate_keypair().public)),
        )
        .await
        .unwrap();
        let off = create_peer(
            &pool,
            subnet(),
            new_peer("off", Some(generate_keypair().public)),
        )
        .await
        .unwrap();
        create_peer(&pool, subnet(), new_peer("pending", None))
            .await
            .unwrap();
        set_enabled(&pool, off.id, false).await.unwrap();

        let desired = desired_peers(&pool).await.unwrap();
        assert_eq!(desired.len(), 1);
        assert_eq!(desired[0].ip, active.ip);
    }

    #[tokio::test]
    async fn invites_resolve_once_and_stop_after_clearing() {
        let (_dir, pool) = test_pool().await;
        let peer = create_peer(&pool, subnet(), new_peer("a", None))
            .await
            .unwrap();
        let invite = create_invite(&pool, peer.id).await.unwrap();

        assert_eq!(
            peer_for_invite(&pool, &invite.token)
                .await
                .unwrap()
                .unwrap()
                .id,
            peer.id
        );
        assert!(peer_for_invite(&pool, "wrong").await.unwrap().is_none());

        clear_invite(&pool, peer.id).await.unwrap();
        assert!(
            peer_for_invite(&pool, &invite.token)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn expired_invites_do_not_resolve() {
        let (_dir, pool) = test_pool().await;
        let peer = create_peer(&pool, subnet(), new_peer("a", None))
            .await
            .unwrap();
        let invite = create_invite(&pool, peer.id).await.unwrap();
        let past = (Utc::now() - Duration::hours(1)).to_rfc3339();
        sqlx::query("UPDATE peers SET invite_expires_at = ?")
            .bind(past)
            .execute(&pool)
            .await
            .unwrap();
        assert!(
            peer_for_invite(&pool, &invite.token)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn settings_upsert_and_delete() {
        let (_dir, pool) = test_pool().await;
        save_setting(&pool, "endpoint", Some("a:1")).await.unwrap();
        save_setting(&pool, "endpoint", Some("b:2")).await.unwrap();
        assert_eq!(load_settings(&pool).await.unwrap()["endpoint"], "b:2");
        save_setting(&pool, "endpoint", None).await.unwrap();
        assert!(load_settings(&pool).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn expired_peers_are_not_desired_and_details_round_trip() {
        let (_dir, pool) = test_pool().await;
        let live = create_peer(
            &pool,
            subnet(),
            new_peer("live", Some(generate_keypair().public)),
        )
        .await
        .unwrap();
        let old = create_peer(
            &pool,
            subnet(),
            new_peer("old", Some(generate_keypair().public)),
        )
        .await
        .unwrap();
        let past = Utc::now() - Duration::days(1);
        let future = Utc::now() + Duration::days(1);
        update_peer_details(&pool, old.id, "old", "gone", Some(past))
            .await
            .unwrap();
        update_peer_details(&pool, live.id, "live", "here", Some(future))
            .await
            .unwrap();

        let desired = desired_peers(&pool).await.unwrap();
        assert_eq!(desired.len(), 1);
        assert_eq!(desired[0].ip, live.ip);
        let stored = get_peer(&pool, old.id).await.unwrap().unwrap();
        assert_eq!(stored.notes, "gone");
        assert!(stored.is_expired_at(Utc::now()));
        assert!(matches!(
            update_peer_details(&pool, old.id, "live", "", None).await,
            Err(StoreError::NameTaken)
        ));
    }

    fn bulk(name: &str, with_key: bool, invite: bool) -> BulkPeer {
        BulkPeer {
            peer: new_peer(name, with_key.then(|| generate_keypair().public)),
            invite: invite.then(new_invite),
        }
    }

    #[tokio::test]
    async fn bulk_creation_allocates_addresses_and_stores_everything() {
        let (_dir, pool) = test_pool().await;
        sqlx::query("INSERT INTO access_groups (name) VALUES ('g')")
            .execute(&pool)
            .await
            .unwrap();
        let invite = new_invite();
        let token = invite.token.clone();
        let batch = vec![
            bulk("alice", true, false),
            BulkPeer {
                peer: new_peer("bob", None),
                invite: Some(invite),
            },
        ];
        let when = Utc::now() + Duration::days(3);
        let created = create_peers(
            &pool,
            "10.8.0.0/24".parse().unwrap(),
            batch,
            "new hires",
            Some(when),
            &[1],
        )
        .await
        .unwrap();

        assert_eq!(
            created.iter().map(|p| p.ip.to_string()).collect::<Vec<_>>(),
            ["10.8.0.2", "10.8.0.3"]
        );
        assert!(
            created
                .iter()
                .all(|p| p.notes == "new hires" && p.expires_at.is_some())
        );
        assert_eq!(
            peer_for_invite(&pool, &token).await.unwrap().unwrap().name,
            "bob"
        );
        let in_group: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM peer_groups WHERE group_id = 1")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(in_group, 2);
    }

    #[tokio::test]
    async fn a_failed_bulk_creation_leaves_nothing_behind() {
        let (_dir, pool) = test_pool().await;
        let subnet: Ipv4Net = "10.8.0.0/29".parse().unwrap();
        create_peer(&pool, subnet, new_peer("existing", None))
            .await
            .unwrap();

        let clash = vec![bulk("fresh", true, false), bulk("existing", true, false)];
        assert!(matches!(
            create_peers(&pool, subnet, clash, "", None, &[]).await,
            Err(StoreError::NameTaken)
        ));

        let too_many: Vec<BulkPeer> = (0..10)
            .map(|i| bulk(&format!("p{i}"), true, false))
            .collect();
        assert!(matches!(
            create_peers(&pool, subnet, too_many, "", None, &[]).await,
            Err(StoreError::SubnetFull)
        ));

        let names: Vec<String> = list_peers(&pool)
            .await
            .unwrap()
            .into_iter()
            .map(|p| p.name)
            .collect();
        assert_eq!(names, ["existing"], "neither failed batch created anything");
    }
}
