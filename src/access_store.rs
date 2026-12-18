use std::collections::HashMap;

use ipnet::Ipv4Net;
use sqlx::{Row, SqlitePool, sqlite::SqliteRow};

use crate::{
    domain::access::{NewResource, Resource},
    firewall::{GroupRules, Model},
};

#[derive(Debug, thiserror::Error)]
pub enum AccessError {
    #[error("that name is already in use")]
    NameTaken,
    #[error(transparent)]
    Db(#[from] sqlx::Error),
}

fn map_unique(error: sqlx::Error) -> AccessError {
    match error.as_database_error() {
        Some(db) if db.is_unique_violation() => AccessError::NameTaken,
        _ => AccessError::Db(error),
    }
}

fn decode_error(message: String) -> sqlx::Error {
    sqlx::Error::Decode(message.into())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Group {
    pub id: i64,
    pub name: String,
    pub description: String,
}

#[derive(Debug, Clone)]
pub struct GroupSummary {
    pub group: Group,
    pub members: i64,
    pub resources: i64,
}

macro_rules! select_resource {
    ($tail:literal) => {
        concat!(
            "SELECT r.id, r.name, r.destination, r.protocol, r.ports FROM resources r ",
            $tail
        )
    };
}

fn resource_from_row(row: &SqliteRow) -> Result<Resource, sqlx::Error> {
    let destination: String = row.try_get("destination")?;
    let protocol: String = row.try_get("protocol")?;
    let ports: Option<String> = row.try_get("ports")?;
    Ok(Resource {
        id: row.try_get("id")?,
        name: row.try_get("name")?,
        destination: destination
            .parse::<Ipv4Net>()
            .map_err(|_| decode_error(format!("stored destination '{destination}'")))?,
        protocol: protocol.parse().map_err(decode_error)?,
        ports: ports.map(|p| p.parse().map_err(decode_error)).transpose()?,
    })
}

pub async fn list_resources(pool: &SqlitePool) -> Result<Vec<Resource>, sqlx::Error> {
    sqlx::query(select_resource!("ORDER BY r.name"))
        .try_map(|row: SqliteRow| resource_from_row(&row))
        .fetch_all(pool)
        .await
}

pub async fn get_resource(pool: &SqlitePool, id: i64) -> Result<Option<Resource>, sqlx::Error> {
    sqlx::query(select_resource!("WHERE r.id = ?"))
        .bind(id)
        .try_map(|row: SqliteRow| resource_from_row(&row))
        .fetch_optional(pool)
        .await
}

pub async fn create_resource(pool: &SqlitePool, new: &NewResource) -> Result<i64, AccessError> {
    sqlx::query_scalar("INSERT INTO resources (name, destination, protocol, ports) VALUES (?, ?, ?, ?) RETURNING id")
        .bind(&new.name)
        .bind(new.destination.to_string())
        .bind(new.protocol.as_str())
        .bind(new.ports.as_ref().map(ToString::to_string))
        .fetch_one(pool)
        .await
        .map_err(map_unique)
}

pub async fn update_resource(
    pool: &SqlitePool,
    id: i64,
    new: &NewResource,
) -> Result<(), AccessError> {
    sqlx::query(
        "UPDATE resources SET name = ?, destination = ?, protocol = ?, ports = ? WHERE id = ?",
    )
    .bind(&new.name)
    .bind(new.destination.to_string())
    .bind(new.protocol.as_str())
    .bind(new.ports.as_ref().map(ToString::to_string))
    .bind(id)
    .execute(pool)
    .await
    .map_err(map_unique)?;
    Ok(())
}

pub async fn delete_resource(pool: &SqlitePool, id: i64) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM resources WHERE id = ?")
        .bind(id)
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn resource_usage(pool: &SqlitePool) -> Result<HashMap<i64, Vec<String>>, sqlx::Error> {
    let rows = sqlx::query("SELECT gr.resource_id, g.name FROM group_resources gr JOIN access_groups g ON g.id = gr.group_id ORDER BY g.name")
        .fetch_all(pool)
        .await?;
    let mut usage: HashMap<i64, Vec<String>> = HashMap::new();
    for row in rows {
        usage
            .entry(row.try_get("resource_id")?)
            .or_default()
            .push(row.try_get("name")?);
    }
    Ok(usage)
}

fn group_from_row(row: &SqliteRow) -> Result<Group, sqlx::Error> {
    Ok(Group {
        id: row.try_get("id")?,
        name: row.try_get("name")?,
        description: row.try_get("description")?,
    })
}

pub async fn list_groups(pool: &SqlitePool) -> Result<Vec<GroupSummary>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT g.id, g.name, g.description, \
         (SELECT COUNT(*) FROM peer_groups pg WHERE pg.group_id = g.id) AS members, \
         (SELECT COUNT(*) FROM group_resources gr WHERE gr.group_id = g.id) AS resources \
         FROM access_groups g ORDER BY g.name",
    )
    .fetch_all(pool)
    .await?;
    rows.iter()
        .map(|row| {
            Ok(GroupSummary {
                group: group_from_row(row)?,
                members: row.try_get("members")?,
                resources: row.try_get("resources")?,
            })
        })
        .collect()
}

pub async fn get_group(pool: &SqlitePool, id: i64) -> Result<Option<Group>, sqlx::Error> {
    sqlx::query("SELECT id, name, description FROM access_groups WHERE id = ?")
        .bind(id)
        .try_map(|row: SqliteRow| group_from_row(&row))
        .fetch_optional(pool)
        .await
}

pub async fn create_group(
    pool: &SqlitePool,
    name: &str,
    description: &str,
) -> Result<i64, AccessError> {
    sqlx::query_scalar("INSERT INTO access_groups (name, description) VALUES (?, ?) RETURNING id")
        .bind(name)
        .bind(description)
        .fetch_one(pool)
        .await
        .map_err(map_unique)
}

pub async fn update_group(
    pool: &SqlitePool,
    id: i64,
    name: &str,
    description: &str,
) -> Result<(), AccessError> {
    sqlx::query("UPDATE access_groups SET name = ?, description = ? WHERE id = ?")
        .bind(name)
        .bind(description)
        .bind(id)
        .execute(pool)
        .await
        .map_err(map_unique)?;
    Ok(())
}

pub async fn delete_group(pool: &SqlitePool, id: i64) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM access_groups WHERE id = ?")
        .bind(id)
        .execute(pool)
        .await?;
    Ok(())
}

async fn ids(pool: &SqlitePool, sql: &'static str, id: i64) -> Result<Vec<i64>, sqlx::Error> {
    sqlx::query_scalar(sql).bind(id).fetch_all(pool).await
}

pub async fn group_resource_ids(pool: &SqlitePool, group_id: i64) -> Result<Vec<i64>, sqlx::Error> {
    ids(
        pool,
        "SELECT resource_id FROM group_resources WHERE group_id = ?",
        group_id,
    )
    .await
}

pub async fn group_member_ids(pool: &SqlitePool, group_id: i64) -> Result<Vec<i64>, sqlx::Error> {
    ids(
        pool,
        "SELECT peer_id FROM peer_groups WHERE group_id = ?",
        group_id,
    )
    .await
}

pub async fn peer_group_ids(pool: &SqlitePool, peer_id: i64) -> Result<Vec<i64>, sqlx::Error> {
    ids(
        pool,
        "SELECT group_id FROM peer_groups WHERE peer_id = ?",
        peer_id,
    )
    .await
}

pub async fn set_group_resources(
    pool: &SqlitePool,
    group_id: i64,
    resource_ids: &[i64],
) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query("DELETE FROM group_resources WHERE group_id = ?")
        .bind(group_id)
        .execute(&mut *tx)
        .await?;
    for id in resource_ids {
        sqlx::query("INSERT OR IGNORE INTO group_resources (group_id, resource_id) VALUES (?, ?)")
            .bind(group_id)
            .bind(id)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await
}

pub async fn set_group_members(
    pool: &SqlitePool,
    group_id: i64,
    peer_ids: &[i64],
) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query("DELETE FROM peer_groups WHERE group_id = ?")
        .bind(group_id)
        .execute(&mut *tx)
        .await?;
    for id in peer_ids {
        sqlx::query("INSERT OR IGNORE INTO peer_groups (peer_id, group_id) VALUES (?, ?)")
            .bind(id)
            .bind(group_id)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await
}

pub async fn set_peer_groups(
    pool: &SqlitePool,
    peer_id: i64,
    group_ids: &[i64],
) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query("DELETE FROM peer_groups WHERE peer_id = ?")
        .bind(peer_id)
        .execute(&mut *tx)
        .await?;
    for id in group_ids {
        sqlx::query("INSERT OR IGNORE INTO peer_groups (peer_id, group_id) VALUES (?, ?)")
            .bind(peer_id)
            .bind(id)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await
}

pub async fn group_names_by_peer(
    pool: &SqlitePool,
) -> Result<HashMap<i64, Vec<String>>, sqlx::Error> {
    let rows = sqlx::query("SELECT pg.peer_id, g.name FROM peer_groups pg JOIN access_groups g ON g.id = pg.group_id ORDER BY g.name")
        .fetch_all(pool)
        .await?;
    let mut names: HashMap<i64, Vec<String>> = HashMap::new();
    for row in rows {
        names
            .entry(row.try_get("peer_id")?)
            .or_default()
            .push(row.try_get("name")?);
    }
    Ok(names)
}

pub async fn effective_access(
    pool: &SqlitePool,
    peer_id: i64,
) -> Result<Vec<(String, Resource)>, sqlx::Error> {
    let rows = sqlx::query(
        "SELECT g.name AS group_name, r.id, r.name, r.destination, r.protocol, r.ports \
         FROM peer_groups pg \
         JOIN access_groups g ON g.id = pg.group_id \
         JOIN group_resources gr ON gr.group_id = g.id \
         JOIN resources r ON r.id = gr.resource_id \
         WHERE pg.peer_id = ? ORDER BY g.name, r.name",
    )
    .bind(peer_id)
    .fetch_all(pool)
    .await?;
    rows.iter()
        .map(|row| Ok((row.try_get("group_name")?, resource_from_row(row)?)))
        .collect()
}

pub async fn firewall_model(
    pool: &SqlitePool,
    interface: &str,
    subnet: Ipv4Net,
    nat: bool,
) -> Result<Model, sqlx::Error> {
    let member_rows = sqlx::query(
        "SELECT pg.group_id, p.ip FROM peer_groups pg JOIN peers p ON p.id = pg.peer_id \
         WHERE p.enabled = 1 AND p.public_key IS NOT NULL \
         AND (p.expires_at IS NULL OR p.expires_at > ?) ORDER BY pg.group_id",
    )
    .bind(crate::store::timestamp(chrono::Utc::now()))
    .fetch_all(pool)
    .await?;
    let mut members: HashMap<i64, Vec<std::net::Ipv4Addr>> = HashMap::new();
    for row in member_rows {
        let ip: String = row.try_get("ip")?;
        let ip = ip
            .parse()
            .map_err(|_| decode_error(format!("stored ip '{ip}'")))?;
        members
            .entry(row.try_get("group_id")?)
            .or_default()
            .push(ip);
    }

    let resource_rows = sqlx::query(
        "SELECT gr.group_id, r.id, r.name, r.destination, r.protocol, r.ports \
         FROM group_resources gr JOIN resources r ON r.id = gr.resource_id ORDER BY gr.group_id, r.id",
    )
    .fetch_all(pool)
    .await?;
    let mut resources: HashMap<i64, Vec<Resource>> = HashMap::new();
    for row in &resource_rows {
        resources
            .entry(row.try_get("group_id")?)
            .or_default()
            .push(resource_from_row(row)?);
    }

    let group_ids: Vec<i64> = sqlx::query_scalar("SELECT id FROM access_groups ORDER BY id")
        .fetch_all(pool)
        .await?;
    let groups = group_ids
        .into_iter()
        .map(|id| GroupRules {
            id,
            members: members.remove(&id).unwrap_or_default(),
            resources: resources.remove(&id).unwrap_or_default(),
        })
        .collect();
    Ok(Model {
        interface: interface.to_string(),
        subnet,
        nat,
        groups,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        db,
        domain::{key::generate_keypair, peer::KeyMode},
        store::{self, NewPeer},
    };

    async fn pool() -> (tempfile::TempDir, SqlitePool) {
        let dir = tempfile::tempdir().unwrap();
        let pool = db::connect(&dir.path().join("t.db")).await.unwrap();
        (dir, pool)
    }

    fn subnet() -> Ipv4Net {
        "10.8.0.0/24".parse().unwrap()
    }

    async fn peer(pool: &SqlitePool, name: &str, with_key: bool) -> i64 {
        let new = NewPeer {
            name: name.into(),
            allowed_ips: "10.8.0.1/32".parse().unwrap(),
            key_mode: KeyMode::Client,
            public_key: with_key.then(|| generate_keypair().public),
        };
        store::create_peer(pool, subnet(), new).await.unwrap().id
    }

    async fn resource(
        pool: &SqlitePool,
        name: &str,
        destination: &str,
        protocol: &str,
        ports: &str,
    ) -> i64 {
        create_resource(
            pool,
            &NewResource::parse(name, destination, protocol, ports).unwrap(),
        )
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn resources_round_trip_and_reject_duplicate_names() {
        let (_dir, pool) = pool().await;
        let id = resource(&pool, "db", "10.20.1.5", "tcp", "5432").await;
        let stored = get_resource(&pool, id).await.unwrap().unwrap();
        assert_eq!(stored.destination.to_string(), "10.20.1.5/32");
        assert_eq!(stored.ports.unwrap().to_string(), "5432");
        let again = create_resource(
            &pool,
            &NewResource::parse("db", "10.0.0.1", "any", "").unwrap(),
        )
        .await;
        assert!(matches!(again, Err(AccessError::NameTaken)));

        update_resource(
            &pool,
            id,
            &NewResource::parse("db2", "10.20.1.6", "tcp", "5433").unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(get_resource(&pool, id).await.unwrap().unwrap().name, "db2");
        delete_resource(&pool, id).await.unwrap();
        assert!(list_resources(&pool).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn peers_can_belong_to_several_groups_and_moving_teams_is_one_edit() {
        let (_dir, pool) = pool().await;
        let alice = peer(&pool, "alice", true).await;
        let team_a = create_group(&pool, "team-a", "").await.unwrap();
        let team_b = create_group(&pool, "team-b", "").await.unwrap();

        set_peer_groups(&pool, alice, &[team_a, team_b])
            .await
            .unwrap();
        assert_eq!(peer_group_ids(&pool, alice).await.unwrap().len(), 2);
        assert_eq!(
            group_names_by_peer(&pool).await.unwrap()[&alice],
            ["team-a", "team-b"]
        );

        set_peer_groups(&pool, alice, &[team_b]).await.unwrap();
        assert_eq!(peer_group_ids(&pool, alice).await.unwrap(), [team_b]);
        assert!(group_member_ids(&pool, team_a).await.unwrap().is_empty());
        let summaries = list_groups(&pool).await.unwrap();
        assert_eq!(
            summaries
                .iter()
                .find(|s| s.group.id == team_b)
                .unwrap()
                .members,
            1
        );
    }

    #[tokio::test]
    async fn deleting_peers_groups_or_resources_cleans_up_links() {
        let (_dir, pool) = pool().await;
        let alice = peer(&pool, "alice", true).await;
        let group = create_group(&pool, "g", "").await.unwrap();
        let res = resource(&pool, "r", "10.0.0.1", "any", "").await;
        set_group_members(&pool, group, &[alice]).await.unwrap();
        set_group_resources(&pool, group, &[res]).await.unwrap();

        store::delete_peer(&pool, alice).await.unwrap();
        assert!(
            group_member_ids(&pool, group).await.unwrap().is_empty(),
            "resigned peer leaves every group"
        );
        delete_resource(&pool, res).await.unwrap();
        assert!(group_resource_ids(&pool, group).await.unwrap().is_empty());
        delete_group(&pool, group).await.unwrap();
        assert!(list_groups(&pool).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn effective_access_is_the_union_across_groups() {
        let (_dir, pool) = pool().await;
        let alice = peer(&pool, "alice", true).await;
        let (a, b) = (
            create_group(&pool, "a", "").await.unwrap(),
            create_group(&pool, "b", "").await.unwrap(),
        );
        let db = resource(&pool, "db", "10.20.1.5", "tcp", "5432").await;
        let cache = resource(&pool, "cache", "10.20.1.6", "tcp", "6379").await;
        set_group_resources(&pool, a, &[db]).await.unwrap();
        set_group_resources(&pool, b, &[db, cache]).await.unwrap();
        set_peer_groups(&pool, alice, &[a, b]).await.unwrap();

        let access = effective_access(&pool, alice).await.unwrap();
        let names: Vec<_> = access
            .iter()
            .map(|(g, r)| format!("{g}:{}", r.name))
            .collect();
        assert_eq!(names, ["a:db", "b:cache", "b:db"]);
    }

    #[tokio::test]
    async fn firewall_model_only_includes_enabled_registered_peers() {
        let (_dir, pool) = pool().await;
        let active = peer(&pool, "active", true).await;
        let disabled = peer(&pool, "disabled", true).await;
        let pending = peer(&pool, "pending", false).await;
        let group = create_group(&pool, "g", "").await.unwrap();
        let res = resource(&pool, "r", "10.0.0.1", "any", "").await;
        set_group_resources(&pool, group, &[res]).await.unwrap();
        set_group_members(&pool, group, &[active, disabled, pending])
            .await
            .unwrap();
        store::set_enabled(&pool, disabled, false).await.unwrap();

        let model = firewall_model(&pool, "wg0", subnet(), true).await.unwrap();
        assert_eq!(model.groups.len(), 1);
        assert_eq!(
            model.groups[0].members.len(),
            1,
            "only the active peer is a member in the firewall"
        );
        assert_eq!(model.groups[0].members[0].to_string(), "10.8.0.2");
        assert_eq!(model.groups[0].resources.len(), 1);
    }
}
