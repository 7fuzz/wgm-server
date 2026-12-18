use chrono::Utc;
use sqlx::{Row, SqlitePool, sqlite::SqliteRow};

use crate::domain::user::Role;

#[derive(Debug, thiserror::Error)]
pub enum UserError {
    #[error("that username is already taken")]
    NameTaken,
    #[error(transparent)]
    Db(#[from] sqlx::Error),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct User {
    pub id: i64,
    pub username: String,
    pub role: Role,
    pub disabled: bool,
    pub must_change_password: bool,
    pub last_login_at: Option<String>,
    pub created_at: String,
}

pub struct UserAuth {
    pub user: User,
    pub password_hash: String,
}

macro_rules! select_user {
    ($tail:literal) => {
        concat!(
            "SELECT id, username, role, disabled, must_change_password, last_login_at, created_at, password_hash FROM users ",
            $tail
        )
    };
}

fn user_from_row(row: &SqliteRow) -> Result<User, sqlx::Error> {
    let role: String = row.try_get("role")?;
    Ok(User {
        id: row.try_get("id")?,
        username: row.try_get("username")?,
        role: role
            .parse()
            .map_err(|e: String| sqlx::Error::Decode(e.into()))?,
        disabled: row.try_get("disabled")?,
        must_change_password: row.try_get("must_change_password")?,
        last_login_at: row.try_get("last_login_at")?,
        created_at: row.try_get("created_at")?,
    })
}

fn map_unique(error: sqlx::Error) -> UserError {
    match error.as_database_error() {
        Some(db) if db.is_unique_violation() => UserError::NameTaken,
        _ => UserError::Db(error),
    }
}

pub async fn create_user(
    pool: &SqlitePool,
    username: &str,
    password_hash: &str,
    role: Role,
    must_change_password: bool,
) -> Result<i64, UserError> {
    sqlx::query_scalar("INSERT INTO users (username, password_hash, role, must_change_password) VALUES (?, ?, ?, ?) RETURNING id")
        .bind(username)
        .bind(password_hash)
        .bind(role.as_str())
        .bind(must_change_password)
        .fetch_one(pool)
        .await
        .map_err(map_unique)
}

/// Creates every user or none: a name clash rolls the whole batch back.
pub async fn create_users(
    pool: &SqlitePool,
    users: &[(String, String, Role)],
) -> Result<(), UserError> {
    let mut tx = pool.begin().await?;
    for (username, password_hash, role) in users {
        sqlx::query(
            "INSERT INTO users (username, password_hash, role, must_change_password) VALUES (?, ?, ?, 1)",
        )
        .bind(username)
        .bind(password_hash)
        .bind(role.as_str())
        .execute(&mut *tx)
        .await
        .map_err(map_unique)?;
    }
    tx.commit().await?;
    Ok(())
}

pub async fn find_auth(pool: &SqlitePool, username: &str) -> Result<Option<UserAuth>, sqlx::Error> {
    sqlx::query(select_user!("WHERE username = ?"))
        .bind(username)
        .try_map(|row: SqliteRow| {
            Ok(UserAuth {
                user: user_from_row(&row)?,
                password_hash: row.try_get("password_hash")?,
            })
        })
        .fetch_optional(pool)
        .await
}

pub async fn get_user(pool: &SqlitePool, id: i64) -> Result<Option<User>, sqlx::Error> {
    sqlx::query(select_user!("WHERE id = ?"))
        .bind(id)
        .try_map(|row: SqliteRow| user_from_row(&row))
        .fetch_optional(pool)
        .await
}

pub async fn list_users(pool: &SqlitePool) -> Result<Vec<User>, sqlx::Error> {
    sqlx::query(select_user!("ORDER BY username"))
        .try_map(|row: SqliteRow| user_from_row(&row))
        .fetch_all(pool)
        .await
}

pub async fn count_users(pool: &SqlitePool) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("SELECT COUNT(*) FROM users")
        .fetch_one(pool)
        .await
}

pub async fn active_admin_count(pool: &SqlitePool) -> Result<i64, sqlx::Error> {
    sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE role = 'admin' AND disabled = 0")
        .fetch_one(pool)
        .await
}

pub async fn set_role(pool: &SqlitePool, id: i64, role: Role) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE users SET role = ? WHERE id = ?")
        .bind(role.as_str())
        .bind(id)
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn set_disabled(pool: &SqlitePool, id: i64, disabled: bool) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE users SET disabled = ? WHERE id = ?")
        .bind(disabled)
        .bind(id)
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn set_password(
    pool: &SqlitePool,
    id: i64,
    password_hash: &str,
    must_change: bool,
) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE users SET password_hash = ?, must_change_password = ? WHERE id = ?")
        .bind(password_hash)
        .bind(must_change)
        .bind(id)
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn delete_user(pool: &SqlitePool, id: i64) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM users WHERE id = ?")
        .bind(id)
        .execute(pool)
        .await?;
    Ok(())
}

pub async fn touch_login(pool: &SqlitePool, id: i64) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE users SET last_login_at = ? WHERE id = ?")
        .bind(Utc::now().to_rfc3339())
        .bind(id)
        .execute(pool)
        .await?;
    Ok(())
}

pub enum AdminOutcome {
    Created,
    Reset,
    ExistsWithRole(Role),
}

/// For the `create-admin` command: creates an admin, or resets an existing admin's password.
pub async fn upsert_admin(
    pool: &SqlitePool,
    username: &str,
    password_hash: &str,
) -> Result<AdminOutcome, sqlx::Error> {
    match find_auth(pool, username).await? {
        None => {
            create_user(pool, username, password_hash, Role::Admin, false)
                .await
                .map_err(|e| match e {
                    UserError::Db(e) => e,
                    UserError::NameTaken => sqlx::Error::RowNotFound,
                })?;
            Ok(AdminOutcome::Created)
        }
        Some(existing) if existing.user.role == Role::Admin => {
            set_password(pool, existing.user.id, password_hash, false).await?;
            set_disabled(pool, existing.user.id, false).await?;
            Ok(AdminOutcome::Reset)
        }
        Some(existing) => Ok(AdminOutcome::ExistsWithRole(existing.user.role)),
    }
}

#[derive(Debug, Clone)]
pub struct AuditEntry {
    pub at: String,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub detail: String,
}

pub async fn record_audit(
    pool: &SqlitePool,
    actor: &str,
    action: &str,
    target: &str,
    detail: &str,
) {
    let result = sqlx::query(
        "INSERT INTO audit_log (at, actor, action, target, detail) VALUES (?, ?, ?, ?, ?)",
    )
    .bind(Utc::now().to_rfc3339())
    .bind(actor)
    .bind(action)
    .bind(target)
    .bind(detail)
    .execute(pool)
    .await;
    if let Err(error) = result {
        tracing::warn!("writing audit log: {error}");
    }
}

pub async fn recent_audit(pool: &SqlitePool, limit: i64) -> Result<Vec<AuditEntry>, sqlx::Error> {
    sqlx::query("SELECT at, actor, action, target, detail FROM audit_log ORDER BY id DESC LIMIT ?")
        .bind(limit)
        .try_map(|row: SqliteRow| {
            Ok(AuditEntry {
                at: row.try_get("at")?,
                actor: row.try_get("actor")?,
                action: row.try_get("action")?,
                target: row.try_get("target")?,
                detail: row.try_get("detail")?,
            })
        })
        .fetch_all(pool)
        .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db;

    async fn pool() -> (tempfile::TempDir, SqlitePool) {
        let dir = tempfile::tempdir().unwrap();
        let pool = db::connect(&dir.path().join("t.db")).await.unwrap();
        (dir, pool)
    }

    #[tokio::test]
    async fn creates_finds_and_updates_users() {
        let (_dir, pool) = pool().await;
        let id = create_user(&pool, "alice", "hash", Role::Operator, true)
            .await
            .unwrap();
        let found = find_auth(&pool, "alice").await.unwrap().unwrap();
        assert_eq!(found.user.id, id);
        assert_eq!(found.user.role, Role::Operator);
        assert!(found.user.must_change_password);
        assert_eq!(found.password_hash, "hash");

        set_role(&pool, id, Role::Viewer).await.unwrap();
        set_disabled(&pool, id, true).await.unwrap();
        set_password(&pool, id, "new", false).await.unwrap();
        let user = get_user(&pool, id).await.unwrap().unwrap();
        assert_eq!(
            (user.role, user.disabled, user.must_change_password),
            (Role::Viewer, true, false)
        );
        assert_eq!(
            find_auth(&pool, "alice")
                .await
                .unwrap()
                .unwrap()
                .password_hash,
            "new"
        );

        assert!(user.last_login_at.is_none());
        touch_login(&pool, id).await.unwrap();
        assert!(
            get_user(&pool, id)
                .await
                .unwrap()
                .unwrap()
                .last_login_at
                .is_some()
        );
    }

    #[tokio::test]
    async fn usernames_are_unique_ignoring_case() {
        let (_dir, pool) = pool().await;
        create_user(&pool, "alice", "h", Role::Viewer, false)
            .await
            .unwrap();
        assert!(matches!(
            create_user(&pool, "ALICE", "h", Role::Viewer, false).await,
            Err(UserError::NameTaken)
        ));
        assert!(
            find_auth(&pool, "Alice").await.unwrap().is_some(),
            "lookups ignore case too"
        );
    }

    #[tokio::test]
    async fn counts_only_active_admins() {
        let (_dir, pool) = pool().await;
        let a = create_user(&pool, "a", "h", Role::Admin, false)
            .await
            .unwrap();
        let b = create_user(&pool, "b", "h", Role::Admin, false)
            .await
            .unwrap();
        create_user(&pool, "c", "h", Role::Operator, false)
            .await
            .unwrap();
        assert_eq!(active_admin_count(&pool).await.unwrap(), 2);
        set_disabled(&pool, b, true).await.unwrap();
        assert_eq!(active_admin_count(&pool).await.unwrap(), 1);
        set_role(&pool, a, Role::Viewer).await.unwrap();
        assert_eq!(active_admin_count(&pool).await.unwrap(), 0);
        assert_eq!(count_users(&pool).await.unwrap(), 3);
    }

    #[tokio::test]
    async fn create_admin_command_never_changes_another_users_role() {
        let (_dir, pool) = pool().await;
        assert!(matches!(
            upsert_admin(&pool, "root", "h1").await.unwrap(),
            AdminOutcome::Created
        ));
        let root = find_auth(&pool, "root").await.unwrap().unwrap();
        set_disabled(&pool, root.user.id, true).await.unwrap();
        assert!(matches!(
            upsert_admin(&pool, "root", "h2").await.unwrap(),
            AdminOutcome::Reset
        ));
        let root = find_auth(&pool, "root").await.unwrap().unwrap();
        assert_eq!(
            (root.password_hash.as_str(), root.user.disabled),
            ("h2", false),
            "reset also re-enables"
        );

        create_user(&pool, "bob", "h", Role::Operator, false)
            .await
            .unwrap();
        assert!(matches!(
            upsert_admin(&pool, "bob", "x").await.unwrap(),
            AdminOutcome::ExistsWithRole(Role::Operator)
        ));
        assert_eq!(
            find_auth(&pool, "bob")
                .await
                .unwrap()
                .unwrap()
                .password_hash,
            "h",
            "untouched"
        );
    }

    #[tokio::test]
    async fn audit_entries_come_back_newest_first() {
        let (_dir, pool) = pool().await;
        record_audit(&pool, "alice", "peer.create", "laptop", "").await;
        record_audit(&pool, "bob", "peer.delete", "laptop", "reason").await;
        let entries = recent_audit(&pool, 10).await.unwrap();
        assert_eq!(
            entries
                .iter()
                .map(|e| e.action.as_str())
                .collect::<Vec<_>>(),
            ["peer.delete", "peer.create"]
        );
        assert_eq!(recent_audit(&pool, 1).await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn the_migration_keeps_existing_admins_as_admin_users() {
        let dir = tempfile::tempdir().unwrap();
        let options = sqlx::sqlite::SqliteConnectOptions::new()
            .filename(dir.path().join("old.db"))
            .create_if_missing(true);
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .connect_with(options)
            .await
            .unwrap();
        sqlx::raw_sql(include_str!("../migrations/0001_init.sql"))
            .execute(&pool)
            .await
            .unwrap();
        sqlx::raw_sql(include_str!("../migrations/0002_access_groups.sql"))
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO admins (username, password_hash) VALUES ('legacy', 'argon-hash')")
            .execute(&pool)
            .await
            .unwrap();

        sqlx::raw_sql(include_str!("../migrations/0003_users.sql"))
            .execute(&pool)
            .await
            .unwrap();

        let migrated = find_auth(&pool, "legacy").await.unwrap().unwrap();
        assert_eq!(migrated.user.role, Role::Admin);
        assert_eq!(
            migrated.password_hash, "argon-hash",
            "the password keeps working"
        );
        assert!(!migrated.user.disabled && !migrated.user.must_change_password);
        assert!(
            sqlx::query("SELECT 1 FROM admins")
                .fetch_all(&pool)
                .await
                .is_err(),
            "the old table is gone"
        );
    }

    #[tokio::test]
    async fn a_bulk_insert_is_all_or_nothing() {
        let (_dir, pool) = pool().await;
        create_user(&pool, "existing", "h", Role::Viewer, false)
            .await
            .unwrap();
        let batch = vec![
            ("one".to_string(), "h1".to_string(), Role::Operator),
            ("existing".to_string(), "h2".to_string(), Role::Viewer),
            ("three".to_string(), "h3".to_string(), Role::Viewer),
        ];
        assert!(matches!(
            create_users(&pool, &batch).await,
            Err(UserError::NameTaken)
        ));
        assert_eq!(
            count_users(&pool).await.unwrap(),
            1,
            "nothing from the failed batch was kept"
        );

        create_users(&pool, &batch[..1]).await.unwrap();
        let created = find_auth(&pool, "one").await.unwrap().unwrap();
        assert_eq!(
            (created.user.role, created.user.must_change_password),
            (Role::Operator, true)
        );
    }
}
