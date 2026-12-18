use std::path::Path;

use sqlx::{
    SqlitePool,
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions},
};

pub async fn connect(path: &Path) -> anyhow::Result<SqlitePool> {
    let options = SqliteConnectOptions::new()
        .filename(path)
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .foreign_keys(true);
    let pool = SqlitePoolOptions::new().connect_with(options).await?;
    sqlx::migrate!("./migrations").run(&pool).await?;
    Ok(pool)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn migrations_create_tables() {
        let dir = tempfile::tempdir().unwrap();
        let pool = connect(&dir.path().join("test.db")).await.unwrap();
        for query in [
            "SELECT COUNT(*) FROM peers",
            "SELECT COUNT(*) FROM admins",
            "SELECT COUNT(*) FROM settings",
        ] {
            let count: i64 = sqlx::query_scalar(query).fetch_one(&pool).await.unwrap();
            assert_eq!(count, 0);
        }
    }

    #[tokio::test]
    async fn rejects_duplicate_ip() {
        let dir = tempfile::tempdir().unwrap();
        let pool = connect(&dir.path().join("test.db")).await.unwrap();
        let insert = |name: &'static str| {
            sqlx::query(
                "INSERT INTO peers (name, ip, allowed_ips, key_mode) VALUES (?, '10.8.0.2', '10.8.0.1/32', 'client')",
            )
            .bind(name)
            .execute(&pool)
        };
        insert("a").await.unwrap();
        assert!(insert("b").await.is_err());
    }
}
