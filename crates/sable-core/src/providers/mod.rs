//! Only vault-configured role templates are eligible for issuance.
mod postgres;
mod redis_acl;
use crate::{broker::Lease, vault::State};
use anyhow::{ensure, Context, Result};
use async_trait::async_trait;
use rand::{rngs::OsRng, RngCore};
use url::Url;
use zeroize::Zeroizing;

pub struct EphemeralCreds {
    pub url: Zeroizing<String>,
    pub password: Zeroizing<String>,
}
#[async_trait]
pub trait LeaseProvider: Send + Sync {
    async fn mint(&self, record: &Lease) -> Result<EphemeralCreds>;
    async fn renew(&self, record: &Lease) -> Result<()>;
    async fn revoke(&self, record: &Lease) -> Result<()>;
}
pub struct Config {
    url: Url,
    template: String,
}
impl Config {
    fn creds(&self, record: &Lease) -> Result<EphemeralCreds> {
        let mut bytes = Zeroizing::new([0u8; 32]);
        OsRng.try_fill_bytes(&mut *bytes)?;
        let password = Zeroizing::new(hex::encode(*bytes));
        let mut url = self.url.clone();
        url.set_username(&record.username)
            .map_err(|_| anyhow::anyhow!("invalid endpoint"))?;
        url.set_password(Some(&password))
            .map_err(|_| anyhow::anyhow!("invalid endpoint"))?;
        Ok(EphemeralCreds {
            url: Zeroizing::new(url.into()),
            password,
        })
    }
    fn local(&self) -> bool {
        matches!(self.url.host_str(), Some("127.0.0.1" | "[::1]"))
    }
}
fn identifier(name: &str) -> bool {
    (1..=48).contains(&name.len())
        && name
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
}
pub fn resolve(state: &State, role: &str) -> Result<(Box<dyn LeaseProvider>, String)> {
    let (kind, name) = role.split_once(':').context("bad lease template")?;
    ensure!(
        matches!(kind, "pg" | "redis") && identifier(name),
        "invalid lease template"
    );
    let prefix = format!("SABLE_{}", kind.to_ascii_uppercase());
    let get = |suffix: &str| -> Result<&str> {
        Ok(std::str::from_utf8(
            state
                .secrets
                .get(&format!("{prefix}_{suffix}"))
                .context("lease template not configured")?
                .value,
        )?)
    };
    let url = Url::parse(get("ADMIN_URL")?)?;
    let template = get(&format!("ROLE_{name}"))?.to_owned();
    ensure!(
        url.host().is_some()
            && url.password().is_some_and(|s| !s.is_empty())
            && url.fragment().is_none()
            && !url.path().contains('%'),
        "invalid broker endpoint"
    );
    let mut cfg = Config { url, template };
    let db = cfg.url.path().trim_start_matches('/').to_owned();
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    if kind == "pg" {
        ensure!(
            matches!(cfg.url.scheme(), "postgres" | "postgresql")
                && identifier(&db)
                && cfg.url.path() == format!("/{db}")
                && identifier(&cfg.template)
                && cfg.template.starts_with("sable_")
                && !cfg.url.username().is_empty(),
            "bad PostgreSQL configuration"
        );
        let local = cfg.local();
        ensure!(
            matches!(
                cfg.url.query(),
                None | Some("sslmode=require" | "sslmode=verify-full")
            ) || (local && cfg.url.query() == Some("sslmode=disable")),
            "invalid TLS policy"
        );
        if !local {
            cfg.url.set_query(Some("sslmode=verify-full"));
        }
        Ok((Box::new(postgres::Postgres(cfg)), db))
    } else {
        ensure!(
            (cfg.url.scheme() == "rediss" || (cfg.local() && cfg.url.scheme() == "redis"))
                && cfg.url.query().is_none()
                && (db.is_empty() || db == "0")
                && identifier(&cfg.template),
            "bad Redis configuration"
        );
        Ok((Box::new(redis_acl::Redis(cfg)), "0".into()))
    }
}
