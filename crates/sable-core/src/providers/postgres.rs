use super::*;
use tokio_postgres::{Client, NoTls};
pub(super) struct Postgres(pub(super) Config);
impl Postgres {
    async fn connect(&self) -> Result<Client> {
        let mut endpoint = self.0.url.clone();
        if self.0.local()
            && endpoint.query() != Some("sslmode=require")
            && endpoint.query() != Some("sslmode=verify-full")
        {
            endpoint.set_query(Some("sslmode=disable"));
            let (client, connection) = tokio_postgres::connect(endpoint.as_str(), NoTls).await?;
            tokio::spawn(async move {
                let _ = connection.await;
            });
            return Ok(client);
        }
        endpoint.set_query(Some("sslmode=require"));
        let roots = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        let tls = rustls::ClientConfig::builder_with_provider(
            rustls::crypto::CryptoProvider::get_default()
                .context("missing TLS provider")?
                .clone(),
        )
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
        let (client, connection) = tokio_postgres::connect(
            endpoint.as_str(),
            tokio_postgres_rustls::MakeRustlsConnect::new(tls),
        )
        .await?;
        tokio::spawn(async move {
            let _ = connection.await;
        });
        Ok(client)
    }
}
#[async_trait]
impl LeaseProvider for Postgres {
    async fn mint(&self, r: &Lease) -> Result<EphemeralCreds> {
        let creds = self.0.creds(r)?;
        let mut c = self.connect().await?;
        let tx = c.transaction().await?;
        let owner = &self.0.template;
        let role = &r.username;
        let verifier = Zeroizing::new(postgres_protocol::password::scram_sha_256(
            creds.password.as_bytes(),
        ));
        // Utility statements don't support placeholders. Bind data to format()
        // and let the server quote identifiers and literals. Never send clear passwords.
        let sql:String=tx.query_one("SELECT format('CREATE ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD %L VALID UNTIL %L IN ROLE %I', $1::text, $2::text, to_timestamp($3::float8), $4::text)",&[role,&*verifier,&(r.expires_at as f64 / 1000.0),owner]).await?.get(0);
        tx.batch_execute(&sql).await?;
        let sql: String = tx
            .query_one(
                "SELECT format('ALTER ROLE %I SET ROLE %I',$1::text,$2::text)",
                &[role, owner],
            )
            .await?
            .get(0);
        tx.batch_execute(&sql).await?;
        tx.commit().await?;
        Ok(creds)
    }
    async fn renew(&self, r: &Lease) -> Result<()> {
        let c = self.connect().await?;
        let sql: String = c
            .query_one(
                "SELECT format('ALTER ROLE %I VALID UNTIL %L',$1::text,to_timestamp($2::float8))",
                &[&r.username, &(r.expires_at as f64 / 1000.0)],
            )
            .await?
            .get(0);
        c.batch_execute(&sql).await?;
        Ok(())
    }
    async fn revoke(&self, r: &Lease) -> Result<()> {
        let c = self.connect().await?;
        let role = &r.username;
        if c.query_opt("SELECT 1 FROM pg_roles WHERE rolname=$1", &[role])
            .await?
            .is_none()
        {
            return Ok(());
        }
        let sql: String = c
            .query_one("SELECT format('ALTER ROLE %I NOLOGIN',$1::text)", &[role])
            .await?
            .get(0);
        c.batch_execute(&sql).await?;
        // Commit NOLOGIN before terminating sessions or attempting ownership cleanup.
        let terminated = c
            .query(
                "SELECT pg_terminate_backend(pid, 1000) FROM pg_stat_activity WHERE usename=$1",
                &[role],
            )
            .await?;
        ensure!(
            terminated.iter().all(|row| row.get::<_, bool>(0))
                && c.query_opt(
                    "SELECT 1 FROM pg_stat_activity WHERE usename=$1 LIMIT 1",
                    &[role]
                )
                .await?
                .is_none(),
            "temporary sessions still active"
        );
        let sql:String=c.query_one("SELECT format('REASSIGN OWNED BY %1$I TO %2$I; DROP OWNED BY %1$I; DROP ROLE IF EXISTS %1$I',$1::text,$2::text)",&[role,&self.0.template]).await?.get(0);
        c.batch_execute(&sql).await?;
        Ok(())
    }
}
