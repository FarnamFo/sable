use super::*;
use sha2::{Digest, Sha256};
pub(super) struct Redis(pub(super) Config);
impl Redis {
    async fn connect(&self) -> Result<redis::aio::MultiplexedConnection> {
        Ok(redis::Client::open(self.0.url.as_str())?
            .get_multiplexed_async_connection()
            .await?)
    }
}
#[async_trait]
impl LeaseProvider for Redis {
    async fn mint(&self, r: &Lease) -> Result<EphemeralCreds> {
        let creds = self.0.creds(r)?;
        let mut c = self.connect().await?;
        let hash = format!(
            "#{}",
            hex::encode(Sha256::digest(creds.password.as_bytes()))
        );
        // Explicit commands avoid granting keyspace enumeration via @read.
        redis::cmd("ACL")
            .arg("SETUSER")
            .arg(&r.username)
            .arg("reset")
            .arg("on")
            .arg(hash)
            .arg(format!("~{}:*", self.0.template))
            .arg("+get")
            .arg("+mget")
            .arg("+exists")
            .arg("+ping")
            .query_async::<()>(&mut c)
            .await?;
        Ok(creds)
    }
    async fn renew(&self, r: &Lease) -> Result<()> {
        let mut c = self.connect().await?;
        let exists: redis::Value = redis::cmd("ACL")
            .arg("GETUSER")
            .arg(&r.username)
            .query_async(&mut c)
            .await?;
        ensure!(!matches!(exists, redis::Value::Nil), "Redis ACL missing");
        Ok(())
    }
    async fn revoke(&self, r: &Lease) -> Result<()> {
        let mut c = self.connect().await?;
        redis::cmd("ACL")
            .arg("DELUSER")
            .arg(&r.username)
            .query_async::<i64>(&mut c)
            .await?;
        Ok(())
    }
}
