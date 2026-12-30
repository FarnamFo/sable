use super::*;
use rcgen::PublicKeyData;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose as Eku,
    IsCa, Issuer, KeyPair, KeyUsagePurpose as Usage, SanType,
};
use time::{Duration, OffsetDateTime};
pub fn generate(root: &[u8], domain: &str) -> Result<Authority> {
    let key = KeyPair::generate()?;
    let mut p = CertificateParams::default();
    p.distinguished_name = DistinguishedName::new();
    p.distinguished_name.push(
        DnType::CommonName,
        format!("sable {domain} {}", rand::random::<u64>()),
    );
    p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    p.key_usages = vec![Usage::KeyCertSign, Usage::CrlSign];
    p.not_before = OffsetDateTime::now_utc() - Duration::minutes(1);
    p.not_after = p.not_before + Duration::days(3650);
    Authority::wrap(
        root,
        X,
        p.self_signed(&key)?.pem(),
        Zeroizing::new(key.serialize_pem()).as_bytes(),
    )
}
pub struct Leaf {
    pub cert: rcgen::Certificate,
    pub key: KeyPair,
    pub serial: u64,
}
impl Pki {
    pub fn issue(&self, root: &[u8], id: &str, ttl: u64, server: bool) -> Result<Leaf> {
        ensure!(
            (1..=3600).contains(&ttl)
                && policy::spiffe(id)? == self.domain
                && server == (id == format!("spiffe://{}/sabled", self.domain)),
            "invalid svid"
        );
        let raw = self.current.open(root, X)?;
        let ca_key = KeyPair::from_pem(std::str::from_utf8(&raw)?)?;
        let (_, pem) = x509_parser::pem::parse_x509_pem(self.current.public.as_bytes())
            .map_err(|_| anyhow::anyhow!("invalid CA PEM"))?;
        let ca = pem.parse_x509()?;
        ensure!(
            ca.is_ca()
                && ca.validity().is_valid()
                && ca.public_key().raw == ca_key.subject_public_key_info()
                && ca.key_usage()?.is_some_and(|k| k.value.key_cert_sign()),
            "invalid signing authority"
        );
        let issuer = Issuer::from_ca_cert_pem(&self.current.public, ca_key)?;
        let mut p = CertificateParams::default();
        p.distinguished_name = DistinguishedName::new();
        p.subject_alt_names.push(SanType::URI(id.try_into()?));
        if server {
            p.subject_alt_names
                .push(SanType::DnsName(self.domain.as_str().try_into()?));
        }
        p.not_before = OffsetDateTime::now_utc() - Duration::seconds(2);
        p.not_after = OffsetDateTime::now_utc() + Duration::seconds(ttl as i64);
        ensure!(
            p.not_after.unix_timestamp() <= ca.validity().not_after.timestamp(),
            "leaf outlives CA"
        );
        p.is_ca = IsCa::ExplicitNoCa;
        p.key_usages = vec![Usage::DigitalSignature];
        p.extended_key_usages = if server {
            vec![Eku::ServerAuth]
        } else {
            vec![Eku::ServerAuth, Eku::ClientAuth]
        };
        let serial = OsRng.next_u64().max(1);
        p.serial_number = Some(serial.into());
        let key = KeyPair::generate()?;
        Ok(Leaf {
            cert: p.signed_by(&key, &issuer)?,
            key,
            serial,
        })
    }
}
