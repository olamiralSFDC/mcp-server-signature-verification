use serde::Deserialize;
#[derive(Deserialize, Clone, Debug)]
pub struct TrustedPublishers0Config {
    #[serde(alias = "alg")]
    pub alg: Option<String>,
    #[serde(
        alias = "jwksUrl",
        default,
        deserialize_with = "pdk::serde::deserialize_service_opt"
    )]
    pub jwks_url: Option<pdk::hl::Service>,
    #[serde(alias = "kid")]
    pub kid: Option<String>,
    #[serde(alias = "name")]
    pub name: String,
    #[serde(alias = "publicKeyPem")]
    pub public_key_pem: Option<String>,
}
#[derive(Deserialize, Clone, Debug)]
pub struct Config {
    #[serde(alias = "allowedAlgorithms")]
    pub allowed_algorithms: Option<Vec<String>>,
    #[serde(alias = "enforcement")]
    pub enforcement: Option<String>,
    #[serde(alias = "jwksCacheTtlSeconds")]
    pub jwks_cache_ttl_seconds: Option<i64>,
    #[serde(alias = "jwksServeStaleOnError")]
    pub jwks_serve_stale_on_error: Option<bool>,
    #[serde(alias = "mechanism")]
    pub mechanism: Option<String>,
    #[serde(alias = "rejectStatusCode")]
    pub reject_status_code: Option<i64>,
    #[serde(alias = "requiredComponents")]
    pub required_components: Option<Vec<String>>,
    #[serde(alias = "requiredPublisherClaim")]
    pub required_publisher_claim: Option<String>,
    #[serde(alias = "signatureHeader")]
    pub signature_header: Option<String>,
    #[serde(alias = "trustedPublishers")]
    pub trusted_publishers: Option<Vec<TrustedPublishers0Config>>,
    #[serde(alias = "vaultPublisherAlg")]
    pub vault_publisher_alg: Option<String>,
    #[serde(alias = "vaultPublisherKeyPem")]
    pub vault_publisher_key_pem: Option<String>,
    #[serde(alias = "vaultPublisherKid")]
    pub vault_publisher_kid: Option<String>,
    #[serde(alias = "vaultPublisherName")]
    pub vault_publisher_name: Option<String>,
    #[serde(alias = "verifyRequest")]
    pub verify_request: Option<bool>,
    #[serde(alias = "verifyResponse")]
    pub verify_response: Option<bool>,
}
#[pdk::hl::entrypoint_flex]
fn init(abi: &dyn pdk::flex_abi::api::FlexAbi) -> Result<(), anyhow::Error> {
    let config: Config = serde_json::from_slice(abi.get_configuration())
        .map_err(|err| {
            anyhow::anyhow!(
                "Failed to parse configuration '{}'. Cause: {}",
                String::from_utf8_lossy(abi.get_configuration()), err
            )
        })?;
    if config.trusted_publishers.is_some() {
        for current in config.trusted_publishers.clone().unwrap() {
            if current.jwks_url.is_some() {
                let service = current.jwks_url.unwrap();
                abi.service_create(service)?;
            }
        }
    }
    abi.setup()?;
    Ok(())
}
