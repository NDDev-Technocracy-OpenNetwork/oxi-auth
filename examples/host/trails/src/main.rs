//! `trails`: serves until it is stopped.

use std::error::Error;

use oxi_auth_verify::TokenVerifier;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let issuer = env("TRAILS_ISSUER")?;
    let audience = env("TRAILS_AUDIENCE")?;
    let policy = trails::policy(&issuer, &audience, &env("TRAILS_COMPANY_ID")?)?;
    // Loads the public keys with the first token and keeps them fresh by itself.
    let verifier = TokenVerifier::new(&format!("{issuer}/.well-known/jwks.json"), policy)?;
    let listener = tokio::net::TcpListener::bind(env("TRAILS_BIND")?).await?;
    axum::serve(listener, trails::routes(verifier)).await?;
    Ok(())
}

fn env(name: &str) -> Result<String, String> {
    std::env::var(name).map_err(|_| format!("{name} is not set"))
}
