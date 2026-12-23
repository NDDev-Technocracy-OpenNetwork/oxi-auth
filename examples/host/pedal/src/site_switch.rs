//! Optional server-side sign-in for the six staff sites of one company.
//! The application keeps the login and one refresh lock on the server. Each site
//! associates its own random browser handle with a SitePass and that same login.

use oxi_auth_axum::{AuthRouterState, Site, SitePass, SiteSwitch, Sites};
use oxi_auth_core::principal::InteractiveUser;
use oxi_auth_core::{AuthError, AuthResult, SecretString};
use uuid::Uuid;

use crate::permissions::BIKES_VIEW;

/// Use this for the staff builder only. Supply the six registered branch ids in order.
pub fn staff_sites(company: Uuid, branches: [Uuid; 6]) -> AuthResult<Sites> {
    let mut sites = Vec::new();
    for (number, branch) in branches.into_iter().enumerate() {
        let origin = format!("https://branch-{number}.example");
        sites.push(Site::new(&origin)?.of_place(company, branch));
    }
    Sites::new(sites)
}

/// The source has authenticated the employee on the original site.
pub async fn attach(
    auth: &AuthRouterState,
    origin: &str,
    employee: &InteractiveUser,
) -> AuthResult<SitePass> {
    let sid = employee
        .sid
        .parse()
        .map_err(|_| AuthError::InvalidSession)?;
    SiteSwitch::new(auth, BIKES_VIEW)
        .attach(origin, sid, employee.person_id, employee.membership_id)
        .await
}

/// Keep this on the destination server for one pending visit by this browser.
pub struct Arrival {
    verifier: SecretString,
}

impl Arrival {
    pub fn start() -> (Self, String) {
        let verifier = SiteSwitch::verifier();
        let challenge = SiteSwitch::challenge(&verifier);
        (Self { verifier }, challenge)
    }

    /// Resolve the pending visit by the destination's browser cookie before calling this.
    pub async fn finish(
        self,
        auth: &AuthRouterState,
        actual_origin: &str,
        code: &SecretString,
    ) -> AuthResult<SitePass> {
        SiteSwitch::new(auth, BIKES_VIEW)
            .redeem(actual_origin, code, &self.verifier)
            .await
    }
}

/// On the source, resolve the requested destination from the server's own directory.
pub async fn leave(
    auth: &AuthRouterState,
    current: &SitePass,
    actual_origin: &str,
    destination: &str,
    challenge: &str,
) -> AuthResult<SecretString> {
    SiteSwitch::new(auth, BIKES_VIEW)
        .issue(current, actual_origin, destination, challenge)
        .await
}

/// Resolve a read for this request only. Filter the query by the returned branch.
pub async fn branch_to_read(
    auth: &AuthRouterState,
    pass: &SitePass,
    actual_origin: &str,
) -> AuthResult<Uuid> {
    SiteSwitch::new(auth, BIKES_VIEW)
        .check(pass, actual_origin, BIKES_VIEW)
        .await?;
    Ok(pass.place_id())
}
