//! One browser session, with a separate server-side handle for each site.
//!
//! This is an embedded API. Only the host application authenticates the browser's
//! opaque handle. Nothing here is a bearer token or an assertion of fresh authentication.

use chrono::{DateTime, Duration, Utc};
use oxi_auth_core::audit::{AuditActor, AuditEntry};
use oxi_auth_core::oauth::compute_s256_challenge;
use oxi_auth_core::one_time::{self, OneTimeRecord};
use oxi_auth_core::ports::{AuditStore, RoleStore, SessionStore};
use oxi_auth_core::rights::{Confirmation, Question};
use oxi_auth_core::secret::random_base64url;
use oxi_auth_core::{AuthError, AuthResult, SecretString};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::AuthRouterState;

/// Kept behind the application's host-only cookie. Never reconstruct this from request fields.
/// A pass identifies the session and the place to check. It contains no cached rights.
#[derive(Clone)]
pub struct SitePass {
    login: Login,
    site: Destination,
    entry: String,
}

#[derive(Clone, Serialize, Deserialize)]
struct Login {
    session: Uuid,
    person: Uuid,
    membership: Uuid,
    tenant: Uuid,
    original: Destination,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Destination {
    origin: String,
    place: Uuid,
}

impl SitePass {
    pub fn session_id(&self) -> Uuid {
        self.login.session
    }

    pub fn person_id(&self) -> Uuid {
        self.login.person
    }

    pub fn membership_id(&self) -> Uuid {
        self.login.membership
    }

    pub fn tenant_id(&self) -> Uuid {
        self.login.tenant
    }

    pub fn place_id(&self) -> Uuid {
        self.site.place
    }

    pub fn origin(&self) -> &str {
        &self.site.origin
    }
}

#[derive(Serialize, Deserialize)]
struct Transfer {
    #[serde(skip)]
    id: String,
    login: Login,
    from: Destination,
    to: Destination,
    entry: String,
    expires_at: DateTime<Utc>,
}

impl OneTimeRecord for Transfer {
    const KIND: &'static str = "site_switch";

    fn id_mut(&mut self) -> &mut String {
        &mut self.id
    }

    fn tenant_id(&self) -> Uuid {
        self.login.tenant
    }

    fn person_id(&self) -> Option<Uuid> {
        Some(self.login.person)
    }

    fn expires_at(&self) -> DateTime<Utc> {
        self.expires_at
    }
}

/// Embedded browser sign-in across explicitly registered places of one organization.
///
/// The application owns one token pair behind a shared lock and refreshes it only on
/// its original origin. It must authenticate the local browser handle and protect
/// every transition against CSRF. Keep the verifier on the destination server.
pub struct SiteSwitch<'a> {
    state: &'a AuthRouterState,
    entry: &'a str,
}

impl<'a> SiteSwitch<'a> {
    /// Require this project permission at each place, including on every subsequent check.
    pub fn new(state: &'a AuthRouterState, entry_permission: &'a str) -> Self {
        Self {
            state,
            entry: entry_permission,
        }
    }

    /// Generate a fresh secret for this browser's pending visit at the destination.
    pub fn verifier() -> SecretString {
        SecretString::new(random_base64url(32))
    }

    /// Send only this S256 challenge to the issuing server.
    pub fn challenge(verifier: &SecretString) -> String {
        compute_s256_challenge(verifier.expose_secret())
    }

    /// Attach an already authenticated server-side login. Supply identifiers only
    /// from the verified login and current session, never from the browser.
    pub async fn attach(
        &self,
        origin: &str,
        session_id: Uuid,
        person_id: Uuid,
        membership_id: Uuid,
    ) -> AuthResult<SitePass> {
        let (tenant, place) = self.state.sites.switch_place(origin)?;
        let site = Destination {
            origin: origin.to_owned(),
            place,
        };
        let login = Login {
            session: session_id,
            person: person_id,
            membership: membership_id,
            tenant,
            original: site.clone(),
        };
        let pass = SitePass {
            login,
            site,
            entry: self.entry.to_owned(),
        };
        self.check(&pass, origin, self.entry).await?;
        Ok(pass)
    }

    /// Authorize a read at the actual request origin. Checks session liveness and both
    /// permissions on every call. Use the same place with the transactional rights guard
    /// for writes. A site pass never supplies a fresh step-up.
    pub async fn check(&self, pass: &SitePass, origin: &str, permission: &str) -> AuthResult<()> {
        if pass.origin() != origin || pass.entry != self.entry {
            return Err(AuthError::InvalidSession);
        }
        self.authorize(&pass.login, &pass.site, None, permission)
            .await
    }

    /// Issue a single-use code for a different registered origin. The challenge
    /// must belong to the visit initiated at that destination by the same browser.
    pub async fn issue(
        &self,
        pass: &SitePass,
        source_origin: &str,
        target_origin: &str,
        challenge: &str,
    ) -> AuthResult<SecretString> {
        if pass.origin() != source_origin
            || pass.entry != self.entry
            || source_origin == target_origin
            || !valid_part(challenge)
        {
            return Err(AuthError::InvalidSession);
        }
        let (tenant, place) = self.state.sites.switch_place(target_origin)?;
        if tenant != pass.tenant_id() {
            return Err(AuthError::InvalidSession);
        }
        let to = Destination {
            origin: target_origin.to_owned(),
            place,
        };
        self.authorize(&pass.login, &pass.site, Some(&to), self.entry)
            .await?;
        let now = self.state.clock.now();
        let code = SecretString::new(random_base64url(32));
        let transfer = Transfer {
            id: transfer_id(&code, target_origin, challenge),
            login: pass.login.clone(),
            from: pass.site.clone(),
            to,
            entry: self.entry.to_owned(),
            expires_at: now
                .checked_add_signed(Duration::seconds(45))
                .ok_or(AuthError::InvalidSession)?,
        };
        one_time::put(&*self.state.one_time, transfer, now).await?;
        Ok(code)
    }

    /// Consume the code exactly once. A successful exchange creates neither a session
    /// nor credentials. Reattach only to the matching server-side login by session id.
    pub async fn redeem(
        &self,
        target_origin: &str,
        code: &SecretString,
        verifier: &SecretString,
    ) -> AuthResult<SitePass> {
        self.state.sites.switch_place(target_origin)?;
        if !valid_part(code.expose_secret()) || !valid_part(verifier.expose_secret()) {
            return Err(AuthError::InvalidSession);
        }
        let id = SecretString::new(transfer_id(code, target_origin, &Self::challenge(verifier)));
        let transfer = one_time::take::<_, Transfer>(
            &*self.state.one_time,
            id.expose_secret(),
            self.state.clock.now(),
        )
        .await?
        .ok_or(AuthError::InvalidSession)?;
        if transfer.to.origin != target_origin
            || transfer.entry != self.entry
            || self.state.clock.now() >= transfer.expires_at
        {
            return Err(AuthError::InvalidSession);
        }
        self.authorize(
            &transfer.login,
            &transfer.from,
            Some(&transfer.to),
            self.entry,
        )
        .await?;
        Ok(SitePass {
            login: transfer.login,
            site: transfer.to,
            entry: transfer.entry,
        })
    }

    async fn authorize(
        &self,
        login: &Login,
        from: &Destination,
        to: Option<&Destination>,
        permission: &str,
    ) -> AuthResult<()> {
        let sites = &self.state.sites;
        for site in [&login.original, from].into_iter().chain(to) {
            if sites.switch_place(&site.origin)? != (login.tenant, site.place) {
                return Err(AuthError::InvalidSession);
            }
        }
        let live = self
            .state
            .sessions
            .check_browser_session_at(
                login.tenant,
                login.session,
                &login.original.origin,
                self.state.clock.now(),
            )
            .await?
            .ok_or(AuthError::InvalidSession)?;
        if live.id != login.session
            || live.tenant_id != login.tenant
            || live.person_id != login.person
            || live.membership_id != login.membership
            || live.place_id != login.original.place
            || live.dpop_jkt.is_some()
            || live.methods.iter().any(|m| m == "exchanged")
        {
            return Err(AuthError::InvalidSession);
        }
        if live.locked_at.is_some() {
            return Err(AuthError::SessionLocked);
        }
        let mut places = vec![from.place];
        if let Some(target) = to {
            places.push(target.place);
        }
        let held = self
            .state
            .roles
            .rights_of(login.tenant, login.person, places, self.state.clock.now())
            .await?;
        if held.membership_id != Some(login.membership) {
            return Err(AuthError::InvalidSession);
        }
        let catalog = self.state.roles.catalog();
        let check = |place, permission: &str| {
            let question = Question {
                permission,
                place,
                confirmation: Confirmation::Absent,
            };
            let answer = held.check(&catalog, question).granted();
            if let Err(AuthError::Denied(denial)) = &answer {
                let actor = AuditActor::Person {
                    person: login.person,
                };
                let entry = AuditEntry::right_refused(
                    login.tenant,
                    actor,
                    permission,
                    place,
                    denial,
                    held.at,
                );
                self.state
                    .audit
                    .record_refusal(entry.in_session(Some(login.session)));
            }
            answer.map(|_| ())
        };
        check(from.place, self.entry)?;
        if let Some(target) = to {
            check(target.place, self.entry)?;
        }
        if permission != self.entry {
            check(from.place, permission)?;
        }
        Ok(())
    }
}

// All three random values use unpadded base64url for 32 bytes.
fn valid_part(value: &str) -> bool {
    value.len() == 43
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

// The one-time store persists only a domain-separated digest of this lookup key.
// Another origin or browser cannot consume the intended recipient's code.
fn transfer_id(code: &SecretString, origin: &str, challenge: &str) -> String {
    format!("{}:{challenge}:{origin}", code.expose_secret())
}
