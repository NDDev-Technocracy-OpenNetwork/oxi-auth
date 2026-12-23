//! Typed request extractors.

mod client_ip;
mod device;
mod guards;
mod headers;
mod key;
mod principal;
mod step_up;

pub use client_ip::{OptionalPeerAddr, resolve_client_ip};
pub use device::ClientDevice;
pub use guards::RequireTenant;
pub use headers::{
    BFF_PROOF_HEADER, CHALLENGE_HEADER, DEVICE_COOKIE, DEVICE_HEADER, DPOP_HEADER,
    OAUTH_BROWSER_BINDING_COOKIE, TENANT_HEADER, TRUSTED_COMPUTER_COOKIE, TRUSTED_COMPUTER_HEADER,
};
pub(crate) use headers::{LEGACY_UNSAFE_SENDER_HEADER, UNKNOWN_PEER_BUCKET};
#[cfg(unix)]
pub(crate) use key::CameThroughTheDoor;
pub use key::KeyCaller;
pub(crate) use key::ensure_operator_key_live;
pub(crate) use principal::extract_access_token;
pub use principal::{AuthPrincipal, EvenLockedPrincipal, InteractiveUserExtractor};
pub(crate) use step_up::{
    MfaEnrollmentCaller, OptionalFreshAuth, RequireFreshOrMfaEnrollment, require_fresh_step_up,
};
pub use step_up::{RequireFreshAuth, confirmation_of};

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    use chrono::Utc;
    use oxi_auth_core::principal::{
        InteractiveUser, OperatorPrincipal, Principal, ServicePrincipal,
    };
    use uuid::Uuid;

    use super::*;

    #[test]
    fn extractor_debug_redacts_peer_ip_and_principal_identifiers() {
        let ipv4_str = "203.0.113.77";
        let ipv6_str = "2001:db8:cafe:beef::42";
        let peer_v4 = OptionalPeerAddr(Some(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 77)),
            54321,
        )));
        let peer_v6 = OptionalPeerAddr(Some(SocketAddr::new(
            IpAddr::V6(ipv6_str.parse::<Ipv6Addr>().expect("ipv6")),
            54322,
        )));
        let peer_none = OptionalPeerAddr(None);

        let v4_dbg = format!("{peer_v4:?}");
        let v6_dbg = format!("{peer_v6:?}");
        let none_dbg = format!("{peer_none:?}");
        assert!(
            !v4_dbg.contains(ipv4_str) && !v4_dbg.contains("54321"),
            "{v4_dbg}"
        );
        assert!(v4_dbg.contains("[REDACTED]"), "{v4_dbg}");
        assert!(
            !v6_dbg.contains("cafe") && !v6_dbg.contains("54322"),
            "{v6_dbg}"
        );
        assert!(v6_dbg.contains("[REDACTED]"), "{v6_dbg}");
        assert!(none_dbg.contains("None"), "{none_dbg}");

        let person_id = Uuid::now_v7();
        let tenant_id = Uuid::now_v7();
        let membership_id = Uuid::now_v7();
        let place_id = Uuid::now_v7();
        let sid = "sid_sentinel_secret_987654";
        let client_id = "client_sentinel_secret_123456";
        let service_id = Uuid::now_v7();
        let service_key_id = Uuid::now_v7();
        let operator_key_id = Uuid::now_v7();

        let interactive = InteractiveUser {
            person_id,
            tenant_id,
            membership_id,
            place_id,
            sid: sid.to_owned(),
            client_id: client_id.to_owned(),
            auth_time: Utc::now(),
            confirmed_at: Utc::now(),
            amr: vec!["pwd".to_owned()],
            membership_ver: 3,
            active: true,
            locked: true,
        };

        let auth_interactive = AuthPrincipal::from_interactive(interactive.clone());
        let auth_service = AuthPrincipal {
            principal: Principal::Service(ServicePrincipal {
                client_id: client_id.to_owned(),
                sub: format!("service:{client_id}"),
                tenant_id,
                audience: "oxi-api".to_owned(),
            }),
            auth_method: "service_key".to_owned(),
            service_token_iat: Some(1_700_000_000),
            service_id: Some(service_id),
            service_key_id: Some(service_key_id),
        };
        let auth_oxi = AuthPrincipal::from_principal(Principal::Operator(OperatorPrincipal {
            key_id: operator_key_id,
            tenant_id,
        }));
        let user_ext = InteractiveUserExtractor(interactive.clone());
        let fresh_ext = RequireFreshAuth(interactive);
        let even_locked_ext = EvenLockedPrincipal(auth_interactive.clone());
        let tenant_ext = RequireTenant {
            tenant_id,
            principal: auth_interactive.clone(),
        };

        let person_s = person_id.to_string();
        let tenant_s = tenant_id.to_string();
        let membership_s = membership_id.to_string();
        let place_s = place_id.to_string();
        let svc_id_s = service_id.to_string();
        let svc_key_s = service_key_id.to_string();
        let operator_key_s = operator_key_id.to_string();

        let forbidden = [
            person_s.as_str(),
            tenant_s.as_str(),
            membership_s.as_str(),
            place_s.as_str(),
            sid,
            client_id,
            svc_id_s.as_str(),
            svc_key_s.as_str(),
            operator_key_s.as_str(),
        ];

        for (label, rendered) in [
            (
                "AuthPrincipal(Interactive)",
                format!("{auth_interactive:?}"),
            ),
            ("AuthPrincipal(Service)", format!("{auth_service:?}")),
            ("AuthPrincipal(Operator)", format!("{auth_oxi:?}")),
            ("EvenLockedPrincipal", format!("{even_locked_ext:?}")),
            ("InteractiveUserExtractor", format!("{user_ext:?}")),
            ("RequireFreshAuth", format!("{fresh_ext:?}")),
            ("RequireTenant", format!("{tenant_ext:?}")),
        ] {
            assert!(
                rendered.contains("kind:") && rendered.contains("locked:"),
                "{label} must retain kind and locked metadata: {rendered}"
            );
            for secret in forbidden {
                assert!(
                    !rendered.contains(secret),
                    "{label} leaked `{secret}` in Debug output: {rendered}"
                );
            }
        }
    }
}
