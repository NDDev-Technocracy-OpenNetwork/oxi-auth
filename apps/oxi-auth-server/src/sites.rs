//! The `sites` section of the providers file: which address belongs to which organization and
//! place. Without it the server has one site, its public address, for every organization.

use oxi_auth_axum::Site;
use serde::Deserialize;
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SiteEntry {
    /// The address as a browser sends it: `https://host`, with a port only if it is not 443.
    origin: String,
    /// People of this organization only. Without it, people of any.
    tenant_id: Option<Uuid>,
    /// Sessions opened here work at this place and below. Without it, at the whole organization.
    place_id: Option<Uuid>,
}

impl SiteEntry {
    pub fn origin(&self) -> &str {
        &self.origin
    }

    /// The error starts with the name of the field and does not repeat its value.
    pub fn build(self) -> Result<Site, String> {
        let site = Site::new(&self.origin)
            .map_err(|_| "origin: must be an address like https://acme.example".to_owned())?;
        match (self.tenant_id, self.place_id) {
            (None, None) => Ok(site),
            (Some(tenant), place) => Ok(site.of_place(tenant, place.unwrap_or(tenant))),
            (None, Some(_)) => Err("place_id: needs tenant_id next to it".to_owned()),
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn build(entry: serde_json::Value) -> Result<Site, String> {
        serde_json::from_value::<SiteEntry>(entry).unwrap().build()
    }

    #[test]
    fn a_site_belongs_to_a_place_to_an_organization_or_to_nobody() {
        let [tenant, place, other] = [1, 2, 3].map(Uuid::from_u128);
        let origin = "https://acme.example";
        let of_place = build(json!({ "origin": origin, "tenant_id": tenant, "place_id": place }));
        assert_eq!(of_place.as_ref().unwrap().place_for(tenant).unwrap(), place);
        assert!(of_place.unwrap().place_for(other).is_err());
        let of_tenant = build(json!({ "origin": origin, "tenant_id": tenant })).unwrap();
        assert_eq!(of_tenant.place_for(tenant).unwrap(), tenant);
        assert!(of_tenant.place_for(other).is_err());
        let open = build(json!({ "origin": origin })).unwrap();
        assert_eq!(open.place_for(other).unwrap(), other);

        let lost = build(json!({ "origin": origin, "place_id": place }));
        assert!(lost.unwrap_err().starts_with("place_id: "));
        for wrong in ["acme.example", "https://acme.example/", "https://*.example"] {
            let error = build(json!({ "origin": wrong })).unwrap_err();
            assert!(
                error.starts_with("origin: ") && !error.contains("*."),
                "{error}"
            );
        }
    }
}
