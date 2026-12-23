//! What a letter tells about a change: when, where, and from which device.

use chrono::{DateTime, Utc};
use oxi_auth_core::AuthResult;
use oxi_auth_core::letters::Occasion;
use uuid::Uuid;

use crate::extractors::ClientDevice;
use crate::sites::Site;

/// A change a member of `tenant_id` makes over a site. The site of another organization is refused.
pub(crate) fn occasion_of(
    tenant_id: Uuid,
    site: &Site,
    device: &ClientDevice,
    now: DateTime<Utc>,
) -> AuthResult<Occasion> {
    Ok(Occasion::at(now)
        .of_place(tenant_id, site.place_for(tenant_id)?)
        .on_site(site.origin())
        .from_device(device.name().clone()))
}
