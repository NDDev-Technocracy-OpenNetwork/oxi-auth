//! Names and moments for the tests.

use chrono::{DateTime, Duration, TimeZone, Utc};
use oxi_auth_core::access_key::{
    Holder, HolderKeys, HolderStatus, IssuedKey, PresentedKey, StoredKey,
};
use oxi_auth_core::delegation::Actor;
use uuid::Uuid;

pub fn uuid(id: u32) -> Uuid {
    Uuid::from_u128(u128::from(id))
}

pub fn at(seconds: i64) -> DateTime<Utc> {
    let start = Utc.with_ymd_and_hms(2026, 12, 22, 12, 0, 0).single();
    start.unwrap() + Duration::seconds(seconds)
}

pub const HOLDERS: [Holder; 3] = [
    Holder::Agent {
        organization: Uuid::from_u128(1),
        agent: Uuid::from_u128(41),
    },
    Holder::Service {
        organization: Uuid::from_u128(1),
        service: Uuid::from_u128(51),
    },
    Holder::Operator,
];
pub const AGENT: Holder = HOLDERS[0];
pub const SERVICE: Holder = HOLDERS[1];

pub const OWNER: Actor = Actor::Person {
    person: Uuid::from_u128(31),
};

pub fn issue(holder: Holder) -> IssuedKey {
    let keys = HolderKeys::new(holder, HolderStatus::Active, vec![]).unwrap();
    keys.issue(uuid(1), None, OWNER, at(0)).unwrap()
}

pub fn stored(issued: &IssuedKey) -> StoredKey {
    StoredKey {
        row: issued.row.clone(),
        digest: issued.key.digest,
        holder_status: HolderStatus::Active,
    }
}

pub fn shown(issued: &IssuedKey) -> PresentedKey {
    PresentedKey::parse(issued.key.text.expose_secret()).unwrap()
}
