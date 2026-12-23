//! A small storage: rows by number, a journal of every write, and no knowledge of the rules.

use std::collections::BTreeMap;

use chrono::{DateTime, Duration, SubsecRound, Utc};
use oxi_auth_core::merge::{
    Binding, Change, DenyCopy, EntranceKind, EntranceRow, Limit, Limits, MembershipRow,
    MembershipState, MergeLink, MergeRecord, PersonRecord, SignIn,
};
/// Also for the other files.
pub use oxi_auth_core::rights::Term;
use oxi_auth_core::rights::{
    AssignmentRow, ConfirmationRule, Holder, MemberRows, MembershipStatus, Performer,
    PermissionCatalog, PermissionSpec, PersonStatus, PersonalEffect, PersonalRow, PlacePath,
    PlaceRow, PlaceStatus, PlaceTree, Question, Rights, RoleRow, Scope,
};
use rand::SeedableRng;
use rand::rngs::StdRng;
use rand::seq::SliceRandom;
use uuid::Uuid;

pub type Id = u128;

/// The one owner of everything who merges people, and a second one, so that nobody is the last.
pub const ADMIN: Id = 90;
pub const SPARE: Id = 91;
pub const ORGS: [Id; 3] = [100, 200, 300];
pub const OWNER: Id = 50;
/// Role and its permissions.
pub const ROLES: [(Id, &[&str]); 4] = [
    (51, &["cases.view"]),
    (52, &["cases.edit"]),
    (53, &["staff.list"]),
    (54, &["cases.edit", "money.pay"]),
];
pub const CODES: [&str; 4] = ["cases.view", "cases.edit", "staff.list", "money.pay"];

pub fn uuid(id: Id) -> Uuid {
    Uuid::from_u128(id)
}

pub fn start() -> DateTime<Utc> {
    DateTime::from_timestamp(1_800_000_000, 123_456_789).expect("a moment")
}

pub fn specs() -> Vec<PermissionSpec> {
    let spec = |code: &str, scope, implies: &[&str]| PermissionSpec {
        code: code.to_owned(),
        scope,
        implies: implies.iter().map(|code| (*code).to_owned()).collect(),
        confirmation: ConfirmationRule::NotNeeded,
        performers: vec![Performer::Person],
    };
    vec![
        spec("cases.view", Scope::Place, &[]),
        spec("cases.edit", Scope::Place, &["cases.view"]),
        spec("staff.list", Scope::Organization, &[]),
        spec("money.pay", Scope::Place, &[]),
    ]
}

pub fn catalog() -> PermissionCatalog {
    PermissionCatalog::new(specs()).expect("the catalog is correct")
}

/// `org`, the branch `org + 1` with the point `org + 2` below it, and the branch `org + 3`.
pub fn path(spot: Id) -> PlacePath {
    let org = spot / 100 * 100;
    let ids = match spot - org {
        0 => vec![org],
        1 => vec![org, org + 1],
        2 => vec![org, org + 1, org + 2],
        _ => vec![org, spot],
    };
    PlacePath::try_from(ids.into_iter().map(uuid).collect::<Vec<_>>()).expect("a path")
}

pub fn spots(org: Id) -> [Id; 4] {
    [org, org + 1, org + 2, org + 3]
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Person {
    pub status: PersonStatus,
    pub changed_at: DateTime<Utc>,
    pub sign_in: SignIn,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entrance {
    pub owner: Id,
    pub kind: EntranceKind,
    pub verified: bool,
    pub primary: bool,
    pub former: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    pub person: Id,
    pub org: Id,
    pub state: MembershipState,
    pub changed_at: DateTime<Utc>,
    /// The organization demands a second step.
    pub strict: bool,
    /// The organization restricts this membership to trusted places.
    pub only_from_trusted: bool,
    /// Pending employee confirmation after account recovery.
    pub recovery_pending_since: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Role {
    pub member: Id,
    pub role: Id,
    pub spot: Id,
    pub term: Term,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Own {
    pub member: Id,
    pub code: String,
    pub deny: bool,
    pub spot: Id,
    pub term: Term,
}

/// Rows of all people. Two of them are equal when every row is.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Rows {
    pub people: BTreeMap<Id, Person>,
    pub entrances: BTreeMap<Id, Entrance>,
    pub members: BTreeMap<Id, Member>,
    pub roles: BTreeMap<Id, Role>,
    pub own: BTreeMap<Id, Own>,
}

impl Rows {
    /// A status that stays the same keeps its moment.
    pub fn set_status(&mut self, person: Id, status: PersonStatus, at: DateTime<Utc>) {
        let person = self.people.get_mut(&person).expect("a person");
        if person.status != status {
            (person.status, person.changed_at) = (status, at);
        }
    }

    pub fn set_state(&mut self, member: Id, state: MembershipState, at: DateTime<Utc>) {
        let member = self.members.get_mut(&member).expect("a member");
        if member.state != state {
            (member.state, member.changed_at) = (state, at);
        }
    }

    pub fn revoke_all(&mut self, member: Id, now: DateTime<Utc>) {
        let roles = self.roles.values_mut().filter(|row| row.member == member);
        let own = self.own.values_mut().filter(|row| row.member == member);
        let terms = roles.map(|row| &mut row.term);
        for term in terms.chain(own.map(|row| &mut row.term)) {
            if term.is_live(now) {
                term.revoked_at = Some(now);
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct Stored {
    pub record: MergeRecord,
    pub undone: bool,
}

#[derive(Debug, Clone)]
pub struct World {
    pub rows: Rows,
    pub merges: Vec<Stored>,
    pub now: DateTime<Utc>,
    /// Gives rows in a random order made from this number.
    pub mix: Option<u64>,
    /// Every row has to fit into the tables of a real storage.
    stored: bool,
    /// Second steps and passkeys as `(totp, passkey)`. Of a stored world only.
    pub factors: BTreeMap<Id, (bool, bool)>,
    next: Id,
}

pub const ENDLESS: Term = Term {
    expires_at: None,
    revoked_at: None,
};

impl Default for World {
    fn default() -> Self {
        Self::new()
    }
}

impl World {
    pub fn new() -> Self {
        let mut world = Self {
            rows: Rows::default(),
            merges: vec![],
            now: start(),
            mix: None,
            stored: false,
            factors: BTreeMap::new(),
            next: 1000,
        };
        for owner in [ADMIN, SPARE] {
            world.person(owner);
            for org in ORGS {
                let member = world.join(owner, org);
                world.give(member, OWNER, org);
            }
        }
        world
    }

    /// See [`Self::one_primary_each`] and [`Self::derive_sign_in`].
    pub fn stored() -> Self {
        Self {
            stored: true,
            ..Self::new()
        }
    }

    /// The tables keep one main address of a kind, and only a proved one that signs in.
    pub fn one_primary_each(&mut self) {
        if !self.stored {
            return;
        }
        let mut seen = std::collections::BTreeSet::new();
        for row in self.rows.entrances.values_mut() {
            row.primary = row.primary
                && row.verified
                && !row.former
                && row.kind != EntranceKind::External
                && seen.insert((row.owner, row.kind));
        }
    }

    /// A storage finds out by the rows how a record is entered. An address is a way in by a code from
    /// a letter, a passkey is asked for only after an address, and a second step after everything else.
    pub fn derive_sign_in(&mut self) {
        for (id, person) in &mut self.rows.people {
            let open = |address: bool| {
                let entrances = self.rows.entrances.values();
                let mut open =
                    entrances.filter(|row| row.owner == *id && row.verified && !row.former);
                open.any(|row| address != (row.kind == EntranceKind::External))
            };
            let (address, account) = (open(true), open(false));
            let (totp, passkey) = self.factors.get(id).copied().unwrap_or_default();
            person.sign_in = SignIn {
                one_step: (address || account) && !totp,
                two_steps: (address || account) && totp,
                passkey: address && passkey,
            };
        }
    }

    pub fn id(&mut self) -> Id {
        self.next += 1;
        self.next
    }

    /// Active, enters with a password.
    pub fn person(&mut self, id: Id) {
        let sign_in = SignIn {
            one_step: true,
            ..SignIn::default()
        };
        let person = Person {
            status: PersonStatus::Active,
            changed_at: self.clock(),
            sign_in,
        };
        self.rows.people.insert(id, person);
    }

    pub fn entrance(&mut self, owner: Id, kind: EntranceKind, verified: bool) -> Id {
        // An external account is proved by signing in with it.
        let verified = verified || (self.stored && kind == EntranceKind::External);
        let id = self.id();
        let primary = verified
            && !(self.stored && kind == EntranceKind::External)
            && !self
                .rows
                .entrances
                .values()
                .any(|row| row.owner == owner && row.primary);
        self.rows.entrances.insert(
            id,
            Entrance {
                owner,
                kind,
                verified,
                primary,
                former: false,
            },
        );
        id
    }

    pub fn email(&mut self, owner: Id) -> Id {
        self.entrance(owner, EntranceKind::Email, true)
    }

    pub fn join(&mut self, person: Id, org: Id) -> Id {
        let id = self.id();
        let member = Member {
            person,
            org,
            state: MembershipState::Active,
            changed_at: self.clock(),
            strict: false,
            only_from_trusted: false,
            recovery_pending_since: None,
        };
        self.rows.members.insert(id, member);
        id
    }

    pub fn member_of(&self, person: Id, org: Id) -> Id {
        let mut members = self.rows.members.iter();
        let found = members.find(|(_, row)| row.person == person && row.org == org);
        *found.expect("a member").0
    }

    pub fn give(&mut self, member: Id, role: Id, spot: Id) -> Id {
        self.give_for(member, role, spot, ENDLESS)
    }

    pub fn give_for(&mut self, member: Id, role: Id, spot: Id, term: Term) -> Id {
        let id = self.id();
        self.rows.roles.insert(
            id,
            Role {
                member,
                role,
                spot,
                term,
            },
        );
        id
    }

    pub fn personal(&mut self, member: Id, code: &str, deny: bool, spot: Id) -> Id {
        let id = self.id();
        self.rows.own.insert(
            id,
            Own {
                member,
                code: code.to_owned(),
                deny,
                spot,
                term: ENDLESS,
            },
        );
        id
    }

    pub fn deny(&mut self, member: Id, code: &str, spot: Id) -> Id {
        self.personal(member, code, true, spot)
    }

    /// Time goes on between two changes: a lock never lets two of them have one moment.
    fn tick(&mut self) -> DateTime<Utc> {
        self.now += Duration::microseconds(1);
        self.clock()
    }

    pub fn status(&mut self, person: Id, status: PersonStatus) {
        let changed_at = self.tick();
        let person = self.rows.people.get_mut(&person).expect("a person");
        (person.status, person.changed_at) = (status, changed_at);
    }

    /// A membership that ends loses its roles and personal rows at once.
    pub fn state(&mut self, member: Id, state: MembershipState) {
        let changed_at = self.tick();
        let row = self.rows.members.get_mut(&member).expect("a member");
        (row.state, row.changed_at) = (state, changed_at);
        if state == MembershipState::Ended {
            self.rows.revoke_all(member, changed_at);
        }
    }

    /// The moment as the storage writes it: it keeps microseconds.
    pub fn clock(&self) -> DateTime<Utc> {
        self.now.trunc_subsecs(6)
    }

    pub fn later(&mut self, days: i64) {
        self.now += Duration::days(days);
    }

    pub fn links(&self) -> Vec<MergeLink> {
        let links = self.merges.iter().map(|stored| MergeLink {
            merge: stored.record.id,
            number: stored.record.number,
            kept: stored.record.kept,
            gone: stored.record.gone,
            undone: stored.undone,
        });
        links.collect()
    }

    pub fn record(&self, person: Id) -> PersonRecord {
        let known = &self.rows.people[&person];
        let entrances = self.rows.entrances.iter();
        let members = self.rows.members.iter();
        let mut record = PersonRecord {
            id: uuid(person),
            status: known.status,
            status_changed_at: known.changed_at,
            created_at: start() + Duration::seconds(person as i64),
            sign_in: known.sign_in,
            entrances: entrances
                .filter(|(_, row)| row.owner == person)
                .map(|(id, row)| EntranceRow {
                    id: uuid(*id),
                    kind: row.kind,
                    verified: row.verified,
                    primary: row.primary,
                    former: row.former,
                })
                .collect(),
            memberships: members
                .filter(|(_, row)| row.person == person)
                .map(|(id, row)| MembershipRow {
                    id: uuid(*id),
                    status_changed_at: row.changed_at,
                    limits: Limits {
                        second_factor: row.strict,
                        only_from_trusted: row.only_from_trusted,
                        recovery_pending_since: row.recovery_pending_since,
                    },
                    rows: self.member_rows(person, row.org),
                })
                .collect(),
        };
        if let Some(number) = self.mix {
            let mut random = StdRng::seed_from_u64(number);
            record.entrances.shuffle(&mut random);
            record.memberships.shuffle(&mut random);
            for membership in &mut record.memberships {
                membership.rows.assignments.shuffle(&mut random);
                membership.rows.personal.shuffle(&mut random);
                for assignment in &mut membership.rows.assignments {
                    assignment.role.permissions.shuffle(&mut random);
                }
            }
        }
        record
    }

    pub fn member_rows(&self, person: Id, org: Id) -> MemberRows {
        let found = self.rows.members.iter();
        let found = found
            .filter(|(_, row)| row.person == person && row.org == org)
            .collect::<Vec<_>>();
        assert!(found.len() < 2, "two memberships of {person} in {org}");
        let member = found.first().map(|(id, _)| **id);
        MemberRows {
            person_id: uuid(person),
            holder: Holder::Person,
            root: uuid(org),
            person: self.rows.people[&person].status,
            membership: found.first().map_or(MembershipStatus::Absent, |(_, row)| {
                MembershipStatus::from(row.state)
            }),
            assignments: self
                .rows
                .roles
                .iter()
                .filter(|(_, row)| Some(row.member) == member)
                .map(|(id, row)| AssignmentRow {
                    id: uuid(*id),
                    role: role(row.role),
                    place: path(row.spot),
                    term: row.term,
                })
                .collect(),
            personal: self
                .rows
                .own
                .iter()
                .filter(|(_, row)| Some(row.member) == member)
                .map(|(id, row)| PersonalRow {
                    id: uuid(*id),
                    permission: row.code.clone(),
                    effect: if row.deny {
                        PersonalEffect::Deny
                    } else {
                        PersonalEffect::Add
                    },
                    place: path(row.spot),
                    term: row.term,
                })
                .collect(),
        }
    }

    /// What `person` may do right now, as `(place, permission)`.
    pub fn may(&self, person: Id) -> Vec<(Id, String)> {
        let catalog = catalog();
        let mut may = vec![];
        for org in ORGS {
            let rows = self.member_rows(person, org);
            let rights = Rights::of_member(&catalog, &rows, self.now);
            for spot in spots(org) {
                let permissions = rights.permissions_at(&tree(org), uuid(spot));
                may.extend(permissions.into_iter().map(|code| (spot, code)));
            }
        }
        may
    }

    /// Writes the changes one by one. Every value `before` must be what really stands there.
    pub fn write(&mut self, changes: &[Change]) {
        for change in changes {
            self.write_one(change);
        }
    }

    fn write_one(&mut self, change: &Change) {
        let rows = &mut self.rows;
        match change {
            Change::PersonStatus {
                person,
                status,
                changed_at,
            } => {
                let person = rows.people.get_mut(&person.as_u128()).expect("a person");
                let known = (person.status, person.changed_at);
                assert_eq!(
                    known,
                    (status.before.into(), changed_at.before),
                    "{change:?}"
                );
                (person.status, person.changed_at) = (status.after.into(), changed_at.after);
            }
            Change::Entrance {
                id,
                kind,
                person,
                former,
                primary,
            } => {
                let row = rows.entrances.get_mut(&id.as_u128()).expect("an entrance");
                let known = (uuid(row.owner), row.kind, row.former, row.primary);
                assert_eq!(
                    known,
                    (person.before, *kind, former.before, primary.before),
                    "{change:?}"
                );
                row.owner = person.after.as_u128();
                row.former = former.after;
                row.primary = primary.after;
            }
            Change::MembershipOwner {
                id,
                organization,
                person,
            } => {
                let row = rows.members.get_mut(&id.as_u128()).expect("a member");
                let known = (uuid(row.org), uuid(row.person));
                assert_eq!(known, (*organization, person.before), "{change:?}");
                row.person = person.after.as_u128();
            }
            Change::MembershipStatus {
                id,
                organization,
                status,
                changed_at,
            } => {
                let row = rows.members.get_mut(&id.as_u128()).expect("a member");
                let known = (uuid(row.org), row.state, row.changed_at);
                let expected = (*organization, status.before, changed_at.before);
                assert_eq!(known, expected, "{change:?}");
                (row.state, row.changed_at) = (status.after, changed_at.after);
            }
            Change::MembershipLimit {
                id,
                organization,
                limit,
            } => {
                let row = rows.members.get_mut(&id.as_u128()).expect("a member");
                match limit {
                    Limit::SecondFactor { required } => {
                        assert_eq!(
                            (uuid(row.org), row.strict),
                            (*organization, required.before),
                            "{change:?}"
                        );
                        row.strict = required.after;
                    }
                    Limit::OnlyFromTrusted { required } => {
                        assert_eq!(
                            (uuid(row.org), row.only_from_trusted),
                            (*organization, required.before),
                            "{change:?}"
                        );
                        row.only_from_trusted = required.after;
                    }
                    Limit::RecoveryPending { since } => {
                        assert_eq!(
                            (uuid(row.org), row.recovery_pending_since),
                            (*organization, since.before),
                            "{change:?}"
                        );
                        row.recovery_pending_since = since.after;
                    }
                }
            }
            Change::AssignmentOwner { id, membership, .. } => {
                let row = rows.roles.get_mut(&id.as_u128()).expect("a role");
                assert_eq!(uuid(row.member), membership.before, "{change:?}");
                row.member = membership.after.as_u128();
            }
            Change::PersonalOwner { id, membership, .. } => {
                let row = rows.own.get_mut(&id.as_u128()).expect("a personal row");
                assert_eq!(uuid(row.member), membership.before, "{change:?}");
                row.member = membership.after.as_u128();
            }
            Change::Unrecognized(value) => panic!("nobody writes {value}"),
        }
    }

    pub fn revoke(&mut self, rows: &[Binding], now: DateTime<Utc>) {
        for row in rows {
            let term = match row {
                Binding::Assignment { id, .. } => {
                    &mut self.rows.roles.get_mut(&id.as_u128()).expect("a role").term
                }
                Binding::Personal { id, .. } => {
                    &mut self.rows.own.get_mut(&id.as_u128()).expect("a row").term
                }
                other => panic!("{other:?} is not revoked"),
            };
            assert!(term.is_live(now), "{row:?} did not work already");
            term.revoked_at = Some(now);
        }
    }

    /// The rule of the whole storage: an ended membership has no working rows.
    pub fn ended_have_nothing(&self) {
        for (id, _) in self
            .rows
            .members
            .iter()
            .filter(|(_, row)| row.state == MembershipState::Ended)
        {
            let mut roles = self.rows.roles.values();
            let mut own = self.rows.own.values();
            let left = roles.any(|row| row.member == *id && row.term.is_live(self.now))
                || own.any(|row| row.member == *id && row.term.is_live(self.now));
            assert!(!left, "the ended membership {id} has working rows");
        }
    }

    pub fn copy(&mut self, copies: &[DenyCopy]) {
        for copy in copies {
            let mut row = self.rows.own[&copy.row.as_u128()].clone();
            row.member = copy.to_membership.as_u128();
            let id = self.id();
            self.rows.own.insert(id, row);
        }
    }
}

pub fn role(id: Id) -> RoleRow {
    let known = ROLES.iter().find(|(role, _)| *role == id);
    let codes = known.map_or(&[][..], |(_, codes)| codes);
    RoleRow {
        id: uuid(id),
        is_owner: id == OWNER,
        permissions: codes.iter().map(|code| (*code).to_owned()).collect(),
    }
}

pub fn tree(org: Id) -> PlaceTree {
    let rows = spots(org).map(|spot| PlaceRow {
        path: path(spot),
        status: PlaceStatus::Active,
    });
    PlaceTree::new(rows.to_vec()).expect("a tree")
}

/// One permission asked directly, for tests written by hand.
pub fn allowed(world: &World, person: Id, spot: Id, code: &str) -> bool {
    use oxi_auth_core::rights::{Access, Confirmation};
    let (catalog, org) = (catalog(), spot / 100 * 100);
    let rows = world.member_rows(person, org);
    let question = Question {
        permission: code,
        place: uuid(spot),
        confirmation: Confirmation::Absent,
    };
    let rights = Rights::of_member(&catalog, &rows, world.now);
    matches!(rights.check(&tree(org), question), Access::Allowed(_))
}
