//! Database table mirror for random merge histories.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use oxi_auth_core::merge::{EntranceKind, MembershipState, SignIn};
use oxi_auth_core::rights::PersonStatus;
use sqlx::postgres::PgConnection;
use sqlx::{Postgres, Row, Transaction};
use uuid::Uuid;

use super::world::{
    Entrance, Id, Member, ORGS, OWNER, Own, Person, ROLES, Role, Rows, Term, path, spots, uuid,
};
use crate::PgAuthStore;

/// The same role stands in every organization of the histories, a table gives each its own number.
fn role_at(org: Id, role: Id) -> Uuid {
    uuid(org * 1_000 + role)
}

/// One history inside a transaction that is rolled back at the end.
pub(super) struct Scene<'s> {
    pub(super) store: &'s PgAuthStore,
    pub(super) project: &'s mut Transaction<'static, Postgres>,
    pub(super) rows: Rows,
    factors: BTreeMap<Id, (bool, bool)>,
    pub(super) merges: Vec<Uuid>,
    /// Copies of denies: their number in the history and in the table.
    pub(super) copies: BTreeMap<Id, Uuid>,
}

/// Of the row, or of the copy that stands for it.
pub(super) fn own_id(copies: &BTreeMap<Id, Uuid>, id: Id) -> Uuid {
    copies.get(&id).copied().unwrap_or_else(|| uuid(id))
}

fn kind_code(kind: EntranceKind) -> &'static str {
    match kind {
        EntranceKind::Phone => "phone",
        _ => "email",
    }
}

fn status_code(status: PersonStatus) -> &'static str {
    match status {
        PersonStatus::Active => "active",
        PersonStatus::Blocked => "blocked",
        PersonStatus::Merged => "merged",
        other => panic!("{other:?} is not in the histories"),
    }
}

fn state_code(state: MembershipState) -> &'static str {
    match state {
        MembershipState::Active => "active",
        MembershipState::Suspended => "suspended",
        MembershipState::Ended => "ended",
    }
}

/// Entries that are new or different.
pub(super) fn news<'r, R: PartialEq>(
    old: &BTreeMap<Id, R>,
    new: &'r BTreeMap<Id, R>,
) -> impl Iterator<Item = (Id, &'r R)> {
    let changed: Vec<_> = new
        .iter()
        .filter(|(id, row)| old.get(id) != Some(row))
        .map(|(id, row)| (*id, row))
        .collect();
    changed.into_iter()
}

macro_rules! run {
    ($conn:expr, $sql:expr $(, $value:expr)* $(,)?) => {
        sqlx::query($sql)$(.bind($value))*.execute(&mut *$conn).await.unwrap()
    };
}

impl<'s> Scene<'s> {
    pub(super) async fn set(
        store: &'s PgAuthStore,
        project: &'s mut Transaction<'static, Postgres>,
    ) -> Self {
        let mut tx = store.db().identity_in(project).await.unwrap();
        let conn = tx.conn();
        for org in ORGS {
            run!(
                conn,
                "INSERT INTO tenant_access (tenant_id) VALUES ($1)",
                uuid(org)
            );
            for spot in spots(org) {
                let ids = path(spot);
                let above = &ids.ids()[..ids.ids().len() - 1];
                run!(
                    conn,
                    "INSERT INTO place (id, tenant_id, parent_id, parent_path, kind, name)
                     VALUES ($1, $2, $3, $4, 'k', 'n')",
                    uuid(spot),
                    uuid(org),
                    above.last(),
                    above,
                );
            }
            for (role, codes) in ROLES.iter().copied().chain([(OWNER, &[][..])]) {
                let codes: Vec<&str> = codes.to_vec();
                run!(
                    conn,
                    "INSERT INTO role (id, tenant_id, name, is_owner, permissions)
                     VALUES ($1, $2, $3, $4, $5)",
                    role_at(org, role),
                    uuid(org),
                    role.to_string(),
                    role == OWNER,
                    codes,
                );
            }
        }
        tx.commit().await.unwrap();
        Self {
            store,
            project,
            rows: Rows::default(),
            factors: BTreeMap::new(),
            merges: vec![],
            copies: BTreeMap::new(),
        }
    }

    /// Write what people and administrators have changed.
    /// Second steps and passkeys, as a person turns them on and off.
    pub(super) async fn write_factors(&mut self, factors: &BTreeMap<Id, (bool, bool)>) {
        let mut tx = self.store.db().identity_in(self.project).await.unwrap();
        let conn = tx.conn();
        for (person, (totp, passkey)) in news(&self.factors, factors) {
            let person = uuid(person);
            run!(
                conn,
                "DELETE FROM totp_active WHERE person_id = $1 AND NOT $2",
                person,
                totp
            );
            run!(
                conn,
                "INSERT INTO totp_active (person_id, credential_version, algorithm, encrypted_seed,
                                          recovery_code_hashes)
                 SELECT $1, 1, 'SHA1', '{}', '[]' WHERE $2 ON CONFLICT DO NOTHING",
                person,
                totp,
            );
            run!(
                conn,
                "INSERT INTO passkey (id, person_id, rp_id, credential_id, credential, label)
                 VALUES ($1, $1, 'example.org', $1::text, '{}', 'key') ON CONFLICT DO NOTHING",
                person
            );
            run!(
                conn,
                "UPDATE passkey SET revoked_at = CASE WHEN $2 THEN NULL ELSE now() END WHERE id = $1",
                person,
                passkey
            );
        }
        tx.commit().await.unwrap();
        self.factors = factors.clone();
    }

    pub(super) async fn write(&mut self, new: &Rows) {
        let mut tx = self.store.db().identity_in(self.project).await.unwrap();
        let conn = tx.conn();
        let old = &self.rows;
        for (id, person) in news(&old.people, &new.people) {
            run!(
                conn,
                "INSERT INTO person (id, status, status_changed_at, created_at)
                 VALUES ($1, $2, $3, $3)
                 ON CONFLICT (id) DO UPDATE
                 SET status = $2, status_changed_at = $3",
                uuid(id),
                status_code(person.status),
                person.changed_at,
            );
        }
        for id in old
            .entrances
            .keys()
            .filter(|id| !new.entrances.contains_key(id))
        {
            run!(conn, "DELETE FROM contact WHERE id = $1", uuid(*id));
            run!(
                conn,
                "DELETE FROM external_identity WHERE id = $1",
                uuid(*id)
            );
        }
        // The main address of a kind steps down before another one takes its place.
        for first in [true, false] {
            for (id, row) in news(&old.entrances, &new.entrances) {
                let use_for = if row.former { "former" } else { "sign_in" };
                if row.kind == EntranceKind::External {
                    run!(
                        conn,
                        "INSERT INTO external_identity (id, person_id, provider_kind, issuer,
                                                        subject, use)
                         VALUES ($1, $2, 'google', 'issuer', $3, $4)
                         ON CONFLICT (id) DO UPDATE SET person_id = $2, use = $4",
                        uuid(id),
                        uuid(row.owner),
                        id.to_string(),
                        use_for,
                    );
                    continue;
                }
                run!(
                    conn,
                    "INSERT INTO contact (id, person_id, kind, entered, value_key, verified_at,
                                          is_primary, use)
                     VALUES ($1, $2, $3, $4, $4, CASE WHEN $5 THEN now() END, $6, $7)
                     ON CONFLICT (id) DO UPDATE SET person_id = $2, is_primary = $6, use = $7",
                    uuid(id),
                    uuid(row.owner),
                    kind_code(row.kind),
                    id.to_string(),
                    row.verified,
                    row.primary && !first,
                    use_for,
                );
            }
        }
        for (id, row) in news(&old.members, &new.members) {
            let ended = (row.state == MembershipState::Ended).then_some(row.changed_at);
            run!(
                conn,
                "INSERT INTO membership (id, tenant_id, person_id, status, status_changed_at,
                                         ended_at, requires_second_factor, only_from_trusted,
                                         recovery_pending_since)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
                 ON CONFLICT (tenant_id, id) DO UPDATE
                 SET status = $4, status_changed_at = $5, ended_at = $6,
                     requires_second_factor = $7, only_from_trusted = $8,
                     recovery_pending_since = $9",
                uuid(id),
                uuid(row.org),
                uuid(row.person),
                state_code(row.state),
                row.changed_at,
                ended,
                row.strict,
                row.only_from_trusted,
                row.recovery_pending_since,
            );
        }
        for (id, row) in news(&old.roles, &new.roles) {
            let org = new.members[&row.member].org;
            run!(
                conn,
                "INSERT INTO role_assignment (id, tenant_id, membership_id, role_id, is_owner,
                                              place_id, expires_at, revoked_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
                 ON CONFLICT (id) DO UPDATE SET revoked_at = $8",
                uuid(id),
                uuid(org),
                uuid(row.member),
                role_at(org, row.role),
                row.role == OWNER,
                uuid(row.spot),
                row.term.expires_at,
                row.term.revoked_at,
            );
        }
        for (id, row) in news(&old.own, &new.own) {
            let org = new.members[&row.member].org;
            run!(
                conn,
                "INSERT INTO personal_permission (id, tenant_id, membership_id, permission, effect,
                                                  place_id, expires_at, revoked_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
                 ON CONFLICT (id) DO UPDATE SET revoked_at = $8",
                own_id(&self.copies, id),
                uuid(org),
                uuid(row.member),
                &row.code,
                if row.deny { "deny" } else { "add" },
                uuid(row.spot),
                row.term.expires_at,
                row.term.revoked_at,
            );
        }
        tx.commit().await.unwrap();
        self.rows = new.clone();
    }

    /// Every row in the tables, with the numbers of the history.
    pub(super) async fn read(&mut self) -> Rows {
        let mut tx = self.store.db().identity_in(self.project).await.unwrap();
        let conn = tx.conn();
        let mut rows = Rows::default();
        for row in sqlx::query("SELECT id, status, status_changed_at, merged_into FROM person")
            .fetch_all(&mut *conn)
            .await
            .unwrap()
        {
            let status: String = row.get("status");
            let into: Option<Uuid> = row.get("merged_into");
            assert_eq!(into.is_some(), status == "merged");
            let person = Person {
                status: status.as_str().into(),
                changed_at: row.get("status_changed_at"),
                sign_in: SignIn::default(),
            };
            rows.people.insert(number(&row, "id"), person);
        }
        for row in
            sqlx::query("SELECT id, person_id, kind, verified_at, is_primary, use FROM contact")
                .fetch_all(&mut *conn)
                .await
                .unwrap()
        {
            let entrance = Entrance {
                owner: number(&row, "person_id"),
                kind: match row.get("kind") {
                    "phone" => EntranceKind::Phone,
                    _ => EntranceKind::Email,
                },
                verified: row.get::<Option<DateTime<Utc>>, _>("verified_at").is_some(),
                primary: row.get("is_primary"),
                former: row.get::<&str, _>("use") == "former",
            };
            rows.entrances.insert(number(&row, "id"), entrance);
        }
        for row in sqlx::query("SELECT id, person_id, use FROM external_identity")
            .fetch_all(&mut *conn)
            .await
            .unwrap()
        {
            let entrance = Entrance {
                owner: number(&row, "person_id"),
                kind: EntranceKind::External,
                verified: true,
                primary: false,
                former: row.get::<&str, _>("use") == "former",
            };
            rows.entrances.insert(number(&row, "id"), entrance);
        }
        for row in sqlx::query(
            "SELECT id, tenant_id, person_id, status, status_changed_at, requires_second_factor,
                    only_from_trusted, recovery_pending_since
             FROM membership",
        )
        .fetch_all(&mut *conn)
        .await
        .unwrap()
        {
            let member = Member {
                person: number(&row, "person_id"),
                org: number(&row, "tenant_id"),
                state: match row.get("status") {
                    "active" => MembershipState::Active,
                    "suspended" => MembershipState::Suspended,
                    _ => MembershipState::Ended,
                },
                changed_at: row.get("status_changed_at"),
                strict: row.get("requires_second_factor"),
                only_from_trusted: row.get("only_from_trusted"),
                recovery_pending_since: row.get("recovery_pending_since"),
            };
            rows.members.insert(number(&row, "id"), member);
        }
        for row in sqlx::query(
            "SELECT id, tenant_id, membership_id, role_id, place_id, expires_at, revoked_at
             FROM role_assignment",
        )
        .fetch_all(&mut *conn)
        .await
        .unwrap()
        {
            let role = Role {
                member: number(&row, "membership_id"),
                role: number(&row, "role_id") - number(&row, "tenant_id") * 1_000,
                spot: number(&row, "place_id"),
                term: term(&row),
            };
            rows.roles.insert(number(&row, "id"), role);
        }
        let names: BTreeMap<Uuid, Id> = self.copies.iter().map(|(id, copy)| (*copy, *id)).collect();
        for (id, own) in read_own(conn).await {
            let id = names.get(&id).copied().unwrap_or_else(|| id.as_u128());
            rows.own.insert(id, own);
        }
        tx.commit().await.unwrap();
        rows
    }
}

pub(super) async fn read_own(conn: &mut PgConnection) -> Vec<(Uuid, Own)> {
    let rows = sqlx::query(
        "SELECT id, membership_id, permission, effect, place_id, expires_at, revoked_at
         FROM personal_permission",
    )
    .fetch_all(conn)
    .await
    .unwrap();
    rows.iter()
        .map(|row| {
            let own = Own {
                member: number(row, "membership_id"),
                code: row.get("permission"),
                deny: row.get::<&str, _>("effect") == "deny",
                spot: number(row, "place_id"),
                term: term(row),
            };
            (row.get("id"), own)
        })
        .collect()
}

fn number(row: &sqlx::postgres::PgRow, column: &str) -> Id {
    row.get::<Uuid, _>(column).as_u128()
}

fn term(row: &sqlx::postgres::PgRow) -> Term {
    Term {
        expires_at: row.get("expires_at"),
        revoked_at: row.get("revoked_at"),
    }
}
