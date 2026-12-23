//! A few people in two organizations, for tests written by hand.

use std::sync::{Arc, LazyLock};

use chrono::{Duration, TimeDelta, Utc};
use oxi_auth_core::AuthResult;
use oxi_auth_core::client::ClientKind;
use oxi_auth_core::clock::OsEntropy;
use oxi_auth_core::merge::{
    AllowMerges, DynMergePolicy, Fingerprint, FreshProof, Judged, Merge, Strength,
};
use oxi_auth_core::people::{Member, NewMembership, StartingRole};
use oxi_auth_core::ports::{
    Actor, MergeAgreement, MergeAsker, MergeOrder, MergeStore, PeopleStore, SessionStore,
};
use oxi_auth_core::refresh::RefreshRow;
use oxi_auth_core::rights::{Confirmation, PermissionCatalog};
use oxi_auth_core::session::NewSession;
use sqlx::{AssertSqlSafe, PgPool, Row};
use uuid::Uuid;

use super::world::specs;
use crate::PgAuthStore;
use crate::database_tests::support::{Database, Target, member, person, run, tenant};

pub struct Site {
    pub target: Target,
    pub store: PgAuthStore,
    pub superuser: PgPool,
    /// Two organizations with the same owner.
    pub organizations: [Uuid; 2],
    pub owner: Uuid,
    pub database: Database,
}

impl Site {
    pub async fn start() -> Self {
        let mut target = Target::reader();
        target.catalog = Arc::new(PermissionCatalog::of_project(specs(), vec![]).unwrap());
        let database = Database::with(&target).await;
        let store = database.connect(&target).await.unwrap();
        let organizations = [tenant(&store).await, tenant(&store).await];
        let owner = member(&store, organizations[0], "owner").await.person_id;
        let site = Self {
            superuser: database.superuser().await,
            database,
            target,
            store,
            organizations,
            owner,
        };
        let as_owner = NewMembership {
            role: Some(StartingRole::OwnerByServer),
            ..site.ordinary(organizations[1])
        };
        let mut tx = site.store.db().identity_write().await.unwrap();
        let joined = crate::store::add_member(&mut tx, owner, as_owner, Utc::now()).await;
        tx.finish(joined).await.unwrap();
        site
    }

    pub fn ordinary(&self, tenant_id: Uuid) -> NewMembership {
        NewMembership {
            tenant_id,
            requires_second_factor: false,
            role: None,
        }
    }

    /// Somebody new at the first organization with an address of their own.
    pub async fn person(&self, name: &str) -> Member {
        let here = self.ordinary(self.organizations[0]);
        let member = self.store.create_member(person(name), here, Utc::now());
        member.await.unwrap()
    }

    /// Opens a live session for `member` and returns its id.
    pub async fn open_session(&self, member: &Member) -> Uuid {
        let now = Utc::now();
        let id = Uuid::now_v7();
        let refresh =
            RefreshRow::open(id, "https://a.example".to_owned(), &OsEntropy, now).unwrap();
        let session = NewSession {
            tenant_id: member.tenant_id,
            place_id: member.tenant_id,
            membership_id: member.membership_id,
            person_id: member.person_id,
            refresh,
            client_id: "web".to_owned(),
            client: ClientKind::Browser,
            person_epoch: member.person_epoch,
            membership_epoch: member.session_epoch,
            methods: vec!["pwd".to_owned()],
            device_name: None,
            sender_binding_hash: None,
            dpop_jkt: None,
            new_device: None,
            now,
            idle_ttl: TimeDelta::days(7),
            lifetime: TimeDelta::days(30),
        };
        self.store.open_session(session).await.unwrap();
        id
    }

    pub fn administrator(&self) -> MergeAsker {
        MergeAsker::Administrator {
            actor: Actor {
                person_id: self.owner,
                confirmation: Confirmation::Fresh,
                session: None,
            },
            second_factor: true,
        }
    }

    pub fn themself(&self, records: &[Uuid]) -> MergeAsker {
        let proof = |record: &Uuid| FreshProof {
            record: *record,
            strength: Strength::OneStep,
            entrances: vec![],
        };
        MergeAsker::Themself {
            proofs: records.iter().map(proof).collect(),
            keep_entrances: vec![],
        }
    }

    pub fn order(&self, kept: Uuid, gone: Uuid) -> MergeOrder {
        MergeOrder {
            kept,
            gone,
            by: self.administrator(),
        }
    }

    pub async fn plan(&self, kept: Uuid, gone: Uuid) -> AuthResult<Judged> {
        self.store
            .plan_merge(self.order(kept, gone), allowed())
            .await
    }

    /// Plan and merge at once.
    pub async fn merge(&self, kept: Uuid, gone: Uuid) -> AuthResult<Merge> {
        let plan = self.plan(kept, gone).await?;
        let agreement = agreement(plan.draft().fingerprint());
        self.store
            .merge(self.order(kept, gone), agreement, allowed())
            .await
    }

    pub async fn number(&self, sql: impl Into<String>) -> i64 {
        let sql = format!("SET search_path = auth_reader; {}", sql.into());
        let rows = sqlx::raw_sql(AssertSqlSafe(sql))
            .fetch_all(&self.superuser)
            .await
            .unwrap();
        rows[0].get(0)
    }

    pub async fn run(&self, sql: impl Into<String>) {
        let sql = format!("SET search_path = auth_reader; {}", sql.into());
        run(&self.superuser, sql).await;
    }

    /// Every row of the module as one text.
    pub async fn everything(&self) -> String {
        let tables: Vec<String> = sqlx::query_scalar(
            "SELECT tablename::text FROM pg_tables WHERE schemaname = 'auth_reader'
             ORDER BY tablename",
        )
        .fetch_all(&self.superuser)
        .await
        .unwrap();
        let mut all = String::new();
        for table in tables {
            let sql = format!(
                "SELECT COALESCE(string_agg(t::text, E'\\n' ORDER BY t::text), '')
                 FROM auth_reader.{table} t"
            );
            let rows: String = sqlx::query_scalar(AssertSqlSafe(sql))
                .fetch_one(&self.superuser)
                .await
                .unwrap();
            all.push_str(&format!("== {table}\n{rows}\n"));
        }
        all
    }
}

/// The rule of a project that has none.
pub fn allowed() -> &'static DynMergePolicy<'static> {
    static RULE: LazyLock<Box<DynMergePolicy<'static>>> =
        LazyLock::new(|| DynMergePolicy::new_box(AllowMerges));
    &RULE
}

pub fn agreement(shown: &Fingerprint) -> MergeAgreement {
    MergeAgreement {
        shown: shown.clone(),
        consents: vec![],
        undo_for: Duration::days(30),
    }
}
