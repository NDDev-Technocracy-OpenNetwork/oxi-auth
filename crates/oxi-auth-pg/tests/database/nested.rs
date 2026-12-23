//! Module calls inside a transaction of a project that works in another organization.

use std::future::{Future, poll_fn};
use std::pin::pin;
use std::task::Poll;
use std::time::{Duration, Instant};

use oxi_auth_core::ports::{MembershipStore, PlaceStore};
use oxi_auth_core::{AuthError, AuthResult};
use sqlx::{Connection, PgPool, Postgres, Transaction};
use uuid::Uuid;

use super::support::{
    Database, PROJECT_APP, PROJECT_ROLE, READER_APP, READER_APP_IDENTITY, Target, code, email,
    person, run, tenant, through_proxy,
};
use crate::db::{AuthTx, map_pg_err};
use crate::store::create_person;
use crate::{AuthDb, AuthPools, PgAuthStore};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Tenant,
    Identity,
}

fn calls() -> [(Mode, Style); 4] {
    [
        (Mode::Tenant, Style::Closure),
        (Mode::Tenant, Style::Handle),
        (Mode::Identity, Style::Closure),
        (Mode::Identity, Style::Handle),
    ]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ending {
    Success,
    DatabaseError,
    CodeError,
    TimedOut,
}

/// How the project calls the module.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Style {
    /// `in_tenant`, `in_identity`: the module ends the call.
    Closure,
    /// `tenant_in`, `identity_in`: a failed call is only dropped.
    Handle,
}

/// What happened earlier in the same transaction of the project.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Earlier {
    Nothing,
    FailedCall,
    DroppedCall,
}

/// A project with its own schema, role, organization, and search path.
struct Project {
    pool: PgPool,
    superuser: PgPool,
    auth: AuthDb,
    own: Uuid,
    other: Uuid,
    _database: Database,
}

/// Role, organization, search path, and both time limits of a transaction.
type State = (String, String, String, String, String);

impl Project {
    async fn start() -> Self {
        let target = Target::reader();
        let database = Database::with(&target).await;
        let superuser = database.superuser().await;
        run(
            &superuser,
            format!(
                "CREATE SCHEMA project AUTHORIZATION {PROJECT_ROLE};
                 CREATE TABLE project.profile (person_id uuid PRIMARY KEY);
                 ALTER TABLE project.profile OWNER TO {PROJECT_ROLE};"
            ),
        )
        .await;
        // One connection, so its prepared statements are known to every call after the first.
        let (pool, _) = through_proxy(database.options(PROJECT_APP)).await;
        let store = database.connect_shared(&target, &pool).await;
        Self {
            own: tenant(&store).await,
            other: tenant(&store).await,
            auth: store
                .db()
                .clone()
                .with_statement_timeout(Duration::from_secs(1)),
            pool,
            superuser,
            _database: database,
        }
    }

    async fn begin(&self) -> Transaction<'static, Postgres> {
        self.begin_with("BEGIN").await
    }

    async fn begin_with(&self, statement: &'static str) -> Transaction<'static, Postgres> {
        let mut tx = self.pool.begin_with(statement).await.unwrap();
        sqlx::query(
            "SELECT set_config('role', $1, true), set_config('app.tenant_id', $2, true),
                    set_config('search_path', 'project', true),
                    set_config('statement_timeout', '7s', true),
                    set_config('lock_timeout', '6s', true)",
        )
        .bind(PROJECT_ROLE)
        .bind(self.own.to_string())
        .execute(&mut *tx)
        .await
        .unwrap();
        tx
    }

    /// Call the module for the other organization, write one row, and end the call this way.
    async fn call(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        (mode, style): (Mode, Style),
        ending: Ending,
        row: Uuid,
    ) -> AuthResult<()> {
        match (mode, style) {
            (Mode::Tenant, Style::Closure) => {
                self.auth
                    .in_tenant(tx, self.other, async |module| {
                        self.work(module, ending, row).await
                    })
                    .await
            }
            (Mode::Identity, Style::Closure) => {
                self.auth
                    .in_identity(tx, async |module| self.work(module, ending, row).await)
                    .await
            }
            (Mode::Tenant, Style::Handle) => {
                let mut module = self.auth.tenant_in(tx, self.other).await?;
                self.work(&mut module, ending, row).await?;
                module.commit().await
            }
            (Mode::Identity, Style::Handle) => {
                let mut module = self.auth.identity_in(tx).await?;
                self.work(&mut module, ending, row).await?;
                module.commit().await
            }
        }
    }

    async fn work<M>(
        &self,
        module: &mut AuthTx<'_, M>,
        ending: Ending,
        row: Uuid,
    ) -> AuthResult<()> {
        let mut insert = async |id: Uuid, name: String| {
            sqlx::query(
                "INSERT INTO place (id, tenant_id, parent_id, parent_path, kind, name)
                 VALUES ($1, $2, $2, ARRAY[$2], 'branch', $3)",
            )
            .bind(id)
            .bind(self.other)
            .bind(name)
            .execute(module.conn())
            .await
            .map_err(map_pg_err)
        };
        insert(row, row.to_string()).await?;
        match ending {
            Ending::Success => Ok(()),
            Ending::DatabaseError => insert(row, "again".to_owned()).await.map(|_| ()),
            Ending::CodeError => Err(AuthError::InvalidSession),
            Ending::TimedOut => {
                let slow = sqlx::query("SELECT pg_sleep(30)").execute(module.conn());
                tokio::time::timeout(Duration::from_millis(100), slow)
                    .await
                    .map_err(|_| AuthError::StoreUnavailable("timed out".to_owned()))?
                    .map_err(map_pg_err)
                    .map(|_| ())
            }
        }
    }

    async fn module_has(&self, row: Uuid) -> bool {
        self.has(
            "SELECT EXISTS (SELECT FROM auth_reader.place WHERE id = $1)",
            row,
        )
        .await
    }

    async fn project_has(&self, row: Uuid) -> bool {
        self.has(
            "SELECT EXISTS (SELECT FROM project.profile WHERE person_id = $1)",
            row,
        )
        .await
    }

    async fn has(&self, sql: &'static str, row: Uuid) -> bool {
        sqlx::query_scalar(sql)
            .bind(row)
            .fetch_one(&self.superuser)
            .await
            .unwrap()
    }
}

async fn state(tx: &mut Transaction<'_, Postgres>) -> Result<State, sqlx::Error> {
    sqlx::query_as(
        "SELECT current_user::text, current_setting('app.tenant_id'),
                current_setting('search_path'), current_setting('statement_timeout'),
                current_setting('lock_timeout')",
    )
    .fetch_one(&mut **tx)
    .await
}

async fn add_profile(tx: &mut Transaction<'_, Postgres>, row: Uuid) -> Result<(), sqlx::Error> {
    // No schema name: this only works on the search path of the project.
    sqlx::query("INSERT INTO profile (person_id) VALUES ($1)")
        .bind(row)
        .execute(&mut **tx)
        .await
        .map(|_| ())
}

#[tokio::test]
async fn project_keeps_role_organization_and_path_however_the_call_ends() {
    let project = Project::start().await;
    for how in calls() {
        for ending in [
            Ending::Success,
            Ending::DatabaseError,
            Ending::CodeError,
            Ending::TimedOut,
        ] {
            let case = format!("{how:?} {ending:?}");
            let [row, before_call, after_call] = std::array::from_fn(|_| Uuid::now_v7());
            let mut tx = project.begin().await;
            add_profile(&mut tx, before_call).await.unwrap();
            let outer = state(&mut tx).await.unwrap();
            assert_eq!(outer.0, PROJECT_ROLE);

            let result = project.call(&mut tx, how, ending, row).await;
            assert_eq!(
                result.is_ok(),
                ending == Ending::Success,
                "{case}: {result:?}"
            );
            let waited = Instant::now();
            if ending == Ending::TimedOut && how.1 == Style::Handle {
                // The query was still running. Its end is reported once, then all is as before.
                assert_eq!(code(state(&mut tx).await), "57014", "{case}");
            }
            assert_eq!(state(&mut tx).await.unwrap(), outer, "{case}");
            assert!(
                waited.elapsed() < Duration::from_secs(5),
                "{case}: no limit"
            );

            add_profile(&mut tx, after_call).await.unwrap();
            tx.commit().await.unwrap();
            assert!(project.project_has(before_call).await, "{case}");
            assert!(project.project_has(after_call).await, "{case}");
            assert_eq!(
                project.module_has(row).await,
                ending == Ending::Success,
                "{case}"
            );
        }
    }
}

/// In a stricter transaction the module would wait for a change of rights and then read the rights
/// from before it. It refuses, and the project goes on with its own work.
#[tokio::test]
async fn stricter_transaction_of_the_project_is_refused_and_stays_whole() {
    let project = Project::start().await;
    for (statement, works) in [
        ("BEGIN ISOLATION LEVEL READ COMMITTED", true),
        ("BEGIN ISOLATION LEVEL READ UNCOMMITTED", true),
        ("BEGIN ISOLATION LEVEL REPEATABLE READ", false),
        ("BEGIN ISOLATION LEVEL SERIALIZABLE", false),
    ] {
        for how in calls() {
            let case = format!("{statement} {how:?}");
            let [row, before_call, after_call] = std::array::from_fn(|_| Uuid::now_v7());
            let mut tx = project.begin_with(statement).await;
            add_profile(&mut tx, before_call).await.unwrap();
            let outer = state(&mut tx).await.unwrap();

            let result = project.call(&mut tx, how, Ending::Success, row).await;
            match result {
                Ok(()) => assert!(works, "{case}"),
                Err(AuthError::InvalidConfig(why)) if why.contains("READ COMMITTED") => {
                    assert!(!works, "{case}: {why}");
                }
                Err(err) => panic!("{case}: {err:?}"),
            }
            assert_eq!(state(&mut tx).await.unwrap(), outer, "{case}");
            add_profile(&mut tx, after_call).await.unwrap();
            tx.commit().await.unwrap();
            for own in [before_call, after_call] {
                assert!(project.project_has(own).await, "{case}");
            }
            assert_eq!(project.module_has(row).await, works, "{case}");
        }
    }
}

/// Poll `future` a limited number of times and drop it. With `at_once` it is dropped right after
/// it asked the server for something, otherwise when the answer has arrived but is not read yet.
async fn cancel_after<F: Future>(polls: usize, at_once: bool, future: F) -> Option<F::Output> {
    let mut future = pin!(future);
    let mut left = polls;
    poll_fn(|cx| {
        if left == 0 {
            return Poll::Ready(None);
        }
        left -= 1;
        match future.as_mut().poll(cx) {
            Poll::Ready(output) => Poll::Ready(Some(output)),
            Poll::Pending if left == 0 && at_once => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    })
    .await
}

/// The project ignores that the call was cancelled and commits anyway. Nothing of the module may
/// stay, and the project either goes on as itself or learns that its transaction is gone.
///
/// One step is different, and only after another call has been dropped in the same transaction: the
/// call is cancelled while its last statement, `RELEASE`, is on the way. `sqlx` leaves the
/// savepoint of the first call in place under the same name, so the rollback it sends for the
/// second one goes back to it, and takes along what the project wrote in between.
#[tokio::test]
async fn cancelled_call_leaves_nothing_behind_at_any_point() {
    let project = Project::start().await;
    for how in calls() {
        // Prepare every statement first: a call that gets shorter on the way would skip a step.
        let mut tx = project.begin().await;
        for ending in [Ending::Success, Ending::CodeError] {
            let _ = project.call(&mut tx, how, ending, Uuid::now_v7()).await;
        }
        add_profile(&mut tx, Uuid::now_v7()).await.unwrap();
        state(&mut tx).await.unwrap();
        tx.rollback().await.unwrap();

        for at_once in [true, false] {
            for earlier in [Earlier::Nothing, Earlier::FailedCall, Earlier::DroppedCall] {
                let (refused, rewound, steps) =
                    cancel_everywhere(&project, how, at_once, earlier).await;
                println!(
                    "{how:?}, at once: {at_once}, earlier: {earlier:?}: {steps} steps, \
                     project refused at {refused:?}, rewound at {rewound:?}"
                );
                assert!(steps >= 5, "SAVEPOINT, mode, INSERT, restore, RELEASE");
                let stale = earlier == Earlier::DroppedCall
                    || (earlier == Earlier::FailedCall && how.1 == Style::Handle);
                if stale {
                    assert!(
                        refused.len() + rewound.len() <= 1,
                        "more than the last step"
                    );
                } else {
                    assert!(
                        rewound.is_empty(),
                        "writes of the project were lost silently"
                    );
                }
            }
        }
    }
}

/// Cancel the call after its first wait, its second one, and so on until it finishes. Returns the
/// steps at which the transaction of the project was refused, the steps at which it was rewound
/// without an error, and the number of steps.
async fn cancel_everywhere(
    project: &Project,
    how: (Mode, Style),
    at_once: bool,
    earlier: Earlier,
) -> (Vec<usize>, Vec<usize>, usize) {
    let (mut refused, mut rewound) = (Vec::new(), Vec::new());
    for polls in 0..200 {
        let case = format!("{how:?} after {polls} polls, at once: {at_once}, earlier: {earlier:?}");
        let [row, before_call, after_call] = std::array::from_fn(|_| Uuid::now_v7());
        let mut tx = project.begin().await;
        match earlier {
            Earlier::Nothing => {}
            Earlier::FailedCall => {
                let failed = project.call(&mut tx, how, Ending::CodeError, Uuid::now_v7());
                failed.await.unwrap_err();
            }
            Earlier::DroppedCall => {
                let dropped = project.call(&mut tx, how, Ending::Success, Uuid::now_v7());
                assert!(cancel_after(2, false, dropped).await.is_none());
            }
        }
        add_profile(&mut tx, before_call).await.unwrap();
        let outer = state(&mut tx).await.unwrap();

        let call = project.call(&mut tx, how, Ending::Success, row);
        let result = cancel_after(polls, at_once, call).await;
        let goes_on = match state(&mut tx).await {
            Ok(now) => {
                assert_eq!(now, outer, "{case}");
                add_profile(&mut tx, after_call).await.unwrap();
                true
            }
            Err(_) => false,
        };
        let committed = tx.commit().await;
        assert_eq!(project.project_has(after_call).await, goes_on, "{case}");
        if let Some(result) = result {
            result.unwrap();
            assert!(goes_on && committed.is_ok(), "{case}");
            assert!(project.module_has(row).await, "{case}");
            assert!(project.project_has(before_call).await, "{case}");
            return (refused, rewound, polls);
        }
        assert!(!project.module_has(row).await, "{case}: a row stayed");
        match (goes_on, project.project_has(before_call).await) {
            (true, true) => {}
            (true, false) => rewound.push(polls),
            (false, false) => refused.push(polls),
            (false, true) => panic!("{case}: refused, but written"),
        }
    }
    panic!("the call never finished");
}

/// Remove `db::Nested` when this fails: a dropped `begin` no longer ends the outer transaction.
#[tokio::test]
async fn sqlx_still_rolls_back_twice() {
    // Straight from the server the answer may come within the very step that asks. Then nothing is
    // cancelled, and the test says so instead of showing the double rollback.
    let database = Database::create().await;
    let (pool, _) = through_proxy(database.options(PROJECT_APP)).await;
    let mut tx = pool.begin().await.unwrap();
    sqlx::raw_sql("SET LOCAL app.mark = 'kept'")
        .execute(&mut *tx)
        .await
        .unwrap();
    assert!(cancel_after(1, true, tx.begin()).await.is_none());
    let mark: Option<String> = sqlx::query_scalar("SELECT current_setting('app.mark', true)")
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    assert_ne!(
        mark.as_deref(),
        Some("kept"),
        "sqlx is fixed, remove db::Nested"
    );
}

async fn has_person(project: &Project, person_id: Uuid) -> bool {
    project
        .has(
            "SELECT EXISTS (SELECT FROM auth_reader.person WHERE id = $1)",
            person_id,
        )
        .await
}

#[tokio::test]
async fn person_and_profile_appear_together_or_not_at_all() {
    let project = Project::start().await;
    let sign_up = async |tx: &mut Transaction<'_, Postgres>, name: &str| {
        let reader = person(name);
        let now = chrono::Utc::now();
        let person = project
            .auth
            .in_identity(tx, async |module| create_person(module, reader, now).await)
            .await?;
        Ok::<_, AuthError>(person.id)
    };

    let mut tx = project.begin().await;
    let kept = sign_up(&mut tx, "kept").await.unwrap();
    add_profile(&mut tx, kept).await.unwrap();
    // The module refuses the second one, the transaction of the project goes on.
    let taken = sign_up(&mut tx, "kept").await.unwrap_err();
    assert!(matches!(taken, AuthError::ContactTaken), "{taken:?}");
    assert_eq!(state(&mut tx).await.unwrap().0, PROJECT_ROLE);
    tx.commit().await.unwrap();
    assert!(has_person(&project, kept).await && project.project_has(kept).await);

    let mut tx = project.begin().await;
    let undone = sign_up(&mut tx, "undone").await.unwrap();
    add_profile(&mut tx, undone).await.unwrap();
    tx.rollback().await.unwrap();
    assert!(!has_person(&project, undone).await && !project.project_has(undone).await);
}

#[tokio::test]
async fn shorter_time_limit_of_the_project_stays_in_force() {
    let project = Project::start().await;
    for (outer, inside) in [("200ms", "200ms"), ("0", "1s"), ("1min", "1s")] {
        let mut tx = project.begin().await;
        sqlx::query("SELECT set_config('statement_timeout', $1, true)")
            .bind(outer)
            .execute(&mut *tx)
            .await
            .unwrap();
        let mut module = project.auth.identity_in(&mut tx).await.unwrap();
        let limit: String = sqlx::query_scalar("SELECT current_setting('statement_timeout')")
            .fetch_one(module.conn())
            .await
            .unwrap();
        assert_eq!(limit, inside);
        module.commit().await.unwrap();
        assert_eq!(state(&mut tx).await.unwrap().3, outer);
    }
}

#[tokio::test]
async fn waiting_for_a_lock_ends_with_an_answer_to_repeat() {
    let project = Project::start().await;
    for (outer, inside) in [("100ms", "100ms"), ("0", "2s"), ("1min", "2s")] {
        let mut tx = project.begin().await;
        sqlx::query("SELECT set_config('lock_timeout', $1, true)")
            .bind(outer)
            .execute(&mut *tx)
            .await
            .unwrap();
        let mut module = project.auth.identity_in(&mut tx).await.unwrap();
        let limit: String = sqlx::query_scalar("SELECT current_setting('lock_timeout')")
            .fetch_one(module.conn())
            .await
            .unwrap();
        assert_eq!(limit, inside);
        module.commit().await.unwrap();
        assert_eq!(state(&mut tx).await.unwrap().4, outer);
    }

    // Somebody else holds the row and does not let go.
    let mut holder = project.superuser.begin().await.unwrap();
    sqlx::query("SELECT FROM auth_reader.tenant_access WHERE tenant_id = $1 FOR UPDATE")
        .bind(project.own)
        .execute(&mut *holder)
        .await
        .unwrap();
    let patient = project
        .auth
        .clone()
        .with_statement_timeout(Duration::from_secs(20));
    let started = Instant::now();
    let mut tx = project.begin().await;
    let before = state(&mut tx).await.unwrap();
    let own = project.own;
    let result = patient
        .in_identity(&mut tx, async move |tx| {
            sqlx::query("UPDATE tenant_access SET version = version WHERE tenant_id = $1")
                .bind(own)
                .execute(tx.conn())
                .await
                .map_err(map_pg_err)
                .map(|_| ())
        })
        .await;
    assert!(matches!(result, Err(AuthError::Busy)), "{result:?}");
    let waited = started.elapsed();
    let (least, most) = (Duration::from_millis(1_900), Duration::from_secs(6));
    assert!(waited > least && waited < most, "{waited:?}");
    assert_eq!(state(&mut tx).await.unwrap(), before);
    tx.commit().await.unwrap();
    holder.rollback().await.unwrap();
}

#[tokio::test]
async fn identity_work_in_a_project_transaction_needs_the_shared_login() {
    let target = Target::reader();
    let database = Database::with(&target).await;
    let store: PgAuthStore = database.connect(&target).await.unwrap();
    let pool = database.pool(PROJECT_APP, 1).await;
    let mut tx = pool.begin().await.unwrap();
    let err = store.db().identity_in(&mut tx).await.unwrap_err();
    assert!(err.to_string().contains("SharedLogin"), "{err}");
}

/// Handlers of a web server move between threads.
#[tokio::test]
async fn call_with_a_closure_can_be_spawned() {
    let project = Project::start().await;
    let (auth, pool) = (project.auth.clone(), project.pool.clone());
    let id = tokio::spawn(async move {
        let mut tx = pool.begin().await.unwrap();
        let (spec, now) = (person("spawned"), chrono::Utc::now());
        let created = auth
            .in_identity(&mut tx, async |module| {
                create_person(module, spec, now).await
            })
            .await
            .unwrap();
        tx.commit().await.unwrap();
        created.id
    })
    .await
    .unwrap();
    assert!(has_person(&project, id).await);
}

/// Every connection of the project is in use, and each request waits for work the module does in a
/// transaction of its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn module_does_not_wait_for_connections_of_the_project() {
    let target = Target::reader();
    let database = Database::with(&target).await;
    let project = database.pool(PROJECT_APP, REQUESTS).await;
    let store = database.connect_shared(&target, &project).await;
    a_full_pool_of_the_project_stops_nobody(project, store).await;

    // A login for each mode, and the project works under the one for the tenant mode.
    let project = database.pool(READER_APP, REQUESTS).await;
    let pools = AuthPools::separate(
        &project.connect_options(),
        2,
        &database.options(READER_APP_IDENTITY),
        2,
    );
    let auth = AuthDb::connect(target.schema, target.rule, pools, target.catalog).await;
    a_full_pool_of_the_project_stops_nobody(project, PgAuthStore::new(auth.unwrap())).await;
}

const REQUESTS: u32 = 4;

/// Every request holds a connection of the project while the module works in both modes.
async fn a_full_pool_of_the_project_stops_nobody(pool: PgPool, store: PgAuthStore) {
    let id = tenant(&store).await;

    let together = std::sync::Arc::new(tokio::sync::Barrier::new(REQUESTS as usize));
    let mut requests = tokio::task::JoinSet::new();
    for _ in 0..REQUESTS {
        let (pool, store, together) = (pool.clone(), store.clone(), together.clone());
        requests.spawn(async move {
            let tx = pool.begin().await.unwrap();
            together.wait().await;
            let found = store.find_member_by_contact(id, &email("nobody")).await;
            store.places_of(id).await.unwrap();
            tx.commit().await.unwrap();
            found.unwrap()
        });
    }
    let started = Instant::now();
    while let Some(found) = requests.join_next().await {
        assert!(found.unwrap().is_none());
    }
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "{:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn failed_role_switch_and_aborted_commit_release_savepoint_cleanly() {
    let project = Project::start().await;

    // 1. If a closure triggers a PostgreSQL error inside the savepoint and still returns Ok(()),
    //    AuthTx::commit must roll back and release the savepoint instead of poisoning the outer tx.
    let [before, after] = [Uuid::now_v7(), Uuid::now_v7()];
    let mut tx = project.begin().await;
    add_profile(&mut tx, before).await.unwrap();
    let outer = state(&mut tx).await.unwrap();
    let err = project
        .auth
        .in_tenant(&mut tx, project.other, async |module| {
            let _ = sqlx::query("SELECT 1 / 0").execute(module.conn()).await;
            Ok(())
        })
        .await
        .unwrap_err();
    assert!(
        matches!(err, AuthError::StoreUnavailable(_)),
        "expected aborted subtx error on commit, got {err:?}"
    );
    assert_eq!(state(&mut tx).await.unwrap(), outer);
    add_profile(&mut tx, after).await.unwrap();
    tx.commit().await.unwrap();
    assert!(project.project_has(before).await);
    assert!(project.project_has(after).await);

    // 2. If switching roles inside `nest()` fails (42501), the savepoint must be rolled back and
    //    released immediately so the outer transaction stays healthy.
    let database = Database::create().await;
    let (reader, staff) = (Target::reader(), Target::staff());
    database.migrate(&reader).await;
    database.migrate(&staff).await;
    let staff_store = database.connect(&staff).await.unwrap();
    let reader_pool = database.pool(READER_APP, 1).await;
    let mut foreign_tx = reader_pool.begin().await.unwrap();
    sqlx::raw_sql("SET LOCAL app.tenant_id = '00000000-0000-0000-0000-000000000001'")
        .execute(&mut *foreign_tx)
        .await
        .unwrap();
    let err = staff_store
        .db()
        .in_tenant(&mut foreign_tx, Uuid::now_v7(), async |_| Ok(()))
        .await
        .unwrap_err();
    assert!(
        matches!(err, AuthError::TenantIsolationViolation),
        "expected TenantIsolationViolation on forbidden SET ROLE, got {err:?}"
    );
    let kept: String = sqlx::query_scalar("SELECT current_setting('app.tenant_id')")
        .fetch_one(&mut *foreign_tx)
        .await
        .unwrap();
    assert_eq!(kept, "00000000-0000-0000-0000-000000000001");
    foreign_tx.commit().await.unwrap();
}
