//! The one registry of module tables.
//!
//! Migrations only create tables. What each role may do with them, their row rules, and the
//! startup check are all derived from [`TABLES`], so a table missing here is closed to everybody
//! and stops the migration.

/// Journal of applied migrations, in the schema of the module.
pub(crate) const MIGRATION_JOURNAL: &str = "_oxi_auth_migrations";

/// What a database role may do with the rows of a table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rights {
    None,
    Read,
    /// Read and insert: a ledger.
    Append,
    /// Read, and update only these columns. No insert: a tenant that could insert into, or rewrite
    /// the person of, a membership would make a stranger its member.
    Change(&'static [&'static str]),
    /// Read, insert, and update only these columns: what a row says for good is written once.
    AppendChange(&'static [&'static str]),
    /// Read, insert, and update.
    Edit,
    /// Read, insert, update, and delete.
    Full,
}

/// Which columns a privilege covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Scope {
    Closed,
    Table,
    Columns(&'static [&'static str]),
}

impl Rights {
    /// Privileges with their columns, in the order PostgreSQL documents them.
    pub(crate) const fn scopes(self, columns: Option<Columns>) -> [(&'static str, Scope); 4] {
        let read = match columns {
            Some(columns) => Scope::Columns(columns.visible),
            None => Scope::Table,
        };
        let (select, insert, update, delete) = match self {
            Self::None => (Scope::Closed, Scope::Closed, Scope::Closed, Scope::Closed),
            Self::Read => (read, Scope::Closed, Scope::Closed, Scope::Closed),
            Self::Append => (read, Scope::Table, Scope::Closed, Scope::Closed),
            Self::Change(names) => (read, Scope::Closed, Scope::Columns(names), Scope::Closed),
            Self::AppendChange(names) => (read, Scope::Table, Scope::Columns(names), Scope::Closed),
            Self::Edit => (read, Scope::Table, Scope::Table, Scope::Closed),
            Self::Full => (read, Scope::Table, Scope::Table, Scope::Table),
        };
        [
            ("SELECT", select),
            ("INSERT", insert),
            ("UPDATE", update),
            ("DELETE", delete),
        ]
    }
}

/// Columns of a table that hides some of them from the tenant mode. Together the two lists name
/// every column, so a new one cannot be added without deciding who reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Columns {
    pub visible: &'static [&'static str],
    /// What a sign-in is proved with. The tenant mode may write these columns if it may write the
    /// table, and never reads them, in this release and every later one. In an upsert it repeats
    /// the bound value: `EXCLUDED.secret_hash` counts as reading.
    pub hidden: &'static [&'static str],
}

/// Which rows the tenant mode sees.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rows {
    /// Those with its `tenant_id`.
    Own,
    /// For a table without `tenant_id`: those for which this SQL condition holds. `{tenant}` stands
    /// for the current organization, and the condition of the project is added to it as well.
    ///
    /// ```text
    /// EXISTS (SELECT FROM membership m WHERE m.person_id = person.id
    ///         AND m.status <> 'ended' AND m.tenant_id = {tenant})
    /// ```
    Related(&'static str),
    /// Data of the release and not of people, such as its catalog of permissions. The tenant mode
    /// has no rights at all, and there are no row rules: only the migrator writes here, and under
    /// `FORCE ROW LEVEL SECURITY` it could not.
    Release,
}

/// One table of the module.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Table {
    pub name: &'static str,
    /// Rights inside one organization. [`Rights::None`] closes the table to the tenant mode, in
    /// this release and every later one.
    pub tenant: Rights,
    /// Rights over the rows of all organizations.
    pub identity: Rights,
    pub rows: Rows,
    /// Set when the tenant mode must not read every column.
    pub columns: Option<Columns>,
    /// No role ever changes or deletes a row, in this release or a later one.
    pub append_only: bool,
    /// Rows belong to a person, so an erasure has to deal with them.
    pub personal: bool,
    /// A [`Function`] reads and locks these rows in place of its caller. It works with the rights of
    /// the migrator, and under `FORCE ROW LEVEL SECURITY` that sees nothing without a rule of its
    /// own.
    pub helped: bool,
}

impl Table {
    pub(crate) const JOURNAL: Self = Self::of_release(MIGRATION_JOURNAL, Rights::Read);

    #[must_use]
    pub const fn new(name: &'static str, tenant: Rights, identity: Rights) -> Self {
        Self {
            name,
            tenant,
            identity,
            rows: Rows::Own,
            columns: None,
            append_only: false,
            personal: false,
            helped: false,
        }
    }

    /// See [`Rows::Release`].
    #[must_use]
    pub const fn of_release(name: &'static str, identity: Rights) -> Self {
        let mut table = Self::new(name, Rights::None, identity);
        table.rows = Rows::Release;
        table
    }

    #[must_use]
    pub const fn ledger(name: &'static str) -> Self {
        Self::new(name, Rights::Append, Rights::Append).append_only()
    }

    /// See the field of the same name. Only for rights that never change a row.
    #[must_use]
    pub const fn append_only(mut self) -> Self {
        self.append_only = true;
        self
    }

    #[must_use]
    pub const fn personal(mut self) -> Self {
        self.personal = true;
        self
    }

    /// See the field of the same name.
    #[must_use]
    pub const fn helped(mut self) -> Self {
        self.helped = true;
        self
    }

    /// See [`Rows::Related`].
    #[must_use]
    pub const fn related(mut self, condition: &'static str) -> Self {
        self.rows = Rows::Related(condition);
        self
    }

    /// See [`Columns`].
    #[must_use]
    pub const fn hiding(
        mut self,
        hidden: &'static [&'static str],
        visible: &'static [&'static str],
    ) -> Self {
        self.columns = Some(Columns { visible, hidden });
        self
    }
}

/// A function that works with the rights of the migrator (`SECURITY DEFINER`), for the few things
/// a working role has no right to, such as adding a month to the journal.
///
/// It takes no arguments that widen what it does, and it names its search path itself: the schema
/// of the module, then `pg_temp`. Otherwise a temporary table of the caller would stand in for
/// ours. A migration writes `SET search_path FROM CURRENT`: it runs under exactly this path.
///
/// A function for the tenant mode answers only about the organization of the transaction. The name
/// of the setting that carries it is data of the project, so the migrator writes it into the comment
/// of the function: `reads app.tenant_id`. It is never an argument: whoever calls could pass another one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Function {
    pub name: &'static str,
    /// May be called in the tenant mode. A function closed to it stays closed.
    pub tenant: bool,
    /// May be called in the identity mode.
    pub identity: bool,
}

/// Every such function of the module. One that is missing here stops the migration.
pub const FUNCTIONS: &[Function] = &[
    Function {
        name: "audit_rotate",
        tenant: false,
        identity: true,
    },
    Function {
        name: "hold_people",
        tenant: true,
        identity: false,
    },
    Function {
        name: "rollback_imported_people",
        tenant: false,
        identity: true,
    },
];

/// Every table of the module. A partition needs no line: it is reached only through its table and
/// must have no rights of its own, because row rules do not hold for whoever reads it directly.
///
/// A change here always ships together with a migration: an older
/// release recognizes a newer database by its unknown migrations and then leaves the rights alone.
pub const TABLES: &[Table] = &[
    Table::new(
        "tenant_access",
        Rights::Change(&[
            "version",
            "allow_self_signup",
            "recovery_needs_confirmation",
        ]),
        Rights::Edit,
    ),
    Table::new("signing_keys", Rights::None, Rights::Edit),
    // The identity mode only starts the tree of a new organization.
    Table::new(
        "place",
        Rights::AppendChange(&[
            "parent_id",
            "parent_path",
            "kind",
            "name",
            "status",
            "updated_at",
        ]),
        Rights::Append,
    ),
    // An organization reads the names of its people for as long as they take part. When a person
    // came to the project and which record took theirs over is none of its business.
    Table::new("person", Rights::Read, Rights::Edit)
        .personal()
        .helped()
        .related(
            "EXISTS (SELECT FROM membership m WHERE m.person_id = person.id \
             AND m.status <> 'ended' AND m.tenant_id = {tenant})",
        )
        .hiding(
            &[
                "status_changed_at",
                "name_confirmed_at",
                "merged_into",
                "first_signed_in_at",
                "created_at",
                "updated_at",
            ],
            &["id", "status", "display_name", "locale", "security_epoch"],
        ),
    Table::new("contact", Rights::None, Rights::Full).personal(),
    // Without `person_id`: an organization must not turn its member into a stranger.
    Table::new(
        "membership",
        Rights::Change(&[
            "status",
            "status_changed_at",
            "version",
            "session_epoch",
            "only_from_trusted",
            "recovery_pending_since",
            "updated_at",
            "ended_at",
        ]),
        Rights::Edit,
    )
    .personal()
    .helped(),
    Table::of_release("permission_catalog", Rights::Read),
    Table::of_release("permission_release", Rights::Read),
    Table::of_release("role_template", Rights::Read),
    // Whether it is the role of the owner is said once: an ordinary role never becomes one.
    Table::new(
        "role",
        Rights::AppendChange(&[
            "name",
            "permissions",
            "customized_at",
            "retired_at",
            "updated_at",
        ]),
        Rights::Append,
    ),
    // Who, what, and where is said once. A merge of two people moves the rows to the one who stays.
    Table::new(
        "role_assignment",
        Rights::AppendChange(&["revoked_at"]),
        Rights::AppendChange(&["membership_id", "revoked_at"]),
    )
    .personal()
    .helped(),
    Table::new(
        "personal_permission",
        Rights::AppendChange(&["revoked_at"]),
        Rights::AppendChange(&["membership_id", "revoked_at", "reason"]),
    )
    .personal(),
    // An organization sees only its own membership and never learns that a record was joined.
    Table::new(
        "person_merge",
        Rights::None,
        Rights::AppendChange(&["undone_at"]),
    )
    .personal(),
    Table::new("password_credential", Rights::None, Rights::Full).personal(),
    Table::new("external_identity", Rights::None, Rights::Full).personal(),
    Table::new("imported_person", Rights::None, Rights::Full)
        .personal()
        .helped(),
    Table::new("exchanged_session", Rights::None, Rights::Full).personal(),
    // Who was invited is written once; the address goes away with the invitation.
    Table::new(
        "invitation",
        Rights::AppendChange(&["email", "locale", "token_hash", "expires_at", "revoked_at"]),
        Rights::Edit,
    )
    .personal()
    .hiding(
        &["token_hash"],
        &[
            "id",
            "tenant_id",
            "place_id",
            "email",
            "locale",
            "role_id",
            "requires_second_factor",
            "invited_by",
            "created_at",
            "expires_at",
            "revoked_at",
            "accepted_at",
            "accepted_by",
            "role_refused",
        ],
    ),
    Table::new("screen_pin", Rights::None, Rights::Full).personal(),
    Table::new("passkey", Rights::None, Rights::Full).personal(),
    Table::new("totp_pending", Rights::None, Rights::Full).personal(),
    Table::new("totp_active", Rights::None, Rights::Full).personal(),
    // An organization closes a session. It does not touch the lock of a screen: whoever can lock
    // can unlock, past the check that has to come before it.
    Table::new(
        "session",
        Rights::Change(&["revoked_at", "revoke_reason"]),
        Rights::Full,
    )
    .personal()
    .hiding(
        &[
            "sender_binding_hash",
            "refresh_salt",
            "refresh_counter",
            "refresh_retries",
            "rotated_at",
        ],
        &[
            "id",
            "tenant_id",
            "place_id",
            "membership_id",
            "person_id",
            "origin",
            "platform",
            "device_name",
            "client_id",
            "person_epoch",
            "membership_epoch",
            "methods",
            "authenticated_at",
            "second_factor_at",
            "confirmed_at",
            "dpop_jkt",
            "created_at",
            "last_seen_at",
            "idle_expires_at",
            "expires_at",
            "locked_at",
            "revoked_at",
            "revoke_reason",
        ],
    ),
    Table::new(
        "service_client",
        Rights::AppendChange(&["name", "status", "audiences", "token_secs", "updated_at"]),
        Rights::Change(&["status", "updated_at"]),
    ),
    Table::new("consent_document", Rights::None, Rights::Append).append_only(),
    Table::new("consent_version", Rights::None, Rights::Append).append_only(),
    Table::new("consent_text", Rights::None, Rights::Append).append_only(),
    // The only link between a person and consents. An erasure deletes it.
    Table::new("consent_dossier", Rights::None, Rights::Full).personal(),
    Table::new("consent_entry", Rights::None, Rights::Append).append_only(),
    Table::new("consent_pending", Rights::None, Rights::Full),
    Table::ledger("audit_log").personal(),
    Table::of_release("audit_policy", Rights::None),
    Table::new("erasure_base", Rights::None, Rights::Edit),
    Table::new("erasure_step", Rights::None, Rights::Edit),
    Table::new("erasure_recovery", Rights::None, Rights::Edit),
    Table::new("erasure_request", Rights::None, Rights::Edit)
        .personal()
        .helped(),
    Table::new("erasure_hold", Rights::None, Rights::Full).personal(),
    Table::new("erasure_book", Rights::None, Rights::Edit).personal(),
    Table::new("erasure_step_run", Rights::None, Rights::Edit).personal(),
    Table::new("erasure_person", Rights::None, Rights::Append)
        .append_only()
        .personal(),
    Table::new(
        "agent",
        Rights::AppendChange(&["name", "status", "times_disabled", "updated_at"]),
        Rights::Read,
    ),
    // The identity mode ends work of a blocked person and starts none.
    Table::new(
        "delegation_subject",
        Rights::AppendChange(&[
            "last_generation",
            "active_delegation_id",
            "active_membership_id",
            "active_agent_id",
            "accepted_number",
            "accepted_state",
        ]),
        Rights::Change(&[
            "active_delegation_id",
            "active_membership_id",
            "active_agent_id",
        ]),
    )
    .personal(),
    Table::new("delegation", Rights::Append, Rights::Read)
        .append_only()
        .personal(),
    Table::ledger("delegation_end").personal(),
    Table::new("subject_receipt", Rights::Append, Rights::None)
        .append_only()
        .personal(),
    Table::new("event_outbox", Rights::Append, Rights::Full).personal(),
    Table::new("event_courier", Rights::None, Rights::Full),
    // The row of a key never changes but for its last use, and ends are only added: no mistake
    // revives a revoked key.
    Table::new(
        "access_key",
        Rights::Append,
        Rights::Change(&["last_used_at"]),
    )
    .personal()
    .hiding(
        &["digest"],
        &[
            "id",
            "tenant_id",
            "agent_id",
            "service_client_id",
            "code",
            "issued_by",
            "created_at",
            "expires_at",
            "last_used_at",
        ],
    ),
    Table::new("access_key_end", Rights::Append, Rights::Append)
        .append_only()
        .personal(),
    // Of the whole project: no organization ever sees or makes one.
    Table::new(
        "operator_key",
        Rights::None,
        Rights::AppendChange(&["last_used_at"]),
    ),
    Table::new("operator_key_end", Rights::None, Rights::Append).append_only(),
    Table::new("attempt_counts", Rights::None, Rights::Full),
    Table::new("one_time_values", Rights::None, Rights::Full).personal(),
    Table::new("security_letter", Rights::None, Rights::Full).personal(),
    Table::new("one_time_codes", Rights::None, Rights::Full).personal(),
    Table::new("used_once", Rights::None, Rights::Full),
    Table::new(
        "trusted_network",
        Rights::AppendChange(&["label", "revoked_at"]),
        Rights::Edit,
    ),
    Table::new(
        "trusted_computer",
        Rights::AppendChange(&["label", "revoked_at"]),
        Rights::Edit,
    )
    .hiding(
        &["token_hash"],
        &[
            "id",
            "tenant_id",
            "label",
            "created_at",
            "created_by",
            "last_used_at",
            "revoked_at",
        ],
    ),
];
