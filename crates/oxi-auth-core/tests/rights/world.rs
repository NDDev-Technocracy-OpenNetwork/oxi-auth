//! A small world in the plainest form: numbers, codes, links to the parent. No paths, no masks.

pub type Id = u32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Who {
    Person,
    Service,
    Agent,
}

#[derive(Debug, Clone)]
pub struct Perm {
    pub code: String,
    pub wide: bool,
    pub gives: Vec<String>,
    pub confirm: bool,
    pub by: Vec<Who>,
}

#[derive(Debug, Clone)]
pub struct Spot {
    pub id: Id,
    pub above: Option<Id>,
    pub open: bool,
}

#[derive(Debug, Clone)]
pub struct Role {
    pub id: Id,
    pub owner: bool,
    pub codes: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Active,
    Suspended,
    Ended,
}

#[derive(Debug, Clone)]
pub struct Member {
    pub person: Id,
    pub root: Id,
    pub service: bool,
    pub blocked: bool,
    pub state: State,
}

/// Hours from now; a row works while the hour is less than the end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Until {
    pub end: Option<i64>,
    pub revoked: bool,
}

pub const ENDLESS: Until = Until {
    end: None,
    revoked: false,
};

pub const REVOKED: Until = Until {
    end: None,
    revoked: true,
};

pub fn until(end: i64) -> Until {
    Until {
        end: Some(end),
        revoked: false,
    }
}

#[derive(Debug, Clone)]
pub struct Given {
    pub id: Id,
    pub person: Id,
    pub role: Id,
    pub spot: Id,
    pub until: Until,
}

#[derive(Debug, Clone)]
pub struct Own {
    pub id: Id,
    pub person: Id,
    pub code: String,
    pub deny: bool,
    pub spot: Id,
    pub until: Until,
}

/// A delegation to an agent.
#[derive(Debug, Clone)]
pub struct Task {
    pub id: Id,
    pub person: Id,
    pub spot: Id,
    pub codes: Vec<String>,
    pub until: Until,
}

#[derive(Debug, Clone, Default)]
pub struct World {
    pub perms: Vec<Perm>,
    /// Codes of an earlier release that the project has given up.
    pub retired: Vec<String>,
    pub spots: Vec<Spot>,
    pub roles: Vec<Role>,
    pub members: Vec<Member>,
    pub given: Vec<Given>,
    pub own: Vec<Own>,
    pub tasks: Vec<Task>,
}

impl World {
    /// `cases.*` and `books.*` work at a place, `queue.*` in the whole organization.
    /// In each of them `approve` brings `edit`, and `edit` brings `view`.
    pub fn new() -> Self {
        let mut world = Self::default();
        for (object, wide) in [("cases", false), ("books", false), ("queue", true)] {
            for (verb, gives) in [
                ("view", None),
                ("edit", Some("view")),
                ("approve", Some("edit")),
            ] {
                world.perms.push(Perm {
                    code: format!("{object}.{verb}"),
                    wide,
                    gives: gives
                        .map(|verb| format!("{object}.{verb}"))
                        .into_iter()
                        .collect(),
                    confirm: false,
                    by: vec![Who::Person, Who::Service, Who::Agent],
                });
            }
        }
        world
    }

    pub fn perm(&mut self, code: &str) -> &mut Perm {
        let found = self.perms.iter_mut().find(|perm| perm.code == code);
        found.expect("a permission of the test catalog")
    }

    pub fn spot(&mut self, id: Id, above: Option<Id>) {
        self.spots.push(Spot {
            id,
            above,
            open: true,
        });
    }

    pub fn role(&mut self, id: Id, codes: &[&str]) {
        self.roles.retain(|role| role.id != id);
        self.roles.push(Role {
            id,
            owner: false,
            codes: codes.iter().map(|code| (*code).to_owned()).collect(),
        });
    }

    pub fn owner_role(&mut self, id: Id) {
        self.roles.push(Role {
            id,
            owner: true,
            codes: Vec::new(),
        });
    }

    fn next_id(&self) -> Id {
        let given = self.given.iter().map(|row| row.id);
        let own = self.own.iter().map(|row| row.id);
        let tasks = self.tasks.iter().map(|row| row.id);
        1 + given.chain(own).chain(tasks).max().unwrap_or(10_000)
    }

    fn join(&mut self, person: Id, spot: Id) {
        let root = self.root_of(spot);
        if self.member(person, root).is_none() {
            self.members.push(Member {
                person,
                root,
                service: false,
                blocked: false,
                state: State::Active,
            });
        }
    }

    pub fn give(&mut self, person: Id, role: Id, spot: Id, until: Until) -> Id {
        self.join(person, spot);
        let id = self.next_id();
        self.given.push(Given {
            id,
            person,
            role,
            spot,
            until,
        });
        id
    }

    pub fn add(&mut self, person: Id, code: &str, spot: Id, until: Until) -> Id {
        self.personal(person, code, false, spot, until)
    }

    pub fn deny(&mut self, person: Id, code: &str, spot: Id, until: Until) -> Id {
        self.personal(person, code, true, spot, until)
    }

    pub fn personal(&mut self, person: Id, code: &str, deny: bool, spot: Id, until: Until) -> Id {
        self.join(person, spot);
        let id = self.next_id();
        self.own.push(Own {
            id,
            person,
            code: code.to_owned(),
            deny,
            spot,
            until,
        });
        id
    }

    pub fn task(&mut self, person: Id, codes: &[&str], spot: Id, until: Until) -> Id {
        let id = self.next_id();
        self.tasks.push(Task {
            id,
            person,
            spot,
            codes: codes.iter().map(|code| (*code).to_owned()).collect(),
            until,
        });
        id
    }

    pub fn member(&self, person: Id, root: Id) -> Option<&Member> {
        let mut members = self.members.iter();
        members.find(|member| member.person == person && member.root == root)
    }

    pub fn member_mut(&mut self, person: Id, root: Id) -> &mut Member {
        let mut members = self.members.iter_mut();
        members
            .find(|member| member.person == person && member.root == root)
            .expect("a member")
    }

    /// The place and everything above it, from the place up.
    pub fn ups(&self, spot: Id) -> Vec<Id> {
        let mut ups = vec![];
        let mut next = Some(spot);
        while let Some(id) = next {
            ups.push(id);
            next = self
                .spots
                .iter()
                .find(|spot| spot.id == id)
                .and_then(|spot| spot.above);
        }
        ups
    }

    pub fn root_of(&self, spot: Id) -> Id {
        *self.ups(spot).last().expect("a place is above itself")
    }

    pub fn describe(&self) -> String {
        fn lines<T: std::fmt::Debug>(rows: &[T]) -> String {
            rows.iter().map(|row| format!("  {row:?}\n")).collect()
        }
        [
            lines(&self.perms),
            lines(&self.retired),
            lines(&self.spots),
            lines(&self.roles),
            lines(&self.members),
            lines(&self.given),
            lines(&self.own),
            lines(&self.tasks),
        ]
        .concat()
    }
}
