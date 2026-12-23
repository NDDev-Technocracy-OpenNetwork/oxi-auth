//! Proof that no table with data of people was forgotten.

use crate::code::Code;
use std::collections::BTreeMap;

/// What a step of the module does with one table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Treatment {
    /// Rows of the person are deleted.
    DeleteRows,
    /// Rows stay without these columns.
    ClearColumns(Vec<&'static str>),
    /// Rows hold only the number of the person, and it leads to nobody any more.
    KeepNumber,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableTreatment {
    pub table: &'static str,
    pub step: Code,
    pub treatment: Treatment,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoverageGap {
    /// The table has data of people, and no step touches it.
    Forgotten(String),
    /// A step names a table that does not exist or has no data of people.
    NotPersonal(String),
    Twice(String),
    /// Columns are cleared, but none is named.
    NoColumns(String),
}

/// Compare the registry of tables with what the steps say they do. The storage asks at startup
/// and in its tests; any gap is an error.
pub fn check_coverage(personal: &[&str], treatments: &[TableTreatment]) -> Vec<CoverageGap> {
    let mut times: BTreeMap<&str, usize> = BTreeMap::new();
    for treated in treatments {
        *times.entry(treated.table).or_default() += 1;
    }
    let forgotten = personal
        .iter()
        .filter(|table| !times.contains_key(**table))
        .map(|table| CoverageGap::Forgotten((*table).to_owned()));
    let odd = times.iter().flat_map(|(table, count)| {
        let unknown =
            (!personal.contains(table)).then(|| CoverageGap::NotPersonal((*table).to_owned()));
        let twice = (*count > 1).then(|| CoverageGap::Twice((*table).to_owned()));
        unknown.into_iter().chain(twice)
    });
    let empty = treatments
        .iter()
        .filter(|treated| treated.treatment == Treatment::ClearColumns(Vec::new()))
        .map(|treated| CoverageGap::NoColumns(treated.table.to_owned()));
    forgotten.chain(odd).chain(empty).collect()
}
