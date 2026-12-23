//! A set of permissions of one catalog as a bit mask.

const WORDS: usize = 8;

/// How many permissions one catalog may hold.
pub const MAX_PERMISSIONS: usize = WORDS * 64;

/// Positions of permissions inside their catalog. Never leaves the module: outside, permissions are codes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct PermissionSet([u64; WORDS]);

impl PermissionSet {
    pub(super) fn insert(&mut self, position: usize) {
        if let Some(word) = self.0.get_mut(position / 64) {
            *word |= 1 << (position % 64);
        }
    }

    pub(super) fn has(&self, position: usize) -> bool {
        self.0
            .get(position / 64)
            .is_some_and(|word| (word >> (position % 64)) & 1 == 1)
    }

    pub(super) fn is_empty(&self) -> bool {
        self.0.iter().all(|word| *word == 0)
    }

    pub(super) fn or(self, other: Self) -> Self {
        self.zip(other, |a, b| a | b)
    }

    pub(super) fn and(self, other: Self) -> Self {
        self.zip(other, |a, b| a & b)
    }

    pub(super) fn minus(self, other: Self) -> Self {
        self.zip(other, |a, b| a & !b)
    }

    pub(super) fn positions(self) -> impl Iterator<Item = usize> {
        (0..MAX_PERMISSIONS).filter(move |position| self.has(*position))
    }

    fn zip(mut self, other: Self, join: impl Fn(u64, u64) -> u64) -> Self {
        for (word, with) in self.0.iter_mut().zip(other.0) {
            *word = join(*word, with);
        }
        self
    }
}
