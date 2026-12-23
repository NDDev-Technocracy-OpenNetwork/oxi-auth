//! How many passwords this machine may hash at once.

use std::path::{Component, Path};

use oxi_auth_core::password::Argon2Policy;

/// Hashing takes at most this part of the memory the server may use. The rest is for everything
/// else, and going over the limit of a container ends the process.
const MEMORY_SHARE: u64 = 4;

/// One hash per core the process may use, as long as they fit into a quarter of its memory. Both
/// limits of a container count.
#[must_use]
pub fn parallel_on_this_machine(policy: Argon2Policy) -> usize {
    let cores = std::thread::available_parallelism().map_or(1, usize::from);
    let memory = memory_limit(Path::new("/proc"), Path::new("/sys/fs/cgroup"));
    parallel(policy, cores, memory)
}

fn parallel(policy: Argon2Policy, cores: usize, memory: Option<u64>) -> usize {
    let one_hash = u64::from(policy.memory_kib).max(1) * 1024;
    let by_memory = memory.map_or(usize::MAX, |bytes| {
        usize::try_from(bytes / MEMORY_SHARE / one_hash).unwrap_or(usize::MAX)
    });
    cores.min(by_memory).max(1)
}

/// The smallest of the memory of the machine and the limits of the cgroups above this process.
/// `None` where Linux does not say.
fn memory_limit(proc: &Path, cgroups: &Path) -> Option<u64> {
    let machine = std::fs::read_to_string(proc.join("meminfo"))
        .ok()
        .and_then(|text| {
            let line = text.lines().find_map(|l| l.strip_prefix("MemTotal:"))?;
            let kib: u64 = line.trim().strip_suffix("kB")?.trim().parse().ok()?;
            kib.checked_mul(1024)
        });
    let own = std::fs::read_to_string(proc.join("self/cgroup")).unwrap_or_default();
    // Version 2 has one line. A path outside the namespace starts with `..` and is not visible.
    let own = own
        .lines()
        .find_map(|line| line.strip_prefix("0::/"))
        .map(Path::new)
        .filter(|path| path.components().all(|c| matches!(c, Component::Normal(_))))
        .unwrap_or(Path::new(""));
    let limits = own.ancestors().filter_map(|group| {
        let limit = std::fs::read_to_string(cgroups.join(group).join("memory.max")).ok()?;
        // `max` is no limit and not a number.
        limit.trim().parse().ok()
    });
    limits.chain(machine).min()
}

#[cfg(test)]
mod tests {
    use super::*;

    const GIB: u64 = 1024 * 1024 * 1024;

    #[test]
    fn cores_and_memory_both_count() {
        let policy = Argon2Policy::owasp_default();
        assert_eq!(parallel(policy, 8, None), 8);
        assert_eq!(parallel(policy, 8, Some(16 * GIB)), 8);
        assert_eq!(parallel(policy, 64, Some(64 * GIB)), 64);
        // 19 MiB for one hash: three of them fit into a quarter of 256 MiB.
        assert_eq!(parallel(policy, 32, Some(GIB / 4)), 3);
        assert_eq!(parallel(policy, 32, Some(1)), 1);
        // An imported hash may take 64 MiB: four of them fit into a quarter of 1 GiB.
        let imported = Argon2Policy {
            memory_kib: 65_536,
            ..policy
        };
        assert_eq!(parallel(imported, 32, Some(GIB)), 4);
    }

    #[test]
    fn the_smallest_limit_above_the_process_wins() {
        let root = std::env::temp_dir().join(format!("oxi-auth-capacity-{}", std::process::id()));
        let (proc, cgroups) = (root.join("proc"), root.join("cgroup"));
        let slice = cgroups.join("auth.slice");
        std::fs::create_dir_all(proc.join("self")).unwrap();
        std::fs::create_dir_all(slice.join("server.service")).unwrap();
        let limit = || memory_limit(&proc, &cgroups);
        assert_eq!(limit(), None);

        std::fs::write(
            proc.join("meminfo"),
            "MemTotal:  4194304 kB\nMemFree: 1 kB\n",
        )
        .unwrap();
        assert_eq!(limit(), Some(4 * GIB));
        std::fs::write(proc.join("self/cgroup"), "0::/auth.slice/server.service\n").unwrap();
        std::fs::write(slice.join("server.service/memory.max"), "max\n").unwrap();
        assert_eq!(limit(), Some(4 * GIB));
        std::fs::write(slice.join("memory.max"), format!("{GIB}\n")).unwrap();
        assert_eq!(limit(), Some(GIB));
        // Inside a container the process sees its own group as the root.
        std::fs::write(proc.join("self/cgroup"), "0::/\n").unwrap();
        std::fs::write(cgroups.join("memory.max"), "268435456\n").unwrap();
        assert_eq!(limit(), Some(GIB / 4));
        std::fs::write(proc.join("self/cgroup"), "0::/../../other\n").unwrap();
        assert_eq!(limit(), Some(GIB / 4));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn huge_meminfo_kib_does_not_overflow() {
        let root =
            std::env::temp_dir().join(format!("oxi-auth-capacity-overflow-{}", std::process::id()));
        let (proc, cgroups) = (root.join("proc"), root.join("cgroup"));
        std::fs::create_dir_all(&proc).unwrap();
        std::fs::create_dir_all(&cgroups).unwrap();
        std::fs::write(
            proc.join("meminfo"),
            format!("MemTotal:  {} kB\n", u64::MAX),
        )
        .unwrap();
        assert_eq!(memory_limit(&proc, &cgroups), None);
        let _ = std::fs::remove_dir_all(&root);
    }
}
