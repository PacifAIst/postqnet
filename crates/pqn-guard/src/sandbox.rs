// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

//! Linux only: seccomp and Landlock. Both can only take rights away.

use std::collections::BTreeMap;
use std::path::Path;

use landlock::{ABI, Access, AccessFs, CompatLevel, Compatible, PathBeneath, PathFd, Ruleset, RulesetAttr, RulesetCreatedAttr};
use seccompiler::{BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter, SeccompRule};

const EPERM: u32 = 1;
const AF_UNIX: u64 = 1;

#[cfg(target_arch = "x86_64")]
mod nr {
    pub const SOCKET: i64 = 41;
    pub const EXEC: &[i64] = &[59, 322];
    pub const TRACE: &[i64] = &[101, 310, 311];
}
#[cfg(target_arch = "aarch64")]
mod nr {
    pub const SOCKET: i64 = 198;
    pub const EXEC: &[i64] = &[221, 281];
    pub const TRACE: &[i64] = &[117, 270, 271];
}

fn install(rules: BTreeMap<i64, Vec<SeccompRule>>) -> bool {
    let Ok(arch) = std::env::consts::ARCH.try_into() else { return false };
    SeccompFilter::new(rules, SeccompAction::Allow, SeccompAction::Errno(EPERM), arch)
        .and_then(BpfProgram::try_from)
        .is_ok_and(|p| seccompiler::apply_filter_all_threads(&p).is_ok())
}

/// From now on this process cannot start programs or look into others.
pub fn no_exec() -> bool {
    install(nr::EXEC.iter().chain(nr::TRACE).map(|n| (*n, vec![])).collect())
}

/// As [`no_exec`], and no sockets other than local ones either.
pub fn no_network_no_exec() -> bool {
    let mut rules: BTreeMap<i64, Vec<SeccompRule>> = nr::EXEC.iter().chain(nr::TRACE).map(|n| (*n, vec![])).collect();
    let not_local = SeccompCondition::new(0, SeccompCmpArgLen::Dword, SeccompCmpOp::Ne, AF_UNIX).and_then(|c| SeccompRule::new(vec![c]));
    let Ok(rule) = not_local else { return false };
    rules.insert(nr::SOCKET, vec![rule]);
    install(rules)
}

/// From now on this process can only read below `read` and only write below
/// `write`. Paths that do not exist are skipped.
pub fn only_these_files(read: &[&Path], write: &[&Path]) -> bool {
    let abi = ABI::V3;
    let apply = || -> Result<(), landlock::RulesetError> {
        let mut r = Ruleset::default().set_compatibility(CompatLevel::BestEffort).handle_access(AccessFs::from_all(abi))?.create()?;
        for (paths, access) in [(read, AccessFs::from_read(abi)), (write, AccessFs::from_all(abi) & !AccessFs::Execute)] {
            for p in paths {
                if let Ok(fd) = PathFd::new(p) {
                    r = r.add_rule(PathBeneath::new(fd, access))?;
                }
            }
        }
        r.restrict_self()?;
        Ok(())
    };
    apply().is_ok()
}
