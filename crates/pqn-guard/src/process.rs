// Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
// Licensed under the Business Source License 1.1 (BSL-1.1).
// See LICENSE file in the repository root for full terms.

/// No core dumps, no debugger from other programs of the same user, and no
/// ways to gain rights. Call it first thing in `main`. Nothing here is allowed
/// to stop the program: older systems simply lack some of it.
#[cfg(unix)]
pub fn protect_process() {
    use rustix::process::{Resource, Rlimit, setrlimit};
    let _ = setrlimit(Resource::Core, Rlimit { current: Some(0), maximum: Some(0) });
    #[cfg(target_os = "linux")]
    {
        let _ = rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable);
        let _ = rustix::thread::set_no_new_privs(true);
    }
}

/// Windows: no crash reports with memory contents, no code created at run
/// time, no legacy extension points, no libraries from network shares.
#[cfg(windows)]
pub fn protect_process() {
    use windows_sys::Win32::System::ErrorReporting::{WER_FAULT_REPORTING_FLAG_NOHEAP, WER_FAULT_REPORTING_NO_UI, WerSetFlags};
    use windows_sys::Win32::System::Threading::{
        PROCESS_MITIGATION_POLICY, ProcessDynamicCodePolicy, ProcessExtensionPointDisablePolicy, ProcessImageLoadPolicy,
        SetProcessMitigationPolicy,
    };
    let set = |policy: PROCESS_MITIGATION_POLICY, flags: u32| {
        // SAFETY: each of these policies is a structure of one 32-bit field.
        unsafe { SetProcessMitigationPolicy(policy, (&raw const flags).cast(), size_of::<u32>()) }
    };
    // SAFETY: plain call with flags.
    unsafe { WerSetFlags(WER_FAULT_REPORTING_FLAG_NOHEAP | WER_FAULT_REPORTING_NO_UI) };
    set(ProcessDynamicCodePolicy, 1);
    set(ProcessExtensionPointDisablePolicy, 1);
    // No remote images, no low-integrity images, system folder first.
    set(ProcessImageLoadPolicy, 0b111);
}

#[cfg(not(any(unix, windows)))]
pub fn protect_process() {}
