//! Drives the real install worker program through its saved record and its socket.
//! Set `PILOT_REQUIRE_NAMESPACE_TESTS=1` to fail instead of skip where that is not possible.
#![cfg(target_os = "linux")]

use std::process::Command;

fn case(name: &str) {
    let namespaces = Command::new("unshare")
        .args(["-rmnp", "--fork", "true"])
        .output();
    if !namespaces.is_ok_and(|output| output.status.success()) {
        let reason = "needs unprivileged user namespaces or root";
        assert!(
            std::env::var_os("PILOT_REQUIRE_NAMESPACE_TESTS").is_none(),
            "{reason}"
        );
        eprintln!("skipped: {reason}");
        return;
    }
    let output = Command::new("python3")
        .arg("-B")
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/support/datacenter_worker.py"
        ))
        .arg(env!("CARGO_BIN_EXE_pilot"))
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
        .arg(name)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

macro_rules! cases {
    ($($(#[$attribute:meta])* $name:ident)*) => {
        $($(#[$attribute])* #[test] fn $name() { case(stringify!($name)); })*
    };
}

cases! {
    a_refused_drain_deletes_nothing
    every_removal_step_runs_and_is_saved
    changed_files_of_the_hosted_pilot_never_block_removal
    edited_settings_are_kept_and_listed
    another_pilot_is_left_alone
    the_wait_for_a_receipt_counts_only_time_with_the_server_on
    a_receipt_starts_its_own_wait
    the_owner_is_told_what_to_do
    setup_saves_the_digest_of_its_settings
    a_day_old_approval_changes_nothing
    #[cfg(target_arch = "x86_64")]
    a_wrong_formatter_stops_before_any_package
    #[cfg(target_arch = "x86_64")]
    a_power_cut_after_the_packages_repeats_their_setup
    #[cfg(target_arch = "x86_64")]
    a_power_cut_empties_the_package_indexes
    requests_after_a_removal
    a_mount_missed_at_boot_is_tried_again
    a_renewed_certificate_is_loaded
    an_address_is_proven_on_port_443_only
    a_nonce_stays_used_when_the_power_fails_during_its_proof
    a_used_port_is_left_alone
    addresses_come_from_the_servers_own_interfaces
    an_activation_and_the_regular_check_never_wait_for_each_other
    nobody_waits_for_the_lock_while_an_activation_is_checked
    nobody_waits_for_the_lock_while_a_server_is_prepared
    a_restart_finishes_a_saved_activation
}
