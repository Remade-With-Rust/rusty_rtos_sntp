//! What the published pages say about the package, held to what is in it.
//!
//! The facade's own page and its crates.io description both went on saying the
//! client was not written after it had been, diffed against the C and
//! re-exported from the very same file. Nothing read them.

use rusty_rtos_sntp::{Client, ServerInfo};

const FACADE: &str = include_str!("../src/lib.rs");
const MANIFEST: &str = include_str!("../Cargo.toml");
const CORE_README: &str = include_str!("../../rusty_rtos_sntp-core/README.md");
const CLIENT: &str = include_str!("../../rusty_rtos_sntp-core/src/client.rs");

/// The client is reachable through the facade, so no page may deny it.
#[test]
fn the_pages_do_not_deny_the_client() {
    let servers = [ServerInfo::new("pool.ntp.org")];
    let mut buffer = [0u8; 48];
    assert!(Client::new(&servers, &mut buffer, 5_000).is_ok());

    for (page, text) in [("lib.rs", FACADE), ("Cargo.toml", MANIFEST)] {
        for denial in ["not written yet", "What is not:", "not have yet"] {
            assert!(!text.contains(denial), "{page} still says {denial:?}");
        }
    }
    for (page, text) in [("lib.rs", FACADE), ("the core README", CORE_README)] {
        assert!(
            text.contains("core_sntp_client.c"),
            "{page} leaves the client out"
        );
    }
}

/// A pointer to a folder this repository does not have helps nobody.
#[test]
fn the_client_does_not_point_at_a_missing_folder() {
    assert!(!CLIENT.contains("docs/upstream"));
}
