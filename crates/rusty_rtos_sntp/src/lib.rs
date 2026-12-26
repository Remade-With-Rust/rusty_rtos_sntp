#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
//! `rusty_rtos_sntp` — coreSNTP remade in Rust.
//!
//! **The codec**, `core_sntp_serializer.c`: the SNTPv4 packets, the response
//! validation, the clock-offset arithmetic across the 2036 era wrap, the
//! poll-interval calculation and the UNIX time conversion. Every one of them
//! is diffed against the C, call for call.
//!
//! **The client**, `core_sntp_client.c`: [`Client`], the state machine that
//! resolves, sends, waits, checks and rotates servers. It reaches the network
//! and the clock through one trait, [`SntpHost`], and authentication through
//! another, [`Authenticator`]. It is diffed against the C callback for
//! callback.
//!
//! Integer arithmetic throughout, because coreSNTP targets parts with no
//! floating-point unit. Zero allocation, `no_std`, `forbid(unsafe)`.
//!
//! This is the facade: it re-exports the `no_std` core. Depend on this crate;
//! reach into the sub-crates only when you are building a port or a backend.
//!
//! Part of Kairos (Remade With Rust). Plan: `docs/plans/rusty_rtos_sntp.md`.

pub use rusty_rtos_sntp_core::*;

/// The names a firmware wants in scope.
pub mod prelude {
    pub use rusty_rtos_sntp_core::prelude::*;
}
