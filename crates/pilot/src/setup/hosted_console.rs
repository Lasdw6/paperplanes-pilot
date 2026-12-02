//! Built-in trust defaults for the hosted Paperplanes console.

use std::path::Path;

pub const URL: &str = "wss://pilot.paperplanes.sh/v0";
// No private CA file means WebPKI verification against the system trust store.
pub const CA_CERT: Option<&Path> = None;
pub const RP_ID: &str = "console.paperplanes.sh";
pub const ORIGIN: &str = "https://console.paperplanes.sh";
