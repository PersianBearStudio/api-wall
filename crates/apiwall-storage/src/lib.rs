//! Persistence for API Wall.
//!
//! This is the only crate in the workspace that executes SQL, and the only crate that writes
//! to the vault file. Secrets and metadata are never written as plaintext: every value goes
//! through `apiwall-crypto`, and a test scans the resulting file (and its WAL and shared-memory
//! companions) for a marker string to prove it.

pub mod db;
pub mod repo;
pub mod schema;
pub mod sealed;
pub mod search;

pub use db::Db;
pub use sealed::{Sealer, StoredSealed};
