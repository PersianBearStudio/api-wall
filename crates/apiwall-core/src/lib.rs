//! API Wall domain core: identifiers, secret handling, status vocabulary, and errors.
//!
//! This crate performs no I/O and knows nothing about cryptography, storage, or providers.
//! That constraint is what makes the secret-handling rules here checkable in isolation.

pub mod error;
pub mod ids;
pub mod secret;
pub mod status;
pub mod time;

pub use error::{ApiWallError, ErrorClass, Result};
pub use ids::{new_id, OwnerKind};
pub use secret::{Redacted, SecretBytes};
pub use status::CredentialStatus;
pub use time::{now_millis, DAY_MS};
