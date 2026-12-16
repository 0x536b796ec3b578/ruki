//! UEFI boot state for Ruki: EFI variables, load options, device paths, their resolution to
//! partitions and files, boot identity and Secure Boot trust state.
//!
//! Without features nothing here writes a variable or a file. The `firmware-write` feature adds
//! the `write` module, the only code that can change firmware state, and only `Boot####`,
//! `BootOrder` and `BootNext` under a `WritePermit`.
//!
//! Live reads return an [`observation::Observation`]: a permission error is never reported as a
//! missing value.

#![forbid(unsafe_code)]

pub mod decode;
pub mod devpath;
pub mod firmware;
pub mod guid;
pub mod loadopt;
pub mod observation;
pub mod resolve;
pub mod siglist;
pub mod snapshot;
pub mod stub;
pub mod system;
pub mod trust;
pub mod ucs2;
pub mod vars;
#[cfg(feature = "firmware-write")]
pub mod write;

pub use decode::{DecodeError, DecodeErrorKind};
pub use observation::{AccessError, Observation};
