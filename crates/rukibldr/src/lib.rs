//! Building, inspecting, signing and placing Ruki's Unified Kernel Images.
//!
//! No EFI variables. Processes start only in [`exec`]; files are written only by [`exec`]
//! (captured output), [`build`] (its new staging directory), [`sign`](mod@sign) (its work
//! directories and the no-replace publication) and [`place`] (the ESP). Build and output paths
//! under `/boot`, `/efi` and `/boot/efi` are refused.
//!
//! ```
//! use rukibldr::cmdline::KernelCmdline;
//! use rukibldr::ids::BuildId;
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let base = KernelCmdline::from_etc_kernel_cmdline("root=UUID=1234 ro rhgb quiet\n")?;
//! let build: BuildId = "0123456789abcdef0123456789abcdef".parse()?;
//! let cmdline = base.with_build(&build, &[])?;
//! assert_eq!(
//!     cmdline.as_str(),
//!     "root=UUID=1234 ro rhgb quiet ruki.uki=0123456789abcdef0123456789abcdef"
//! );
//! # Ok(())
//! # }
//! ```

#![forbid(unsafe_code)]

pub mod build;
pub mod build_sign;
pub mod cmdline;
pub mod dracut;
pub mod exec;
pub mod hash;
pub mod ids;
pub mod initrd;
pub mod kernel;
pub mod osrel;
pub mod pe;
pub mod place;
pub mod sbat;
pub mod sign;
pub mod verify;

pub use build::{BuildError, BuiltUki, ProbedBuild, UkiBuildRequest, build_uki, probe_and_build};
pub use build_sign::{
    BuildSignError, BuildSignPhase, BuildSignRequest, BuiltAndSigned, build_and_sign,
};
pub use hash::Sha256Digest;
pub use ids::{BuildId, EntryToken, KernelRelease};
pub use pe::UkiImage;
pub use sign::{
    KeyRef, LeafCertificate, SignError, SignRequest, SignatureOk, SignedUki, VerifyRequest, sign,
    verify_signature,
};
pub use verify::{Expectations, InspectOptions, UkiReport, inspect, verify_structure};

#[cfg(test)]
#[path = "../tests/common/pe_builder.rs"]
pub(crate) mod testing;
