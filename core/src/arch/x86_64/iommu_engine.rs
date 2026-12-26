//! The [`Iommu`] trait on `x86_64`: Intel VT-d and AMD-Vi units, behind one
//! engine type.
//!
//! Attack: none, names the engine type of `iommu.rs`

use super::Arch;
use crate::arch::Iommu;

impl Iommu for Arch {
    type Engine = super::iommu::Engine;
}
