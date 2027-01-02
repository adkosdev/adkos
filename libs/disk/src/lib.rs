//! Attack: `fuzz ahci_answers`, `fuzz nvme_answers`
//!
//! What disk controllers report to their drivers: an `NVMe` controller's
//! capabilities, completions and `IDENTIFY` data, an AHCI port's
//! `IDENTIFY DEVICE` data and a virtio disk's configuration. A controller or disk is hardware the driver
//! cannot trust, so each reader accepts only values the specifications
//! allow and the driver can use as they are.
#![no_std]
#![forbid(unsafe_code)]

pub mod ahci;
pub mod nvme;
pub mod virtio;
