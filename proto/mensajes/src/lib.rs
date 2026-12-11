//! Prototype of the message path of MENSAJES_RAPIDOS §5 and §6: message slots
//! charged to the sender, a cap per channel, and ready queues per CPU. The
//! tests attack the design as written; each failing case is a gap the study
//! must close before the ABI freezes.

pub mod slots;
pub mod handoff;
pub mod sched;
