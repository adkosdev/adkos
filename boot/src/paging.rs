//! How the kernel may reach each page the loader maps for it, said once for every
//! architecture: each architecture's layer turns an [`Access`] into its own page-entry bits.
//!
//! Attack: none, a plain value the handoff picks from the kernel's own signed image

/// How the kernel may reach a page. A page is never both written and run, so no value can
/// say so.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// Only read: read-only kernel data and its alias in the physical window.
    Constant,
    /// Read and written, never run: the physical window and the kernel's writable data.
    Writable,
    /// Read and run, never written: the kernel's code and the trampoline that enters it.
    Executable,
}

impl Access {
    /// The access a kernel segment gets: run if it holds code, else written if it is
    /// writable and not made read only after relocation, else only read.
    pub const fn of_segment(executable: bool, writable: bool) -> Self {
        if executable {
            Self::Executable
        } else if writable {
            Self::Writable
        } else {
            Self::Constant
        }
    }

    pub const fn is_writable(self) -> bool {
        matches!(self, Self::Writable)
    }
}
