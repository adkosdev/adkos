//! The kernel's records: the lines of the boot log a report reads, each a
//! type that the kernel writes and the report reads through the same code
//! here, so rewording a line changes both sides at once or fails a test.
//!
//! A record is one line, `adkos: <kind> key=value ...`. Fields are read by
//! name and unknown ones are ignored, so a record only ever gains fields;
//! removing one, changing its meaning or giving it a new value raises
//! [`VERSION`]. The kernel
//! writes [`Version`] before any other record. A log with another version,
//! or none, has no records a report reads, so what they would show counts
//! as missing, never guessed. Lines that programs wrote start with
//! `adkos: process` and are never records.
//!
//! Attack: none, formats values the system measured itself into the test-mode
//! report

use core::fmt;

/// The version of the records this code writes and reads.
pub const VERSION: u32 = 1;

const PREFIX: &str = "adkos: ";
const PROGRAM: &str = "adkos: process ";

/// The kernel's lines in `log` that may hold records: none unless the log
/// says its records are of [`VERSION`].
pub fn kernel_lines(log: &str) -> impl Iterator<Item = &str> {
    let current = log.lines().any(|line| Version::read(line) == Some(Version));
    log.lines()
        .filter(move |line| current && line.starts_with(PREFIX) && !line.starts_with(PROGRAM))
}

/// The first record of type `T` in `log`, if its records are current.
pub fn first<T: Record>(log: &str) -> Option<T> {
    kernel_lines(log).find_map(T::read)
}

/// Every record of type `T` in `log`, if its records are current.
pub fn all<T: Record>(log: &str) -> impl Iterator<Item = T> {
    kernel_lines(log).filter_map(T::read)
}

/// The last record of `T`'s kind in `log`, if its records are current, or
/// `None` when that last line does not read as one: a later line of the
/// kind overrides an earlier one, even when it cannot be read.
pub fn last<T: Record>(log: &str) -> Option<T> {
    let kind = |line: &&str| {
        line.strip_prefix(PREFIX)
            .and_then(|rest| rest.strip_prefix(T::KIND))
            .is_some_and(|rest| rest.starts_with(' '))
    };
    kernel_lines(log).filter(kind).last().and_then(T::read)
}

/// A record: written with [`fmt::Display`] and read back by [`Record::read`].
pub trait Record: fmt::Display + Sized {
    /// The word after `adkos: ` that starts the record's line.
    const KIND: &'static str;

    /// The record in `line`, or `None` when `line` is another record or
    /// lacks a field this one needs.
    fn read(line: &str) -> Option<Self>;
}

/// The version of the records that follow: `adkos: records version=1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Version;

impl fmt::Display for Version {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{PREFIX}records version={VERSION}")
    }
}

impl Record for Version {
    const KIND: &'static str = "records";

    fn read(line: &str) -> Option<Self> {
        (field(line, "records", "version")?.parse() == Ok(VERSION)).then_some(Self)
    }
}

/// The IOMMU units the firmware lists, and what the kernel made of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Iommu {
    /// The units the firmware lists.
    pub units: usize,
    /// Whether the kernel started at least one.
    pub active: bool,
    /// The units that block every device until it is isolated.
    pub blocking: usize,
    /// Whether the firmware kept DMA blocked before the kernel took over.
    pub pre_boot: bool,
    /// The units that already translated when the kernel took them.
    pub translating: usize,
}

impl fmt::Display for Iommu {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{PREFIX}iommu units={} active={} blocking={} pre-boot={} translating={}",
            self.units,
            yes(self.active),
            self.blocking,
            yes(self.pre_boot),
            self.translating
        )
    }
}

impl Record for Iommu {
    const KIND: &'static str = "iommu";

    fn read(line: &str) -> Option<Self> {
        let number = |key| field(line, "iommu", key)?.parse().ok();
        let answer = |key| answer(field(line, "iommu", key)?);
        Some(Self {
            units: number("units")?,
            active: answer("active")?,
            blocking: number("blocking")?,
            pre_boot: answer("pre-boot")?,
            translating: number("translating")?,
        })
    }
}

/// Whether every IOMMU unit remaps interrupts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Remapping {
    /// Whether every unit remaps interrupts.
    pub on: bool,
}

impl fmt::Display for Remapping {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{PREFIX}interrupt remapping={}", yes(self.on))
    }
}

impl Record for Remapping {
    const KIND: &'static str = "interrupt";

    fn read(line: &str) -> Option<Self> {
        let on = answer(field(line, "interrupt", "remapping")?)?;
        Some(Self { on })
    }
}

/// What the CPUs of a `selftest` boot saw of the protections against
/// speculation as they switched to a program's memory: `cleared=none` on
/// CPUs without IBPB, `registers=none` when no register holds a protection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Switches {
    /// The CPUs that switched at least once.
    pub cpus: usize,
    /// The switches of all of them.
    pub count: u64,
    /// The switches after which IBPB ran.
    pub cleared: Option<u64>,
    /// Whether the registers read back as the kernel set them each time.
    pub registers: Option<bool>,
}

impl fmt::Display for Switches {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self { cpus, count, .. } = self;
        write!(
            formatter,
            "{PREFIX}switches cpus={cpus} count={count} cleared="
        )?;
        match self.cleared {
            Some(cleared) => write!(formatter, "{cleared}")?,
            None => write!(formatter, "none")?,
        }
        let registers = match self.registers {
            Some(true) => "kept",
            Some(false) => "changed",
            None => "none",
        };
        write!(formatter, " registers={registers}")
    }
}

impl Record for Switches {
    const KIND: &'static str = "switches";

    fn read(line: &str) -> Option<Self> {
        let get = |key| field(line, "switches", key);
        Some(Self {
            cpus: get("cpus")?.parse().ok()?,
            count: get("count")?.parse().ok()?,
            cleared: match get("cleared")? {
                "none" => None,
                number => Some(number.parse().ok()?),
            },
            registers: match get("registers")? {
                "kept" => Some(true),
                "changed" => Some(false),
                "none" => None,
                _ => return None,
            },
        })
    }
}

/// The interface of the TPM the kernel hands out, or `none`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TpmInterface {
    /// The TIS FIFO registers.
    Fifo,
    /// A CRB with locality registers.
    Crb,
    /// A CRB the firmware starts through ACPI.
    CrbAcpi,
    /// No TPM is handed out.
    None,
}

impl TpmInterface {
    pub(crate) const ALL: [Self; 4] = [Self::Fifo, Self::Crb, Self::CrbAcpi, Self::None];

    /// The interface's name: `fifo`, `crb`, `crb-acpi` or `none`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Fifo => "fifo",
            Self::Crb => "crb",
            Self::CrbAcpi => "crb-acpi",
            Self::None => "none",
        }
    }
}

impl fmt::Display for TpmInterface {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.name())
    }
}

/// The TPM the kernel keeps after checking its registers. The kernel adds
/// what it found after the record's fields, on the same line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tpm {
    /// The interface the kernel hands out, or `none`.
    pub interface: TpmInterface,
}

impl fmt::Display for Tpm {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{PREFIX}tpm interface={}", self.interface)
    }
}

impl Record for Tpm {
    const KIND: &'static str = "tpm";

    fn read(line: &str) -> Option<Self> {
        let name = field(line, "tpm", "interface")?;
        let interface = TpmInterface::ALL
            .into_iter()
            .find(|interface| interface.name() == name)?;
        Some(Self { interface })
    }
}

/// A PCI function: bus, device and function number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Function {
    pub bus: u8,
    /// At most 31.
    pub device: u8,
    /// At most 7.
    pub function: u8,
}

impl fmt::Display for Function {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            bus,
            device,
            function,
        } = self;
        write!(formatter, "{bus:02x}:{device:02x}.{function:x}")
    }
}

impl Function {
    #[must_use]
    pub const fn new(bus: u8, device: u8, function: u8) -> Self {
        Self {
            bus,
            device,
            function,
        }
    }

    /// The function written as `00:14.0`: two, two and one lowercase hex
    /// digits, with the device at most 31 and the function at most 7, so
    /// that it writes back the same.
    fn parse(text: &str) -> Option<Self> {
        let (bus, rest) = text.split_once(':')?;
        let (device, function) = rest.split_once('.')?;
        let hex = |digits: &str, width: usize| {
            let lower = digits
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'));
            (digits.len() == width && lower)
                .then(|| u8::from_str_radix(digits, 16).ok())
                .flatten()
        };
        let parsed = Self::new(hex(bus, 2)?, hex(device, 2)?, hex(function, 1)?);
        (parsed.device <= 0x1f && parsed.function <= 7).then_some(parsed)
    }
}

/// A device that gets DMA only because test mode relaxed the rules, as it
/// shares an IOMMU group: `strict` leaves it without DMA.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DmaOnlyInTestMode {
    /// The device's PCI function.
    pub device: Function,
}

impl fmt::Display for DmaOnlyInTestMode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{PREFIX}dma only-in-test-mode={}", self.device)
    }
}

impl Record for DmaOnlyInTestMode {
    const KIND: &'static str = "dma";

    fn read(line: &str) -> Option<Self> {
        let device = Function::parse(field(line, "dma", "only-in-test-mode")?)?;
        Some(Self { device })
    }
}

/// The value of `key` in `line` when it is a record of `kind`.
fn field<'a>(line: &'a str, kind: &str, key: &str) -> Option<&'a str> {
    let fields = line
        .strip_prefix(PREFIX)?
        .strip_prefix(kind)?
        .strip_prefix(' ')?;
    fields
        .split(' ')
        .filter_map(|pair| pair.split_once('='))
        .find_map(|(name, value)| (name == key).then_some(value))
}

const fn yes(answer: bool) -> &'static str {
    if answer { "yes" } else { "no" }
}

fn answer(text: &str) -> Option<bool> {
    match text {
        "yes" => Some(true),
        "no" => Some(false),
        _ => None,
    }
}
