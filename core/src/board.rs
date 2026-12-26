//! The kernel's start on a machine its Devicetree describes, so far `AArch64` on QEMU's
//! `virt` board: it reads the console UART and the virtio devices from the blob the loader
//! handed over, logs them on that UART and stops. Nothing more runs there yet (Known debt).
//!
//! Attack: `fuzz devicetree_blob`

use core::fmt::Write;

use adkos_bootinfo::{BootInfo, Description, MAX_DEVICETREE, MemoryRegion};
use adkos_kernel::devicetree::{self, Platform, Registers};
use adkos_kernel::say;

use crate::arch::{self, Pl011};
use crate::boot_info::slice;
use crate::registers;

/// The kernel's first Rust code, with the boot information the loader handed over, if any.
pub fn start(info: Option<&BootInfo>) -> ! {
    let info = info.filter(|info| info.is_compatible());
    // Without boot information or a console there is nowhere to say why the kernel stops.
    let Some((console, platform)) = info.and_then(console) else {
        arch::halt()
    };
    let mut console = &console;
    let uart = platform.uart.unwrap_or_default();
    say!(
        console,
        "adkos: started on aarch64, console uart at {:#x}",
        uart.base
    );
    say!(
        console,
        "adkos: virtio-mmio devices={} left out={}",
        platform.virtio_mmio().len(),
        platform.virtio_left_out
    );
    for device in platform.virtio_mmio() {
        say!(console, "adkos: virtio-mmio at {:#x}", device.base);
    }
    say!(console, "adkos: stopped: nothing more runs on aarch64 yet");
    arch::halt()
}

/// The console the Devicetree names, once its registers are checked against the memory map,
/// and what the Devicetree describes; none on a machine ACPI describes, which takes
/// precedence (`BootInfo::description`).
fn console(info: &BootInfo) -> Option<(Pl011, Platform)> {
    let Some(Description::Devicetree(blob)) = info.description() else {
        return None;
    };
    let platform = devicetree::read(slice::<u8>(blob), MAX_DEVICETREE).ok()?;
    let Registers { base, size } = platform.uart?;
    let memory = slice::<MemoryRegion>(info.memory_map);
    if !registers::allowed(memory, base, size) {
        return None;
    }
    let console = Pl011::console(info.physical_offset.checked_add(base)?)?;
    Some((console, platform))
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    if let Some(console) = Pl011::taken() {
        say!(&console, "adkos: panic: {info}");
    }
    arch::halt()
}
