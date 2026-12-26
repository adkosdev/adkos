//! The kernel's start on a machine its Devicetree describes, so far `AArch64` on QEMU's
//! `virt` board: it reads the console UART and the virtio devices from the blob the loader
//! handed over, logs them on that UART and stops. Nothing more runs there yet (Known debt).
//!
//! Attack: `fuzz devicetree_blob`

use core::fmt::Write;

use adkos_bootinfo::{BootInfo, MAX_DEVICETREE, MemoryRegion};
use adkos_kernel::devicetree::{self, Platform, Registers};
use adkos_kernel::say;

use crate::arch::{self, Pl011};
use crate::boot_info::slice;
use crate::registers;

/// The kernel's first Rust code, which the entry calls with the boot information's address.
pub extern "C" fn start(boot_info: *const BootInfo) -> ! {
    // SAFETY: the loader passes a valid pointer to the boot information, or null.
    let info = unsafe { boot_info.as_ref() }.filter(|info| info.is_compatible());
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
/// and what the Devicetree describes.
fn console(info: &BootInfo) -> Option<(Pl011, Platform)> {
    let platform = devicetree::read(slice::<u8>(info.devicetree), MAX_DEVICETREE).ok()?;
    let Registers { base, size } = platform.uart?;
    let memory = slice::<MemoryRegion>(info.memory_map);
    if !registers::allowed(memory, base, size) {
        return None;
    }
    let address = usize::try_from(info.physical_offset.checked_add(base)?).ok()?;
    // SAFETY: the loader maps all physical memory from `physical_offset` on, and these are a
    // PL011's registers that lie on no memory the firmware lists; only this console writes them.
    let console = unsafe { Pl011::new(address) };
    Some((console, platform))
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    arch::halt()
}

/// No heap yet on `AArch64`: every allocation fails, which stops the kernel through
/// `alloc`'s error handler (Known debt). Nothing the start path calls allocates.
struct NoHeap;

// SAFETY: never hands out memory, so no allocation can be misused.
unsafe impl core::alloc::GlobalAlloc for NoHeap {
    unsafe fn alloc(&self, _: core::alloc::Layout) -> *mut u8 {
        core::ptr::null_mut()
    }

    unsafe fn dealloc(&self, _: *mut u8, _: core::alloc::Layout) {}
}

#[global_allocator]
static HEAP: NoHeap = NoHeap;
