# Boot

adkos boots through its own UEFI loader. Nothing from other boot loaders is used.

The description is split by topic under `docs/boot/`:

- [Loader, images and boot options](boot/loader.md): [Flow](boot/loader.md#flow), [Signed images](boot/loader.md#signed-images), [Base slots](boot/loader.md#base-slots-ab), [Signed programs](boot/loader.md#signed-programs), [Boot information](boot/loader.md#boot-information-libsbootinfo), [Boot options](boot/loader.md#boot-options).
- [Kernel start-up and user mode](boot/kernel.md): [Address space](boot/kernel.md#address-space), [Current limits](boot/kernel.md#current-limits), [Starting the other CPUs](boot/kernel.md#starting-the-other-cpus), [Kernel heap](boot/kernel.md#kernel-heap), [Threads and scheduling](boot/kernel.md#threads-and-scheduling), [User mode](boot/kernel.md#user-mode).
- [Self-test, screen and serial console](boot/self-test.md): [Self-test](boot/self-test.md#self-test), [Boot screen](boot/self-test.md#boot-screen), [Serial console](boot/self-test.md#serial-console).
- [Drivers, DMA, PCI and USB](boot/drivers.md): [Drivers in user space](boot/drivers.md#drivers-in-user-space), [DMA at the handover](boot/drivers.md#dma-at-the-handover), [PCI and disks](boot/drivers.md#pci-and-disks), [USB](boot/drivers.md#usb-xhci).
- [File system, network and shell](boot/services.md): [File system](boot/services.md#file-system), [Network](boot/services.md#network), [Shell](boot/services.md#shell).
- [Encrypted users and the TPM](boot/encrypted-users.md): [Encrypted users and the TPM](boot/encrypted-users.md#encrypted-users-and-the-tpm).
