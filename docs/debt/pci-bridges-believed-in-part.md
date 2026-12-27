# PCI bridges believed in part

PCI bridges are believed in part. Where the loader predates boot information version 14, or the firmware's root bridges do not each give a bus range (`pci roots=unknown`), a device that answers its configuration reads as a bridge can claim a bus behind another port, which then has two parents, or a second root bus, whose devices then share its group and take its request ID as an alias. With the root buses known, it can still do so to a bus its own port forwards, as can a function on a root bus, which is the chipset's own and trusted. A bus no bridge leads to, such as one behind a CardBus bridge or a root bridge the firmware does not publish, gets no DMA. A bridge that lies about its own type or ACS hides the alias and the shared group of the devices behind it.

- Class: Minor
- Why: These fail closed, with the devices on that bus in no group and without DMA, except a claimed second root bus: a driver gets no device there, because its registers are only checked against the bridges below bus 0. Without the root buses, a true bridge below a second one cannot be told from a forged one, so dropping either would fail open. A lying bridge reaches only the devices behind it, whose traffic it carries anyway
- Stage: 4 (item 19)
