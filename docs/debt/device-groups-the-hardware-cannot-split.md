# Device groups the hardware cannot split

Outside test mode, a device in a group the hardware cannot split gets no DMA once another device of its group has it: on the reference AMD laptop both xHCI functions share a group with other functions of their device, so that machine has no USB outside test mode (its internal keyboard is PS/2 and still works), and on the reference tower one xHCI controller is left out the same way; test reports list them under `dma-refused`.

- Class: Minor
- Why: It refuses work: those USB ports stay unused, and isolation is not weakened
- Stage: 3 (item 15): the device manager hands a group's devices to one driver where one driver can serve them, in one domain
