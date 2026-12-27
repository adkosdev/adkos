# Waits that count at most 100 ms between looks

A wait for a device counts at most 100 ms between two looks (`adkos::Patience`), so that a stopped machine does not lose its devices; on a host that stalls the guest, or where one look is itself slow (a USB hub answering `port_status` near its own 1 s limit), the wait lasts longer than its limit, up to the limit over 100 ms times the time of one look.

- Class: Minor
- Why: A wait still ends while the clock advances; only declaring a device stuck takes longer
- Stage: 3 (item 15: timeouts and device reset)
