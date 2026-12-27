# OVMF IGVM pages at fixed addresses

The loader reserves OVMF's IGVM parameter pages at two fixed addresses (`0x812000`, `0x813000`), the values of `PcdOvmfIgvmParamBase` and `PcdOvmfIgvmHobBase` in current builds; a firmware that placed them elsewhere would not be covered, and the pages cost 8 KiB on every machine.

- Class: Minor
- Why: Only OVMF (virtual machines) reads those pages, only edk2-stable202511 to 202601 leaves them free, and the addresses are fixed in OVMF's build; a stale address would reserve 8 KiB of the wrong page, never fail the boot
- Stage: Kept while any supported OVMF leaves them free; removed once every firmware adkos targets reserves them itself
