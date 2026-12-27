# Physical memory

Physical memory: whether the machine has ECC, and whether it corrects errors, is not reported; memory encryption (TME on Intel, SME on AMD) is not turned on where the firmware offers it.

- Class: Minor
- Why: With the machine in hand, a cold boot or a memory interposer reads what RAM holds, keys included (wiping them is the key service row); without ECC reports, nobody learns that bits are flipping
- Stage: 2 (item 7) for memory encryption; 4 (item 19) for ECC reporting
