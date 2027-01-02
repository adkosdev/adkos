# Network driver takes one packet at a time

`net` and the driver of the card pass each packet in a message of its own, and copy it once more than when they were one program.

- Class: Minor
- Why: Speed only: on one CPU each packet costs two more switches between programs. In QEMU without hardware virtualisation a UDP round trip takes 1.3 ms in the mean instead of 0.8, and a TCP connection moves about 40 % less
- Stage: 2 (item 5: lanes, and several packets in each message)
