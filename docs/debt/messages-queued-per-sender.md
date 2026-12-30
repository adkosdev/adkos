# Messages queued per sender

A sender keeps at most 16 messages queued in each direction of a channel, and one once half of its messages wait to be received, and nothing waits for room: `send_waiting` retries every millisecond, so the shell polls while `display` is 16 lines behind, and keys typed while the shell runs a program wait after the 16th in `input`, where a fast serial paste can lose them, and in `xhci`, where the controller's buffers can lose them; keys typed while test mode's checks run are dropped after the 16th; a compromised `display` that takes each text just before its 10 seconds are over slows every line of the shell to that.

- Class: Minor
- Why: Efficiency while a peer lags, and typeahead past 16 keys during a long command on physical machines; calls keep one message in flight and never reach the depth
- Stage: 2, with a wait for room on a channel (a writable readiness in `wait`)
