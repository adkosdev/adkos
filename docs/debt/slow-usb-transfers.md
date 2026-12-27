# Slow USB transfers

A USB device already identified whose control or bulk transfer takes over a second is refused every later one of that kind until the next boot, with no endpoint reset; a command the controller never completes stops every later command.

- Class: Minor
- Why: It refuses work: that device, with those not yet set up behind it when it is a hub, or every device not yet set up when it is a command, stays unused; no late answer or late write lands in another request
- Stage: 3 (item 15: timeouts and device reset)
