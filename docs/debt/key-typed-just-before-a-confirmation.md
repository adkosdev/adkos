# Key typed just before a confirmation

A confirmation drops the keys waiting when it asks, but a key typed just before the question and still on its way from the keyboard driver is read as the answer.

- Class: Minor
- Why: Only a `yes` typed by the person, at most a moment before the question, confirms; a flood of keys refuses the step
- Stage: 2 (item 6: the terminal protocol stamps each key with when it was typed)
