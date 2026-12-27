# No FPU or SSE state in user processes

User processes do not save FPU or SSE state.

- Class: Minor
- Why: Programs are built without SSE (`x86_64-unknown-none`), so no vector state is shared
- Stage: 2 (item 12)
