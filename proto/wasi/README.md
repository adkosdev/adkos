# Prototype: a WASI capsule that asks for more than it was given

`guest/` is the capsule (build with `--target wasm32-wasip1`); `host/` runs it
on Wasmtime, AOT only: `precompile` makes native code once and `run` only
loads it. The capsule gets one directory, no network, no environment, 64 MiB
of memory and a 100 ms CPU deadline.

    host/target/release/anfitrion-wasi precompile capsula.wasm capsula.cwasm
    host/target/release/anfitrion-wasi run capsula.cwasm <sandbox> files|memory|spin|stack|net|env|ok
    host/target/release/anfitrion-wasi measure capsula.cwasm <sandbox>

`tamper.py` flips single bytes of a `.cwasm` and runs it.
