# IDL formats

IDL formats (`format` in `idl/`, `docs/wire.md` "Records") are a prototype: what a digest covers is not frozen, no format exists outside tests, a `ref` names no struct of another format and no content longer than a record, and no register keeps a format's name and number from being given twice.

- Class: Minor
- Why: No stored or signed data depends on it yet; once some does, a change to what a digest covers changes every digest
- Stage: 2 (item 11, packages), before the first capsule format is frozen
