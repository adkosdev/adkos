# Signed documents

The envelope `adkos-signed-1` (`libs/signed`) is a prototype: nothing in the base reads one yet, and its layout and signature domains are not frozen. Still open: which suite each kind of document asks for, since nothing refuses an index root signed by keys of suite 1 alone; that a revocation must name a key's parts and not only its identifier, since whoever stole a key can list its parts in another record; and a check that the documents an old base needs to update keep to a level it reads.

- Class: Minor
- Why: No stored or signed data depends on it yet
- Stage: 2 (item 11, packages), reviewed and measured before the first signed document is frozen
