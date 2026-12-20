# Licensing

ebicsclient is free software under the [Apache License 2.0](../LICENSE) since version 2.0.0, for
any use, commercial or not. Versions up to 1.9.0 were published under the PolyForm Noncommercial
License 1.0.0 and keep those terms; use 2.0.0 or later for the Apache terms.

The Apache grant is only as clean as the code behind it: everything in the library has to be the
project's own work, and everything it depends on has to be compatible with the grant. Three rules
follow from that, and they apply to every change.

## Dependencies stay permissive

Runtime dependencies are BSD, Apache or MIT licensed; today they are `cryptography` and `lxml`.
No GPL or AGPL dependency: copyleft terms would contradict the Apache grant and keep the library
out of the proprietary products where most EBICS integrations live. Check the licence of a new
dependency, and of what it pulls in, before adding it.

## Implemented from the specification

The code is written from the EBICS specification and the H005 XSDs, not translated from another
client. Copyright covers a program's expression (its code, structure and comments), not the
protocol it implements, so an implementation written from the specification carries no other
project's licence terms.

- `ebics-client-php` (MIT) may be read as a behavioral reference and is used to cross-check
  signature and canonicalization output (`tools/php-parity/`), but its code is not copied or
  translated.
- EBICS clients under the AGPL, or with AGPL lineage, are not ported from.

## No licence keys

The library contains no licence keys, activation checks or obfuscation.
