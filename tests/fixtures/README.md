# Authenticode regression fixtures

The native and OpenSSL tests share a synthetic unsigned PE, its signed catalog,
a PE with an embedded signature followed by overlay data, and the public test
root. Tests read these files as data. They never install the test root.

To regenerate the set, build the OpenSSL verification tests and run
`pesign_verification_tests --export-regression tests/fixtures`. The generator
creates temporary signing keys, so regenerated signatures can differ.
