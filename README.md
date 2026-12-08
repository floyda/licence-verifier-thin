# licence-verifier

The program on the device that verifies a licence file offline, using public keys it already holds, before it reads anything inside it.
The contract it meets is the licence specification, kept in the `licence-spec` repository and not here.
The code is written by airlock workers from tickets, each reviewed and merged by a person.
`PROJECT-CONTRACT.md` says what this project provides for airlock to build and test it.

## Building and testing the verifier

- `sh build.sh` builds `out/`: `out/bin/licence-verify`, its code in `out/lib/licence_verify`, and `cryptography`
  with the exact versions in `requirements.lock`.
- `sh build.sh && PYTHONPATH=out/lib python3 -m unittest discover -s tests -t .` runs the tests. The tests sign
  their own licences with the public RFC 8032 test key from SPEC.md, appendix A.
- To change a dependency, edit `requirements.in` and regenerate the lock with
  `uv pip compile --universal --generate-hashes requirements.in -o requirements.lock`.
