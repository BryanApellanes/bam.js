# bam.js

The JavaScript client for the Bam protocol, for the browser and for Node.

It speaks the wire described in bam.protocol's
[`spec/actor-auth.md`](https://github.com/BryanApellanes/bam.protocol/blob/bam_protocol/spec/actor-auth.md)
and is tested against the same known-answer vectors as the C# host and
[bam.py](https://github.com/BryanApellanes/bam.py).

**Status: not started.** This branch is the new beginning of the repository. Work is tracked on
[threeheadz-tracker#46](https://github.com/BryanApellanes/threeheadz-tracker/issues/46).

## The earlier bam.js

The code that lived here until 2022 is unrelated to this client. It is kept, unchanged, on the
`bam-js` branch (and `master`, `bam-js-dev`, `vimly-admin`). Nothing on `main` builds on it.
