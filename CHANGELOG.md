# transparency-dev/witness Changelog

## HEAD

* Witness binary emits only `cosignature/v1` signature.
* Added `witness.ErrBadRequest`, which `witness.ErrOldSizeInvalid`, `witness.ErrInvalidCheckpoint` and
  `witness.ErrSubtreeRangeInvalid` now wrap. `client/http` returns it for `400` responses, whose cause
  the tlog-witness protocol does not convey, and detects an invalid old size locally before sending.
* Raised `witness.MaxRequestBodyBytes` from 16 KiB to 64 KiB, so that `add-checkpoint` requests
  carrying 16 ML-DSA-44 signatures are no longer rejected (c2sp.org/signed-note requires
  verifiers to accept at least that many). Requests arriving via the bastion now use the same
  limit instead of a separate fixed 16 KiB (#640).
* Removed the legacy `cmd/feedwitness` polling feeder binary, `internal/client` SumDB helper,
  and the sunsetting `github.com/transparency-dev/serverless-log` dependency. Logs now submit
  checkpoints directly via `c2sp.org/tlog-witness`.

