# rusty_rtos_sntp — the ledger

Every number this package claims, with the run that produced it. A row
without a method is not a number. Counters before clocks; an external oracle
before a self-metric; the method line names the machine, the pinning, the arm
order and the null-arm floor for anything timed.

## Instruction count on rv32 (2026-12-25)

Method: `bench/rv32-ir/run.sh`. rv32imac, -O2, no LTO, one codegen unit, QEMU
`-icount shift=0`, `minstret` read either side of the work. It is a count and
not a time, and it is exact: the same source gives the same number. Every row
is 500 rounds of eight inputs. The anchors hash every output byte after the
bracket closes, and all 18 are the same at both ends of the table.

| row | what it is | before `55e8bd9` | after `8d68790` | change |
|---|---|---:|---:|---:|
| ser_aligned | requests, 48-byte buffer | 566,018 | 339,021 | -40.1% |
| ser_unaligned | the same, one byte off alignment | 562,018 | 339,021 | -39.7% |
| ser_room_for_auth | the same, 96-byte buffer | 562,018 | 335,021 | -40.4% |
| ser_refused | too small, or a zero time | 170,518 | 99,521 | -41.6% |
| de_near | accepted, clocks close together | 1,046,021 | 639,021 | -38.9% |
| de_era | accepted, across 2036 and at the half-era tie | 1,003,021 | 639,021 | -36.3% |
| de_kiss | Kiss-o'-Death | 604,521 | 504,521 | -16.5% |
| de_invalid | eight ways to be refused | 388,021 | 217,021 | -44.1% |
| poll_usual | poll intervals | 177,511 | 105,510 | -40.6% |
| poll_edges | the same, at the edges and refused | 130,511 | 85,510 | -34.5% |
| unix_era0, unix_era1 | UNIX time, each era | 30,019 | 30,019 | 0 |
| cl_sync | a poll answered at once | 2,959,519 | 2,268,030 | -23.4% |
| cl_auth | the same, authenticated | 3,151,520 | 2,452,030 | -22.2% |
| cl_wait | twenty empty sends and reads first | 15,557,522 | 11,583,938 | -25.5% |
| cl_timeout | never answered | 2,907,969 | 2,109,030 | -27.5% |
| cl_kiss | refused, rotating three servers | 2,439,530 | 2,044,030 | -16.2% |
| cl_failures | DNS, network and partial failures | 1,807,466 | 1,399,744 | -22.6% |

The client rows include the bench's own transport and clock, which are kept out
of line and cost the same in both columns.

Wins, one commit each, with the row it is named for:

| vein | commit | what | row | before | after |
|---|---|---|---|---:|---:|
| deadline test | `560e549` | elapsed time is one wrapping subtraction | cl_wait | 15,557,522 | 13,525,497 |
| deadline test | `03e7ef3` | the test fits in 32 bits up to 49 days | cl_wait | 12,627,191 | 11,635,438 |
| clock offset | `662c80a` | the era choice is a wrapping subtraction | de_near | 1,046,021 | 855,021 |
| clock offset | `34c0485` | the half-era tie falls out of a borrow | de_near | 691,021 | 655,021 |
| response | `704dc85` | the offset arithmetic joins its one caller | de_near | 855,021 | 691,021 |
| response | `b026bd0` | the echo check comes first and covers zero | de_invalid | 286,521 | 217,021 |
| request | `0526fe4` | the fields go before the zero fill | ser_aligned | 566,018 | 510,018 |
| request | `47fa4e0` | zero stores instead of a `memset` call | ser_aligned | 510,018 | 390,018 |
| request | `8d68790` | `#[inline]`, so it may join its caller | ser_aligned | 390,018 | 339,021 |
| poll interval | `4e02186` | the top bit shifted down is the interval | poll_usual | 177,511 | 153,511 |
| poll interval | `56e80ed` | no population count where there is no `clz` | poll_usual | 153,511 | 105,510 |
| client plumbing | `34bf887` | borrow the server entry, do not copy it | cl_wait | 12,961,315 | 12,627,191 |
| client plumbing | `99dfdca` | rotation adds one without saturating | cl_timeout | 2,172,530 | 2,160,530 |

No row went up by more than two instructions in any of them. Where a formula
was replaced, the C's own form stayed in the unit tests as the oracle.

Refuted, so that nobody tries them again without a reason:

| idea | result |
|---|---|
| spell the elapsed-time fraction division in 32 bits | 0. LLVM had narrowed it |
| UNIX time as one wrapping subtraction | 0. LLVM had joined the two eras; a conversion is an add, a multiply and a shift |
| the half-era tie in a cold function | de_near -2.8% alone, but +18% once the offset is inlined (691,021 -> 815,021): the call brings the saved registers back |
| add the two offset legs before widening, without the borrow | de_near +0.6% (691,021 -> 695,021) |
| the over-49-days case in a cold function | cl_wait +24.1% |
| the deadline test folded together but left in 64 bits | cl_wait -0.4%, against -7.9% for 32 bits |
| rotate with a compare instead of a remainder | +8,000 on cl_timeout and cl_kiss. A remainder retires as ONE instruction here; a core with a slow divider may disagree |
| a local copy of the request time in the wait loop | cl_wait +0.9%, cl_sync +1.0% |
| `#[inline]` on `deserialize_response` | de_near +82%, cl_sync +23.8% |

Not measured: time on a chip, code size, and Cortex-M counts.

## Conformance (2026-09-16) — the serializer

A count is a number and belongs here with its method, exactly as a timing
would. These are the numbers the README quotes.

| quantity | value | method |
|---|---|---|
| trace lines agreeing with the C | **160 / 160** | `cargo test -p rusty_rtos_sntp-core --test serializer`. C arm: `oracle/sntp_driver.c` driving `core_sntp_serializer.c` compiled verbatim from the pinned checkout (v2.0.0 at `50f5f96`), built with `-DSNTP_DO_NOT_USE_CUSTOM_CONFIG`, which is the library's own switch for its shipped defaults rather than a change to it. |
| calls compared | **75** | 14 `Sntp_SerializeRequest`, 30 `Sntp_DeserializeResponse`, 18 `Sntp_CalculatePollInterval`, 13 `Sntp_ConvertToUnixTime`. Each compares every observable the call produces — for a serialize that is the status, the MUTATED request timestamp and all 48 packet bytes. |
| ignored-field cases | **4** | one accepted response with poll, precision, root delay, root dispersion and the reference timestamp filled with `00`, `FF`, `5A` and `A5`. All four parse identically, which is what proves those fields are ignored rather than merely absent from every other case. |
| statuses reached | **8 of 8** | Success, BadParameter, BufferTooSmall, InvalidResponse, RejectedChangeServer, RejectedRetryWithBackoff, RejectedOtherCode, ZeroPollInterval. A standing test fails if any is never produced. |
| leap-second values reached | **4 of 4** | none, 61 seconds, 59 seconds, and the server-not-synchronised alarm. |
| era-wrap coverage | both sides, and the tie from both directions | the differential fails if no clock offset is ever negative, or if none is ever large enough to have crossed an era. |
| poison rows | **6 caught, 2 not** | caught: the half-era tie, the fraction divisor, the guard order, the replay-protection shift, the poll-interval rounding, the leap-indicator bit position. Not caught: the UNIX era split's `>=`, and the `<=` in the era comparison — both are properties, pinned by unit tests, see the plan's decision log. |

## Conformance (2026-09-16) — the client

The client is a state machine over five callbacks, so the differential compares
the CALLBACK SEQUENCE, not only the return values. A transcription that
returned the right status while reading the clock a different number of times
would be a different library.

| quantity | value | method |
|---|---|---|
| trace lines agreeing with the C | **549 / 549** | `cargo test -p rusty_rtos_sntp-core --test client`. C arm: `oracle/client_driver.c` driving `core_sntp_client.c` compiled verbatim from v2.0.0 at `50f5f96`, with scripted mocks for all five callbacks. Our arm replays the scenarios from the trace's own `cfg` lines, so there is no second copy of the C's tables. |
| scenarios | **23** | the happy path, DNS failure, send error / retry / timeout / partial, receive error / partial / block-time expiry / response timeout, Kiss-o'-Death with and without authentication, an originate field that does not echo, three authentication failures, two `Sntp_Init` refusals, rotation wrapping a list, and two clock-arithmetic edge cases. |
| distinct outcomes reached | **12** | Success, DnsFailure, NetworkFailure, SendTimeout, NoResponseReceived, ResponseTimeout, RejectedResponse, InvalidResponse, AuthFailure, ServerNotAuthenticated, BadParameter, BufferTooSmall. A standing test fails if any is never produced, and if any of the seven callbacks is never called. |
| poison rows | **9 caught, 0 missed** | rotation wrapping, the Kiss-o'-Death replay rule in both directions, DNS caching, deadline ordering, a partial send accepted, the packet size after a failed authentication, the retry window's own clock read, and "fixing" the C's arithmetic — which must FAIL, and does. |

**A poison found a real defect in the transcription.** The C never resets
`sntpPacketSize` in `Sntp_SendTimeRequest`, so a failed authentication leaves
the previous request's size in place; we had added a tidy reset. No scenario
sent two authenticated requests, so nothing caught it. One was added, it failed,
and the reset came out. That is the workload gap and the code defect found by
the same probe.

## Defects found in the C (2026-09-16)

Both are transcribed exactly rather than fixed, because a differential whose arm
"fixes" its oracle is measuring two different libraries. Draft for filing:
`kairos-upstream/drafts/coresntp-elapsed-time-underflow.md`.

| defect | evidence | our position |
|---|---|---|
| `calculateElapsedTimeMs` underflows when the clock steps backwards within one second | `0 - 499` on a `uint64_t` gives 18,446,744,073,709,551,117 ms; every caller compares it against a timeout, so a half-second backward step produces a spurious `SntpErrorResponseTimeout` and rotates away from a working server. Scenario `elapsed-time-fractions-go-backwards`. | reproduced with an explicit `wrapping_sub`; a poison confirms that making it saturate FAILS the differential, which is how we know the comparison is sensitive to that line |
| both retry loops can spin for ever | they exit only when a deadline computed from the host's own clock is met, so an oscillating clock (elapsed alternating 499 ms / 0 ms) never reaches either. `blockTimeMs` is documented as the maximum block time and does not bound it | **found by our own gate hanging.** Documented on `receive_time_response` where a caller will see it; the gate's bound now lives inside the test host so the next spin fails by name |

## The no-panic gate (2026-09-16)

An SNTP response arrives over **UDP**, which is connectionless: anything on the
path, or anything that can guess a port, can deliver 48 bytes of its choosing.
Every validation the library performs runs on bytes an attacker picked.

| quantity | value | method |
|---|---|---|
| deserialize calls with no panic | **56,769** | `cargo test -p rusty_rtos_sntp-core --test no_panic`: 6,144 arbitrary-byte calls (every length 0..96, 64 samples each) + 40,000 packet-shaped (half forced to server mode, half echoing the request, so validation is passed and the arithmetic is reached) + 10,000 era-arithmetic extremes (ten extreme second values across all four round-trip timestamps) + 49 truncations + 576 single-byte corruptions. |
| serialize calls | **3,072** | every buffer size 0..96, 32 samples each. |
| poll-interval calls | **1,048,576** | both `u16` axes swept in full against a spread of eight values of the other. Sweeping the full product is 4.3 billion; this reaches both refusals and every power-of-two answer. |
| unix conversions | **102,000** | 100,000 random plus a 2,000-wide window around the era boundary. |
| round-trip property | **2,000** | a request is serialized, the response a server would send is constructed from it, and it must be accepted. This is the only test that spans both entry points, and the only one that catches `serialize_request` being treated as read-only. |
| deliberate panics introduced in the serializer | **4, of which 2 caught** | caught: the read-only request timestamp (round trip), the removed buffer-size guard. Not caught: indexing the field reader and the packet writer unchecked — the entry points check the length once and every field offset lies inside those 48 bytes, so those bounds are defence in depth. Third time this family has measured that same shape. |
| client rounds against a hostile host | **3,120** | 39 seeds x 40 send-and-receive rounds against a transport that lies about how much it moved (including more than it was given), a DNS that fails one time in eight and a clock with random fractions; then the same again with an authenticator returning `u16::MAX` sizes. |
| client liveness | **asserted from inside the host** | both retry loops exit only on a clock deadline, so a spin does not panic, it hangs. The bound is enforced in the mock's own `tick`, which turns the next spin into a named failure with a call count. The first version asserted after the call returned and hung instead -- that is how the second C defect above was found. |

## The build fact (2026-09-16)

| gate | result |
|---|---|
| `cargo test -p rusty_rtos_sntp-core` | 22 passed, 0 failed on that date (3 unit, 9 serializer no-panic, 2 serializer differential, 3 client differential, 5 client no-panic) |
| `cargo clippy --all-targets --all-features` under the workspace lint policy | clean, 0 warnings |
| `cargo build -p rusty_rtos_sntp --no-default-features --target thumbv7em-none-eabihf` | passes |
| `cargo build -p rusty_rtos_sntp --no-default-features --target riscv32imac-unknown-none-elf` | passes |

## Measurements that decided something (2026-09-16)

| question | measurement | what it decided |
|---|---|---|
| Is `rusty_time-core` usable as the SNTP engine? | 0.2.0 (published 2026-09-10) builds clean on `thumbv7em-none-eabihf` with no default features, pulling in nothing else. | The mission plan's blocking row was **stale**: the `no_std` leaf landed. |
| Should this package then WRAP it? | Its time arithmetic is `f64` — `NtpTimestamp::seconds_since` and `NtpShort::to_seconds` both return one. coreSNTP's clock offset is integer milliseconds with specific truncation, on parts with no FPU. | No. Sharing the codec alone buys ~40 lines of byte shuffling and costs a dependency whose arithmetic this package cannot use. |
| Do the two era constants really meet at the boundary? | `2_208_988_800 + 2_085_978_496 == 4_294_967_296 == 2^32`, and the boundary second gives 0 down either branch. | Why the era-1 formula is a plain wrapping add, and why a poison on `>=` vs `>` cannot fire. |

No speed number and no size number: nothing here has been timed, and nothing
has run on a chip. Instruction counts are in the entry at the top.
