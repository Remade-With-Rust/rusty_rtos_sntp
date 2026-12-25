//! Exact rv32 instruction rows for the SNTP codec and its client.
//!
//! Every surface has at least two rows of a different shape, because one
//! corpus agrees with anything: near times and era-crossing times, accepted
//! replies and refused ones, an answer on the first read and a long wait.
//!
//! The transport and the clock are `inline(never)`: on a device they are a
//! driver and a peripheral, and letting LLVM fold a mock into the client's
//! loops would measure a program nobody ships.
#![no_std]
#![no_main]
use panic_halt as _;
use riscv as _;
mod rig;
use core::hint::black_box;
use rig::{fold, pass, row};
use rusty_rtos_sntp_core::*;

const REPS: usize = if cfg!(feature = "tiny") { 2 } else { 500 };
const SEED: u64 = 0xcbf2_9ce4_8422_2325;

type T = Timestamp;
const fn t(s: u32, f: u32) -> T {
    T::new(s, f)
}

/// An ordinary time in era 0 (2024), and the last second of the era.
const Y: u32 = 3_913_056_000;
const M: u32 = u32::MAX;
const HALF: u32 = 1 << 31;

fn ft(h: u64, x: T) -> u64 {
    fold(h, (u64::from(x.seconds) << 32) | u64::from(x.fractions))
}
fn fb(mut h: u64, bytes: &[u8]) -> u64 {
    for b in bytes {
        h = fold(h, u64::from(*b));
    }
    h
}

// ---- serialise -----------------------------------------------------------

#[repr(C, align(4))]
struct Ser {
    bufs: [[u8; 100]; 8],
    times: [T; 8],
    out: [Option<Result<(), SerializeError>>; 8],
}

/// (request time, random number, buffer length)
type SerCase = (T, u32, usize);
const SER_OK: [SerCase; 8] = [
    (t(Y, 0x1234_0000), 0xDEAD_BEEF, 48),
    (t(Y + 64, 0x8000_0001), 0x0001_0002, 48),
    (t(Y + 128, 0xFFFF_0000), 0xFFFF_FFFF, 48),
    (t(M, 0), 0, 48),
    (t(1, 0), 0x7777_1111, 48),
    (t(0, 1), 0x1357_2468, 48),
    (t(2_208_988_800, 5), 0xA5A5_A5A5, 48),
    (t(Y + 7, 0x4000_0000), 0x8000_0000, 48),
];
const SER_REFUSED: [SerCase; 8] = [
    (t(0, 0), 1, 48),
    (t(Y, 1), 1, 47),
    (t(0, 0), 1, 0),
    (t(Y, 1), 1, 0),
    (t(0, 0), 0, 96),
    (t(Y, 9), 2, 16),
    (t(0, 0), 7, 47),
    (t(0, 0), M, 64),
];

fn ser(name: &str, cases: &[SerCase; 8], at: usize, len: Option<usize>) {
    let mut s = Ser { bufs: [[0xA5; 100]; 8], times: [t(0, 0); 8], out: [None; 8] };
    row(
        name,
        &mut s,
        |s| {
            for _ in 0..REPS {
                for (i, c) in black_box(cases).iter().enumerate() {
                    let mut time = c.0;
                    let n = len.unwrap_or(c.2);
                    let r = serialize_request(&mut time, c.1, &mut s.bufs[i][at..at + n]);
                    s.times[i] = time;
                    s.out[i] = Some(r);
                }
            }
        },
        |s| {
            let mut h = SEED;
            for i in 0..8 {
                h = ft(fb(h, &s.bufs[i]), s.times[i]);
                h = fold(h, match s.out[i] {
                    Some(Ok(())) => 1,
                    Some(Err(SerializeError::BadParameter)) => 2,
                    Some(Err(SerializeError::BufferTooSmall)) => 3,
                    None => 4,
                });
            }
            h
        },
    );
}

// ---- deserialise ---------------------------------------------------------

/// request, server receive, server transmit, our receive; first byte, stratum,
/// reference id; origin echoed (None: the request itself); packet length
struct DeCase(T, T, T, T, u8, u8, u32, Option<T>, usize);
const fn ok(a: T, b: T, c: T, d: T, first: u8) -> DeCase {
    DeCase(a, b, c, d, first, 2, 0, None, 48)
}
const DENY: u32 = u32::from_be_bytes(*b"DENY");
const RATE: u32 = u32::from_be_bytes(*b"RATE");
const RSTR: u32 = u32::from_be_bytes(*b"RSTR");
const NKEY: u32 = u32::from_be_bytes(*b"NKEY");

/// Clocks seconds apart at most: what a running client sees.
const DE_NEAR: [DeCase; 8] = [
    ok(t(Y, 0x1000_DEAD), t(Y, 0x2000_0000), t(Y, 0x2100_0000), t(Y, 0x3000_0000), 0x24),
    ok(t(Y, 0xF000_1111), t(Y + 1, 0x0100_0000), t(Y + 1, 0x0200_0000), t(Y, 0xFFFF_0000), 0x24),
    ok(t(Y + 9, 0x8000_0001), t(Y + 7, 0x7000_0000), t(Y + 7, 0x7100_0000), t(Y + 9, 0xA000_0000), 0x24),
    ok(t(Y + 3, 0x0000_0001), t(Y + 63, 0xFFFF_FFFF), t(Y + 64, 1), t(Y + 3, 0x0800_0000), 0x64),
    ok(t(Y + 4, 0x4444_4444), t(Y + 4, 0x4444_4444), t(Y + 4, 0x4444_4445), t(Y + 4, 0x4444_4446), 0xA4),
    ok(t(Y + 5, 0xC000_0000), t(Y + 5, 0x1000_0000), t(Y + 5, 0x1100_0000), t(Y + 5, 0xD000_0000), 0xE4),
    ok(t(Y + 6, 7), t(Y + 3600, 8), t(Y + 3600, 9), t(Y + 6, 0x1000_0000), 0x24),
    ok(t(Y + 8, 0x9999_0000), t(Y + 8, 0xAAAA_0000), t(Y + 8, 0xBBBB_0000), t(Y + 9, 0x0011_0000), 0x24),
];
/// Either side of 2036, and round the half-era tie from both directions.
const DE_ERA: [DeCase; 8] = [
    ok(t(M, 0xF000_0000), t(0, 0x1000_0000), t(0, 0x2000_0000), t(M, 0xFFFF_FFFF), 0x24),
    ok(t(2, 0x1000_0000), t(M - 3, 0x9000_0000), t(M - 3, 0xA000_0000), t(2, 0x2000_0000), 0x24),
    ok(t(1000, 5), t(1000 + HALF, 5), t(1000 + HALF, 5), t(1000, 5), 0x24),
    ok(t(1000 + HALF, 5), t(1000, 5), t(1000, 5), t(1000 + HALF, 5), 0x24),
    ok(t(HALF, 0xF000_0000), t(0, 0x1000_0000), t(0, 0xF100_0000), t(HALF, 0x0100_0000), 0x24),
    ok(t(0, 0xF000_0000), t(HALF, 0x1000_0000), t(HALF, 0xF100_0000), t(0, 0x0100_0000), 0x24),
    ok(t(0, 1), t(M, M), t(M, M), t(0, 1), 0x24),
    ok(t(M, M), t(0, 1), t(HALF - 1, 0x8000_0000), t(M, M), 0x24),
];
const A: T = t(Y, 0x1000_DEAD);
const B: T = t(Y, 0x2000_0000);
const DE_KOD: [DeCase; 8] = [
    DeCase(A, B, B, B, 0x24, 0, DENY, None, 48),
    DeCase(A, B, B, B, 0x24, 0, RATE, None, 48),
    DeCase(A, B, B, B, 0xE4, 0, RSTR, None, 48),
    DeCase(A, B, B, B, 0xE4, 0, NKEY, None, 48),
    DeCase(B, A, A, A, 0x24, 0, 0, None, 64),
    DeCase(B, A, A, A, 0x24, 0, RATE, None, 64),
    DeCase(B, A, A, A, 0x24, 0, DENY, None, 48),
    DeCase(B, A, A, A, 0x24, 0, M, None, 48),
];
const Z: T = t(0, 0);
const DE_INVALID: [DeCase; 8] = [
    DeCase(A, B, B, B, 0x23, 2, 0, None, 48),
    DeCase(A, B, B, B, 0x24, 2, 0, Some(Z), 48),
    DeCase(A, Z, B, B, 0x24, 2, 0, None, 48),
    DeCase(A, B, Z, B, 0x24, 2, 0, None, 48),
    DeCase(A, B, B, B, 0x24, 2, 0, Some(t(Y, 0x1000_DEAC)), 48),
    DeCase(A, B, B, B, 0x24, 0, DENY, Some(t(Y + 1, 0x1000_DEAD)), 48),
    DeCase(A, B, B, B, 0x24, 2, 0, None, 47),
    DeCase(Z, B, B, B, 0x24, 2, 0, None, 48),
];

fn put(buf: &mut [u8], at: usize, x: T) {
    buf[at..at + 4].copy_from_slice(&x.seconds.to_be_bytes());
    buf[at + 4..at + 8].copy_from_slice(&x.fractions.to_be_bytes());
}

struct De {
    packets: [[u8; 64]; 8],
    out: [Option<Result<Verdict, DeserializeError>>; 8],
}

fn leap(l: LeapSecond) -> u64 {
    match l {
        LeapSecond::None => 0,
        LeapSecond::LastMinuteHas61Seconds => 1,
        LeapSecond::LastMinuteHas59Seconds => 2,
        LeapSecond::AlarmServerNotSynchronized => 3,
    }
}

fn de(name: &str, cases: &[DeCase; 8]) {
    let mut s = De { packets: [[0x5A; 64]; 8], out: [None; 8] };
    for (p, c) in s.packets.iter_mut().zip(cases) {
        p[0] = c.4;
        p[1] = c.5;
        p[12..16].copy_from_slice(&c.6.to_be_bytes());
        put(p, 24, c.7.unwrap_or(c.0));
        put(p, 32, c.1);
        put(p, 40, c.2);
    }
    row(
        name,
        &mut s,
        |s| {
            for _ in 0..REPS {
                for (i, c) in black_box(cases).iter().enumerate() {
                    s.out[i] = Some(deserialize_response(&c.0, &c.3, &s.packets[i][..c.8]));
                }
            }
        },
        |s| {
            let mut h = SEED;
            for o in &s.out {
                h = match o {
                    None => fold(h, 1),
                    Some(Err(DeserializeError::BadParameter)) => fold(h, 2),
                    Some(Err(DeserializeError::BufferTooSmall)) => fold(h, 3),
                    Some(Err(DeserializeError::InvalidResponse)) => fold(h, 4),
                    Some(Ok(Verdict::Rejected(r))) => fold(fold(h, u64::from(r.code)), match r.kind {
                        Rejection::ChangeServer => 5,
                        Rejection::RetryWithBackoff => 6,
                        Rejection::Other => 7,
                    }),
                    Some(Ok(Verdict::Accepted(a))) => {
                        fold(fold(ft(h, a.server_time), a.clock_offset_ms as u64), leap(a.leap_second))
                    }
                };
            }
            h
        },
    );
}

// ---- the two conversions -------------------------------------------------

fn unix(name: &str, cases: &[T; 8]) {
    let mut out = [(0u32, 0u32); 8];
    row(
        name,
        &mut out,
        |out| {
            for _ in 0..REPS {
                for (i, c) in black_box(cases).iter().enumerate() {
                    out[i] = convert_to_unix_time(c);
                }
            }
        },
        |out| out.iter().fold(SEED, |h, o| ft(h, t(o.0, o.1))),
    );
}

fn poll(name: &str, cases: &[(u16, u16); 8]) {
    let mut out = [None; 8];
    row(
        name,
        &mut out,
        |out| {
            for _ in 0..REPS {
                for (i, c) in black_box(cases).iter().enumerate() {
                    out[i] = Some(calculate_poll_interval(c.0, c.1));
                }
            }
        },
        |out| {
            out.iter().fold(SEED, |h, o| fold(h, match o {
                Some(Ok(v)) => u64::from(*v),
                Some(Err(PollIntervalError::BadParameter)) => 1 << 40,
                Some(Err(PollIntervalError::ZeroPollInterval)) => 2 << 40,
                None => 3 << 40,
            }))
        },
    );
}

// ---- the client ----------------------------------------------------------

/// A scripted network and clock. `empties` calls of each kind move nothing
/// before one succeeds; the clock steps by `step` fractions per reading.
struct Net {
    now: T,
    step: u32,
    empties: u32,
    left: u32,
    reply: [u8; 64],
    fail: u8,
    h: u32,
}

impl Net {
    fn new(now: T, step: u32, empties: u32) -> Self {
        let mut reply = [0u8; 64];
        reply[0] = 0x24;
        reply[1] = 2;
        put(&mut reply, 32, t(now.seconds, 0x9000_0000));
        put(&mut reply, 40, t(now.seconds, 0x9100_0000));
        Self { now, step, empties, left: empties, reply, fail: 0, h: 0 }
    }
    fn mix(&mut self, v: u32) {
        self.h = (self.h ^ v).wrapping_mul(0x0100_0193);
    }
}

impl SntpHost for Net {
    #[inline(never)]
    fn resolve_dns(&mut self, server: &ServerInfo<'_>) -> Option<u32> {
        self.mix(u32::from(server.port));
        self.left = self.empties;
        if self.fail == 1 { None } else { Some(0x0A00_0001) }
    }
    #[inline(never)]
    fn now(&mut self) -> T {
        let (f, c) = self.now.fractions.overflowing_add(self.step);
        self.now = t(self.now.seconds.wrapping_add(u32::from(c)), f);
        self.now
    }
    #[inline(never)]
    fn adjust_clock(&mut self, server: &ServerInfo<'_>, at: T, offset_ms: i64, l: LeapSecond) {
        self.mix(u32::from(server.port));
        self.mix(at.seconds ^ at.fractions);
        self.mix(offset_ms as u32);
        self.mix((offset_ms >> 32) as u32 ^ leap(l) as u32);
    }
    #[inline(never)]
    fn send_to(&mut self, address: u32, port: u16, b: &[u8]) -> Result<usize, NetworkError> {
        if self.fail == 2 {
            return Err(NetworkError);
        }
        if self.fail == 3 {
            return Ok(1);
        }
        if self.left > 0 {
            self.left -= 1;
            return Ok(0);
        }
        self.left = self.empties;
        self.mix(address ^ u32::from(port));
        self.reply[24..32].copy_from_slice(&b[40..48]);
        self.mix(u32::from_le_bytes([b[40], b[43], b[46], b[47]]));
        Ok(b.len())
    }
    #[inline(never)]
    fn recv_from(&mut self, address: u32, port: u16, b: &mut [u8]) -> Result<usize, NetworkError> {
        if self.fail == 4 {
            return Err(NetworkError);
        }
        if self.fail == 5 {
            return Ok(1);
        }
        if self.left > 0 {
            self.left -= 1;
            return Ok(0);
        }
        self.mix(address ^ u32::from(port));
        let n = b.len();
        b.copy_from_slice(&self.reply[..n]);
        Ok(n)
    }
}

struct Tag;
impl Authenticator for Tag {
    #[inline(never)]
    fn generate_client_auth(&mut self, s: &ServerInfo<'_>, b: &mut [u8]) -> Result<u16, AuthError> {
        b[48] = s.port as u8;
        Ok(16)
    }
    #[inline(never)]
    fn validate_server_auth(&mut self, _: &ServerInfo<'_>, p: &[u8]) -> Result<(), AuthError> {
        if p.len() == 64 { Ok(()) } else { Err(AuthError::Failed) }
    }
}

const SERVERS: [ServerInfo<'static>; 3] = [
    ServerInfo::new("a.example"),
    ServerInfo::on_port("b.example", 1123),
    ServerInfo::on_port("c.example", 2123),
];

fn send_code(r: Result<(), SendError>) -> u32 {
    match r {
        Ok(()) => 1,
        Err(SendError::Dns) => 2,
        Err(SendError::Network) => 3,
        Err(SendError::SendTimeout) => 4,
        Err(SendError::Auth) => 5,
    }
}
fn recv_code(r: Result<Reception, ReceiveError>) -> u32 {
    match r {
        Ok(Reception::Synchronised) => 11,
        Ok(Reception::NothingYet) => 12,
        Ok(Reception::Rejected) => 13,
        Ok(Reception::TimedOut) => 14,
        Err(ReceiveError::Network) => 15,
        Err(ReceiveError::InvalidResponse) => 16,
        Err(ReceiveError::Auth) => 17,
        Err(ReceiveError::ServerNotAuthenticated) => 18,
    }
}

/// Each poll: one send, then reads until something other than `NothingYet`.
fn client<Au: Authenticator>(name: &str, auth: Au, mut net: Net, timeout: u32, block: u32, fails: &[u8; 8]) {
    let mut buf = [0u8; 64];
    let mut c = match Client::with_authenticator(&SERVERS, &mut buf, timeout, auth) {
        Ok(c) => c,
        Err(_) => return,
    };
    net.h = 1;
    let mut s = (&mut c, &mut net);
    row(
        name,
        &mut s,
        |(c, net)| {
            for r in 0..REPS as u32 {
                for f in black_box(fails) {
                    net.fail = *f;
                    let a = send_code(c.send_time_request(*net, r.wrapping_mul(0x9E37_79B9), block));
                    net.mix(a);
                    loop {
                        let b = recv_code(c.receive_time_response(*net, block));
                        net.mix(b);
                        if b != 12 {
                            break;
                        }
                    }
                }
            }
        },
        |(c, net)| {
            let h = ft(ft(fold(SEED, u64::from(net.h)), net.now), c.last_request_time());
            fold(h, (c.current_server_index() as u64) << 16 | u64::from(c.packet_size()))
        },
    );
}

#[riscv_rt::entry]
fn main() -> ! {
    ser("ser_aligned", &SER_OK, 0, None);
    ser("ser_unaligned", &SER_OK, 1, None);
    ser("ser_room_for_auth", &SER_OK, 0, Some(96));
    ser("ser_refused", &SER_REFUSED, 0, None);

    de("de_near", &DE_NEAR);
    de("de_era", &DE_ERA);
    de("de_kiss", &DE_KOD);
    de("de_invalid", &DE_INVALID);

    unix("unix_era0", &[t(Y, 0), t(Y, M), t(M, 1), t(2_208_988_800, 4294), t(2_208_988_801, 4295), t(M - 9, HALF), t(Y + 1, 99), t(Y, 7)]);
    unix("unix_era1", &[t(0, 0), t(1, M), t(2_208_988_799, 1), t(5, 4294), t(6, 4295), t(9, HALF), t(Y - HALF, 99), t(77, 7)]);

    poll("poll_usual", &[(20, 100), (32, 500), (100, 1000), (500, 100), (50, 50), (200, 1000), (10, 10), (100, 250)]);
    poll("poll_edges", &[(1, M as u16), (M as u16, 65), (M as u16, 66), (1000, 1), (0, 5), (5, 0), (1, 1), (M as u16, M as u16)]);

    // Answered at once; answered after twenty empty reads and sends; given up on.
    let ms = 4_295_000;
    client("cl_sync", NoAuth, Net::new(t(Y, 0x8000_0000), 3 * ms, 0), 5000, 1000, &[0; 8]);
    client("cl_auth", Tag, Net::new(t(Y, 0x8000_0000), 3 * ms, 0), 5000, 1000, &[0; 8]);
    client("cl_wait", NoAuth, Net::new(t(M - 9, 0x8000_0000), 7 * ms, 20), 5000, 1000, &[0; 8]);
    client("cl_timeout", NoAuth, Net::new(t(Y, 1), 90 * ms, 9), 700, 200, &[0; 8]);
    let mut kiss = Net::new(t(Y, 0x8000_0000), 3 * ms, 0);
    kiss.reply[1] = 0;
    kiss.reply[12..16].copy_from_slice(b"RATE");
    client("cl_kiss", NoAuth, kiss, 5000, 1000, &[0; 8]);
    client("cl_failures", NoAuth, Net::new(t(Y, 1), 3 * ms, 0), 5000, 1000, &[1, 2, 3, 4, 5, 0, 4, 1]);
    pass()
}
