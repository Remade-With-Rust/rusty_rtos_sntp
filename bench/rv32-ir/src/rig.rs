//! The bracket: retired instructions (`minstret`) around one closure.
//!
//! Under `-icount shift=0` the count is exact, so ONE run is the verdict. Each
//! row prints an ANCHOR beside its count. The anchor is computed AFTER the
//! bracket closes, from everything the work wrote, so checking every output
//! byte costs the row nothing.

use riscv_semihosting::hprintln;

#[inline(always)]
fn minstret() -> u32 {
    let v: u32;
    // SAFETY: reads a counter CSR; no memory is touched. No `nomem`, so the
    // compiler may not move the measured loads and stores across it.
    unsafe { core::arch::asm!("csrr {0}, minstret", out(reg) v, options(nostack)) };
    v
}

/// Run `work` on `state` once inside the bracket, then hash `state`.
#[inline(never)]
pub fn row<S>(name: &str, state: &mut S, work: impl FnOnce(&mut S), anchor: impl FnOnce(&S) -> u64) {
    let state = core::hint::black_box(state);
    let a = minstret();
    work(state);
    core::hint::black_box(&mut *state);
    let b = minstret();
    hprintln!("ROW {} ir={} anchor={:#x}", name, b.wrapping_sub(a), anchor(state));
}

/// Fold a value into an anchor (FNV-1a over 64 bits at a time).
pub fn fold(h: u64, v: u64) -> u64 {
    (h ^ v).wrapping_mul(0x0000_0100_0000_01b3)
}

pub fn pass() -> ! {
    hprintln!("RESULT: PASS");
    riscv_semihosting::debug::exit(riscv_semihosting::debug::EXIT_SUCCESS);
    loop {}
}
