//! Byte-level analysis primitives.
//!
//! With the `native` feature (default) these call the C++ implementation in
//! `native/src/byte_analysis.cpp`. Without it, the pure-Rust [`reference`]
//! implementation is used. Tests at the bottom assert both agree.

/// Window and step for [`byte_entropy_histogram`] (EMBER-style sliding windows).
pub const BYTE_ENTROPY_WINDOW: usize = 2048;
pub const BYTE_ENTROPY_STEP: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StringStats {
    /// Number of printable-ASCII runs at least `min_len` long.
    pub count: u64,
    /// Sum of their lengths.
    pub total_len: u64,
}

/// True when the C++ module is compiled in.
pub fn is_native_enabled() -> bool {
    cfg!(feature = "native")
}

#[cfg(feature = "native")]
mod ffi {
    extern "C" {
        pub fn oav_shannon_entropy(data: *const u8, len: usize) -> f64;
        pub fn oav_byte_histogram(data: *const u8, len: usize, out_counts: *mut u64);
        pub fn oav_byte_entropy_histogram(
            data: *const u8,
            len: usize,
            window: usize,
            step: usize,
            out: *mut f64,
        );
        pub fn oav_printable_strings(
            data: *const u8,
            len: usize,
            min_len: usize,
            total_len: *mut u64,
        ) -> u64;
    }
}

/// Shannon entropy in bits per byte (0.0 ..= 8.0).
pub fn shannon_entropy(data: &[u8]) -> f64 {
    #[cfg(feature = "native")]
    {
        // SAFETY: pointer and length come from a valid slice; the C++ code reads
        // exactly `len` bytes and does not retain the pointer.
        unsafe { ffi::oav_shannon_entropy(data.as_ptr(), data.len()) }
    }
    #[cfg(not(feature = "native"))]
    {
        reference::shannon_entropy(data)
    }
}

/// Occurrence count of each byte value.
pub fn byte_histogram(data: &[u8]) -> [u64; 256] {
    #[cfg(feature = "native")]
    {
        let mut counts = [0u64; 256];
        // SAFETY: `counts` has the 256 entries the C++ code writes.
        unsafe { ffi::oav_byte_histogram(data.as_ptr(), data.len(), counts.as_mut_ptr()) };
        counts
    }
    #[cfg(not(feature = "native"))]
    {
        reference::byte_histogram(data)
    }
}

/// Normalised 16x16 joint histogram of window entropy and high nibbles.
pub fn byte_entropy_histogram(data: &[u8]) -> [f64; 256] {
    #[cfg(feature = "native")]
    {
        let mut out = [0f64; 256];
        // SAFETY: `out` has the 256 entries the C++ code writes.
        unsafe {
            ffi::oav_byte_entropy_histogram(
                data.as_ptr(),
                data.len(),
                BYTE_ENTROPY_WINDOW,
                BYTE_ENTROPY_STEP,
                out.as_mut_ptr(),
            )
        };
        out
    }
    #[cfg(not(feature = "native"))]
    {
        reference::byte_entropy_histogram(data, BYTE_ENTROPY_WINDOW, BYTE_ENTROPY_STEP)
    }
}

/// Statistics about printable ASCII strings of at least `min_len` bytes.
pub fn printable_strings(data: &[u8], min_len: usize) -> StringStats {
    #[cfg(feature = "native")]
    {
        let mut total_len = 0u64;
        // SAFETY: valid slice and a valid pointer to a local u64.
        let count = unsafe {
            ffi::oav_printable_strings(data.as_ptr(), data.len(), min_len, &mut total_len)
        };
        StringStats { count, total_len }
    }
    #[cfg(not(feature = "native"))]
    {
        reference::printable_strings(data, min_len)
    }
}

/// Pure-Rust implementations. They are the specification the C++ code must match.
#[cfg_attr(feature = "native", allow(dead_code))]
pub(crate) mod reference {
    use super::StringStats;

    pub fn shannon_entropy(data: &[u8]) -> f64 {
        if data.is_empty() {
            return 0.0;
        }
        entropy_from_counts(&byte_histogram(data), data.len())
    }

    fn entropy_from_counts(counts: &[u64], total: usize) -> f64 {
        if total == 0 {
            return 0.0;
        }
        let total = total as f64;
        let mut entropy = 0.0;
        for &count in counts {
            if count == 0 {
                continue;
            }
            let p = count as f64 / total;
            entropy -= p * p.log2();
        }
        entropy
    }

    pub fn byte_histogram(data: &[u8]) -> [u64; 256] {
        let mut counts = [0u64; 256];
        for &byte in data {
            counts[byte as usize] += 1;
        }
        counts
    }

    pub fn byte_entropy_histogram(data: &[u8], window: usize, step: usize) -> [f64; 256] {
        let mut out = [0f64; 256];
        if data.is_empty() || window == 0 || step == 0 {
            return out;
        }
        if data.len() < window {
            add_block(data, &mut out);
        } else {
            let mut start = 0;
            while start + window <= data.len() {
                add_block(&data[start..start + window], &mut out);
                start += step;
            }
        }
        let total: f64 = out.iter().sum();
        if total > 0.0 {
            for value in out.iter_mut() {
                *value /= total;
            }
        }
        out
    }

    fn add_block(block: &[u8], out: &mut [f64; 256]) {
        let mut nibbles = [0u64; 16];
        for &byte in block {
            nibbles[(byte >> 4) as usize] += 1;
        }
        let entropy = entropy_from_counts(&nibbles, block.len()); // 0..4 bits
        let row = ((entropy * 4.0) as usize).min(15);
        for (k, &count) in nibbles.iter().enumerate() {
            out[row * 16 + k] += count as f64;
        }
    }

    pub fn printable_strings(data: &[u8], min_len: usize) -> StringStats {
        let mut stats = StringStats::default();
        let mut run = 0usize;
        let flush = |run: usize, stats: &mut StringStats| {
            if run > 0 && run >= min_len {
                stats.count += 1;
                stats.total_len += run as u64;
            }
        };
        for &byte in data {
            if (0x20..=0x7E).contains(&byte) {
                run += 1;
            } else {
                flush(run, &mut stats);
                run = 0;
            }
        }
        flush(run, &mut stats);
        stats
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Deterministic pseudo-random bytes (xorshift) so tests need no extra crates.
    fn sample_data(len: usize, seed: u64) -> Vec<u8> {
        let mut state = seed.max(1);
        (0..len)
            .map(|i| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                // Mix in some structure (text-like runs) so all code paths are exercised.
                if (i / 300) % 3 == 0 {
                    b'a' + (state % 26) as u8
                } else {
                    (state & 0xFF) as u8
                }
            })
            .collect()
    }

    #[test]
    fn entropy_bounds() {
        assert_eq!(shannon_entropy(&[]), 0.0);
        assert_eq!(shannon_entropy(&[7u8; 1000]), 0.0);
        let all: Vec<u8> = (0..=255u8).collect();
        assert!((shannon_entropy(&all) - 8.0).abs() < 1e-12);
    }

    #[test]
    fn active_implementation_matches_reference() {
        for (len, seed) in [
            (0usize, 1u64),
            (17, 2),
            (2047, 3),
            (2048, 4),
            (10_000, 5),
            (65_536, 6),
        ] {
            let data = sample_data(len, seed);

            let a = shannon_entropy(&data);
            let b = reference::shannon_entropy(&data);
            assert!(
                (a - b).abs() < 1e-12,
                "entropy mismatch for len {len}: {a} vs {b}"
            );

            assert_eq!(byte_histogram(&data), reference::byte_histogram(&data));

            let h1 = byte_entropy_histogram(&data);
            let h2 =
                reference::byte_entropy_histogram(&data, BYTE_ENTROPY_WINDOW, BYTE_ENTROPY_STEP);
            for (x, y) in h1.iter().zip(h2.iter()) {
                assert!(
                    (x - y).abs() < 1e-12,
                    "byte-entropy histogram mismatch for len {len}"
                );
            }

            assert_eq!(
                printable_strings(&data, 5),
                reference::printable_strings(&data, 5)
            );
        }
    }

    #[test]
    fn printable_string_counting() {
        let stats = reference::printable_strings(b"hello\0hi\0world!!", 4);
        assert_eq!(
            stats,
            StringStats {
                count: 2,
                total_len: 12
            }
        );
    }
}
