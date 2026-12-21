/*
 * OpenAV native byte-analysis routines.
 *
 * These functions are called from Rust (src/utils/native.rs) through a C ABI.
 * A pure-Rust reference implementation of every function lives in the same
 * Rust module; unit tests assert that both produce identical results.
 */
#ifndef OPENAV_NATIVE_H
#define OPENAV_NATIVE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Shannon entropy of the buffer in bits per byte, in [0, 8]. Returns 0 for empty input. */
double oav_shannon_entropy(const uint8_t* data, size_t len);

/* Counts each byte value. `out_counts` must point to 256 entries; they are overwritten. */
void oav_byte_histogram(const uint8_t* data, size_t len, uint64_t* out_counts);

/*
 * Joint byte/entropy histogram (16 entropy bins x 16 high-nibble bins = 256 values).
 * The buffer is split into windows of `window` bytes advancing by `step` bytes
 * (a single window covering everything when len < window). For each window the
 * entropy of its high nibbles (0..4 bits) selects a row; the nibble counts are added
 * to that row. The result is normalised so all 256 values sum to 1 (all zeros for
 * empty input). `out` must point to 256 doubles; they are overwritten.
 */
void oav_byte_entropy_histogram(const uint8_t* data, size_t len, size_t window, size_t step,
                                double* out);

/*
 * Counts runs of printable ASCII (0x20..0x7E) that are at least `min_len` bytes long.
 * Returns the number of runs and writes the summed run lengths to `total_len`.
 */
uint64_t oav_printable_strings(const uint8_t* data, size_t len, size_t min_len, uint64_t* total_len);

#ifdef __cplusplus
}
#endif

#endif /* OPENAV_NATIVE_H */
