// Native byte-analysis routines used by the OpenAV scanner.
// See native/README.md for why these live in C++ and how they are verified.

#include "openav_native.h"

#include <cmath>

namespace {

double entropy_from_counts(const uint64_t* counts, size_t bins, size_t total) {
    if (total == 0) {
        return 0.0;
    }
    const double total_d = static_cast<double>(total);
    double entropy = 0.0;
    for (size_t i = 0; i < bins; ++i) {
        if (counts[i] == 0) {
            continue;
        }
        const double p = static_cast<double>(counts[i]) / total_d;
        entropy -= p * std::log2(p);
    }
    return entropy;
}

// Adds one window to the joint histogram. Must mirror `reference::add_block` in Rust.
void add_block(const uint8_t* block, size_t len, double* out) {
    uint64_t nibbles[16] = {0};
    for (size_t i = 0; i < len; ++i) {
        nibbles[block[i] >> 4]++;
    }
    const double entropy = entropy_from_counts(nibbles, 16, len);  // 0..4 bits
    size_t row = static_cast<size_t>(entropy * 4.0);
    if (row > 15) {
        row = 15;
    }
    for (size_t k = 0; k < 16; ++k) {
        out[row * 16 + k] += static_cast<double>(nibbles[k]);
    }
}

}  // namespace

extern "C" double oav_shannon_entropy(const uint8_t* data, size_t len) {
    if (data == nullptr || len == 0) {
        return 0.0;
    }
    uint64_t counts[256] = {0};
    for (size_t i = 0; i < len; ++i) {
        counts[data[i]]++;
    }
    return entropy_from_counts(counts, 256, len);
}

extern "C" void oav_byte_histogram(const uint8_t* data, size_t len, uint64_t* out_counts) {
    if (out_counts == nullptr) {
        return;
    }
    for (size_t i = 0; i < 256; ++i) {
        out_counts[i] = 0;
    }
    if (data == nullptr) {
        return;
    }
    for (size_t i = 0; i < len; ++i) {
        out_counts[data[i]]++;
    }
}

extern "C" void oav_byte_entropy_histogram(const uint8_t* data, size_t len, size_t window,
                                           size_t step, double* out) {
    if (out == nullptr) {
        return;
    }
    for (size_t i = 0; i < 256; ++i) {
        out[i] = 0.0;
    }
    if (data == nullptr || len == 0 || window == 0 || step == 0) {
        return;
    }

    if (len < window) {
        add_block(data, len, out);
    } else {
        for (size_t start = 0; start + window <= len; start += step) {
            add_block(data + start, window, out);
        }
    }

    double total = 0.0;
    for (size_t i = 0; i < 256; ++i) {
        total += out[i];
    }
    if (total > 0.0) {
        for (size_t i = 0; i < 256; ++i) {
            out[i] /= total;
        }
    }
}

extern "C" uint64_t oav_printable_strings(const uint8_t* data, size_t len, size_t min_len,
                                          uint64_t* total_len) {
    uint64_t count = 0;
    uint64_t total = 0;
    size_t run = 0;

    for (size_t i = 0; data != nullptr && i < len; ++i) {
        const uint8_t byte = data[i];
        if (byte >= 0x20 && byte <= 0x7E) {
            ++run;
            continue;
        }
        if (run >= min_len && run > 0) {
            ++count;
            total += run;
        }
        run = 0;
    }
    if (run >= min_len && run > 0) {
        ++count;
        total += run;
    }

    if (total_len != nullptr) {
        *total_len = total;
    }
    return count;
}
