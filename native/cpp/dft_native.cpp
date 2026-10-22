// DFT native acceleration library.
//
// Small, dependency-free C++17 routines for the hot loops of the toolkit:
// Shannon entropy, per-block file entropy, byte histograms and multi-hit
// pattern search over large files. Files are opened read-only and processed
// in bounded chunks, so evidence of any size can be scanned with constant
// memory. Exposed through a plain C ABI and loaded from Python via ctypes
// (src/dft/native/accel.py); every routine has a pure-Python fallback.
#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

#if defined(_WIN32)
#define DFT_API extern "C" __declspec(dllexport)
#else
#define DFT_API extern "C" __attribute__((visibility("default")))
#endif

namespace {

constexpr size_t kChunk = 4u << 20;  // 4 MiB

struct File {
    std::FILE* fp = nullptr;
    explicit File(const char* path) { fp = std::fopen(path, "rb"); }
    ~File() { if (fp) std::fclose(fp); }
    bool ok() const { return fp != nullptr; }
    bool seek(uint64_t off) {
#if defined(_WIN32)
        return _fseeki64(fp, static_cast<long long>(off), SEEK_SET) == 0;
#else
        return fseeko(fp, static_cast<off_t>(off), SEEK_SET) == 0;
#endif
    }
    size_t read(uint8_t* buf, size_t n) { return std::fread(buf, 1, n, fp); }
};

double entropy_of_counts(const uint64_t* counts, uint64_t total) {
    if (total == 0) return 0.0;
    double h = 0.0;
    const double inv = 1.0 / static_cast<double>(total);
    for (int i = 0; i < 256; ++i) {
        if (counts[i]) {
            const double p = static_cast<double>(counts[i]) * inv;
            h -= p * std::log2(p);
        }
    }
    return h;
}

// Boyer-Moore-Horspool search for all occurrences of pat in buf.
template <typename F>
void bmh(const uint8_t* buf, size_t n, const uint8_t* pat, size_t m, const std::array<size_t, 256>& skip, F&& on_hit) {
    if (m == 0 || n < m) return;
    size_t i = 0;
    const uint8_t last = pat[m - 1];
    while (i <= n - m) {
        const uint8_t c = buf[i + m - 1];
        if (c == last && std::memcmp(buf + i, pat, m - 1) == 0) {
            if (!on_hit(i)) return;
            i += 1;
        } else {
            i += skip[c];
        }
    }
}

}  // namespace

DFT_API int dft_native_version() { return 1; }

DFT_API double dft_entropy(const uint8_t* data, uint64_t len) {
    uint64_t counts[256] = {0};
    for (uint64_t i = 0; i < len; ++i) counts[data[i]]++;
    return entropy_of_counts(counts, len);
}

// Byte histogram of the first `limit` bytes (0 = whole file). Returns bytes read or -1.
DFT_API int64_t dft_histogram(const char* path, uint64_t limit, uint64_t* counts256) {
    File f(path);
    if (!f.ok()) return -1;
    std::fill(counts256, counts256 + 256, 0);
    std::vector<uint8_t> buf(kChunk);
    uint64_t total = 0;
    while (limit == 0 || total < limit) {
        size_t want = kChunk;
        if (limit && limit - total < want) want = static_cast<size_t>(limit - total);
        const size_t got = f.read(buf.data(), want);
        if (got == 0) break;
        for (size_t i = 0; i < got; ++i) counts256[buf[i]]++;
        total += got;
    }
    return static_cast<int64_t>(total);
}

// Entropy of `block`-sized windows taken every `step` bytes. Returns number of values written or -1.
DFT_API int64_t dft_block_entropy(const char* path, uint64_t block, uint64_t step, int64_t max_blocks, double* out) {
    File f(path);
    if (!f.ok() || block == 0 || step == 0) return -1;
    std::vector<uint8_t> buf(block);
    int64_t n = 0;
    uint64_t off = 0;
    while (n < max_blocks) {
        if (!f.seek(off)) break;
        const size_t got = f.read(buf.data(), block);
        if (got == 0) break;
        uint64_t counts[256] = {0};
        for (size_t i = 0; i < got; ++i) counts[buf[i]]++;
        out[n++] = entropy_of_counts(counts, got);
        off += step;
    }
    return n;
}

// All offsets >= start where `pat` occurs (overlapping), up to max_hits. Returns hit count or -1.
DFT_API int64_t dft_find_all(const char* path, const uint8_t* pat, uint64_t m, uint64_t start, int64_t max_hits, uint64_t* out) {
    if (m == 0 || max_hits <= 0) return 0;
    File f(path);
    if (!f.ok()) return -1;
    std::array<size_t, 256> skip;
    skip.fill(m);
    for (uint64_t i = 0; i + 1 < m; ++i) skip[pat[i]] = m - 1 - i;
    const size_t overlap = static_cast<size_t>(m - 1);
    std::vector<uint8_t> buf(kChunk + overlap);
    int64_t hits = 0;
    uint64_t pos = start;
    if (!f.seek(pos)) return 0;
    size_t carried = 0;
    for (;;) {
        const size_t got = f.read(buf.data() + carried, kChunk);
        const size_t have = carried + got;
        if (have < m) break;
        bool stop = false;
        bmh(buf.data(), have, pat, m, skip, [&](size_t i) {
            out[hits++] = pos + i;
            if (hits >= max_hits) { stop = true; return false; }
            return true;
        });
        if (stop || got == 0) break;
        // keep the last m-1 bytes so matches spanning chunk boundaries are found exactly once
        const size_t keep = std::min(overlap, have);
        std::memmove(buf.data(), buf.data() + have - keep, keep);
        pos += have - keep;
        carried = keep;
    }
    return hits;
}
