#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <sstream>
#include <string>
#include <vector>

namespace stackflow {

// A self-contained model of a stack frame used for the spatial and control-flow
// scenarios:
//
//     [ buffer[Cap] ][ auth_flag (4) ][ canary (4) ][ saved_ret (8) ]
//
// It is laid out so that writing past `buffer` lands, in order, in auth_flag,
// then the canary, then the saved return address. Every write goes through a
// byte pointer to the object's own storage and is capped at the object size, so
// the demonstration is deterministic and never corrupts the real process stack.
template <std::size_t Cap>
struct GuardedFrame {
    static constexpr std::uint32_t kCanaryMagic = 0xCAFEBABEu;
    static constexpr std::uint64_t kLegitReturn = 0x0000555500401234ull;  // "code" address

    std::uint8_t  buffer[Cap];
    std::uint32_t auth_flag;
    std::uint32_t canary;
    std::uint64_t saved_ret;

    GuardedFrame() { reset(); }

    void reset() {
        std::memset(buffer, 0, Cap);
        auth_flag = 0;
        canary = kCanaryMagic;
        saved_ret = kLegitReturn;
    }

    // The classic unchecked copy (strcpy/memcpy with no length guard), confined
    // to this object's bytes. Writing more than Cap bytes overwrites the guards.
    void unchecked_copy(const std::uint8_t* src, std::size_t len) {
        std::uint8_t* base = reinterpret_cast<std::uint8_t*>(this);
        const std::size_t limit = sizeof(*this);
        for (std::size_t i = 0; i < len && i < limit; ++i) {
            base[i] = src[i];
        }
    }

    bool auth_bypassed() const { return auth_flag != 0; }
    bool canary_tripped() const { return canary != kCanaryMagic; }
    bool return_hijacked() const { return saved_ret != kLegitReturn; }

    std::size_t frame_size() const { return sizeof(*this); }
};

// Render one word (4 bytes, little-endian) as "41 41 41 41".
inline std::string hex_bytes(const std::uint8_t* p, std::size_t n) {
    std::ostringstream os;
    for (std::size_t i = 0; i < n; ++i) {
        os << std::hex << std::setw(2) << std::setfill('0')
           << static_cast<int>(p[i]);
        if (i + 1 < n) os << ' ';
    }
    return os.str();
}

// Render a value as 0x-padded hex.
template <typename T>
inline std::string hex_val(T v, int width) {
    std::ostringstream os;
    os << "0x" << std::hex << std::setw(width) << std::setfill('0')
       << static_cast<std::uint64_t>(v);
    return os.str();
}

}  // namespace stackflow
