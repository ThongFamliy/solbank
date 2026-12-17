#pragma once
#include <array>
#include <cstring>
#include <string>

#include "types.hpp"

namespace sb {

class Writer {
public:
    Bytes buf;
    void u8(uint8_t v) { buf.push_back(v); }
    void u16(uint16_t v) { put(&v, 2); }
    void u32(uint32_t v) { put(&v, 4); }
    void u64(uint64_t v) { put(&v, 8); }
    void raw(const uint8_t* p, size_t n) { buf.insert(buf.end(), p, p + n); }
    template <size_t N> void fixed(const std::array<uint8_t, N>& a) { raw(a.data(), N); }
    void bytes(const Bytes& b) { u32((uint32_t)b.size()); raw(b.data(), b.size()); }
    void str(const std::string& s) { u32((uint32_t)s.size()); raw((const uint8_t*)s.data(), s.size()); }

private:
    void put(const void* p, size_t n) {  // little-endian hosts only (x86-64 / aarch64)
        const uint8_t* b = (const uint8_t*)p;
        buf.insert(buf.end(), b, b + n);
    }
};

class Reader {
public:
    Reader(const uint8_t* p, size_t n) : p_(p), end_(p + n) {}
    explicit Reader(const Bytes& b) : Reader(b.data(), b.size()) {}
    uint8_t u8() { need(1); return *p_++; }
    uint16_t u16() { uint16_t v; get(&v, 2); return v; }
    uint32_t u32() { uint32_t v; get(&v, 4); return v; }
    uint64_t u64() { uint64_t v; get(&v, 8); return v; }
    template <size_t N> std::array<uint8_t, N> fixed() { std::array<uint8_t, N> a; get(a.data(), N); return a; }
    Bytes bytes(size_t max = 1 << 24) {
        uint32_t n = u32();
        if (n > max) throw Error("length too large");
        need(n);
        Bytes b(p_, p_ + n);
        p_ += n;
        return b;
    }
    std::string str() { Bytes b = bytes(); return std::string(b.begin(), b.end()); }
    size_t remaining() const { return (size_t)(end_ - p_); }
    void expect_end() const { if (p_ != end_) throw Error("trailing bytes"); }

private:
    void need(size_t n) const { if ((size_t)(end_ - p_) < n) throw Error("unexpected end of data"); }
    void get(void* out, size_t n) { need(n); memcpy(out, p_, n); p_ += n; }
    const uint8_t* p_;
    const uint8_t* end_;
};

}  // namespace sb
