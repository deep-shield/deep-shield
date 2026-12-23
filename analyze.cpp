// analyze.cpp — просто смотрим на exe как на документ.
// Секции, энтропия, пакеры. Для самообучения, ничего боевого.
// Посвящается Dr. Alan Solomon — он первым показал, как вирусы вскрывают по коду.
//
// TODO: добавить разбор импортов и строк (ASCII + UTF-16).

#include <cstdio>
#include <cstdint>
#include <cstring>
#include <cmath>
#include <fstream>
#include <iterator>
#include <vector>

// энтропия куска данных: 0..8, около 8 — обычно упаковано
static double entropy(const std::vector<uint8_t>& d, size_t off, size_t size) {
    size_t counts[256] = {};
    size_t n = 0;
    for (size_t i = 0; i < size && off + i < d.size(); ++i, ++n)
        ++counts[d[off + i]];
    if (!n) return 0.0;
    double e = 0.0;
    for (size_t c : counts) {
        if (!c) continue;
        double p = double(c) / n;
        e -= p * std::log2(p);
    }
    return e;
}

int main(int argc, char** argv) {
    if (argc < 2) {
        std::printf("usage: analyze <sample.exe>\n");
        return 1;
    }

    std::ifstream f(argv[1], std::ios::binary);
    if (!f) { std::printf("[-] cannot open file\n"); return 1; }
    std::vector<uint8_t> d((std::istreambuf_iterator<char>(f)),
                            std::istreambuf_iterator<char>());

    // MZ -> PE
    if (d.size() < 0x40 || d[0] != 'M' || d[1] != 'Z') {
        std::printf("[-] not a PE file (no MZ header)\n");
        return 1;
    }
    auto u32 = [&](size_t o) {   // маленький читалка DWORD, чтобы не тащить windows.h
        return uint32_t(d[o]) | (uint32_t(d[o + 1]) << 8) |
               (uint32_t(d[o + 2]) << 16) | (uint32_t(d[o + 3]) << 24);
    };
    uint32_t pe = u32(0x3C);
    if (pe + 24 >= d.size() || std::memcmp(d.data() + pe, "PE\0\0", 4) != 0) {
        std::printf("[-] broken PE header\n");
        return 1;
    }

    uint16_t nSections = uint16_t(d[pe + 6]) | (uint16_t(d[pe + 7]) << 8);
    uint32_t entryRVA  = u32(pe + 24 + 16);
    uint16_t optSize   = uint16_t(d[pe + 20]) | (uint16_t(d[pe + 21]) << 8);
    std::printf("[*] PE parsed: %u sections, entry RVA = 0x%X\n", nSections, entryRVA);

    size_t secTable = pe + 24 + optSize;
    for (int i = 0; i < nSections; ++i) {
        size_t s = secTable + size_t(i) * 40;
        if (s + 40 > d.size()) break;   // файл обрезан — просто стоп

        char name[9] = {};
        std::memcpy(name, d.data() + s, 8);
        uint32_t rawSize = u32(s + 16);
        uint32_t rawPtr  = u32(s + 20);
        uint32_t vaddr   = u32(s + 12);

        double e = entropy(d, rawPtr, rawSize);
        std::printf("[*] %-8s RVA=0x%05X raw=%5u entropy=%.2f%s\n",
                    name, vaddr, rawSize, e,
                    e > 7.0 ? "  [!] high entropy — possible packer" : "");
    }
    std::printf("[+] analysis complete\n");
    return 0;
}
