// pcapinfo: minimal classic-PCAP summariser in C++17.
//
// Reads a PCAP file (either byte order, micro- or nanosecond
// resolution), verifies the global header, then walks every packet
// record counting packets/bytes and (for Ethernet linktype 1)
// EtherTypes.  It is the native companion to the Python analyzer:
// same file format, strict header validation, no dependencies
// beyond the C++ standard library.
//
// Usage: pcapinfo capture.pcap
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iostream>
#include <map>
#include <string>

namespace {

struct Reader {
    std::ifstream in;
    bool little_endian = true;
    uint32_t resolution = 1000000;

    uint32_t u32(const unsigned char* p) const {
        if (little_endian)
            return uint32_t(p[0]) | (uint32_t(p[1]) << 8) |
                   (uint32_t(p[2]) << 16) | (uint32_t(p[3]) << 24);
        return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) |
               (uint32_t(p[2]) << 8) | uint32_t(p[3]);
    }
    uint16_t u16(const unsigned char* p) const {
        if (little_endian)
            return uint16_t(uint16_t(p[0]) | (uint16_t(p[1]) << 8));
        return uint16_t((uint16_t(p[0]) << 8) | p[1]);
    }
};

std::string hedgeethertype(uint16_t type) {
    char buf[16];
    switch (type) {
        case 0x0800: return "IPv4";
        case 0x86DD: return "IPv6";
        case 0x0806: return "ARP";
        case 0x8100: return "802.1Q";
        default:
            std::snprintf(buf, sizeof(buf), "0x%04x", type);
            return buf;
    }
}

}  // namespace

int main(int argc, char** argv) {
    if (argc != 2) {
        std::cerr << "usage: pcapinfo capture.pcap\n";
        return 2;
    }
    Reader r;
    r.in.open(argv[1], std::ios::binary);
    if (!r.in) {
        std::cerr << "error: cannot open " << argv[1] << "\n";
        return 2;
    }
    unsigned char header[24];
    if (!r.in.read(reinterpret_cast<char*>(header), 24)) {
        std::cerr << "error: file too short for PCAP global header\n";
        return 1;
    }
    const unsigned char* m = header;
    if (m[0] == 0xd4 && m[1] == 0xc3 && m[2] == 0xb2 && m[3] == 0xa1) {
        r.little_endian = true; r.resolution = 1000000;
    } else if (m[0] == 0xa1 && m[1] == 0xb2 && m[2] == 0xc3 && m[3] == 0xd4) {
        r.little_endian = false; r.resolution = 1000000;
    } else if (m[0] == 0xa1 && m[1] == 0xb2 && m[2] == 0x3c && m[3] == 0x4d) {
        r.little_endian = false; r.resolution = 1000000000;
    } else if (m[0] == 0x4d && m[1] == 0x3c && m[2] == 0xb2 && m[3] == 0xa1) {
        r.little_endian = true; r.resolution = 1000000000;
    } else {
        std::cerr << "error: not a classic PCAP file (bad magic)\n";
        return 1;
    }
    const uint32_t linktype = r.u32(header + 20);
    const uint16_t version_major = r.u16(header + 4);

    uint64_t packets = 0, bytes = 0;
    std::map<std::string, uint64_t> ethertype_counts;
    unsigned char rec_header[16];
    while (r.in.read(reinterpret_cast<char*>(rec_header), 16)) {
        const uint32_t incl_len = r.u32(rec_header + 8);
        const uint32_t orig_len = r.u32(rec_header + 12);
        std::string frame(incl_len, '\0');
        if (incl_len > 0 &&
            !r.in.read(&frame[0], incl_len)) {
            std::cerr << "error: truncated packet data\n";
            return 1;
        }
        ++packets;
        bytes += orig_len;
        if (linktype == 1 && incl_len >= 14) {
            uint16_t etype = (uint16_t(frame[12]) << 8) | uint16_t(frame[13]);
            size_t off = 14;
            if (etype == 0x8100 && incl_len >= 18) {  // VLAN tag
                etype = (uint16_t(frame[16]) << 8) | uint16_t(frame[17]);
                off = 18;
            }
            (void)off;
            ethertype_counts[hedgeethertype(etype)]++;
        }
    }
    if (!r.in.eof()) {
        std::cerr << "error: truncated packet header\n";
        return 1;
    }

    std::cout << "file: " << argv[1] << "\n"
              << "pcap version: " << version_major << "\n"
              << "linktype: " << linktype << "\n"
              << "packets: " << packets << "\n"
              << "bytes (wire): " << bytes << "\n";
    if (!ethertype_counts.empty()) {
        std::cout << "ethertypes:";
        for (const auto& kv : ethertype_counts)
            std::cout << " " << kv.first << "=" << kv.second;
        std::cout << "\n";
    }
    return 0;
}
