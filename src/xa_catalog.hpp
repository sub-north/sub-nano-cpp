#pragma once
// Native adaptation of Zword src/xa_audio.rs (Apache-2.0). Metadata only:
// each sector is read once and no external file or decoder is invoked.
#include "zip_listing.hpp"
#include <array>
#include <cerrno>
#include <cstring>
#include <map>

namespace xa {
struct Observation {
    unsigned coding=0;
    uint64_t first=0, last=0, count=0;
    bool changes=false, ended=false, repeated=false;

    void observe(unsigned current, bool terminal, uint64_t index) {
        if (!count) { first=index; coding=current; }
        ++count;
        last=index;
        changes |= coding!=current;
        repeated |= ended;
        ended |= terminal;
    }

    const char* reason() const {
        if (repeated) return "XA stream reuses a channel after its end-of-file marker";
        if (changes) return "XA coding changes within a single file and channel";
        if (coding!=1) return "XA decoding requires 4-bit stereo ADPCM at 37,800 Hz without emphasis";
        return nullptr;
    }
};

inline int inspect(const char* path, std::string& text) {
    auto fail = [&](std::string what,bool unsupported=false) {
        text = R"({"message":)" + listing::json_string(what) + R"(,"status":")" +
               (unsupported ? "unsupported" : "error") + "\"}\n";
        return 1;
    };
    std::ifstream in(path,std::ios::binary | std::ios::ate);
    if (!in) {
        const int code=errno;
        return fail(std::string(std::strerror(code))+" (os error "+std::to_string(code)+")");
    }
    constexpr uint64_t sector_size=2336;
    const auto length=static_cast<uint64_t>(in.tellg());
    if (!length || length%sector_size || !in.seekg(0))
        return fail("XA input must contain whole 2336-byte sector bodies");
    std::array<unsigned char,sector_size> bytes{};
    std::map<unsigned,Observation> streams;
    unsigned file=0;
    uint64_t padding=0;
    for (uint64_t index=0; index<length/sector_size; ++index) {
        if (!in.read(reinterpret_cast<char*>(bytes.data()),sector_size))
            return fail("failed to fill whole buffer");
        if (std::all_of(bytes.begin(),bytes.end(),[](auto c){return c==0;})) {
            ++padding;
            continue;
        }
        if (!std::equal(bytes.begin(),bytes.begin()+4,bytes.begin()+4))
            return fail("XA subheaders differ at sector "+std::to_string(index));
        if ((bytes[2]&0x2e)!=0x24)
            return fail("expected a Form 2 XA audio sector at "+std::to_string(index),true);
        if (streams.empty()) file=bytes[0];
        if (file!=bytes[0])
            return fail("XA file number changes at sector "+std::to_string(index),true);
        if (streams.size()==128 && !streams.contains(bytes[1]))
            return fail("XA stream catalog exceeds 128 distinct channels",true);
        streams[bytes[1]].observe(bytes[3],(bytes[2]&0x80)!=0,index);
    }
    if (in.peek()!=std::char_traits<char>::eof()) return fail("XA input grew during the sector scan");
    if (in.bad()) return fail("XA input read failed");
    size_t supported=0;
    for (const auto& item:streams) supported += !item.second.reason();
    std::ostringstream out;
    out << std::boolalpha << R"({"status":")"
        << (!supported?"unsupported":supported==streams.size()?"complete":"partial")
        << R"(","source_bytes":)" << length << R"(,"sector_body_bytes":)" << sector_size
        << R"(,"sector_count":)" << length/sector_size
        << R"(,"zero_padding_sectors":)" << padding << R"(,"streams":[)";
    bool comma=false;
    for (const auto& [channel,s]:streams) {
        if (comma) out << ',';
        comma=true;
        const char* why=s.reason();
        out << R"({"file_number":)" << file << R"(,"channel":)" << channel
            << R"(,"status":")" << (why?"unsupported":"complete")
            << R"(","coding":)" << s.coding << R"(,"coding_changes":)" << s.changes
            << R"(,"sector_count":)" << s.count << R"(,"first_sector_index":)" << s.first
            << R"(,"last_sector_index":)" << s.last;
        if (why) out << R"(,"sample_rate_hz":null,"channels":null,"pcm_frames":null,"reason":)"
                     << listing::json_string(why);
        else out << R"(,"sample_rate_hz":37800,"channels":2,"pcm_frames":)" << s.count*2016;
        out << '}';
    }
    out << "]}\n";
    text=out.str();
    return 0;
}
}
