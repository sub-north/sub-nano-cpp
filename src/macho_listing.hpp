#pragma once
// Bounded thin MH_OBJECT metadata port of Apache-2.0 Zword 040294e8
// image::parse_object_info, validate_macho_layout and mcp_json::page_segments.
#include "elf_listing.hpp"

namespace macho_listing {
using listing::json_string;
using listing::u32;
using elf_listing::u64;
using elf_listing::hex;

inline bool matches(const char* path) {
    std::ifstream in(path,std::ios::binary);
    char m[4];
    return in.read(m,4) && std::string_view(m,4)=="\xcf\xfa\xed\xfe";
}

struct Segment {
    std::string name;
    uint64_t address,memory,offset,size;
    uint32_t prot;
};

inline std::string inspect(const char* path, size_t offset, size_t limit) {
    if (limit>1000) throw std::runtime_error("archive page limit exceeds 1000");
    std::ifstream file(path,std::ios::binary|std::ios::ate);
    const auto end=file.tellg();
    if (!file || end<32) throw std::runtime_error("truncated Mach-O header");
    const auto size=static_cast<uint64_t>(end);
    auto read=[&](uint64_t pos,size_t n){
        std::string data(n,'\0');
        file.seekg(static_cast<std::streamoff>(pos));
        if (!file.read(data.data(),static_cast<std::streamsize>(n)))
            throw std::runtime_error("short Mach-O read");
        return data;
    };
    const auto h=read(0,32);
    if (h.compare(0,4,"\xcf\xfa\xed\xfe") || u32(h,12)!=1)
        throw std::runtime_error("not a thin Mach-O64 object");
    const auto cpu=u32(h,4);
    if (!((cpu==0x01000007 && (u32(h,8)&0xffffff)==3) ||
          (cpu==0x0100000c && (u32(h,8)&0xffffff)==0)))
        throw std::runtime_error("Mach-O CPU subtype is outside native scope");
    const auto count=u32(h,16), len=u32(h,20);
    if (count>65536 || len>8U*1024*1024 || len>size-32 || count>len/8)
        throw std::runtime_error("invalid Mach-O load command dimensions");
    const auto commands=read(32,len);
    std::vector<Segment> segments;
    size_t pos=0;
    for (uint32_t i=0;i<count;++i) {
        if (len-pos<8) throw std::runtime_error("truncated Mach-O load command");
        const auto cmd=u32(commands,pos), n=u32(commands,pos+4);
        if (n<8 || n%8 || n>len-pos || cmd==1)
            throw std::runtime_error("invalid Mach-O load command");
        if (cmd==4 || cmd==5 || cmd==0x80000028 || cmd==0x21 || cmd==0x2c)
            throw std::runtime_error("Mach-O entry or protection command is outside native scope");
        if (cmd==25) {
            if (n<72 || u32(commands,pos+64)>(n-72)/80)
                throw std::runtime_error("truncated Mach-O segment or sections");
            const std::string_view row(commands.data()+pos,n);
            auto name=row.substr(8,16);
            name=name.substr(0,name.find('\0'));
            const Segment s{std::string(name),u64(row,24),u64(row,32),u64(row,40),u64(row,48),u32(row,60)};
            if (s.size && (s.offset>size || s.size>size-s.offset))
                throw std::runtime_error("image segment extends beyond the file");
            for (uint32_t j=0;j<u32(row,64);++j) {
                const auto sec=72+80*size_t(j);
                const auto type=u32(row,sec+64)&255;
                if (type==1 || type==12 || type==18) continue; // zero fill
                const uint64_t off=u32(row,sec+48), bytes=u64(row,sec+40);
                if (bytes && (off>size || bytes>size-off))
                    throw std::runtime_error("Mach-O section extends beyond the selected image");
            }
            segments.push_back(s);
        }
        pos+=n;
    }
    if (pos!=len) throw std::runtime_error("Mach-O load command sizes disagree with the header");
    std::stable_sort(segments.begin(),segments.end(),[](const Segment&a,const Segment&b){ return a.address<b.address; });
    const auto first=std::min(offset,segments.size());
    const auto stop=first+std::min(limit,segments.size()-first);
    std::ostringstream out;
    out << std::boolalpha << R"({"kind":"mach_o","path":)" << json_string(path)
        << R"(,"size":)" << size << R"(,"image":{"format":"macho","architecture":")"
        << (cpu==0x01000007?"x86_64":"aarch64") << R"(","entry":null,"segments":[)";
    for (size_t i=first;i<stop;++i) {
        const auto& s=segments[i];
        if(i!=first) out << ',';
        out << R"({"name":)" << (listing::utf8(s.name)?json_string(s.name):"null")
            << R"(,"address":)" << json_string(hex(s.address)) << R"(,"memory_size":)" << s.memory
            << R"(,"file_offset":)" << s.offset << R"(,"file_size":)" << s.size
            << R"(,"readable":)" << bool(s.prot&1) << R"(,"writable":)" << bool(s.prot&2)
            << R"(,"executable":)" << bool(s.prot&4) << '}';
    }
    out << R"(]},"segments_page":{"offset":)" << offset << R"(,"total":)" << segments.size()
        << R"(,"next_offset":)" << (stop<segments.size()?std::to_string(stop):"null") << "}}\n";
    return out.str();
}
} // namespace macho_listing
