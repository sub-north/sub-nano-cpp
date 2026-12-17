#pragma once
#include "pe_delay_imports.hpp"
#include <map>
#include <iterator>

// Pinned Zword 040294e PeImportIndex: ascending preferred slot address,
// IAT-width overlap checks, and strict complete ordinary+delay prerequisite.
// JSON paging is PRIVATE test projection of the map, not a donor CLI schema.
namespace pe_import_index {
struct Target {
    uint64_t iat_file_offset,descriptor_file_offset,lookup_file_offset;
    pe_imports::Text library;
    std::optional<pe_imports::Text> name;
    std::optional<uint16_t> ordinal;
    bool delay;
};
using Index=std::map<uint64_t,Target>;
inline void insert(Index& index,uint64_t base,uint32_t rva,unsigned width,Target target) {
    if (rva>UINT64_MAX-base) throw std::runtime_error("PE import slot address overflow");
    const auto address=base+rva;
    if (width>UINT64_MAX-address) throw std::runtime_error("PE import slot extent overflow");
    const auto later=index.lower_bound(address+width);
    if (later!=index.begin() && std::prev(later)->first+width>address) {
        std::ostringstream message;
        message<<"duplicate or overlapping PE import slots at preferred address 0x"<<std::hex<<address;
        throw std::runtime_error(message.str());
    }
    index.emplace(address,std::move(target));
}
template<class Page>
void require_complete(const Page& page,const char* table) {
    if (!page.diagnostic.empty() || page.next_offset)
        throw std::runtime_error(std::string("incomplete PE ")+table+" import index: "+
                                 (page.diagnostic.empty()?"import slot limit reached":page.diagnostic));
}
template<class Reader>
Index build(const Reader& reader,uint64_t image_base,unsigned width,
            uint32_t ordinary_rva,uint32_t ordinary_size,uint32_t delay_rva,uint32_t delay_size) {
    Index index;
    pe_imports::Page ordinary;
    try {pe_imports::scan(reader,ordinary_rva,ordinary_size,width,false,0,8192,ordinary,32768,true);}
    catch(const std::runtime_error& e){throw std::runtime_error(std::string("reading PE ordinary import index: ")+e.what());}
    require_complete(ordinary,"ordinary");
    for (const auto& row:ordinary.records)
        insert(index,image_base,row.iat_rva,width,{row.iat_file_offset,row.descriptor_file_offset,
               row.lookup_file_offset,row.library,row.name,row.ordinal,false});
    pe_delay::Page delay;
    try {pe_delay::scan(reader,delay_rva,delay_size,width,image_base,0,8192-index.size(),delay,32768);}
    catch(const std::runtime_error& e){throw std::runtime_error(std::string("reading PE delay import index: ")+e.what());}
    require_complete(delay,"delay");
    for (const auto& row:delay.records)
        insert(index,image_base,row.iat.rva,width,{row.iat.file_offset,row.descriptor_file_offset,
               row.lookup.file_offset,row.library,row.name,row.ordinal,true});
    return index;
}
inline std::string json(const Index& index,uint64_t offset,size_t limit,std::string_view status,
                        const std::string& diagnostic) {
    auto text=[](const pe_imports::Text& value) {
        return "{\"text\":"+listing::json_string(value.text)+",\"file_offset\":"+std::to_string(value.file_offset)+"}";
    };
    std::ostringstream o;
    o<<"{\"status\":"<<listing::json_string(status)<<",\"offset\":"<<offset<<",\"limit\":"<<limit
     <<",\"next_offset\":"<<(offset<index.size() && limit<index.size()-offset ?
                              std::to_string(offset+limit):"null")<<",\"records\":[";
    uint64_t cursor=0;
    bool comma=false;
    for (const auto& [address,row]:index) {
        if (cursor++<offset) continue;
        if (cursor-1-offset>=limit) break;
        if (comma) o<<',';
        comma=true;
        o<<"{\"slot_address\":"<<address<<",\"iat_file_offset\":"<<row.iat_file_offset
         <<",\"descriptor_file_offset\":"<<row.descriptor_file_offset<<",\"lookup_file_offset\":"<<row.lookup_file_offset
         <<",\"library\":"<<text(row.library)<<",\"name\":"<<(row.name?text(*row.name):"null")
         <<",\"ordinal\":"<<(row.ordinal?std::to_string(*row.ordinal):"null")
         <<",\"table\":"<<(row.delay?"\"delay_load\"":"\"ordinary\"")<<'}';
    }
    o<<"],\"diagnostic\":"<<(diagnostic.empty()?"null":listing::json_string(diagnostic))<<"}\n";
    return o.str();
}
}
