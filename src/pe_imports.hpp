#pragma once
#include "pe_export_json.hpp"

// Pinned Zword 040294e src/pe_metadata.rs::scan_ordinary_import_rows,
// limited to the read-only page contract (not the callable import index).
namespace pe_imports {
using Text=pe_exports::Text;
struct Row {
    Text library;
    uint64_t descriptor_file_offset,lookup_file_offset,lookup_value,iat_file_offset;
    uint32_t lookup_rva,iat_rva;
    std::optional<uint16_t> ordinal,hint;
    std::optional<Text> name;
};
struct Page {
    std::optional<uint64_t> next_offset;
    std::vector<Row> records;
    std::string diagnostic;
    void partial(const char* message) {
        if (!diagnostic.empty()) diagnostic += "; ";
        diagnostic += message;
    }
};
inline uint32_t rva_add(uint32_t first,uint64_t second,const char* message) {
    if (second>UINT32_MAX-first) throw std::runtime_error(message);
    return first+uint32_t(second);
}
template<class Reader>
void scan(const Reader& image,uint32_t rva,uint32_t size,unsigned step,bool delay,
          uint64_t offset,size_t limit,Page& page,uint64_t max_work=262144,bool verify_iat_end=false) {
    if (delay) page.partial("delay-load imports are outside this page's coverage");
    if (!rva && !size) return;
    const auto start=image.map(rva,size);
    const uint64_t ordinal_bit=uint64_t{1}<<(step*8-1);
    uint64_t cursor=0,work=0;
    bool skipped_bound=false;
    for (uint64_t i=0;i<size/20;++i) {
        if (++work>max_work) {page.partial("import lookup scan limit reached"); return;}
        const auto descriptor=start+i*20;
        const auto original=image.get32(descriptor);
        const auto stamp=image.get32(descriptor+4);
        const auto chain=image.get32(descriptor+8);
        const auto library_rva=image.get32(descriptor+12);
        const auto iat=image.get32(descriptor+16);
        if (!(original|stamp|chain|library_rva|iat)) return;
        const auto iat_start=image.map(iat,step);
        const auto iat_available=image.available(iat);
        if (!original && stamp) {
            if (!skipped_bound) page.partial("imports with a bound IAT and no lookup table were skipped");
            skipped_bound=true;
            continue;
        }
        const auto lookup=original ? original : iat;
        const auto lookup_start=image.map(lookup,step);
        const auto lookup_available=image.available(lookup);
        std::optional<Text> library;
        if (verify_iat_end) library=image.ascii(library_rva,UINT64_MAX);
        for (uint64_t index=0;;++index) {
            if (++work>max_work) {page.partial("import lookup scan limit reached"); return;}
            const auto delta=index*step;
            const auto lrva=rva_add(lookup,delta,"import lookup RVA overflow");
            if (delta+step>lookup_available) throw std::runtime_error("unterminated PE import lookup table");
            const auto value=step==4 ? image.get32(lookup_start+delta) : image.get64(lookup_start+delta);
            if (!value) {
                if (verify_iat_end && (delta+step>iat_available ||
                    (step==4 ? image.get32(iat_start+delta) : image.get64(iat_start+delta))!=0))
                    throw std::runtime_error("PE ordinary import IAT does not terminate with its lookup table");
                break;
            }
            if (cursor<offset) {++cursor; continue;}
            if (page.records.size()==limit) {page.next_offset=cursor; return;}
            const auto irva=rva_add(iat,delta,"import IAT RVA overflow");
            if (delta+step>iat_available) throw std::runtime_error("PE import IAT entry exceeds file-backed mapping");
            if (!library) library=image.ascii(library_rva,UINT64_MAX);
            Row record{*library,descriptor,lookup_start+delta,value,iat_start+delta,lrva,irva,{},{},{}};
            if (value&ordinal_bit) {
                if (value&~(ordinal_bit|0xffff)) throw std::runtime_error("reserved PE import ordinal bits are set");
                record.ordinal=uint16_t(value);
            } else {
                if (value>0x7fff'ffff) throw std::runtime_error("invalid PE import name RVA");
                const auto offset=image.map(uint32_t(value),3);
                record.hint=image.get16(offset);
                record.name=image.ascii(uint32_t(value+2),UINT64_MAX);
            }
            page.records.push_back(std::move(record));
            ++cursor;
        }
    }
    throw std::runtime_error("unterminated PE import descriptor table");
}
inline std::string json(const Page& page,uint64_t offset,size_t limit,std::string_view status) {
    auto number=[](auto value) {return value ? std::to_string(*value):"null";};
    auto text=[](const Text& value) {
        return "{\"text\":"+listing::json_string(value.text)+",\"file_offset\":"+std::to_string(value.file_offset)+"}";
    };
    std::ostringstream out;
    out<<"{\"status\":"<<listing::json_string(status)<<",\"offset\":"<<offset<<",\"limit\":"<<limit
       <<",\"next_offset\":"<<number(page.next_offset)<<",\"records\":[";
    bool comma=false;
    for (const auto& row:page.records) {
        if (comma) out<<',';
        comma=true;
        out<<"{\"library\":"<<text(row.library)<<",\"descriptor_file_offset\":"<<row.descriptor_file_offset
           <<",\"lookup_rva\":"<<row.lookup_rva<<",\"lookup_file_offset\":"<<row.lookup_file_offset
           <<",\"lookup_value\":"<<row.lookup_value<<",\"iat_rva\":"<<row.iat_rva
           <<",\"iat_file_offset\":"<<row.iat_file_offset<<",\"ordinal\":"<<number(row.ordinal)
           <<",\"hint\":"<<number(row.hint)<<",\"name\":"<<(row.name ? text(*row.name):"null")<<'}';
    }
    out<<"],\"diagnostic\":"<<(page.diagnostic.empty() ? "null":listing::json_string(page.diagnostic))<<"}\n";
    return out.str();
}
}
