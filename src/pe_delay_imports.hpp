#pragma once
#include "pe_imports.hpp"

// Zword 040294e src/pe_metadata.rs::scan_delay_import_rows.
namespace pe_delay {
struct Thunk { uint32_t rva; uint64_t file_offset, value; };
struct Row {
    pe_imports::Text library;
    uint32_t descriptor_rva,attributes,timestamp,module;
    uint64_t descriptor_file_offset;
    std::optional<uint64_t> module_file,hint_file;
    Thunk lookup,iat;
    std::optional<Thunk> bound,unload;
    std::optional<uint16_t> ordinal,hint;
    std::optional<pe_imports::Text> name;
};
struct Page {
    std::optional<uint64_t> next_offset;
    std::vector<Row> records;
    std::string diagnostic;
};
inline uint32_t delay_rva(uint64_t value,uint64_t base) {
    if (!value) return 0;
    if (value<=base) throw std::runtime_error("PE delay import address does not refer to this image");
    if (value-base>UINT32_MAX) throw std::runtime_error("PE delay import RVA overflow");
    return uint32_t(value-base);
}
struct Table {
    uint32_t rva;
    uint64_t start,available;
    template<class Reader>
    Thunk row(const Reader& pe,uint64_t delta,unsigned step) const {
        if (delta+step>available)
            throw std::runtime_error("PE delay import thunk exceeds its file-backed table mapping");
        const auto address=pe_imports::rva_add(rva,delta,"PE delay import thunk RVA overflow");
        const auto file=start+delta;
        return {address,file,step==4 ? pe.get32(file):pe.get64(file)};
    }
};
template<class Reader>
void scan(const Reader& pe,uint32_t dir_rva,uint32_t size,unsigned step,uint64_t image_base,
          uint64_t offset,size_t limit,Page& page,uint64_t max_work=262144) {
    if (!dir_rva && !size) return;
    const auto start=pe.map(dir_rva,size);
    const uint64_t ordinal_flag=uint64_t{1}<<(step*8-1);
    uint64_t cursor=0,work=0;
    auto open=[&](uint32_t rva,const char* context) {
        try {return Table{rva,pe.map(rva,step),pe.available(rva)};}
        catch (const std::runtime_error& e) {throw std::runtime_error(std::string(context)+": "+e.what());}
    };
    for (uint64_t i=0;i<size/32;++i) {
        if (++work>max_work) {page.diagnostic="PE delay import scan limit reached";return;}
        const auto descriptor=pe_imports::rva_add(dir_rva,i*32,"PE delay descriptor RVA overflow");
        const auto file=start+i*32;
        uint32_t fields[8]{},any=0;
        for (unsigned j=0;j<8;++j) {fields[j]=pe.get32(file+j*4);any|=fields[j];}
        if (!any) return;
        const auto attributes=fields[0];
        if (attributes&~1u) throw std::runtime_error("reserved PE delay import attributes are set");
        if (!attributes && step!=4) throw std::runtime_error("legacy VA-based delay imports require PE32");
        const uint64_t base=attributes ? 0 : image_base;
        auto rva=[&](unsigned j){return delay_rva(fields[j],base);};
        const auto library=pe.ascii(rva(1),UINT64_MAX);
        const auto module=rva(2);
        if (!module || !pe.virtual_contains(module,step))
            throw std::runtime_error("unmapped PE delay import module handle");
        std::optional<uint64_t> module_file;
        try {module_file=pe.map(module,step);} catch(const std::runtime_error&) {}
        const auto iat=open(rva(3),"PE delay import IAT");
        const auto lookup=open(rva(4),"PE delay import name table");
        const auto bound_rva=rva(5), unload_rva=rva(6);
        const auto bound=bound_rva ? std::optional<Table>(open(bound_rva,"PE delay import bound table")):std::nullopt;
        const auto unload=unload_rva ? std::optional<Table>(open(unload_rva,"PE delay import unload table")):std::nullopt;
        for (uint64_t j=0;;++j) {
            if (++work>max_work) {page.diagnostic="PE delay import scan limit reached";return;}
            const auto delta=j*step;
            const auto lookup_row=lookup.row(pe,delta,step), iat_row=iat.row(pe,delta,step);
            const auto bound_row=bound ? std::optional<Thunk>(bound->row(pe,delta,step)):std::nullopt;
            const auto unload_row=unload ? std::optional<Thunk>(unload->row(pe,delta,step)):std::nullopt;
            const auto value=lookup_row.value;
            if (!value) {
                if (iat_row.value || (bound_row && bound_row->value) || (unload_row && unload_row->value))
                    throw std::runtime_error("PE delay import tables disagree on their terminator");
                break;
            }
            if (cursor<offset) {++cursor;continue;}
            if (page.records.size()==limit) {page.next_offset=cursor;return;}
            Row record{library,descriptor,attributes,fields[7],module,file,module_file,{},
                       lookup_row,iat_row,bound_row,unload_row,{},{},{}};
            if (value&ordinal_flag) {
                if (value&~(ordinal_flag|0xffff)) throw std::runtime_error("reserved PE delay import ordinal bits are set");
                record.ordinal=uint16_t(value);
            } else {
                if (value>0x7fff'ffff) throw std::runtime_error("invalid PE delay import name address");
                const auto name=delay_rva(value,base);
                record.hint_file=pe.map(name,3);
                record.hint=pe.get16(*record.hint_file);
                record.name=pe.ascii(name+2,UINT64_MAX);
            }
            page.records.push_back(std::move(record));
            ++cursor;
        }
    }
    throw std::runtime_error("unterminated PE delay import descriptor table");
}
inline std::string json(const Page& page,uint64_t offset,size_t limit,std::string_view status) {
    auto number=[](auto value) {return value ? std::to_string(*value):"null";};
    auto text=[](const pe_imports::Text& t) {
        return "{\"text\":"+listing::json_string(t.text)+",\"file_offset\":"+std::to_string(t.file_offset)+"}";
    };
    auto thunk=[](const std::optional<Thunk>& t) {
        return t ? "{\"rva\":"+std::to_string(t->rva)+",\"file_offset\":"+std::to_string(t->file_offset)+
                   ",\"thunk_value\":"+std::to_string(t->value)+"}":"null";
    };
    std::ostringstream o;
    o<<"{\"status\":"<<listing::json_string(status)<<",\"offset\":"<<offset<<",\"limit\":"<<limit
     <<",\"next_offset\":"<<number(page.next_offset)<<",\"records\":[";
    bool comma=false;
    for (const auto& r:page.records) {
        if(comma)o<<',';
        comma=true;
        o<<"{\"library\":"<<text(r.library)<<",\"descriptor_rva\":"<<r.descriptor_rva
         <<",\"descriptor_file_offset\":"<<r.descriptor_file_offset<<",\"attributes\":"<<r.attributes
         <<",\"timestamp\":"<<r.timestamp<<",\"module_handle_rva\":"<<r.module
         <<",\"module_handle_file_offset\":"<<number(r.module_file)<<",\"lookup_rva\":"<<r.lookup.rva
         <<",\"lookup_file_offset\":"<<r.lookup.file_offset<<",\"lookup_value\":"<<r.lookup.value
         <<",\"iat_rva\":"<<r.iat.rva<<",\"iat_file_offset\":"<<r.iat.file_offset<<",\"iat_value\":"<<r.iat.value
         <<",\"bound\":"<<thunk(r.bound)<<",\"unload\":"<<thunk(r.unload)<<",\"ordinal\":"<<number(r.ordinal)
         <<",\"hint\":"<<number(r.hint)<<",\"hint_file_offset\":"<<number(r.hint_file)
         <<",\"name\":"<<(r.name?text(*r.name):"null")<<'}';
    }
    o<<"],\"diagnostic\":"<<(page.diagnostic.empty()?"null":listing::json_string(page.diagnostic))<<"}\n";
    return o.str();
}
}
