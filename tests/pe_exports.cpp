#include "../src/pe_export_json.hpp"
#include <cassert>
#include <iostream>
#include <map>
#include <utility>

struct Reader {
    std::map<uint64_t,uint32_t> cells{
        {116,10},{120,4},{124,3},{128,300},{132,400},{136,500},
        {300,1000},{304,0},{308,160},{312,1010},
        {400,600},{404,620},{408,630},{500,0},{502,0},{504,3}
    };
    uint64_t map(uint32_t rva, uint64_t) const { return rva; }
    uint32_t get32(uint64_t off) const { return cells.at(off); }
    uint16_t get16(uint64_t off) const { return uint16_t(cells.at(off)); }
    std::optional<uint64_t> target_file(uint32_t rva) const { return rva; }
    pe_exports::Text ascii(uint32_t rva, uint64_t bound) const {
        if (rva == 160) {
            assert(bound == 40);
            return {"other.destination",rva};
        }
        return {"named"+std::to_string(rva),rva};
    }
};

int main() {
    Reader image;
    pe_exports::Page first;
    pe_exports::scan(image,100,100,0,2,first);
    assert(first.records.size()==2 && first.next_offset==2);
    assert(first.records[0].ordinal==10 && first.records[1].ordinal==10);
    assert(first.records[0].name->text=="named600" && first.records[1].name->text=="named620");
    assert(first.records[0].name_pointer_file_offset==400);
    assert(first.records[1].name_ordinal_file_offset==502);
    pe_exports::Page second;
    pe_exports::scan(image,100,100,*first.next_offset,1,second);
    assert(second.records.size()==1 && second.next_offset==5);
    assert(second.records[0].ordinal==13 && second.records[0].target_file_offset==1010);
    pe_exports::Page third;
    pe_exports::scan(image,100,100,*second.next_offset,1,third);
    assert(third.records.size()==1 && !third.next_offset);
    assert(third.records[0].ordinal==12 && !third.records[0].name);
    assert(third.records[0].forwarder->text=="other.destination");
    assert(pe_exports::json(third,5,1,"complete") == R"({"status":"complete","offset":5,"limit":1,"next_offset":null,"records":[{"directory_file_offset":100,"ordinal":12,"address_table_file_offset":308,"name_pointer_file_offset":null,"name_ordinal_file_offset":null,"name":null,"target_rva":160,"target_file_offset":160,"forwarder":{"text":"other.destination","file_offset":160}}],"diagnostic":null})" "\n");
    std::cout << "PE export cursor: aliases, holes, ordinal-only forwarder, offsets passed\n";
}
