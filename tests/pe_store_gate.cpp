#include "../src/pe_verified_export.hpp"
#ifdef _WIN32
#include "../src/snapshot_windows.hpp"
#else
#include "../src/snapshot_posix.hpp"
#endif
#include <iostream>

#include "../src/zip_listing.hpp"
#include "../src/macho_view_bytes.hpp"
#include <charconv>
#include <set>

namespace {
snapshot::VerifiedBytes held(const std::filesystem::path& root,const snapshot::Id& id) {
#ifdef _WIN32
    return snapshot::win::resolve(root,id,104857600);
#else
    return snapshot::posix::resolve(root,id,104857600);
#endif
}
template<class Char>
int pinned_read(int argc,Char** argv) {
    std::filesystem::path store=".zword";
    std::string digest;
    uint64_t offset=0;
    const auto command=std::filesystem::path(argv[1]);
    size_t limit=command=="macho-slice-bytes" ? 4096 : 32;
    bool literal=false;
    std::set<std::string> seen;
    auto usage=[] {
        std::cerr<<"usage: pe-imports|pe-delay-imports|pe-exports|macho-slice-bytes <binary_id> [--offset N] [--limit N] [--store PATH]\n";
        return 2;
    };
    auto number=[](const std::string& word,auto& n) {
        auto result=std::from_chars(word.data(),word.data()+word.size(),n);
        return result.ec==std::errc() && result.ptr==word.data()+word.size();
    };
    try {
        for (int i=2;i<argc;++i) {
            const std::filesystem::path arg(argv[i]);
            const auto ascii=arg.string();
            if (!literal && ascii=="--") {literal=true;continue;}
            if (!literal && ascii.starts_with('-')) {
                const auto equal=ascii.find('=');
                const auto key=ascii.substr(0,equal);
                if ((key!="--offset" && key!="--limit" && key!="--store") || !seen.insert(key).second)
                    return usage();
                const bool split=equal==std::string::npos;
                if (split && (i+1>=argc || std::filesystem::path(argv[i+1]).string().starts_with('-')))
                    return usage();
                const auto value=split ? std::filesystem::path(argv[++i]) :
                                         std::filesystem::path(arg.native().substr(equal+1));
                if (value.empty()) return usage();
                if (key=="--store") store=value;
                else if (key=="--offset" ? !number(value.string(),offset) : !number(value.string(),limit))
                    return usage();
            } else {
                if (!digest.empty() || ascii.empty()) return usage();
                digest=ascii;
            }
        }
        if (digest.empty()) return usage();
        auto verified=held(std::filesystem::absolute(store),snapshot::Id::parse(digest));
        if (command=="macho-slice-bytes") {
            auto view=macho_view::decode(verified);
            const auto parent=held(std::filesystem::absolute(store),view.parent);
            std::cout<<macho_view::bytes_json(parent,view.index,offset,limit);
            return !std::cout;
        }
        std::cout<<(command=="pe-imports" ? pe_verified_import(std::move(verified),offset,limit) :
                    command=="pe-delay-imports" ? pe_verified_delay(std::move(verified),offset,limit) :
                    pe_verified_export(std::move(verified),offset,limit));
        return !std::cout;
    } catch (const macho_view::UnsupportedObject& e) {
        std::cout<<"{\"status\":\"unsupported\",\"message\":"<<listing::json_string(e.what())<<"}\n";
        return 1;
    } catch (const std::exception& e) {
        std::cout<<"{\"status\":\"error\",\"message\":"<<listing::json_string(e.what())<<"}\n";
        return 1;
    }
}
}

#ifdef _WIN32
int wmain(int argc,wchar_t** argv) {
#else
int main(int argc,char** argv) {
#endif
    if (argc>1) {
        const auto command=std::filesystem::path(argv[1]);
        if (command=="fixture-macho-descriptor") {
            if (argc!=5) return 2;
            try {
                const auto root=std::filesystem::path(argv[2]);
                const auto id=snapshot::Id::parse(std::filesystem::path(argv[3]).string());
                const auto bytes=macho_view::encode_for_gate(held(root,id),
                    {id,std::stoull(std::filesystem::path(argv[4]).string())});
                constexpr char hex[]="0123456789abcdef";
                for (auto byte:bytes) std::cout<<hex[byte>>4]<<hex[byte&15];
                std::cout<<'\n';
                return !std::cout;
            } catch(const std::exception& e) {
                std::cerr<<e.what()<<'\n';
                return 1;
            }
        }
        if (command=="pe-imports" || command=="pe-delay-imports" || command=="pe-exports" || command=="macho-slice-bytes")
            return pinned_read(argc,argv);
    }
    if (argc!=5 && argc!=6) return 2;
    const bool imports=argc==6 && std::filesystem::path(argv[5])=="imports";
    const bool delay=argc==6 && std::filesystem::path(argv[5])=="delay-imports";
    const bool index=argc==6 && std::filesystem::path(argv[5])=="import-index";
    if (argc==6 && !imports && !delay && !index) return 2;
    try {
        const std::filesystem::path root(argv[1]);
        std::string hex;
        for (auto c : std::basic_string_view(argv[2])) {
            if (c < '0' || c > 'f') return 2;
            hex += char(c);
        }
        const auto id=snapshot::Id::parse(hex);
#ifdef _WIN32
        auto bytes=snapshot::win::resolve(root,id,104857600);
#else
        auto bytes=snapshot::posix::resolve(root,id,104857600);
#endif
        const auto offset=std::stoull(argv[3]), limit=std::stoull(argv[4]);
        std::cout << (index ? pe_verified_import_index(std::move(bytes),offset,limit)
                           : imports ? pe_verified_import(std::move(bytes),offset,limit)
                             : delay ? pe_verified_delay(std::move(bytes),offset,limit)
                                     : pe_verified_export(std::move(bytes),offset,limit));
        return !std::cout;
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
