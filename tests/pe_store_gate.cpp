#include "../src/pe_verified_export.hpp"
#ifdef _WIN32
#include "../src/snapshot_windows.hpp"
#else
#include "../src/snapshot_posix.hpp"
#endif
#include <iostream>

#ifdef _WIN32
int wmain(int argc,wchar_t** argv) {
#else
int main(int argc,char** argv) {
#endif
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
