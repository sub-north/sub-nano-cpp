#include "decompiler.hpp"
#include "zip_listing.hpp"
#include "ar_listing.hpp"
#include "xa_catalog.hpp"
#include "macho_listing.hpp"
#include "elf_listing.hpp"
#include <charconv>
#include <cstdio>
#include <filesystem>
#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace {
using View = std::string_view;
struct Options {
    std::vector<const char*> operands;
    bool inspect = false;
    std::size_t limit = 100, offset = 0, max_bytes = 256 * 1024;
    std::uint64_t input_limit = 32ULL << 30;
};

template<class T> bool number(View value, T& target) {
    auto end = value.data() + value.size();
    auto [pos, error] = std::from_chars(value.data(), end, target);
    return error == std::errc{} && pos == end;
}

bool parse(int argc, char** argv, Options& opts) {
    std::set<View> seen;
    bool positional = false;
    for (int i = 2; i < argc; ++i) {
        View arg(argv[i]);
        if (positional || !arg.starts_with('-')) {
            opts.operands.push_back(argv[i]);
            continue;
        }
        if (arg == "--") { positional = true; continue; }
        auto sep = arg.find('=');
        View key = arg.substr(0, sep);
        if (!seen.insert(key).second) return false;
        if (opts.inspect && key != "--offset" && key != "--limit" && key != "--pe-detail") return false;
        if (key == "--pe-detail" || key == "--text" || key == "--no-pdb") {
            if (sep != View::npos || (key == "--pe-detail" && !opts.inspect)) return false;
            continue;
        }
        View value;
        if (sep != View::npos) value = arg.substr(sep + 1);
        else if (++i < argc && !View(argv[i]).starts_with('-')) value = argv[i];
        else return false;
        if (value.empty()) return false;
        if (key == "--offset") {
            if (!number(value,opts.offset)) return false;
        } else if (opts.inspect && key == "--limit") {
            if (!number(value,opts.limit)) return false;
        } else if (key == "--max-bytes") {
            if (!number(value,opts.max_bytes) || !opts.max_bytes || opts.max_bytes > 1048576) return false;
        } else if (key == "--max-input-bytes") {
            if (!number(value,opts.input_limit)) return false;
        } else if (key == "--budget-ms") {
            // Compatibility: this backend does not build a persistent index.
            std::uint64_t budget;
            if (!number(value,budget)) return false;
        } else if (key != "--store") return false;
    }
    return opts.operands.size() == (opts.inspect ? 1u : 2u);
}

// Zword onecall.rs: count newline bytes and keep an oversized first line
// so clients requesting one byte at a time can always make progress.
bool page(View& text, const Options& opts) {
    for (std::size_t i = 0; i < opts.offset; ++i) {
        auto nl = text.find('\n');
        if (nl == View::npos) return false;
        text.remove_prefix(nl + 1);
    }
    std::size_t end = 0;
    while (end < text.size()) {
        auto nl = text.find('\n',end);
        auto next = nl == View::npos ? text.size() : nl + 1;
        if (end && next > opts.max_bytes) break;
        end = next;
    }
    text = text.substr(0,end);
    return true;
}
}

int main(int argc, char** argv) try {
    const auto command = std::filesystem::path(argv[0]).stem().string();
    if (argc >= 2 && (View(argv[1]) == "--help" || View(argv[1]) == "-h" ||
        ((View(argv[1]) == "decompile" || View(argv[1]) == "inspect" || View(argv[1]) == "inspect-xa-audio") && argc == 3 && View(argv[2]) == "--help"))) {
        std::printf("Usage: %s decompile <PE> <FUNCTION> [--text] [--offset LINES] "
                    "[--max-bytes BYTES] [--max-input-bytes BYTES]\n"
                    "Compatibility only: --no-pdb --budget-ms MS --store PATH (no index)\n",command.c_str());
        std::printf("       %s inspect <ZIP32-ar-ELF-MH_OBJECT> [--offset INDEX] [--limit COUNT]\n",command.c_str());
        std::printf("       %s inspect-xa-audio <PATH>\n",command.c_str());
        return 0;
    }
    if (argc>=2 && View(argv[1])=="inspect-xa-audio") {
        const bool escaped=argc==4 && View(argv[2])=="--";
        if (!escaped && (argc!=3 || View(argv[2]).starts_with('-'))) {
            std::fputs("usage: inspect-xa-audio <PATH>\n",stderr);
            return 2;
        }
        std::string catalog;
        int status=xa::inspect(argv[escaped?3:2],catalog);
        if (std::fwrite(catalog.data(),1,catalog.size(),stdout)!=catalog.size() || std::fflush(stdout)) return 1;
        return status;
    }
    Options opts;
    opts.inspect = argc >= 2 && View(argv[1]) == "inspect";
    if (argc < 2 || (!opts.inspect && View(argv[1]) != "decompile") || !parse(argc,argv,opts)) {
        std::fprintf(stderr,"Usage: %s decompile <PE> <FUNCTION> [options]; see --help\n",command.c_str());
        return 2;
    }
    std::string text;
    if (opts.inspect) {
        auto path = opts.operands[0];
        std::ifstream input(path,std::ios::binary);
        auto magic = listing::read_at(input,0,4);
        if (magic == "\177ELF")
            text = elf_listing::inspect(path,opts.offset,opts.limit);
        else if (magic == "\xcf\xfa\xed\xfe")
            text = macho_listing::inspect(path,opts.offset,opts.limit);
        else if (magic == "!<ar" || magic == "!<th")
            text = ar_listing::inspect(path,opts.offset,opts.limit);
        else
            text = listing::inspect(path,opts.offset,opts.limit);
    }
    else if (!subnano_cpp_text(opts.operands[0],opts.operands[1],text,opts.input_limit)) {
        std::fprintf(stderr,"subnano-cpp: could not decompile %s\n",opts.operands[1]);
        return 1;
    }
    View result(text);
    if (!opts.inspect && !page(result,opts)) {
        std::fputs("line offset is beyond the end of the artifact\n",stderr);
        return 1;
    }
    if (std::fwrite(result.data(),1,result.size(),stdout) != result.size() || std::fflush(stdout)) {
        std::fputs("could not write pseudocode\n",stderr);
        return 1;
    }
    return 0;
} catch (const std::exception&) {
    std::fputs("subnano-cpp: input or output error\n",stderr);
    return 1;
}
