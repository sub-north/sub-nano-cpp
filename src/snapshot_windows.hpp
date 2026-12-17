#pragma once
// Private Windows candidate. This is deliberately not a production CLI backend.
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <bcrypt.h>
#include "snapshot_binding.hpp"
#include <filesystem>
#include <limits>

namespace snapshot::win {
class Handle {
    HANDLE h;
public:
    explicit Handle(HANDLE handle) : h(handle) {}
    Handle(const Handle&) = delete;
    Handle(Handle&& other) noexcept : h(std::exchange(other.h,INVALID_HANDLE_VALUE)) {}
    ~Handle() { if (valid()) CloseHandle(h); }
    bool valid() const { return h!=INVALID_HANDLE_VALUE; }
    HANDLE get() const { return h; }
};
inline std::string sha256(const std::vector<uint8_t>& bytes) {
    struct Algorithm {
        BCRYPT_ALG_HANDLE h{};
        ~Algorithm() { if (h) BCryptCloseAlgorithmProvider(h,0); }
    } algorithm;
    unsigned char digest[32]{};
    if (bytes.size()>std::numeric_limits<ULONG>::max() ||
        BCryptOpenAlgorithmProvider(&algorithm.h,BCRYPT_SHA256_ALGORITHM,nullptr,0)<0 ||
        BCryptHash(algorithm.h,nullptr,0,const_cast<PUCHAR>(bytes.data()),static_cast<ULONG>(bytes.size()),
                   digest,static_cast<ULONG>(sizeof digest))<0)
        throw std::runtime_error("snapshot SHA-256 failed");
    std::string out;
    for (unsigned value : digest) {
        out += "0123456789abcdef"[value>>4];
        out += "0123456789abcdef"[value&15];
    }
    return out;
}
inline Handle open_plain(const std::filesystem::path& path,bool directory) {
    const DWORD access=directory ? FILE_READ_ATTRIBUTES : GENERIC_READ;
    Handle handle(CreateFileW(path.c_str(),access,FILE_SHARE_READ,nullptr,OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT | (directory ? FILE_FLAG_BACKUP_SEMANTICS : 0),nullptr));
    if (!handle.valid()) throw std::runtime_error("snapshot open failed");
    FILE_ATTRIBUTE_TAG_INFO attributes{};
    if (!GetFileInformationByHandleEx(handle.get(),FileAttributeTagInfo,&attributes,sizeof attributes) ||
        GetFileType(handle.get())!=FILE_TYPE_DISK ||
        (attributes.FileAttributes&FILE_ATTRIBUTE_REPARSE_POINT) ||
        bool(attributes.FileAttributes&FILE_ATTRIBUTE_DIRECTORY)!=directory)
        throw std::runtime_error("snapshot must be a plain disk entry");
    return handle;
}
class Buffer : public std::streambuf {
    HANDLE file;
    char buffer[65536];
public:
    explicit Buffer(HANDLE h):file(h) {}
    int_type underflow() override {
        DWORD count=0;
        if (!ReadFile(file,buffer,sizeof buffer,&count,nullptr))
            throw std::runtime_error("snapshot read failed");
        if (!count) return traits_type::eof();
        setg(buffer,buffer,buffer+count);
        return traits_type::to_int_type(*gptr());
    }
};
// A trusted local store root is required; regular Windows paths only. Keep
// each ancestor handle open without delete/write sharing while hashing.
// This is not a general handle-relative Windows name resolver.
inline VerifiedBytes read_candidate(const std::filesystem::path& trusted_root,
    const Id& id,std::wstring_view leaf,uint64_t limit) {
    if (leaf!=L"input.bin" && !(leaf.starts_with(L"input-") && leaf.ends_with(L".bin")))
        throw std::invalid_argument("not a snapshot filename");
    if (leaf.find_first_of(L"/\\:")!=leaf.npos || leaf.find(L'\0')!=leaf.npos)
        throw std::invalid_argument("not a plain snapshot filename");
    const auto drive=trusted_root.root_name().native();
    if (!trusted_root.is_absolute() || drive.size()!=2 || drive[1]!=L':' ||
        GetDriveTypeW(trusted_root.root_path().c_str())!=DRIVE_FIXED)
        throw std::invalid_argument("snapshot root must be on a fixed local drive");
    std::vector<Handle> guarded;
    auto path=trusted_root.root_path();
    for (const auto& component : trusted_root.relative_path()) {
        const auto& part=component.native();
        if (part.empty() || part==L"." || part==L".." || part.back()==L'.' || part.back()==L' ' ||
            part.find_first_of(L":/\\")!=part.npos || part.find(L'\0')!=part.npos)
            throw std::invalid_argument("snapshot root is not canonical");
        path/=component;
        guarded.push_back(open_plain(path,true));
    }
    for (const auto& component : {std::string("objects"),id.hex().substr(0,2),id.hex()}) {
        path/=component;
        guarded.push_back(open_plain(path,true));
    }
    auto file=open_plain(path/std::filesystem::path(leaf),false);
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(file.get(),&size) || size.QuadPart<0 || uint64_t(size.QuadPart)>limit)
        throw std::runtime_error("snapshot exceeds input size limit");
    Buffer buffer(file.get());
    std::istream input(&buffer);
    return VerifiedBytes::load(input,id,limit,sha256);
}
}
