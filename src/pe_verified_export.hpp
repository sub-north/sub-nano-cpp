#pragma once
#include "snapshot_binding.hpp"
#include <cstddef>
#include <string>

// Internal gate, deliberately not an exposed command.
std::string pe_verified_export(snapshot::VerifiedBytes&& verified, uint64_t offset, size_t limit);
std::string pe_verified_import(snapshot::VerifiedBytes&& verified, uint64_t offset, size_t limit);
std::string pe_verified_delay(snapshot::VerifiedBytes&& verified, uint64_t offset, size_t limit);
std::string pe_verified_import_index(snapshot::VerifiedBytes&& verified, uint64_t offset, size_t limit);
