#pragma once

#include "elf.hpp"
#include <optional>

namespace detour {

constexpr std::size_t trampoline_reserve = 128;

std::uint32_t arm_adr(std::uint32_t word, Wide displacement);
std::uint32_t arm_imm(std::uint32_t word, Wide displacement, unsigned bits, unsigned shift);

struct Reference {
    enum class Kind { branch, address, page };
    Kind kind;
    std::uint64_t target;
    bool operator==(const Reference&) const = default;
};

struct Check {
    std::uint64_t va;
    Bytes bytes;
    std::optional<Reference> reference;
};

struct Detour {
    std::uint64_t entry;
    std::uint64_t patch;
    std::uint64_t resume;
    Bytes replacement;
    Bytes trampoline;
    std::vector<Check> checks;

    void verify(const Elf& output) const;
};

Detour relocate(const Elf& input, std::uint64_t entry, std::uint64_t trampoline,
                std::uint64_t hook, bool allow_unwind_overlap);

} // namespace detour
