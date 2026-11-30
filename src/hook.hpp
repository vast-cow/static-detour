#pragma once

#include "elf.hpp"

namespace detour {

struct Image {
    Placement placement;
    std::uint64_t trampoline;
    std::uint64_t hook;
    Bytes rx;
    Bytes rw;
};

Image link_hook(const Elf& input, const Elf& object, const std::string& entry);

} // namespace detour
