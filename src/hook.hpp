#pragma once

#include "dynamic.hpp"

namespace detour {

struct Image {
    Placement placement;
    std::uint64_t trampoline;
    std::uint64_t hook;
    Bytes rx;
    Bytes rw;
    DynamicEdits dynamic;
};

Image link_hook(const Elf& input, const Elf& object, const std::string& entry,
                std::span<const Library> libraries);

} // namespace detour
