#pragma once

#include "elf.hpp"

namespace detour {

void check_unwind(const Elf& input, std::uint64_t start, std::uint64_t end);

} // namespace detour
