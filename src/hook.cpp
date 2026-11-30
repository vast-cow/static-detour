#include "hook.hpp"
#include "instructions.hpp"

#include <LIEF/ELF/Relocation.hpp>

#include <algorithm>
#include <optional>

namespace detour {
namespace {

struct Slot {
    bool writable;
    std::uint64_t offset;
};

bool unwind_section(const std::string& name) {
    return name == ".eh_frame" || name.starts_with(".eh_frame.") ||
           name == ".debug_frame" || name.starts_with(".debug_frame.");
}

std::string relocation_name(bool arm, std::uint32_t type) {
    using R = LIEF::ELF::Relocation;
    const auto encoding = arm ? R::R_AARCH64 : R::R_X64;
    return "R_" + std::string(LIEF::ELF::to_string(static_cast<R::TYPE>(encoding | type))) +
           " (" + std::to_string(type) + ")";
}

void store_integer(Mutable bytes, std::uint64_t offset, unsigned bits, Wide value, bool sign) {
    if (sign ? !fits_signed(value, bits) : (value < 0 || value >= (Wide{1} << bits)))
        fail("relocation displacement or value out of range");
    switch (bits) {
    case 16: write(bytes, offset, static_cast<std::uint16_t>(value)); break;
    case 32: write(bytes, offset, static_cast<std::uint32_t>(value)); break;
    case 64: write(bytes, offset, static_cast<std::uint64_t>(value)); break;
    default: fail("invalid relocation field size");
    }
}

void x86_relocation(Mutable bytes, std::uint64_t offset, std::uint32_t type,
                    Wide absolute, Wide delta, std::int64_t addend, bool pie) {
    switch (type) {
    case R_X86_64_PC32:
    case R_X86_64_PLT32: store_integer(bytes, offset, 32, delta, true); return;
    case R_X86_64_PC64: store_integer(bytes, offset, 64, delta, true); return;
    case R_X86_64_64:
    case R_X86_64_32:
    case R_X86_64_32S:
        if (pie)
            fail("fixed absolute address in PIE");
        store_integer(bytes, offset, type == R_X86_64_64 ? 64 : 32, absolute,
                      type == R_X86_64_32S);
        return;
    case R_X86_64_REX_GOTPCRELX:
        if (addend != -4)
            fail("GOT load addend cannot be relaxed");
        // A 64-bit RIP-relative MOV from a GOT slot can become a same-size LEA.
        if (offset >= 3 && (bytes[offset - 3] & 0xf8) == 0x48 &&
            bytes[offset - 2] == 0x8b && (bytes[offset - 1] & 0xc7) == 0x05) {
            // A preceding segment or address-size override can change the load
            // address. Treat ambiguous legacy prefix bytes conservatively.
            for (auto prefix = offset - 3; prefix > 0;) {
                const auto byte = bytes[--prefix];
                if (byte == 0x64 || byte == 0x65 || byte == 0x67)
                    fail("GOT load prefix cannot be relaxed");
                if (byte != 0x26 && byte != 0x2e && byte != 0x36 && byte != 0x3e &&
                    byte != 0x66 && byte != 0xf0 && byte != 0xf2 && byte != 0xf3)
                    break;
            }
            bytes[offset - 2] = 0x8d;
            store_integer(bytes, offset, 32, delta, true);
            return;
        }
        break;
    default: break;
    }
    fail("unsupported static relocation");
}

void arm_relocation(Mutable bytes, std::uint64_t offset, std::uint32_t type,
                    Wide absolute, Wide delta, std::uint64_t place, bool pie) {
    switch (type) {
    case R_AARCH64_PREL16: store_integer(bytes, offset, 16, delta, true); return;
    case R_AARCH64_PREL32: store_integer(bytes, offset, 32, delta, true); return;
    case R_AARCH64_PREL64: store_integer(bytes, offset, 64, delta, true); return;
    case R_AARCH64_ABS16:
    case R_AARCH64_ABS32:
    case R_AARCH64_ABS64:
        if (pie)
            fail("fixed absolute address in PIE");
        store_integer(bytes, offset, type == R_AARCH64_ABS64 ? 64 :
                                     type == R_AARCH64_ABS32 ? 32 : 16, absolute, false);
        return;
    default: break;
    }
    if (place % 4 != 0)
        fail("unaligned AArch64 instruction relocation");
    const auto word = read<std::uint32_t>(bytes, offset);
    std::uint32_t patched = 0;
    unsigned scale = 0;
    switch (type) {
    case R_AARCH64_CALL26:
    case R_AARCH64_JUMP26: patched = arm_imm(word, delta, 26, 0); break;
    case R_AARCH64_CONDBR19:
    case R_AARCH64_LD_PREL_LO19: patched = arm_imm(word, delta, 19, 5); break;
    case R_AARCH64_TSTBR14: patched = arm_imm(word, delta, 14, 5); break;
    case R_AARCH64_ADR_PREL_LO21: patched = arm_adr(word, delta); break;
    case R_AARCH64_ADR_PREL_PG_HI21:
    case R_AARCH64_ADR_PREL_PG_HI21_NC:
        patched = arm_adr(word, (absolute >> 12) - (place >> 12));
        break;
    case R_AARCH64_LDST128_ABS_LO12_NC: ++scale; [[fallthrough]];
    case R_AARCH64_LDST64_ABS_LO12_NC: ++scale; [[fallthrough]];
    case R_AARCH64_LDST32_ABS_LO12_NC: ++scale; [[fallthrough]];
    case R_AARCH64_LDST16_ABS_LO12_NC: ++scale; [[fallthrough]];
    case R_AARCH64_LDST8_ABS_LO12_NC:
    case R_AARCH64_ADD_ABS_LO12_NC: {
        const auto low = static_cast<std::uint32_t>(absolute) & 4095U;
        if (low % (1U << scale))
            fail("misaligned low-12 relocation");
        patched = (word & ~(4095U << 10)) | ((low >> scale) << 10);
        break;
    }
    default: fail("unsupported static relocation");
    }
    write(bytes, offset, patched);
}

struct ImportSlot {
    std::uint64_t stub_offset;
    std::uint64_t got_offset;
    bool got_bound = false;
    bool stub_written = false;
};

void write_import_stub(bool arm, Mutable rx, std::uint64_t offset,
                       std::uint64_t stub, std::uint64_t got) {
    if (arm) {
        // adrp x16, GOT page; ldr x16, [x16, GOT low12]; br x16
        write(rx, offset, arm_adr(0x90000010, Wide{got >> 12} - (stub >> 12)));
        write(rx, offset + 4, 0xf9400210U | (static_cast<std::uint32_t>(got & 4095) / 8 << 10));
        write(rx, offset + 8, 0xd61f0200U);
    } else {
        // jmp *disp32(%rip)
        write(rx, offset, std::uint16_t{0x25ff});
        store_integer(rx, offset + 2, 32, Wide{got} - (Wide{stub} + 6), true);
    }
}

void external_relocation(Image& image, DynamicImports& dynamic, bool arm, const Import& import,
                         ImportSlot& storage, Slot slot, Mutable destination, const Elf64_Rela& rel) {
    const auto type = ELF64_R_TYPE(rel.r_info);
    const auto place = add(add(slot.writable ? image.placement.rw_va : image.placement.rx_va,
                               slot.offset), rel.r_offset);
    if (type == static_cast<unsigned>(arm ? R_AARCH64_ABS64 : R_X86_64_64)) {
        if (!slot.writable || place % alignof(Elf64_Addr))
            fail("external address relocation requires an aligned writable field");
        slice(destination, rel.r_offset, sizeof(Elf64_Addr));
        dynamic.bind(import, place, false, rel.r_addend);
        return;
    }

    const bool branch = arm ? (type == R_AARCH64_CALL26 || type == R_AARCH64_JUMP26) :
                              type == R_X86_64_PLT32;
    const bool got_reference = arm ? (type == R_AARCH64_ADR_GOT_PAGE || type == R_AARCH64_LD64_GOT_LO12_NC) :
        (type == R_X86_64_GOTPCREL || type == R_X86_64_GOTPCRELX || type == R_X86_64_REX_GOTPCRELX);
    const bool indirect_branch = !arm && got_reference && rel.r_offset >= 2 &&
        rel.r_offset <= destination.size() && destination[rel.r_offset - 2] == 0xff &&
        ((destination[rel.r_offset - 1] & 0xc7U) == 0x05U) &&
        ((destination[rel.r_offset - 1] & 0x38U) == 0x10U ||
         (destination[rel.r_offset - 1] & 0x38U) == 0x20U);
    if ((branch || indirect_branch) && import.symbol.kind != ImportKind::function)
        fail("external symbol ABI mismatch: branch to a data symbol");
    if (!branch && !got_reference)
        fail("unsupported external relocation; use a PIC call or GOT reference");
    if (rel.r_addend != (arm ? 0 : -4))
        fail("unsupported external branch or GOT relocation addend");

    const auto got = add(image.placement.rw_va, storage.got_offset);
    if (!storage.got_bound) {
        dynamic.bind(import, got, true);
        storage.got_bound = true;
    }
    auto value = got;
    if (branch) {
        value = add(image.placement.rx_va, storage.stub_offset);
        if (!storage.stub_written) {
            write_import_stub(arm, image.rx, storage.stub_offset, value, got);
            storage.stub_written = true;
        }
    }
    const auto delta = Wide{value} + rel.r_addend - place;
    if (arm) {
        auto encoding = static_cast<std::uint32_t>(type);
        if (type == R_AARCH64_ADR_GOT_PAGE)
            encoding = R_AARCH64_ADR_PREL_PG_HI21;
        else if (type == R_AARCH64_LD64_GOT_LO12_NC)
            encoding = R_AARCH64_LDST64_ABS_LO12_NC;
        arm_relocation(destination, rel.r_offset, encoding, value, delta, place, true);
    } else {
        store_integer(destination, rel.r_offset, 32, delta, true);
    }
}

bool external(const Symbol& symbol) {
    return symbol.elf.st_shndx == SHN_UNDEF && symbol.name != "detour_original" &&
           symbol.name != "_GLOBAL_OFFSET_TABLE_" && !symbol.name.empty();
}

} // namespace

Image link_hook(const Elf& input, const Elf& object, const std::string& entry,
                std::span<const Library> libraries) {
    if (input.header.e_machine != object.header.e_machine)
        fail("hook object architecture differs from input");
    if (entry == "detour_original")
        fail("detour_original is reserved for the trampoline");

    bool writable = false;
    std::uint64_t max_alignment = 16;
    std::vector<std::optional<Slot>> slots(object.sections.size());
    std::vector<std::vector<Symbol>> symbol_tables(object.sections.size());
    for (std::size_t i = 1; i < object.sections.size(); ++i) {
        const auto& section = object.sections[i];
        const auto name = object.name(i);
        if (section.sh_flags & SHF_TLS)
            fail("hook TLS is unsupported (" + name + ")");
        if (section.sh_type == SHT_PREINIT_ARRAY || section.sh_type == SHT_INIT_ARRAY ||
            section.sh_type == SHT_FINI_ARRAY || name.starts_with(".ctors") ||
            name.starts_with(".dtors") || name == ".init" || name == ".fini")
            fail("hook dynamic initialization or finalization is unsupported (" + name + ")");
        if (name.starts_with(".gcc_except_table") || name.starts_with(".ARM.exidx") ||
            name.starts_with(".ARM.extab"))
            fail("hook exception propagation is unsupported (" + name + ")");

        if (section.sh_type == SHT_SYMTAB)
            symbol_tables[i] = object.symbols(i);
        if (!(section.sh_flags & SHF_ALLOC) || unwind_section(name) || section.sh_size == 0)
            continue;
        if ((section.sh_type != SHT_PROGBITS && section.sh_type != SHT_NOBITS) ||
            (section.sh_flags & (SHF_COMPRESSED | SHF_LINK_ORDER)) ||
            ((section.sh_flags & SHF_EXECINSTR) &&
             (section.sh_flags & SHF_WRITE || section.sh_type == SHT_NOBITS)))
            fail("unsupported allocatable hook section " + name);
        max_alignment = std::max(max_alignment, section.sh_addralign);
        const bool writeable_section = section.sh_flags & SHF_WRITE;
        writable |= writeable_section;
        slots[i] = Slot{writeable_section, 0};
    }

    std::map<std::string, ImportSlot> imports;
    if (!libraries.empty()) {
        for (const auto& table : symbol_tables)
            for (const auto& symbol : table)
                if (external(symbol))
                    imports.try_emplace(symbol.name, ImportSlot{});
    }

    // Reserve the trampoline first so its address is independent of hook section sizes.
    const auto initial = plan(input, 0, writable || !imports.empty(), max_alignment);
    const auto trampoline_offset = align(initial.table_size, 16);
    std::uint64_t rx_size = trampoline_offset + trampoline_reserve;
    std::uint64_t rw_size = 0;
    for (std::size_t i = 1; i < slots.size(); ++i) {
        if (auto& slot = slots[i]) {
            const auto& section = object.sections[i];
            auto& cursor = slot->writable ? rw_size : rx_size;
            slot->offset = align(cursor, std::max<std::uint64_t>(1, section.sh_addralign));
            cursor = add(slot->offset, section.sh_size);
        }
    }
    for (auto& [name, storage] : imports) {
        storage.stub_offset = align(rx_size, 4);
        rx_size = add(storage.stub_offset, 12);
        storage.got_offset = align(rw_size, alignof(Elf64_Addr));
        rw_size = add(storage.got_offset, sizeof(Elf64_Addr));
    }
    if (add(rx_size, rw_size) > 64 * 1024 * 1024)
        fail("hook image exceeds the 64 MiB size limit");
    const auto placement = plan(input, rx_size, writable || !imports.empty(), max_alignment);
    Image image{placement, add(placement.rx_va, trampoline_offset), 0, Bytes(rx_size), Bytes(rw_size), {}};
    const auto section_va = [&](const Slot& slot) {
        return add(slot.writable ? placement.rw_va : placement.rx_va, slot.offset);
    };
    for (std::size_t i = 1; i < slots.size(); ++i) {
        if (slots[i] && object.sections[i].sh_type != SHT_NOBITS) {
            auto& buffer = slots[i]->writable ? image.rw : image.rx;
            std::ranges::copy(object.content(i),
                              buffer.begin() + static_cast<std::ptrdiff_t>(slots[i]->offset));
        }
    }

    bool found_entry = false;
    for (const auto& table : symbol_tables) {
        for (std::size_t j = 1; j < table.size(); ++j) {
            const auto& [symbol, name] = table[j];
            const auto type = ELF64_ST_TYPE(symbol.st_info);
            if (type == STT_TLS)
                fail("hook TLS symbol is unsupported: " + name);
            if (type == STT_GNU_IFUNC)
                fail("hook IFUNC is unsupported: " + name);
            if (symbol.st_shndx == SHN_COMMON)
                fail("hook COMMON symbol is unsupported (compile with -fno-common): " + name);
            if (symbol.st_shndx == SHN_UNDEF && name != "detour_original") {
                if (name.starts_with("_Unwind_") || name.starts_with("__cxa_") ||
                    name.find("personality") != std::string::npos)
                    fail("hook C++ runtime, dynamic initialization, or exception reference is unsupported: " +
                         name);
                // References receive the relocation type in the diagnostic below.
                continue;
            }
            if (name == "detour_original" && symbol.st_shndx != SHN_UNDEF)
                fail("hook defines reserved symbol detour_original");
            if (name != entry)
                continue;
            if (found_entry || type != STT_FUNC || symbol.st_shndx >= slots.size() ||
                !slots[symbol.st_shndx] ||
                !(object.sections[symbol.st_shndx].sh_flags & SHF_EXECINSTR) ||
                !contains(0, object.sections[symbol.st_shndx].sh_size, symbol.st_value,
                          std::max<std::uint64_t>(1, symbol.st_size)))
                fail("hook symbol must uniquely identify a function in an executable hook section: " + entry);
            image.hook = add(section_va(*slots[symbol.st_shndx]), symbol.st_value);
            if (object.arm() && image.hook % 4)
                fail("unaligned AArch64 hook symbol " + entry);
            found_entry = true;
        }
    }
    if (!found_entry)
        fail("missing hook function symbol " + entry);

    std::optional<DynamicImports> dynamic;
    for (std::size_t i = 1; i < object.sections.size(); ++i) {
        const auto& section = object.sections[i];
        if (section.sh_type != SHT_REL && section.sh_type != SHT_RELA)
            continue;
        if (section.sh_info == 0 || section.sh_info >= slots.size() || section.sh_link >= slots.size() ||
            symbol_tables[section.sh_link].empty())
            fail("invalid hook relocation section " + object.name(i));
        if (!slots[section.sh_info])
            continue;
        if (section.sh_type != SHT_RELA || section.sh_entsize != sizeof(Elf64_Rela) ||
            section.sh_size % sizeof(Elf64_Rela))
            fail("unsupported hook relocation encoding in " + object.name(i));
        const auto slot = *slots[section.sh_info];
        auto& buffer = slot.writable ? image.rw : image.rx;
        const auto destination = slice(Mutable(buffer), slot.offset, object.sections[section.sh_info].sh_size);
        const auto data = object.content(i);
        const auto& table = symbol_tables[section.sh_link];
        for (std::size_t offset = 0; offset < data.size(); offset += sizeof(Elf64_Rela)) {
            const auto rel = read<Elf64_Rela>(data, offset);
            const auto type = static_cast<std::uint32_t>(ELF64_R_TYPE(rel.r_info));
            const auto index = ELF64_R_SYM(rel.r_info);
            if (!type)
                continue;
            if (index >= table.size())
                fail("invalid hook relocation symbol index");
            const auto& [symbol, name] = table[index];
            try {
                if (const auto found = imports.find(name);
                    symbol.st_shndx == SHN_UNDEF && found != imports.end()) {
                    const auto import = resolve_import(libraries, table[index]);
                    if (!dynamic)
                        dynamic.emplace(input);
                    external_relocation(image, *dynamic, input.arm(), import, found->second, slot,
                                        destination, rel);
                    continue;
                }
                std::uint64_t value;
                if (symbol.st_shndx == SHN_UNDEF) {
                    if (name != "detour_original")
                        fail("unresolved external symbol (supply its provider with --link-library)");
                    value = image.trampoline;
                } else if (symbol.st_shndx == SHN_ABS) {
                    if (input.pie())
                        fail("absolute symbol in PIE");
                    value = symbol.st_value;
                } else {
                    if (symbol.st_shndx >= slots.size() || !slots[symbol.st_shndx] ||
                        !contains(0, object.sections[symbol.st_shndx].sh_size, symbol.st_value, 0))
                        fail("symbol does not belong to a placed hook section");
                    value = add(section_va(*slots[symbol.st_shndx]), symbol.st_value);
                }
                const auto place = add(section_va(slot), rel.r_offset);
                const auto absolute = Wide{value} + rel.r_addend;
                const auto delta = absolute - place;
                if (input.arm())
                    arm_relocation(destination, rel.r_offset, type, absolute, delta, place, input.pie());
                else
                    x86_relocation(destination, rel.r_offset, type, absolute, delta, rel.r_addend, input.pie());
            } catch (const std::runtime_error& error) {
                const auto label = !name.empty() ? name :
                    symbol.st_shndx < object.sections.size() ? object.name(symbol.st_shndx) : "<unnamed>";
                fail(relocation_name(input.arm(), type) + " for " + label + ": " + error.what());
            }
        }
    }
    for (const auto& table : symbol_tables) {
        for (std::size_t i = 1; i < table.size(); ++i) {
            const auto& name = table[i].name;
            // GCC may emit the synthetic GOT marker without any relocation using it.
            if (external(table[i])) {
                if (libraries.empty())
                    fail("unresolved external symbol " + name + " (supply its provider with --link-library)");
                resolve_import(libraries, table[i]);
            }
        }
    }
    if (dynamic)
        image.dynamic = dynamic->finish(image.rw, placement);
    return image;
}

} // namespace detour
