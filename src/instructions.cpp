#include "instructions.hpp"
#include "unwind.hpp"

#include <frida-gum.h>

#include <algorithm>
#include <array>
#include <limits>
#include <map>

// The pinned devkit exports these APIs but omits the relocator declarations
// from its amalgamated header. The relocators stay opaque across this boundary.
extern "C" {
struct GumX86Relocator;
GumX86Relocator* gum_x86_relocator_new(gconstpointer, GumX86Writer*);
void gum_x86_relocator_unref(GumX86Relocator*);
guint gum_x86_relocator_read_one(GumX86Relocator*, const cs_insn**);
gboolean gum_x86_relocator_write_one_no_label(GumX86Relocator*);
struct GumArm64Relocator;
GumArm64Relocator* gum_arm64_relocator_new(gconstpointer, GumArm64Writer*);
void gum_arm64_relocator_unref(GumArm64Relocator*);
guint gum_arm64_relocator_read_one(GumArm64Relocator*, const cs_insn**);
gboolean gum_arm64_relocator_write_one(GumArm64Relocator*);
}

namespace detour {
namespace {

using Kind = Reference::Kind;
enum class Form { copy, rip, x86_jump, x86_call, x86_cond, x86_loop,
                  arm_branch, arm_cond19, arm_cond14, arm_adr, arm_adrp, arm_literal };

struct Instruction {
    Bytes bytes;
    std::uint64_t va;
    unsigned id;
    Form form = Form::copy;
    std::optional<Reference> reference;
    unsigned field = 0;
    unsigned access_size = 1;
};

std::int64_t signed_field(std::uint64_t value, unsigned bits) {
    const auto sign = std::uint64_t{1} << (bits - 1);
    return static_cast<std::int64_t>(value ^ sign) - static_cast<std::int64_t>(sign);
}

std::uint64_t target_va(Wide target) {
    if (target < 0 || target > UINT64_MAX)
        fail("PC-relative reference is outside the ELF address space");
    return static_cast<std::uint64_t>(target);
}

bool in_group(const cs_insn& insn, unsigned group) {
    const auto groups = std::span(insn.detail->groups, insn.detail->groups_count);
    return std::ranges::find(groups, group) != groups.end();
}

void decode_x86(Instruction& result, const cs_insn& insn) {
    const auto& x86 = insn.detail->x86;
    const auto next = add(insn.address, insn.size);
    const auto branch = [&](Form form, unsigned field) {
        if (!x86.op_count || x86.operands[0].type != X86_OP_IMM)
            fail("Gum could not resolve x86-64 relative branch at " + hex(insn.address));
        result.form = form;
        result.field = field;
        result.reference = Reference{Kind::branch, static_cast<std::uint64_t>(x86.operands[0].imm)};
    };
    const auto first = insn.bytes[0];
    if ((first == 0xe8 || first == 0xe9) && insn.size == 5)
        branch(first == 0xe8 ? Form::x86_call : Form::x86_jump, 0);
    else if (first == 0xeb && insn.size == 2)
        branch(Form::x86_jump, 0);
    else if (first >= 0x70 && first <= 0x7f && insn.size == 2)
        branch(Form::x86_cond, first & 15U);
    else if (first == 0x0f && insn.size == 6 && (insn.bytes[1] & 0xf0) == 0x80)
        branch(Form::x86_cond, insn.bytes[1] & 15U);
    else if ((insn.size == 2 && first >= 0xe0 && first <= 0xe3) ||
             (insn.size == 3 && first == 0x67 && insn.bytes[1] >= 0xe0 && insn.bytes[1] <= 0xe3))
        branch(Form::x86_loop, 0);
    else if (in_group(insn, CS_GRP_BRANCH_RELATIVE) || insn.id == X86_INS_XBEGIN)
        fail("unsupported x86-64 relative control instruction at " + hex(insn.address));

    for (const auto& operand : std::span(x86.operands, x86.op_count)) {
        if (operand.type != X86_OP_MEM)
            continue;
        if (operand.mem.base == X86_REG_EIP)
            fail("32-bit EIP-relative addressing is unsupported at " + hex(insn.address));
        if (operand.mem.base == X86_REG_RIP) {
            if (result.reference || x86.encoding.disp_size != 4 || !x86.encoding.disp_offset)
                fail("unsupported RIP-relative operand at " + hex(insn.address));
            result.form = Form::rip;
            result.field = x86.encoding.disp_offset;
            result.reference = Reference{Kind::address, target_va(Wide{next} + operand.mem.disp)};
            if (insn.id != X86_INS_LEA)
                result.access_size = std::max(1U, static_cast<unsigned>(operand.size));
        }
    }
}

void decode_arm(Instruction& result, const cs_insn& insn) {
    const auto word = read<std::uint32_t>(result.bytes, 0);
    const auto pc = Wide{insn.address};
    const auto set = [&](Form form, Kind kind, Wide target) {
        result.form = form;
        result.reference = Reference{kind, target_va(target)};
    };
    if ((word & 0x1f000000U) == 0x10000000U) {
        const auto delta = signed_field(((word >> 3) & 0x1ffffcU) | ((word >> 29) & 3U), 21);
        if (word >> 31)
            set(Form::arm_adrp, Kind::page, Wide{insn.address & ~4095ULL} + Wide{delta} * 4096);
        else
            set(Form::arm_adr, Kind::address, pc + delta);
    } else if ((word & 0x3b000000U) == 0x18000000U) {
        set(Form::arm_literal, Kind::address, pc + signed_field((word >> 5) & 0x7ffffU, 19) * 4);
        const auto opc = word >> 30;
        if (word & (1U << 26))
            result.access_size = 4U << opc;
        else if (opc != 3) // PRFM carries an address and does not load a value.
            result.access_size = opc == 1 ? 8 : 4;
    } else if ((word & 0x7c000000U) == 0x14000000U) {
        set(Form::arm_branch, Kind::branch, pc + signed_field(word & 0x3ffffffU, 26) * 4);
    } else if ((word & 0xff000010U) == 0x54000000U || (word & 0x7e000000U) == 0x34000000U) {
        set(Form::arm_cond19, Kind::branch, pc + signed_field((word >> 5) & 0x7ffffU, 19) * 4);
    } else if ((word & 0x7e000000U) == 0x36000000U) {
        set(Form::arm_cond14, Kind::branch, pc + signed_field((word >> 5) & 0x3fffU, 14) * 4);
    } else if (in_group(insn, CS_GRP_BRANCH_RELATIVE) || (word & 0xff000010U) == 0x54000010U) {
        fail("unsupported AArch64 relative control instruction at " + hex(insn.address));
    }
}

class Decoder {
public:
    explicit Decoder(bool arm) : arm_(arm) {
        if (arm)
            cs_arch_register_arm64();
        else
            cs_arch_register_x86();
        if (cs_open(arm ? CS_ARCH_ARM64 : CS_ARCH_X86, arm ? CS_MODE_ARM : CS_MODE_64, &handle_) != CS_ERR_OK)
            fail("Gum Capstone cannot enable the requested architecture");
        if (cs_option(handle_, CS_OPT_DETAIL, CS_OPT_ON) != CS_ERR_OK || !(insn_ = cs_malloc(handle_))) {
            cs_close(&handle_);
            fail("cannot initialize Gum Capstone");
        }
    }
    ~Decoder() {
        cs_free(insn_, 1);
        cs_close(&handle_);
    }
    Decoder(const Decoder&) = delete;
    Decoder& operator=(const Decoder&) = delete;

    bool next(View bytes, std::uint64_t va) {
        auto* code = bytes.data();
        auto size = bytes.size();
        return cs_disasm_iter(handle_, &code, &size, &va, insn_);
    }

    const cs_insn& current() const { return *insn_; }

    Instruction instruction() const {
        Instruction result{Bytes(insn_->bytes, insn_->bytes + insn_->size), insn_->address,
                           insn_->id, Form::copy, std::nullopt, 0};
        if (arm_)
            decode_arm(result, *insn_);
        else
            decode_x86(result, *insn_);
        return result;
    }

private:
    bool arm_;
    csh handle_ = 0;
    cs_insn* insn_ = nullptr;
};

Bytes word_bytes(std::uint32_t word) {
    Bytes bytes(4);
    write(Mutable(bytes), 0, word);
    return bytes;
}

Bytes gum_instruction(bool arm, const Instruction& instruction, std::uint64_t destination) {
    alignas(16) std::array<std::uint8_t, 16> input{};
    alignas(16) std::array<std::uint8_t, 128> output{};
    std::ranges::copy(instruction.bytes, input.begin());
    const bool emit = instruction.form == Form::copy;
    const cs_insn* decoded = nullptr;
    unsigned consumed;
    unsigned emitted = 0;
    unsigned id = 0;
    if (arm) {
        GumArm64Writer writer;
        gum_arm64_writer_init(&writer, output.data());
        writer.pc = destination;
        auto* relocator = gum_arm64_relocator_new(input.data(), &writer);
        consumed = gum_arm64_relocator_read_one(relocator, &decoded);
        if (consumed)
            id = decoded->id;
        if (emit && consumed && gum_arm64_relocator_write_one(relocator))
            emitted = gum_arm64_writer_offset(&writer);
        gum_arm64_relocator_unref(relocator);
        gum_arm64_writer_clear(&writer);
    } else {
        GumX86Writer writer;
        gum_x86_writer_init(&writer, output.data());
        gum_x86_writer_set_target_cpu(&writer, GUM_CPU_AMD64);
        writer.pc = destination;
        auto* relocator = gum_x86_relocator_new(input.data(), &writer);
        consumed = gum_x86_relocator_read_one(relocator, &decoded);
        if (consumed)
            id = decoded->id;
        if (emit && consumed && gum_x86_relocator_write_one_no_label(relocator))
            emitted = gum_x86_writer_offset(&writer);
        gum_x86_relocator_unref(relocator);
        gum_x86_writer_clear(&writer);
    }
    if (consumed != instruction.bytes.size() || id != instruction.id)
        fail("Gum relocator disagreed on the instruction boundary at " + hex(instruction.va));
    if (emit && (emitted != instruction.bytes.size() ||
                 !std::ranges::equal(View(output).first(emitted), instruction.bytes)))
        fail("Gum rewrote an instruction without a verified static encoding at " + hex(instruction.va));
    return {output.begin(), output.begin() + emitted};
}

Bytes direct_branch(bool arm, bool call, std::uint64_t from, std::uint64_t to) {
    alignas(16) std::array<std::uint8_t, 32> buffer{};
    bool success;
    unsigned size;
    if (arm) {
        const auto delta = Wide{to} - from;
        if (delta % 4 || !fits_signed(delta / 4, 26))
            fail("AArch64 direct branch out of range from " + hex(from) + " to " + hex(to));
        GumArm64Writer writer;
        gum_arm64_writer_init(&writer, buffer.data());
        writer.pc = from;
        success = call ? gum_arm64_writer_put_bl_imm(&writer, to) :
                         gum_arm64_writer_put_b_imm(&writer, to);
        size = gum_arm64_writer_offset(&writer);
        gum_arm64_writer_clear(&writer);
    } else {
        if (!fits_signed(Wide{to} - from - 5, 32))
            fail("x86-64 direct branch out of range from " + hex(from) + " to " + hex(to));
        GumX86Writer writer;
        gum_x86_writer_init(&writer, buffer.data());
        gum_x86_writer_set_target_cpu(&writer, GUM_CPU_AMD64);
        writer.pc = from;
        if (!call && fits_signed(Wide{to} - from - 2, 8)) {
            // A fixed rel32 size keeps internal instruction mappings stable.
            Bytes jump{0xe9, 0, 0, 0, 0};
            write(Mutable(jump), 1, static_cast<std::uint32_t>(Wide{to} - from - 5));
            gum_x86_writer_put_bytes(&writer, jump.data(), static_cast<guint>(jump.size()));
            success = true;
        } else {
            success = call ? gum_x86_writer_put_call_address(&writer, to) :
                             gum_x86_writer_put_jmp_address(&writer, to);
        }
        size = gum_x86_writer_offset(&writer);
        gum_x86_writer_clear(&writer);
    }
    if (!success || size != (arm ? 4U : 5U))
        fail("Gum failed to emit a direct branch");
    return {buffer.begin(), buffer.begin() + size};
}

void verify_instruction(Decoder& decoder, const Check& check, View bytes) {
    if (!std::ranges::equal(bytes, check.bytes) || !decoder.next(bytes, check.va) ||
        decoder.current().size != bytes.size() || decoder.instruction().reference != check.reference)
        fail("instruction or reference verification failed at " + hex(check.va));
}

std::size_t output_size(const Instruction& instruction) {
    switch (instruction.form) {
    case Form::x86_jump:
    case Form::x86_call: return 5;
    case Form::x86_cond: return 6;
    case Form::x86_loop: return instruction.bytes.size() + 7;
    case Form::arm_cond19:
    case Form::arm_cond14: return 8;
    default: return instruction.bytes.size();
    }
}

bool landing(bool arm, const Instruction& instruction) {
    if (arm)
        return (read<std::uint32_t>(instruction.bytes, 0) & 0xffffff3fU) == 0xd503241fU;
    return instruction.bytes == Bytes{0xf3, 0x0f, 0x1e, 0xfa};
}

void relocate_one(Detour& result, Decoder& decoder, bool arm, const Instruction& instruction,
                  std::uint64_t pc, std::optional<Reference> reference) {
    const auto emit = [&](std::uint64_t va, Bytes bytes, std::optional<Reference> ref) {
        Check check{va, std::move(bytes), ref};
        verify_instruction(decoder, check, check.bytes);
        result.trampoline.insert(result.trampoline.end(), check.bytes.begin(), check.bytes.end());
        result.checks.push_back(std::move(check));
    };
    const auto gum = gum_instruction(arm, instruction, pc);
    auto bytes = instruction.bytes;
    const auto form = instruction.form;
    if (!reference) {
        emit(pc, gum, std::nullopt);
        return;
    }
    const auto target = reference->target;
    const auto delta = Wide{target} - pc;
    if ((form == Form::x86_call || (form == Form::arm_branch && instruction.id == ARM64_INS_BL)) &&
        instruction.reference->target == instruction.va + instruction.bytes.size())
        fail("call to the next instruction can materialize the original PC");

    switch (form) {
    case Form::rip: {
        const auto displacement = delta - bytes.size();
        if (!fits_signed(displacement, 32))
            fail("RIP-relative displacement out of range at " + hex(instruction.va));
        write(Mutable(bytes), instruction.field, static_cast<std::uint32_t>(displacement));
        break;
    }
    case Form::x86_jump:
    case Form::x86_call:
        bytes = direct_branch(false, form == Form::x86_call, pc, target);
        break;
    case Form::x86_cond:
        if (!fits_signed(delta - 6, 32))
            fail("x86-64 conditional branch out of range at " + hex(instruction.va));
        bytes = {0x0f, static_cast<std::uint8_t>(0x80U | instruction.field), 0, 0, 0, 0};
        write(Mutable(bytes), 2, static_cast<std::uint32_t>(delta - 6));
        break;
    case Form::x86_loop: {
        const auto fallthrough = pc + bytes.size();
        bytes.back() = 2;
        emit(pc, std::move(bytes), Reference{Kind::branch, fallthrough + 2});
        emit(fallthrough, {0xeb, 5}, Reference{Kind::branch, fallthrough + 7});
        emit(fallthrough + 2, direct_branch(false, false, fallthrough + 2, target), reference);
        return;
    }
    case Form::arm_branch:
        bytes = direct_branch(true, instruction.id == ARM64_INS_BL, pc, target);
        break;
    case Form::arm_cond19:
    case Form::arm_cond14: {
        auto word = read<std::uint32_t>(bytes, 0);
        if ((word & 0xff000010U) == 0x54000000U) {
            if ((word & 15U) >= 14)
                fail("AArch64 AL/NV conditional branch cannot be inverted");
            word ^= 1U;
        } else {
            word ^= 1U << 24;
        }
        emit(pc, word_bytes(arm_imm(word, 8, form == Form::arm_cond19 ? 19 : 14, 5)),
             Reference{Kind::branch, pc + 8});
        emit(pc + 4, direct_branch(true, false, pc + 4, target), reference);
        return;
    }
    case Form::arm_adr:
        bytes = word_bytes(arm_adr(read<std::uint32_t>(bytes, 0), delta));
        break;
    case Form::arm_adrp:
        bytes = word_bytes(arm_adr(read<std::uint32_t>(bytes, 0),
                                   Wide{target >> 12} - (pc >> 12)));
        break;
    case Form::arm_literal:
        bytes = word_bytes(arm_imm(read<std::uint32_t>(bytes, 0), delta, 19, 5));
        break;
    case Form::copy: fail("unexpected relocation form");
    }
    emit(pc, std::move(bytes), reference);
}

std::vector<Symbol> code_symbols(const Elf& input) {
    std::vector<Symbol> symbols;
    for (std::size_t i = 1; i < input.sections.size(); ++i) {
        if (input.sections[i].sh_type != SHT_SYMTAB && input.sections[i].sh_type != SHT_DYNSYM)
            continue;
        for (auto& symbol : input.symbols(i)) {
            if (symbol.elf.st_shndx < input.sections.size() && symbol.elf.st_shndx != SHN_UNDEF &&
                (input.sections[symbol.elf.st_shndx].sh_flags & SHF_EXECINSTR))
                symbols.push_back(std::move(symbol));
        }
    }
    return symbols;
}

bool executable(const Elf64_Shdr& section) {
    return (section.sh_flags & (SHF_ALLOC | SHF_EXECINSTR)) == (SHF_ALLOC | SHF_EXECINSTR);
}

void check_incoming(const Elf& input, Decoder& decoder, const std::vector<Symbol>& symbols,
                    const Detour& detour, const std::map<std::uint64_t, std::uint64_t>& relocated) {
    const auto alternate = [&](std::uint64_t target) {
        return target != detour.entry && target >= detour.patch && target < detour.resume;
    };
    if (alternate(input.header.e_entry))
        fail("ELF entry point targets the overwritten region");
    std::map<std::size_t, std::map<std::uint64_t, bool>> arm_markers;
    std::map<std::size_t, std::vector<std::uint64_t>> x86_entries;
    for (const auto& symbol : symbols) {
        const auto type = ELF64_ST_TYPE(symbol.elf.st_info);
        const auto va = symbol.elf.st_value;
        const bool mapping = input.arm() && (symbol.name == "$d" || symbol.name.starts_with("$d.") ||
                                             symbol.name == "$x" || symbol.name.starts_with("$x."));
        if (mapping)
            arm_markers[symbol.elf.st_shndx][va] = symbol.name[1] == 'x';
        if (!input.arm() && (type == STT_FUNC || type == STT_GNU_IFUNC))
            x86_entries[symbol.elf.st_shndx].push_back(va);
        if (!mapping && (type == STT_FUNC || type == STT_GNU_IFUNC ||
                         (type == STT_NOTYPE && ELF64_ST_BIND(symbol.elf.st_info) != STB_LOCAL)) &&
            alternate(va))
            fail("symbol " + symbol.name + " targets the overwritten region at " + hex(va));
    }
    for (std::size_t i = 1; i < input.sections.size(); ++i) {
        const auto& section = input.sections[i];
        if (!executable(section) || section.sh_size == 0)
            continue;
        const auto code = input.at(section.sh_addr, section.sh_size, PF_X);
        if (code.data() != input.content(i).data())
            fail("inconsistent executable section mapping");
        const auto limit = add(section.sh_addr, section.sh_size);
        const auto scan = [&](std::uint64_t start, std::uint64_t end) {
            for (auto va = start; va < end;) {
                if (!decoder.next(code.subspan(va - section.sh_addr, end - va), va)) {
                    va += input.arm() ? 4 : 1;
                    continue;
                }
                const auto size = decoder.current().size;
                std::optional<Reference> reference;
                try {
                    reference = decoder.instruction().reference;
                } catch (const std::runtime_error&) {
                    // Even unsupported relative instructions may expose an immediate target.
                    const auto& decoded = decoder.current();
                    if (in_group(decoded, CS_GRP_BRANCH_RELATIVE) || decoded.id == X86_INS_XBEGIN) {
                        if (input.arm()) {
                            const auto& detail = decoded.detail->arm64;
                            for (const auto& op : std::span(detail.operands, detail.op_count)) {
                                if (op.type == ARM64_OP_IMM)
                                    reference = Reference{Kind::branch, static_cast<std::uint64_t>(op.imm)};
                            }
                        } else {
                            const auto& detail = decoded.detail->x86;
                            if (detail.op_count && detail.operands[0].type == X86_OP_IMM)
                                reference = Reference{Kind::branch, static_cast<std::uint64_t>(detail.operands[0].imm)};
                        }
                    }
                }
                if (reference && reference->kind == Kind::branch &&
                    reference->target >= detour.patch && reference->target < detour.resume) {
                    if (!relocated.contains(reference->target))
                        fail("direct branch at " + hex(va) + " targets the middle of an instruction at " +
                             hex(reference->target));
                    if (alternate(reference->target) && (va < detour.patch || va >= detour.resume))
                        fail("direct branch at " + hex(va) + " enters the overwritten region at " +
                             hex(reference->target));
                }
                va += size;
            }
        };
        std::uint64_t start = section.sh_addr;
        bool is_code = true;
        if (const auto markers = arm_markers.find(i); markers != arm_markers.end()) {
            for (const auto& [va, next_is_code] : markers->second) {
                if (va < start || va > limit || va % 4)
                    fail("invalid AArch64 code/data mapping symbol");
                if (is_code)
                    scan(start, va);
                else if (start <= detour.entry && detour.entry < va)
                    fail("target is in an AArch64 data region");
                start = va;
                is_code = next_is_code;
            }
        }
        // Restart x86 decoding at known entry points after padding or embedded data.
        if (const auto entries = x86_entries.find(i); entries != x86_entries.end()) {
            auto& addresses = entries->second;
            std::ranges::sort(addresses);
            for (const auto va : addresses) {
                if (va > start && va < limit) {
                    scan(start, va);
                    start = va;
                }
            }
        }
        if (is_code)
            scan(start, limit);
        else if (start <= detour.entry && detour.entry < limit)
            fail("target is in an AArch64 data region");
    }
}

} // namespace

std::uint32_t arm_adr(std::uint32_t word, Wide displacement) {
    if (!fits_signed(displacement, 21))
        fail("AArch64 ADR/ADRP displacement out of range");
    const auto imm = static_cast<std::uint32_t>(displacement) & 0x1fffffU;
    return (word & ~0x60ffffe0U) | ((imm & 3U) << 29) | ((imm >> 2) << 5);
}

std::uint32_t arm_imm(std::uint32_t word, Wide displacement, unsigned bits, unsigned shift) {
    if (displacement % 4 || !fits_signed(displacement / 4, bits))
        fail("AArch64 PC-relative displacement out of range or unaligned");
    const auto mask = (std::uint32_t{1} << bits) - 1;
    return (word & ~(mask << shift)) | ((static_cast<std::uint32_t>(displacement / 4) & mask) << shift);
}

Detour relocate(const Elf& input, std::uint64_t entry, std::uint64_t trampoline,
                std::uint64_t hook, bool allow_unwind_overlap) {
    const bool arm = input.arm();
    if (arm && entry % 4)
        fail("AArch64 target VA is not instruction-aligned");
    input.mapping(entry, 1, PF_X);
    Decoder decoder(arm);
    const auto symbols = code_symbols(input);

    const auto section = std::ranges::find_if(input.sections, [&](const auto& candidate) {
        return executable(candidate) && contains(candidate.sh_addr, candidate.sh_size, entry);
    });
    if (section == input.sections.end())
        fail("target is outside a file-backed executable section");

    auto end = add(section->sh_addr, section->sh_size);
    auto start = section->sh_addr;
    for (const auto& symbol : symbols) {
        const auto& elf = symbol.elf;
        if (&input.sections[elf.st_shndx] != &*section || ELF64_ST_TYPE(elf.st_info) != STT_FUNC)
            continue;
        if (elf.st_value < entry && elf.st_size && contains(elf.st_value, elf.st_size, entry))
            fail("target VA lies inside function " + symbol.name + " rather than at its entry");
        if (elf.st_value == entry && elf.st_size)
            end = std::min(end, add(entry, elf.st_size));
        if (elf.st_value > entry)
            end = std::min(end, elf.st_value);
        if (elf.st_value <= entry)
            start = std::max(start, elf.st_value);
    }
    if (!arm) {
        while (start < entry) {
            if (!decoder.next(input.at(start, end - start, PF_X), start))
                fail("cannot establish x86-64 target instruction boundary");
            start += decoder.current().size;
        }
        if (start != entry)
            fail("x86-64 target VA is in the middle of an instruction");
    }

    const auto get = [&](std::uint64_t va) {
        if (va >= end || !decoder.next(input.at(va, end - va, PF_X), va))
            fail("target has too few complete instructions at " + hex(va));
        return decoder.instruction();
    };
    Detour result{entry, entry, entry, {}, {}, {}};
    std::vector<Instruction> instructions;
    const auto first = get(entry);
    if (arm && (first.id == ARM64_INS_PACIASP || first.id == ARM64_INS_PACIBSP))
        fail("AArch64 PAC entry can be an implicit BTI landing pad");
    if (landing(arm, first)) {
        result.patch += first.bytes.size();
        instructions.push_back(first);
    }
    result.resume = result.patch;
    const auto branch_size = arm ? 4U : 5U;
    while (result.resume - result.patch < branch_size) {
        auto instruction = get(result.resume);
        if (landing(arm, instruction))
            fail("displaced sequence contains an additional landing instruction");
        if ((!arm && (instruction.id == X86_INS_SYSCALL || instruction.id == X86_INS_SYSENTER ||
                      instruction.id == X86_INS_INT || instruction.id == X86_INS_INT1 ||
                      instruction.id == X86_INS_INT3)) ||
            (arm && (instruction.id == ARM64_INS_SVC || instruction.id == ARM64_INS_HVC ||
                     instruction.id == ARM64_INS_SMC || instruction.id == ARM64_INS_BRK)))
            fail("exception or system entry instruction cannot be relocated at " + hex(result.resume));
        result.resume += instruction.bytes.size();
        instructions.push_back(std::move(instruction));
    }
    const auto displaced = input.at(result.patch, result.resume - result.patch, PF_X);
    const auto offset = static_cast<std::uint64_t>(displaced.data() - input.bytes.data());
    const auto overlaps = [&](std::uint64_t table, std::uint64_t size) {
        return offset < add(table, size) && add(offset, displaced.size()) > table;
    };
    if (overlaps(0, sizeof(Elf64_Ehdr)) ||
        overlaps(input.header.e_phoff, input.header.e_phnum * sizeof(Elf64_Phdr)) ||
        overlaps(input.header.e_shoff, input.header.e_shnum * sizeof(Elf64_Shdr)))
        fail("entry detour would overlap ELF headers");

    std::map<std::uint64_t, std::uint64_t> relocated;
    auto cursor = trampoline;
    for (const auto& instruction : instructions) {
        relocated.emplace(instruction.va, cursor);
        cursor = add(cursor, output_size(instruction));
    }
    check_incoming(input, decoder, symbols, result, relocated);
    check_unwind(input, entry, result.resume, allow_unwind_overlap);
    input.check_runtime_relocations(result.patch, result.resume);
    for (const auto& instruction : instructions) {
        auto reference = instruction.reference;
        if (reference && reference->kind == Kind::branch && reference->target >= entry &&
            reference->target < result.resume) {
            const auto boundary = relocated.find(reference->target);
            if (boundary == relocated.end())
                fail("relative branch enters the middle of an overwritten instruction");
            reference->target = boundary->second;
        }
        if (reference && reference->kind == Kind::address && reference->target < result.resume &&
            Wide{reference->target} + instruction.access_size > result.patch)
            fail("PC-relative data reference points into overwritten bytes");
        relocate_one(result, decoder, arm, instruction, relocated.at(instruction.va), reference);
    }
    Check back{cursor, direct_branch(arm, false, cursor, result.resume),
               Reference{Kind::branch, result.resume}};
    verify_instruction(decoder, back, back.bytes);
    result.trampoline.insert(result.trampoline.end(), back.bytes.begin(), back.bytes.end());
    result.checks.push_back(std::move(back));
    if (result.trampoline.size() > trampoline_reserve)
        fail("trampoline exceeds its reserved space");
    const auto jump = direct_branch(arm, false, result.patch, hook);
    Check entry_check{result.patch, jump, Reference{Kind::branch, hook}};
    verify_instruction(decoder, entry_check, jump);
    result.checks.push_back(std::move(entry_check));
    result.replacement = jump;
    result.replacement.resize(result.resume - result.patch, 0x90);
    return result;
}

void Detour::verify(const Elf& output) const {
    Decoder decoder(output.arm());
    if (!std::ranges::equal(output.at(patch, replacement.size(), PF_X), replacement))
        fail("output entry patch verification failed");
    for (const auto& check : checks) {
        verify_instruction(decoder, check, output.at(check.va, check.bytes.size(), PF_X));
        if (check.reference && check.reference->kind == Kind::branch)
            output.mapping(check.reference->target, 1, PF_X);
    }
}

} // namespace detour
