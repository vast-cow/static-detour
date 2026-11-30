#include "elf.hpp"

#include <LIEF/ELF.hpp>

#include <algorithm>
#include <bit>
#include <fstream>
#include <iomanip>
#include <limits>
#include <sstream>

namespace detour {

static_assert(std::endian::native == std::endian::little);

void fail(const std::string& message) { throw std::runtime_error(message); }

std::string hex(std::uint64_t value) {
    std::ostringstream output;
    output << "0x" << std::hex << value;
    return output.str();
}

std::uint64_t add(std::uint64_t left, std::uint64_t right) {
    if (right > UINT64_MAX - left)
        fail("ELF address or size overflow");
    return left + right;
}

std::uint64_t align(std::uint64_t value, std::uint64_t alignment) {
    if (!std::has_single_bit(alignment))
        fail("invalid ELF alignment");
    return add(value, alignment - 1) & ~(alignment - 1);
}

bool fits_signed(Wide value, unsigned bits) {
    const Wide limit = Wide{1} << (bits - 1);
    return value >= -limit && value < limit;
}

bool contains(std::uint64_t start, std::uint64_t length, std::uint64_t address,
              std::uint64_t size) {
    return address >= start && address - start <= length && size <= length - (address - start);
}

View slice(View data, std::uint64_t offset, std::uint64_t size) {
    if (!contains(0, data.size(), offset, size))
        fail("ELF range outside file or section");
    return data.subspan(offset, size);
}

Mutable slice(Mutable data, std::uint64_t offset, std::uint64_t size) {
    slice(View(data), offset, size);
    return data.subspan(offset, size);
}

Bytes read_file(const std::filesystem::path& path) {
    std::ifstream input(path, std::ios::binary | std::ios::ate);
    const auto size = input.tellg();
    if (size < 0)
        fail("cannot open " + path.string());
    Bytes bytes(static_cast<std::size_t>(size));
    input.seekg(0);
    if (!input.read(reinterpret_cast<char*>(bytes.data()), size))
        fail("cannot read " + path.string());
    return bytes;
}

std::string string_at(View strings, std::size_t offset) {
    if (offset >= strings.size())
        fail("invalid ELF string offset");
    const auto* start = reinterpret_cast<const char*>(strings.data() + offset);
    const auto* end = static_cast<const char*>(std::memchr(start, 0, strings.size() - offset));
    if (!end)
        fail("unterminated ELF string");
    return {start, end};
}

Elf::Elf(const Bytes& content, ElfKind kind) : bytes(content), header(read<Elf64_Ehdr>(bytes, 0)) {
    const bool object = kind == ElfKind::object;
    if (std::memcmp(header.e_ident, ELFMAG, SELFMAG) != 0 ||
        header.e_ident[EI_CLASS] != ELFCLASS64 || header.e_ident[EI_DATA] != ELFDATA2LSB ||
        header.e_ident[EI_VERSION] != EV_CURRENT || header.e_version != EV_CURRENT ||
        header.e_ehsize != sizeof(Elf64_Ehdr) ||
        (header.e_machine != EM_X86_64 && header.e_machine != EM_AARCH64))
        fail("expected a little-endian Linux x86-64 or AArch64 ELF64");
    if ((object && header.e_type != ET_REL) ||
        (kind == ElfKind::library && header.e_type != ET_DYN) ||
        (kind == ElfKind::executable && header.e_type != ET_EXEC && header.e_type != ET_DYN))
        fail(object ? "expected an ET_REL hook object" : kind == ElfKind::library ?
             "expected an ET_DYN shared library" : "expected an ET_EXEC or PIE input");
    if (header.e_shnum == 0 || header.e_shstrndx == SHN_UNDEF ||
        header.e_shstrndx >= header.e_shnum || header.e_shentsize != sizeof(Elf64_Shdr))
        fail("missing or unsupported ELF section table");
    slice(View(bytes), header.e_shoff, header.e_shnum * sizeof(Elf64_Shdr));
    for (std::size_t i = 0; i < header.e_shnum; ++i) {
        const auto section = read<Elf64_Shdr>(bytes, header.e_shoff + i * sizeof(Elf64_Shdr));
        if (section.sh_type != SHT_NOBITS)
            slice(View(bytes), section.sh_offset, section.sh_size);
        if (section.sh_addralign && !std::has_single_bit(section.sh_addralign))
            fail("invalid section alignment");
        add(section.sh_addr, section.sh_size);
        sections.push_back(section);
    }
    if (sections[header.e_shstrndx].sh_type != SHT_STRTAB)
        fail("invalid section name table");
    for (std::size_t i = 0; i < sections.size(); ++i)
        name(i);

    if (object ? header.e_phnum != 0 :
        (header.e_phnum == 0 || header.e_phnum == PN_XNUM || header.e_phentsize != sizeof(Elf64_Phdr)))
        fail("invalid or unsupported ELF program header table");
    if (header.e_phnum)
        slice(View(bytes), header.e_phoff, header.e_phnum * sizeof(Elf64_Phdr));
    std::size_t phdr_count = 0;
    for (std::size_t i = 0; i < header.e_phnum; ++i) {
        const auto segment = read<Elf64_Phdr>(bytes, header.e_phoff + i * sizeof(Elf64_Phdr));
        slice(View(bytes), segment.p_offset, segment.p_filesz);
        add(segment.p_vaddr, segment.p_memsz);
        programs.push_back(segment);
        if (segment.p_type == PT_PHDR)
            ++phdr_count;
        if (segment.p_type != PT_LOAD)
            continue;
        if (segment.p_filesz > segment.p_memsz ||
            ((segment.p_vaddr ^ segment.p_offset) & 4095) != 0 ||
            (segment.p_align > 1 && (!std::has_single_bit(segment.p_align) ||
              ((segment.p_vaddr ^ segment.p_offset) & (segment.p_align - 1)) != 0)))
            fail("invalid PT_LOAD mapping");
        if (!loads.empty() && segment.p_vaddr < add(loads.back().p_vaddr, loads.back().p_memsz))
            fail("overlapping or unordered PT_LOAD mappings");
        loads.push_back(segment);
    }
    if (!object && (loads.empty() || phdr_count > 1))
        fail("missing load mappings or duplicate PT_PHDR");

    parsed_ = LIEF::ELF::Parser::parse(bytes);
    if (!parsed_ || static_cast<unsigned>(parsed_->header().file_type()) != header.e_type ||
        static_cast<unsigned>(parsed_->header().machine_type()) != header.e_machine ||
        static_cast<unsigned>(parsed_->header().identity_data()) != ELFDATA2LSB ||
        parsed_->header().entrypoint() != header.e_entry)
        fail("LIEF rejected the ELF header");
    std::size_t i = 0;
    for (const auto& segment : parsed_->segments()) {
        if (!segment.is_load())
            continue;
        if (i == loads.size())
            fail("unexpected LIEF PT_LOAD mapping");
        const auto& checked = loads[i++];
        if (checked.p_vaddr != segment.virtual_address() || checked.p_offset != segment.file_offset() ||
            checked.p_filesz != segment.physical_size() || checked.p_memsz != segment.virtual_size() ||
            checked.p_flags != static_cast<unsigned>(segment.flags()) ||
            checked.p_align != segment.alignment())
            fail("LIEF PT_LOAD mapping differs from the file header");
    }
    if (i != loads.size())
        fail("LIEF omitted a PT_LOAD mapping");
    if (kind == ElfKind::executable) {
        mapping(header.e_entry, 1, PF_X);
        if (pie() && std::ranges::none_of(programs, [](const auto& p) { return p.p_type == PT_INTERP; })) {
            bool marked_pie = false;
            for (const auto& entry : parsed_->dynamic_entries()) {
                if (static_cast<std::int64_t>(entry.tag()) == DT_FLAGS_1 && (entry.value() & DF_1_PIE))
                    marked_pie = true;
            }
            if (!marked_pie)
                fail("ET_DYN input is missing a PIE executable marker");
        }
    }
}

Elf::~Elf() = default;

std::string Elf::name(std::size_t section) const {
    return string_at(content(header.e_shstrndx), sections.at(section).sh_name);
}

View Elf::content(std::size_t section) const {
    const auto& entry = sections.at(section);
    if (entry.sh_type == SHT_NOBITS)
        fail("NOBITS section has no file content");
    return slice(View(bytes), entry.sh_offset, entry.sh_size);
}

std::vector<Symbol> Elf::symbols(std::size_t section) const {
    const auto& entry = sections.at(section);
    if ((entry.sh_type != SHT_SYMTAB && entry.sh_type != SHT_DYNSYM) ||
        entry.sh_entsize != sizeof(Elf64_Sym) || entry.sh_size % sizeof(Elf64_Sym) ||
        entry.sh_link >= sections.size() || sections[entry.sh_link].sh_type != SHT_STRTAB)
        fail("invalid ELF symbol table");
    const auto strings = content(entry.sh_link);
    std::vector<Symbol> result;
    for (std::size_t offset = 0; offset < entry.sh_size; offset += sizeof(Elf64_Sym)) {
        const auto symbol = read<Elf64_Sym>(content(section), offset);
        result.push_back({symbol, string_at(strings, symbol.st_name)});
    }
    if (result.empty())
        fail("empty ELF symbol table");
    return result;
}

const Elf64_Phdr& Elf::mapping(std::uint64_t va, std::uint64_t size, unsigned flags) const {
    for (const auto& load : loads) {
        if ((load.p_flags & flags) == flags && contains(load.p_vaddr, load.p_filesz, va, size))
            return load;
    }
    fail("no suitable file-backed PT_LOAD at " + hex(va));
}

View Elf::at(std::uint64_t va, std::uint64_t size, unsigned flags) const {
    const auto& load = mapping(va, size, flags);
    return slice(View(bytes), load.p_offset + (va - load.p_vaddr), size);
}

std::vector<std::string> Elf::dependencies() const {
    std::vector<std::string> result;
    for (const auto& entry : parsed_->dynamic_entries()) {
        if (const auto* needed = dynamic_cast<const LIEF::ELF::DynamicEntryLibrary*>(&entry))
            result.push_back(needed->name());
        else if (static_cast<std::int64_t>(entry.tag()) == DT_NEEDED)
            fail("LIEF could not read a DT_NEEDED entry");
    }
    return result;
}

void Elf::check_runtime_relocations(std::uint64_t start, std::uint64_t end) const {
    for (const auto& relocation : parsed_->dynamic_relocations()) {
        // A relocation may start slightly before the interval and still write into it.
        if (relocation.address() < end && add(relocation.address(), 16) > start)
            fail("dynamic relocation overlaps the displaced code");
    }
    for (const auto& relocation : parsed_->pltgot_relocations()) {
        if (relocation.address() < end && add(relocation.address(), 16) > start)
            fail("dynamic PLT relocation overlaps the displaced code");
    }
}

static Wide load_base(const Elf64_Phdr& first) {
    return Wide{first.p_vaddr} - first.p_offset;
}

static std::uint64_t elf_value(Wide value) {
    if (value < 0 || value > UINT64_MAX)
        fail("ELF address or size overflow");
    return static_cast<std::uint64_t>(value);
}

static std::size_t phdr_count(const Elf& elf, bool writable) {
    const bool has_phdr = std::ranges::any_of(elf.programs, [](const auto& p) {
        return p.p_type == PT_PHDR;
    });
    return elf.programs.size() + !has_phdr + 1 + writable;
}

Placement plan(const Elf& input, std::uint64_t code_size, bool writable,
               std::uint64_t section_alignment) {
    std::uint64_t boundary = std::max<std::uint64_t>(input.arm() ? 65536 : 4096, section_alignment);
    for (const auto& load : input.loads)
        boundary = std::max(boundary, load.p_align);
    if (boundary > (1U << 21))
        fail("load or hook section alignment exceeds 2 MiB");
    const auto table = phdr_count(input, writable) * sizeof(Elf64_Phdr);
    // Linux limits this table to the target's minimum page alignment.
    if (table > 4096)
        fail("new program header table exceeds the portable Linux 4 KiB loader limit");
    // Linux 5.14 can derive AT_PHDR from the first PT_LOAD and e_phoff.
    const auto base = load_base(input.loads.front());
    if (base % boundary != 0)
        fail("first PT_LOAD base is incompatible with detour load alignment");
    const auto& last = input.loads.back();
    const auto memory_end = add(last.p_vaddr, last.p_memsz);
    const auto file_end_va = base + input.bytes.size();
    const auto rx_va = align(elf_value(std::max(Wide{memory_end}, file_end_va)), boundary);
    const auto rx_offset = elf_value(Wide{rx_va} - base);
    const auto rx_end = add(rx_va, code_size);
    const auto rw_va = writable ? align(rx_end, boundary) : 0;
    const auto rw_offset = writable ? elf_value(Wide{rw_va} - base) : 0;
    return {rx_offset, rx_va, rw_offset, rw_va, boundary, table};
}

static Elf64_Phdr descriptor(std::uint32_t type, std::uint32_t flags, std::uint64_t offset,
                             std::uint64_t va, std::uint64_t size, std::uint64_t alignment) {
    return {type, flags, offset, va, va, size, size, alignment};
}

void append_loads(Bytes& output, const Elf& input, const Placement& placement, View rx, View rw) {
    const auto rx_offset = placement.rx_offset;
    const auto rw_offset = placement.rw_offset;
    std::vector<Elf64_Phdr> programs;
    programs.push_back(descriptor(PT_PHDR, PF_R, rx_offset, placement.rx_va,
                                  placement.table_size, alignof(Elf64_Phdr)));
    for (const auto& program : input.programs) {
        if (program.p_type != PT_PHDR)
            programs.push_back(program);
    }
    programs.push_back(descriptor(PT_LOAD, PF_R | PF_X, rx_offset, placement.rx_va,
                                  rx.size(), placement.alignment));
    if (!rw.empty())
        programs.push_back(descriptor(PT_LOAD, PF_R | PF_W, rw_offset, placement.rw_va,
                                      rw.size(), placement.alignment));
    if (programs.size() * sizeof(Elf64_Phdr) != placement.table_size || rx.size() < placement.table_size)
        fail("inconsistent detour program header layout");

    if (!rw.empty())
        add(placement.rw_va, rw.size());
    output.resize(rw.empty() ? add(rx_offset, rx.size()) : add(rw_offset, rw.size()));
    std::ranges::copy(rx, output.begin() + static_cast<std::ptrdiff_t>(rx_offset));
    if (!rw.empty())
        std::ranges::copy(rw, output.begin() + static_cast<std::ptrdiff_t>(rw_offset));
    for (std::size_t i = 0; i < programs.size(); ++i)
        write(Mutable(output), rx_offset + i * sizeof(Elf64_Phdr), programs[i]);
    auto header = input.header;
    header.e_phoff = rx_offset;
    header.e_phnum = static_cast<Elf64_Half>(programs.size());
    write(Mutable(output), 0, header);
}

void verify_loads(const Elf& original, const Elf& patched, const Placement& placement,
                  View rx, View rw) {
    if (patched.loads.size() != original.loads.size() + (rw.empty() ? 1 : 2))
        fail("output PT_LOAD count verification failed");
    for (std::size_t i = 0; i < original.loads.size(); ++i) {
        if (std::memcmp(&original.loads[i], &patched.loads[i], sizeof(Elf64_Phdr)) != 0)
            fail("output changed an original PT_LOAD");
    }
    const auto& program_table = patched.programs.front();
    const auto phoff = patched.header.e_phoff;
    const auto table_size = patched.header.e_phnum * std::uint64_t{patched.header.e_phentsize};
    const auto table_va = elf_value(load_base(patched.loads.front()) + phoff);
    if (phoff != placement.rx_offset || table_size != placement.table_size ||
        program_table.p_type != PT_PHDR || program_table.p_offset != phoff ||
        program_table.p_vaddr != table_va || program_table.p_filesz != table_size ||
        program_table.p_memsz != table_size)
        fail("output PT_PHDR verification failed");
    const auto& executable = patched.mapping(placement.rx_va, rx.size(), PF_X);
    if (executable.p_vaddr != placement.rx_va || executable.p_flags != (PF_R | PF_X) ||
        executable.p_offset != phoff || executable.p_vaddr != table_va ||
        !contains(executable.p_vaddr, executable.p_filesz, table_va, table_size) ||
        !std::ranges::equal(patched.at(placement.rx_va + placement.table_size,
                                      rx.size() - placement.table_size), rx.subspan(placement.table_size)))
        fail("output RX segment verification failed");
    if (!rw.empty()) {
        const auto& writable = patched.mapping(placement.rw_va, rw.size(), PF_W);
        if (writable.p_vaddr != placement.rw_va || writable.p_flags != (PF_R | PF_W) ||
            writable.p_offset != placement.rw_offset ||
            !std::ranges::equal(patched.at(placement.rw_va, rw.size()), rw))
            fail("output RW segment verification failed");
    }
}

} // namespace detour
