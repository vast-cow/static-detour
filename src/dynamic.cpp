#include "dynamic.hpp"

#include <algorithm>
#include <cstring>

namespace detour {
namespace {

constexpr std::uint16_t version_hidden = 0x8000;
constexpr std::uint16_t version_mask = 0x7fff;
// Newer than some system elf.h headers.
constexpr std::int64_t symtab_size_tag = 39;

template<class T>
void append(Bytes& bytes, const T& value) {
    const auto offset = bytes.size();
    bytes.resize(add(offset, sizeof(T)));
    write(Mutable(bytes), offset, value);
}

template<class T>
std::vector<T> entries(View bytes) {
    if (bytes.size() % sizeof(T))
        fail("invalid dynamic table entry size");
    std::vector<T> result;
    result.reserve(bytes.size() / sizeof(T));
    for (std::size_t offset = 0; offset < bytes.size(); offset += sizeof(T))
        result.push_back(read<T>(bytes, offset));
    return result;
}

std::uint32_t append_string(Bytes& bytes, const std::string& value) {
    if (bytes.size() > UINT32_MAX)
        fail("dynamic string table exceeds ELF limits");
    const auto offset = static_cast<std::uint32_t>(bytes.size());
    bytes.insert(bytes.end(), value.begin(), value.end());
    bytes.push_back(0);
    return offset;
}

std::uint32_t elf_hash(std::string_view name) {
    std::uint32_t hash = 0;
    for (const unsigned char ch : name) {
        hash = (hash << 4) + ch;
        const auto high = hash & 0xf0000000;
        hash ^= high >> 24;
        hash &= ~high;
    }
    return hash;
}

struct VersionNeed {
    Elf64_Verneed header;
    std::vector<Elf64_Vernaux> versions;
};

class DynamicElf {
public:
    explicit DynamicElf(const Elf& input);
    std::optional<std::uint64_t> tag(std::int64_t key) const;
    std::size_t section(std::uint64_t va, std::uint32_t type) const;
    std::size_t table(std::int64_t key, std::uint32_t type) const;
    std::vector<VersionNeed> needs() const;
    std::map<std::uint16_t, std::string> definitions() const;
    View rela() const;

    const Elf& elf;
    Elf64_Phdr segment{};
    std::vector<Elf64_Dyn> tags;
    std::size_t symbols_section;
    std::size_t strings_section;
    View strings;
    std::vector<Symbol> symbols;
    std::vector<std::uint16_t> versions;
};

DynamicElf::DynamicElf(const Elf& input) : elf(input) {
    for (const auto& program : elf.programs) {
        if (program.p_type != PT_DYNAMIC)
            continue;
        if (segment.p_type)
            fail("duplicate PT_DYNAMIC");
        segment = program;
    }
    if (!segment.p_type)
        fail("shared-library linking requires PT_DYNAMIC");
    const auto data = elf.at(segment.p_vaddr, segment.p_filesz);
    if (data.data() != elf.bytes.data() + segment.p_offset)
        fail("PT_DYNAMIC disagrees with its load mapping");
    tags = entries<Elf64_Dyn>(data);
    const auto end = std::ranges::find(tags, DT_NULL, &Elf64_Dyn::d_tag);
    if (end == tags.end())
        fail("unterminated PT_DYNAMIC");
    tags.erase(end, tags.end());
    symbols_section = table(DT_SYMTAB, SHT_DYNSYM);
    strings_section = table(DT_STRTAB, SHT_STRTAB);
    if (!symbols_section || !strings_section || tag(DT_SYMENT) != sizeof(Elf64_Sym) ||
        elf.sections[symbols_section].sh_link != strings_section ||
        tag(DT_STRSZ) != elf.sections[strings_section].sh_size)
        fail("invalid dynamic symbol or string table");
    strings = elf.content(strings_section);
    symbols = elf.symbols(symbols_section);
    if (const auto index = table(DT_VERSYM, SHT_GNU_versym)) {
        versions = entries<std::uint16_t>(elf.content(index));
        if (versions.size() != symbols.size() || elf.sections[index].sh_link != symbols_section)
            fail("invalid dynamic symbol version array");
    }
}

std::optional<std::uint64_t> DynamicElf::tag(std::int64_t key) const {
    const auto found = std::ranges::find(tags, key, &Elf64_Dyn::d_tag);
    if (found == tags.end())
        return std::nullopt;
    if (std::find_if(found + 1, tags.end(), [key](auto& entry) { return entry.d_tag == key; }) != tags.end())
        fail("duplicate dynamic tag " + hex(static_cast<std::uint64_t>(key)));
    return found->d_un.d_val;
}

std::size_t DynamicElf::section(std::uint64_t va, std::uint32_t type) const {
    for (std::size_t i = 1; i < elf.sections.size(); ++i) {
        const auto& sh = elf.sections[i];
        if (sh.sh_type == type && sh.sh_addr == va && (sh.sh_flags & SHF_ALLOC) &&
            elf.at(va, sh.sh_size).data() == elf.content(i).data())
            return i;
    }
    fail("missing mapped dynamic section at " + hex(va));
}

std::size_t DynamicElf::table(std::int64_t key, std::uint32_t type) const {
    const auto va = tag(key);
    return va ? section(*va, type) : 0;
}

std::vector<VersionNeed> DynamicElf::needs() const {
    const auto index = table(DT_VERNEED, SHT_GNU_verneed);
    const auto count = tag(DT_VERNEEDNUM).value_or(0);
    if (!index && !count)
        return {};
    if (!index || !count || count != elf.sections[index].sh_info ||
        elf.sections[index].sh_link != strings_section)
        fail("invalid GNU version need table");
    const auto bytes = elf.content(index);
    std::vector<VersionNeed> result;
    std::uint64_t offset = 0;
    for (std::uint64_t i = 0; i < count; ++i) {
        auto need = read<Elf64_Verneed>(bytes, offset);
        if (need.vn_version != VER_NEED_CURRENT || !need.vn_cnt ||
            need.vn_aux < sizeof(Elf64_Verneed) || (i + 1 < count) != (need.vn_next != 0) ||
            (need.vn_next && need.vn_next < sizeof(Elf64_Verneed)))
            fail("invalid GNU version need record");
        string_at(strings, need.vn_file);
        const auto end = need.vn_next ? add(offset, need.vn_next) : bytes.size();
        auto aux_offset = add(offset, need.vn_aux);
        VersionNeed record{need, {}};
        for (unsigned j = 0; j < need.vn_cnt; ++j) {
            if (!contains(0, end, aux_offset, sizeof(Elf64_Vernaux)))
                fail("invalid GNU version need auxiliary offset");
            const auto aux = read<Elf64_Vernaux>(bytes, aux_offset);
            if ((j + 1 < need.vn_cnt) != (aux.vna_next != 0) ||
                (aux.vna_next && aux.vna_next < sizeof(Elf64_Vernaux)))
                fail("invalid GNU version need auxiliary entry");
            string_at(strings, aux.vna_name);
            record.versions.push_back(aux);
            aux_offset = add(aux_offset, aux.vna_next);
        }
        result.push_back(std::move(record));
        offset = end;
    }
    return result;
}

std::map<std::uint16_t, std::string> DynamicElf::definitions() const {
    const auto index = table(DT_VERDEF, SHT_GNU_verdef);
    const auto count = tag(DT_VERDEFNUM).value_or(0);
    if (!index && !count)
        return {};
    if (!index || !count || count != elf.sections[index].sh_info ||
        elf.sections[index].sh_link != strings_section)
        fail("invalid GNU version definition table");
    const auto bytes = elf.content(index);
    std::map<std::uint16_t, std::string> result;
    std::uint64_t offset = 0;
    for (std::uint64_t i = 0; i < count; ++i) {
        const auto definition = read<Elf64_Verdef>(bytes, offset);
        if (definition.vd_version != VER_DEF_CURRENT || !definition.vd_cnt ||
            definition.vd_aux < sizeof(Elf64_Verdef) ||
            (i + 1 < count) != (definition.vd_next != 0) ||
            (definition.vd_next && definition.vd_next < sizeof(Elf64_Verdef)))
            fail("invalid GNU version definition record");
        const auto aux = read<Elf64_Verdaux>(bytes, add(offset, definition.vd_aux));
        if (!result.emplace(definition.vd_ndx, string_at(strings, aux.vda_name)).second)
            fail("duplicate GNU version definition index");
        offset = add(offset, definition.vd_next);
    }
    return result;
}

View DynamicElf::rela() const {
    const auto va = tag(DT_RELA);
    const auto size = tag(DT_RELASZ).value_or(0);
    if (!size)
        return {};
    if (!va || tag(DT_RELAENT) != sizeof(Elf64_Rela) || size % sizeof(Elf64_Rela))
        fail("invalid dynamic RELA table");
    return elf.at(*va, size);
}

std::optional<ImportKind> import_kind(unsigned type) {
    switch (type) {
    case STT_FUNC:
    case STT_GNU_IFUNC: return ImportKind::function;
    case STT_OBJECT: return ImportKind::data;
    default: return std::nullopt;
    }
}

} // namespace

Library::Library(const Elf& input, const std::filesystem::path& path) {
    try {
        const auto bytes = read_file(path);
        const Elf elf(bytes, ElfKind::library);
        const auto abi = elf.header.e_ident[EI_OSABI];
        if (elf.header.e_machine != input.header.e_machine ||
            elf.header.e_flags != input.header.e_flags ||
            (abi != ELFOSABI_SYSV && abi != ELFOSABI_GNU) || elf.header.e_ident[EI_ABIVERSION])
            fail("shared library ABI differs from input or is unsupported");
        const DynamicElf dynamic(elf);
        const auto name = dynamic.tag(DT_SONAME);
        if (!name || (dynamic.tag(DT_FLAGS_1).value_or(0) & DF_1_PIE))
            fail("expected a shared library with DT_SONAME");
        soname = string_at(dynamic.strings, *name);
        if (soname.empty() || soname.find('/') != std::string::npos)
            fail("invalid shared library SONAME");
        const auto definitions = dynamic.definitions();
        for (std::size_t i = 1; i < dynamic.symbols.size(); ++i) {
            const auto& [symbol, symbol_name] = dynamic.symbols[i];
            const auto kind = import_kind(ELF64_ST_TYPE(symbol.st_info));
            const auto binding = ELF64_ST_BIND(symbol.st_info);
            const auto visibility = ELF64_ST_VISIBILITY(symbol.st_other);
            if (!kind || symbol_name.empty() || symbol.st_shndx == SHN_UNDEF ||
                (binding != STB_GLOBAL && binding != STB_WEAK && binding != STB_GNU_UNIQUE) ||
                (visibility != STV_DEFAULT && visibility != STV_PROTECTED))
                continue;
            const auto raw = dynamic.versions.empty() ? VER_NDX_GLOBAL : dynamic.versions[i];
            const auto index = static_cast<std::uint16_t>(raw & version_mask);
            if (index == VER_NDX_LOCAL)
                continue;
            std::string version;
            if (index > VER_NDX_GLOBAL) {
                const auto found = definitions.find(index);
                if (found == definitions.end())
                    fail("defined dynamic symbol has no GNU version definition: " + symbol_name);
                version = found->second;
            }
            exports.push_back({*kind, symbol_name, std::move(version), !(raw & version_hidden), symbol.st_size});
        }
    } catch (const std::runtime_error& error) {
        fail(path.string() + ": " + error.what());
    }
}

Import resolve_import(std::span<const Library> libraries, const Symbol& reference) {
    const auto separator = reference.name.find('@');
    const auto name = reference.name.substr(0, separator);
    const bool versioned = separator != std::string::npos;
    const auto version = versioned ? reference.name.substr(separator + 1) : "";
    if (versioned && (version.empty() || version.find('@') != std::string::npos))
        fail("invalid versioned hook reference " + reference.name);
    const Library* provider = nullptr;
    const Export* symbol = nullptr;
    for (const auto& library : libraries) {
        for (const auto& candidate : library.exports) {
            if (candidate.name != name ||
                (versioned ? candidate.version != version : !candidate.default_version))
                continue;
            if (symbol)
                fail("ambiguous providers for " + reference.name + " (" + provider->soname +
                     " and " + library.soname + ")");
            provider = &library;
            symbol = &candidate;
        }
    }
    if (!symbol)
        fail("unresolved external symbol " + reference.name + " (supply its provider with --link-library)");
    const auto reference_type = ELF64_ST_TYPE(reference.elf.st_info);
    const auto kind = import_kind(reference_type);
    if ((reference_type != STT_NOTYPE && kind != symbol->kind) ||
        ELF64_ST_VISIBILITY(reference.elf.st_other) != STV_DEFAULT ||
        (symbol->kind == ImportKind::data && reference.elf.st_size && symbol->size &&
         reference.elf.st_size != symbol->size))
        fail("external symbol ABI mismatch for " + reference.name);
    return {*provider, *symbol};
}

struct DynamicImports::State {
    explicit State(const Elf& input);

    std::uint16_t version_for(const Import& import);
    std::optional<std::uint64_t> copy_address(const Import& import) const;

    DynamicElf original;
    Bytes strings;
    Bytes symbols;
    std::vector<VersionNeed> needs;
    std::vector<std::uint16_t> versions;
    Bytes rela;
    std::vector<Elf64_Rela> copies;
    DynamicEdits edits;
    std::vector<Elf64_Dyn> tags;
    std::map<std::string, const Library*> providers;
    std::map<const Export*, std::uint32_t> imports;
    std::uint16_t last_version = VER_NDX_GLOBAL;
    bool new_versions = false;
};

DynamicImports::State::State(const Elf& input)
    : original(input), needs(original.needs()), versions(original.versions), tags(original.tags) {
    if (std::ranges::none_of(input.programs, [](const auto& p) { return p.p_type == PT_INTERP; }))
        fail("shared-library linking requires a dynamically linked executable with PT_INTERP");
    strings.assign(original.strings.begin(), original.strings.end());
    const auto symtab = input.content(original.symbols_section);
    symbols.assign(symtab.begin(), symtab.end());
    const auto relas = original.rela();
    rela.assign(relas.begin(), relas.end());
    if (const auto plt = original.tag(DT_JMPREL); plt && !rela.empty()) {
        const auto start = *original.tag(DT_RELA);
        const auto end = add(start, rela.size());
        const auto plt_size = original.tag(DT_PLTRELSZ).value_or(0);
        if (plt_size && *plt < end && add(*plt, plt_size) > start) {
            if (*plt < start || add(*plt, plt_size) != end ||
                original.tag(DT_PLTREL) != DT_RELA || (*plt - start) % sizeof(Elf64_Rela))
                fail("unsupported overlap of dynamic and PLT relocation tables");
            rela.resize(*plt - start);
        }
    }
    const auto copy_type = input.arm() ? R_AARCH64_COPY : R_X86_64_COPY;
    for (const auto& entry : entries<Elf64_Rela>(rela)) {
        if (ELF64_R_TYPE(entry.r_info) == static_cast<unsigned>(copy_type))
            copies.push_back(entry);
    }
    for (const auto raw : versions)
        last_version = std::max(last_version, static_cast<std::uint16_t>(raw & version_mask));
    for (const auto& need : needs)
        for (const auto& aux : need.versions)
            last_version = std::max(last_version, static_cast<std::uint16_t>(aux.vna_other & version_mask));
    for (const auto& [index, name] : original.definitions())
        last_version = std::max(last_version, index);
    for (const auto& entry : tags)
        if (entry.d_tag == DT_NEEDED)
            edits.dependencies.push_back(string_at(strings, entry.d_un.d_val));
}

std::uint16_t DynamicImports::State::version_for(const Import& import) {
    if (import.symbol.version.empty())
        return VER_NDX_GLOBAL;

    VersionNeed* group = nullptr;
    for (auto& need : needs) {
        if (string_at(strings, need.header.vn_file) != import.library.soname)
            continue;
        group = &need;
        for (const auto& aux : need.versions) {
            if (aux.vna_flags == 0 && string_at(strings, aux.vna_name) == import.symbol.version)
                return static_cast<std::uint16_t>(aux.vna_other & version_mask);
        }
    }
    if (last_version >= version_mask - 1)
        fail("GNU version index limit exceeded");
    if (!group) {
        Elf64_Verneed header{};
        header.vn_version = VER_NEED_CURRENT;
        header.vn_file = append_string(strings, import.library.soname);
        group = &needs.emplace_back(VersionNeed{header, {}});
    }
    group->versions.push_back({elf_hash(import.symbol.version), 0, ++last_version,
                               append_string(strings, import.symbol.version), 0});
    new_versions = true;
    return last_version;
}

std::optional<std::uint64_t> DynamicImports::State::copy_address(const Import& import) const {
    for (const auto& copy : copies) {
        const auto index = ELF64_R_SYM(copy.r_info);
        if (index >= original.symbols.size())
            fail("invalid COPY relocation symbol index");
        const auto& [symbol, name] = original.symbols[index];
        if (name != import.symbol.name)
            continue;
        const auto version = original.versions.empty() ? VER_NDX_GLOBAL :
            original.versions[index] & version_mask;
        bool matches = version == VER_NDX_GLOBAL && import.symbol.version.empty() &&
            std::ranges::find(edits.dependencies, import.library.soname) != edits.dependencies.end();
        bool different_version = false;
        for (const auto& need : needs) {
            for (const auto& aux : need.versions) {
                if ((aux.vna_other & version_mask) != version)
                    continue;
                const auto version_name = string_at(strings, aux.vna_name);
                if (version_name != import.symbol.version && !import.symbol.version.empty())
                    different_version = true;
                if (version_name == import.symbol.version &&
                    string_at(strings, need.header.vn_file) == import.library.soname)
                    matches = true;
            }
        }
        // Different named versions can have independent storage in the same process.
        if (different_version)
            continue;
        if (import.symbol.kind != ImportKind::data || !matches ||
            ELF64_ST_TYPE(symbol.st_info) != STT_OBJECT || copy.r_offset != symbol.st_value ||
            (symbol.st_size && import.symbol.size && symbol.st_size != import.symbol.size))
            fail("external symbol ABI mismatch with existing COPY relocation for " + name);
        return copy.r_offset;
    }
    return std::nullopt;
}

DynamicImports::DynamicImports(const Elf& input) : state_(std::make_unique<State>(input)) {}
DynamicImports::~DynamicImports() = default;

void DynamicImports::bind(const Import& import, std::uint64_t destination, bool got,
                          std::int64_t addend) {
    auto& s = *state_;
    const bool arm = s.original.elf.arm();
    const auto& soname = import.library.soname;
    const auto [provider, inserted] = s.providers.emplace(soname, &import.library);
    if (!inserted && provider->second != &import.library)
        fail("multiple library files with SONAME " + soname);

    if (const auto copy = s.copy_address(import)) {
        const auto value = Wide{*copy} + addend;
        if (value < 0 || value > INT64_MAX)
            fail("COPY relocation address or addend out of range");
        const auto type = arm ? R_AARCH64_RELATIVE : R_X86_64_RELATIVE;
        append(s.rela, Elf64_Rela{destination, ELF64_R_INFO(0, type), static_cast<std::int64_t>(value)});
        return;
    }

    if (std::ranges::find(s.edits.dependencies, soname) == s.edits.dependencies.end()) {
        Elf64_Dyn needed{DT_NEEDED, {append_string(s.strings, soname)}};
        s.tags.push_back(needed);
        s.edits.dependencies.push_back(soname);
    }

    const auto count = s.symbols.size() / sizeof(Elf64_Sym);
    if (count > UINT32_MAX)
        fail("dynamic symbol table exceeds ELF limits");
    const auto [symbol, added] = s.imports.emplace(&import.symbol, static_cast<std::uint32_t>(count));
    if (added) {
        const auto version = s.version_for(import);
        if (s.versions.empty() && version != VER_NDX_GLOBAL) {
            s.versions.resize(count, VER_NDX_GLOBAL);
            for (std::size_t i = 0; i < s.original.symbols.size(); ++i)
                if (ELF64_ST_BIND(s.original.symbols[i].elf.st_info) == STB_LOCAL)
                    s.versions[i] = VER_NDX_LOCAL;
        }
        if (!s.versions.empty())
            s.versions.push_back(version);
        const auto type = import.symbol.kind == ImportKind::function ? STT_FUNC : STT_OBJECT;
        Elf64_Sym entry{};
        entry.st_name = append_string(s.strings, import.symbol.name);
        entry.st_info = static_cast<unsigned char>(ELF64_ST_INFO(STB_GLOBAL, type));
        append(s.symbols, entry);
    }
    const auto type = got ? (arm ? R_AARCH64_GLOB_DAT : R_X86_64_GLOB_DAT) :
                            (arm ? R_AARCH64_ABS64 : R_X86_64_64);
    append(s.rela, Elf64_Rela{destination, ELF64_R_INFO(symbol->second, type), addend});
}

DynamicEdits DynamicImports::finish(Bytes& rw, const Placement& placement) {
    auto& s = *state_;
    const auto& elf = s.original.elf;
    auto& edits = s.edits;
    edits.sections = elf.sections;
    const auto set_tag = [&](std::int64_t key, std::uint64_t value) {
        const auto tag = std::ranges::find(s.tags, key, &Elf64_Dyn::d_tag);
        if (tag == s.tags.end())
            s.tags.push_back({key, {value}});
        else
            tag->d_un.d_val = value;
    };
    const auto move_table = [&](std::size_t index, std::int64_t tag, std::string name,
                                Elf64_Shdr section, View bytes) {
        const auto offset = align(rw.size(), std::max<std::uint64_t>(1, section.sh_addralign));
        section.sh_offset = add(placement.rw_offset, offset);
        section.sh_addr = add(placement.rw_va, offset);
        section.sh_size = bytes.size();
        rw.resize(offset);
        rw.insert(rw.end(), bytes.begin(), bytes.end());
        if (index) {
            edits.sections[index] = section;
        } else {
            edits.sections.push_back(section);
            edits.section_names.push_back(std::move(name));
        }
        set_tag(tag, section.sh_addr);
    };
    const auto replace = [&](std::size_t index, std::int64_t tag, View bytes) {
        move_table(index, tag, {}, elf.sections.at(index), bytes);
    };

    if (!s.imports.empty()) {
        replace(s.original.strings_section, DT_STRTAB, s.strings);
        set_tag(DT_STRSZ, s.strings.size());
        replace(s.original.symbols_section, DT_SYMTAB, s.symbols);
        if (s.original.tag(DT_SYMTAB_SHNDX))
            fail("extended dynamic symbol section indices are unsupported");
        if (s.original.tag(symtab_size_tag))
            set_tag(symtab_size_tag, s.symbols.size());
        if (const auto index = s.original.table(DT_HASH, SHT_HASH)) {
            auto hash = entries<std::uint32_t>(elf.content(index));
            if (hash.size() < 2 || hash[1] != s.original.symbols.size() ||
                2ULL + hash[0] + hash[1] != hash.size())
                fail("invalid SysV dynamic symbol hash table");
            // Undefined imports are addressed by index and need no hash bucket.
            hash[1] = static_cast<std::uint32_t>(s.symbols.size() / sizeof(Elf64_Sym));
            hash.resize(2ULL + hash[0] + hash[1]);
            replace(index, DT_HASH, View(reinterpret_cast<const std::uint8_t*>(hash.data()),
                                         hash.size() * sizeof(hash[0])));
        }
        // A GNU hash table ends each bucket chain explicitly. Its existing buckets
        // and chains remain valid because all added symbols are undefined and appended.
        if (!s.versions.empty()) {
            const auto index = s.original.table(DT_VERSYM, SHT_GNU_versym);
            const Elf64_Shdr section{0, SHT_GNU_versym, SHF_ALLOC, 0, 0, 0,
                                     static_cast<Elf64_Word>(s.original.symbols_section), 0, 2, 2};
            move_table(index, DT_VERSYM, ".gnu.version", index ? elf.sections[index] : section,
                       View(reinterpret_cast<const std::uint8_t*>(s.versions.data()),
                            s.versions.size() * sizeof(s.versions[0])));
        }
        if (s.new_versions) {
            const auto index = s.original.table(DT_VERNEED, SHT_GNU_verneed);
            Elf64_Shdr section{0, SHT_GNU_verneed, SHF_ALLOC, 0, 0, 0,
                              static_cast<Elf64_Word>(s.original.strings_section), 0, 4, 0};
            if (index)
                section = elf.sections[index];
            section.sh_info = static_cast<Elf64_Word>(s.needs.size());
            Bytes bytes;
            for (std::size_t i = 0; i < s.needs.size(); ++i) {
                auto& need = s.needs[i];
                if (need.versions.size() > UINT16_MAX)
                    fail("too many version requirements for a shared library");
                need.header.vn_cnt = static_cast<Elf64_Half>(need.versions.size());
                need.header.vn_aux = sizeof(Elf64_Verneed);
                need.header.vn_next = i + 1 == s.needs.size() ? 0 :
                    static_cast<Elf64_Word>(sizeof(Elf64_Verneed) + need.versions.size() * sizeof(Elf64_Vernaux));
                append(bytes, need.header);
                for (std::size_t j = 0; j < need.versions.size(); ++j) {
                    auto aux = need.versions[j];
                    aux.vna_next = j + 1 == need.versions.size() ? 0 : sizeof(Elf64_Vernaux);
                    append(bytes, aux);
                }
            }
            move_table(index, DT_VERNEED, ".gnu.version_r", section, bytes);
            set_tag(DT_VERNEEDNUM, s.needs.size());
        }
    }
    const auto rela_index = s.original.rela().empty() ? 0 : s.original.table(DT_RELA, SHT_RELA);
    const Elf64_Shdr rela_section{0, SHT_RELA, SHF_ALLOC, 0, 0, 0,
                                  static_cast<Elf64_Word>(s.original.symbols_section), 0, 8,
                                  sizeof(Elf64_Rela)};
    move_table(rela_index, DT_RELA, ".rela.dyn",
               rela_index ? elf.sections[rela_index] : rela_section, s.rela);
    set_tag(DT_RELASZ, s.rela.size());
    set_tag(DT_RELAENT, sizeof(Elf64_Rela));

    Bytes dynamic;
    for (const auto& tag : s.tags)
        append(dynamic, tag);
    append(dynamic, Elf64_Dyn{});
    const auto index = s.original.section(s.original.segment.p_vaddr, SHT_DYNAMIC);
    edits.segment = s.original.segment;
    if (dynamic.size() <= s.original.segment.p_filesz &&
        dynamic.size() <= elf.sections[index].sh_size) {
        dynamic.resize(s.original.segment.p_filesz);
        edits.in_place = std::move(dynamic);
    } else {
        auto section = elf.sections[index];
        const auto offset = align(rw.size(), std::max<std::uint64_t>(8, section.sh_addralign));
        section.sh_offset = add(placement.rw_offset, offset);
        section.sh_addr = add(placement.rw_va, offset);
        section.sh_size = dynamic.size();
        rw.resize(offset);
        rw.insert(rw.end(), dynamic.begin(), dynamic.end());
        edits.sections[index] = section;
        edits.segment->p_offset = section.sh_offset;
        edits.segment->p_vaddr = edits.segment->p_paddr = section.sh_addr;
        edits.segment->p_filesz = edits.segment->p_memsz = section.sh_size;
    }
    return std::move(edits);
}

void DynamicEdits::apply(Bytes& output, const Elf& input) const {
    if (!segment)
        return;
    auto header = read<Elf64_Ehdr>(output, 0);
    for (std::size_t i = 0; i < header.e_phnum; ++i) {
        const auto offset = header.e_phoff + i * sizeof(Elf64_Phdr);
        if (read<Elf64_Phdr>(output, offset).p_type == PT_DYNAMIC)
            write(Mutable(output), offset, *segment);
    }
    if (!in_place.empty())
        std::ranges::copy(in_place, slice(Mutable(output), segment->p_offset, in_place.size()).begin());

    auto table = sections;
    if (!section_names.empty()) {
        auto& names = table[header.e_shstrndx];
        const auto old = input.content(header.e_shstrndx);
        Bytes strings(old.begin(), old.end());
        for (std::size_t i = 0; i < section_names.size(); ++i)
            table[input.sections.size() + i].sh_name = append_string(strings, section_names[i]);
        names.sh_offset = output.size();
        names.sh_size = strings.size();
        output.insert(output.end(), strings.begin(), strings.end());
    }
    if (table.size() >= SHN_LORESERVE)
        fail("too many ELF sections");
    header.e_shoff = align(output.size(), alignof(Elf64_Shdr));
    header.e_shnum = static_cast<Elf64_Half>(table.size());
    output.resize(header.e_shoff);
    for (const auto& entry : table)
        append(output, entry);
    write(Mutable(output), 0, header);
}

void DynamicEdits::verify(const Elf& output) const {
    if (!segment)
        return;
    const DynamicElf dynamic(output);
    const auto needs = dynamic.needs();
    const auto definitions = dynamic.definitions();
    const auto rela = dynamic.rela();
    if (output.dependencies() != dependencies ||
        std::memcmp(&dynamic.segment, &*segment, sizeof(Elf64_Phdr)) != 0 ||
        output.sections.size() != sections.size() ||
        rela.size() != output.sections[dynamic.table(DT_RELA, SHT_RELA)].sh_size)
        fail("output dynamic table verification failed");
    for (const auto raw : dynamic.versions) {
        const auto version = raw & version_mask;
        if (version <= VER_NDX_GLOBAL || definitions.contains(static_cast<std::uint16_t>(version)))
            continue;
        if (std::ranges::none_of(needs, [version](const VersionNeed& need) {
                return std::ranges::any_of(need.versions, [version](const Elf64_Vernaux& aux) {
                    return (aux.vna_other & version_mask) == version;
                });
            }))
            fail("output dynamic symbol has an unknown GNU version");
    }
    for (const auto& rel : entries<Elf64_Rela>(rela))
        if (ELF64_R_SYM(rel.r_info) >= dynamic.symbols.size())
            fail("output dynamic relocation has an invalid symbol index");
}

} // namespace detour
