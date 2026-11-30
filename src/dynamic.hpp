#pragma once

#include "elf.hpp"

#include <map>
#include <optional>

namespace detour {

enum class ImportKind { function, data };

struct Export {
    ImportKind kind;
    std::string name;
    std::string version;
    bool default_version;
    std::uint64_t size;
};

struct Library {
    Library(const Elf& input, const std::filesystem::path& path);

    std::string soname;
    std::vector<Export> exports;
};

struct Import {
    const Library& library;
    const Export& symbol;
};

Import resolve_import(std::span<const Library> libraries, const Symbol& reference);

struct DynamicEdits {
    std::vector<Elf64_Shdr> sections;
    std::vector<std::string> section_names;
    std::vector<std::string> dependencies;
    std::optional<Elf64_Phdr> segment;
    Bytes in_place;

    void apply(Bytes& output, const Elf& input) const;
    void verify(const Elf& output) const;
};

class DynamicImports {
public:
    explicit DynamicImports(const Elf& input);
    ~DynamicImports();

    void bind(const Import& import, std::uint64_t destination, bool got,
              std::int64_t addend = 0);
    DynamicEdits finish(Bytes& writable, const Placement& placement);

private:
    struct State;
    std::unique_ptr<State> state_;
};

} // namespace detour
