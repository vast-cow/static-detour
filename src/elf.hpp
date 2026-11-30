#pragma once

#include <elf.h>

#include <cstdint>
#include <cstring>
#include <filesystem>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

namespace LIEF::ELF { class Binary; }

namespace detour {

using Bytes = std::vector<std::uint8_t>;
using View = std::span<const std::uint8_t>;
using Mutable = std::span<std::uint8_t>;
using Wide = __int128_t;

[[noreturn]] void fail(const std::string& message);
std::string hex(std::uint64_t value);
std::uint64_t add(std::uint64_t left, std::uint64_t right);
std::uint64_t align(std::uint64_t value, std::uint64_t alignment);
bool fits_signed(Wide value, unsigned bits);
bool contains(std::uint64_t start, std::uint64_t length, std::uint64_t address,
              std::uint64_t size = 1);
View slice(View data, std::uint64_t offset, std::uint64_t size);
Mutable slice(Mutable data, std::uint64_t offset, std::uint64_t size);
std::string string_at(View strings, std::size_t offset);
Bytes read_file(const std::filesystem::path& path);

template<class T> T read(View data, std::uint64_t offset) {
    T value;
    const auto source = slice(data, offset, sizeof(T));
    std::memcpy(&value, source.data(), sizeof(T));
    return value;
}

template<class T> void write(Mutable data, std::uint64_t offset, const T& value) {
    const auto destination = slice(data, offset, sizeof(T));
    std::memcpy(destination.data(), &value, sizeof(T));
}

struct Symbol {
    Elf64_Sym elf;
    std::string name;
};

enum class ElfKind { executable, object, library };

class Elf {
public:
    explicit Elf(const Bytes& content, ElfKind kind = ElfKind::executable);
    ~Elf();

    const Bytes& bytes;
    Elf64_Ehdr header;
    std::vector<Elf64_Phdr> programs;
    std::vector<Elf64_Phdr> loads;
    std::vector<Elf64_Shdr> sections;

    bool arm() const { return header.e_machine == EM_AARCH64; }
    bool pie() const { return header.e_type == ET_DYN; }
    std::string name(std::size_t section) const;
    View content(std::size_t section) const;
    std::vector<Symbol> symbols(std::size_t section) const;
    const Elf64_Phdr& mapping(std::uint64_t va, std::uint64_t size, unsigned flags = 0) const;
    View at(std::uint64_t va, std::uint64_t size, unsigned flags = 0) const;
    std::vector<std::string> dependencies() const;
    void check_runtime_relocations(std::uint64_t start, std::uint64_t end) const;

private:
    std::unique_ptr<LIEF::ELF::Binary> parsed_;
};

struct Placement {
    std::uint64_t rx_offset;
    std::uint64_t rx_va;
    std::uint64_t rw_offset;
    std::uint64_t rw_va;
    std::uint64_t alignment;
    std::size_t table_size;
};

Placement plan(const Elf& input, std::uint64_t code_size, bool writable,
               std::uint64_t section_alignment);
void append_loads(Bytes& output, const Elf& input, const Placement& placement,
                  View rx, View rw);
void verify_loads(const Elf& original, const Elf& patched, const Placement& placement,
                  View rx, View rw);

} // namespace detour
