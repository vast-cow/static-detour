#include "elf.hpp"
#include "hook.hpp"
#include "instructions.hpp"
#include <frida-gum.h>

#include <algorithm>
#include <cerrno>
#include <charconv>
#include <cstdio>
#include <iostream>
#include <map>
#include <system_error>

#include <sys/stat.h>
#include <unistd.h>

namespace {

using namespace detour;
namespace fs = std::filesystem;

constexpr auto usage = R"(Usage:
  static-detour --input FILE --target-va VA --hook-object FILE
                --hook-symbol NAME --output FILE [--link-library FILE]...
                [--allow-unwind-overlap]

VA is the link-time function entry address, in hexadecimal (0x...) or decimal.
Use a PIC hook with the target ABI and signature. Supply each shared-library
provider explicitly with --link-library, including providers already needed
by the input. A C++ hook entry and detour_original must use extern "C".
The target must have no alternate entries into the displaced instructions,
including indirect jumps the tool cannot discover. The target and its
callees must not depend on observing the original instruction or return
address of the displaced instructions.

By default, overlapping unwind FDEs are an error. Specify the value-free
--allow-unwind-overlap flag once, anywhere in the option list, to warn and
continue. Existing FDEs are used as-is and no unwind information is generated
for relocated instructions. Stack unwinding through hooks or trampolines is
unsupported.
)";

struct Options {
    fs::path input;
    std::uint64_t va;
    fs::path object;
    std::string symbol;
    fs::path output;
    bool allow_unwind_overlap;
    std::vector<fs::path> libraries;
};

Options arguments(int argc, char** argv) {
    std::map<std::string_view, std::string_view> options{
        {"--input", {}}, {"--target-va", {}}, {"--hook-object", {}},
        {"--hook-symbol", {}}, {"--output", {}}
    };
    bool allow_unwind_overlap = false;
    std::vector<fs::path> libraries;
    for (int i = 1; i < argc;) {
        const std::string_view key = argv[i++];
        if (key == "--allow-unwind-overlap") {
            if (allow_unwind_overlap)
                fail("invalid or repeated option " + std::string(key));
            allow_unwind_overlap = true;
            continue;
        }
        if (key == "--link-library" && i != argc && !std::string_view(argv[i]).empty()) {
            libraries.emplace_back(argv[i++]);
            continue;
        }
        auto option = options.find(key);
        if (option == options.end() || i == argc || !option->second.empty() ||
            std::string_view(argv[i]).empty())
            fail("invalid or repeated option " + std::string(key));
        option->second = argv[i++];
    }
    for (const auto& [key, value] : options) {
        if (value.empty())
            fail("missing option " + std::string(key));
    }
    auto address = options.at("--target-va");
    const bool hex_prefix = address.starts_with("0x") || address.starts_with("0X");
    if (hex_prefix)
        address.remove_prefix(2);
    std::uint64_t va = 0;
    const auto [end, ec] = std::from_chars(address.data(), address.data() + address.size(),
                                           va, hex_prefix ? 16 : 10);
    if (ec != std::errc{} || end != address.data() + address.size())
        fail("invalid target virtual address");
    return {options.at("--input"), va, options.at("--hook-object"),
            std::string(options.at("--hook-symbol")), options.at("--output"),
            allow_unwind_overlap, std::move(libraries)};
}

[[noreturn]] void syscall_error(const std::string& message) {
    throw std::system_error(errno, std::generic_category(), message);
}

struct GumSession {
    GumSession() { gum_init_embedded(); }
    ~GumSession() { gum_deinit_embedded(); }
};

class StagedFile {
public:
    explicit StagedFile(const fs::path& output) {
        auto pattern = (output.parent_path() / ".static-detour-XXXXXX").string();
        fd_ = mkstemp(pattern.data());
        if (fd_ < 0)
            syscall_error("cannot create temporary sibling of " + output.string());
        path_ = std::move(pattern);
    }

    ~StagedFile() {
        if (fd_ >= 0)
            close(fd_);
        if (!path_.empty())
            unlink(path_.c_str());
    }

    StagedFile(const StagedFile&) = delete;
    StagedFile& operator=(const StagedFile&) = delete;

    const std::string& path() const { return path_; }

    void save(View bytes, mode_t mode) {
        while (!bytes.empty()) {
            const auto count = ::write(fd_, bytes.data(), bytes.size());
            if (count < 0 && errno == EINTR)
                continue;
            if (count <= 0)
                syscall_error("cannot write staged output");
            bytes = bytes.subspan(static_cast<std::size_t>(count));
        }
        if (fchmod(fd_, mode & 0777) < 0 || fsync(fd_) < 0)
            syscall_error("cannot set output permissions or sync output");
        const auto fd = fd_;
        fd_ = -1;
        if (close(fd) < 0)
            syscall_error("cannot close staged output");
    }

    void publish(const fs::path& output) {
        if (rename(path_.c_str(), output.c_str()) < 0)
            syscall_error("cannot publish output " + output.string());
        path_.clear();
    }

private:
    int fd_ = -1;
    std::string path_;
};

void check_output_path(const Options& options) {
    std::error_code error;
    if (fs::equivalent(options.input, options.output, error) ||
        fs::equivalent(options.object, options.output, error))
        fail("output must be separate from the input ELF and hook object");
    for (const auto& library : options.libraries)
        if (fs::equivalent(library, options.output, error))
            fail("output must be separate from each link library");
}

void patch_file(const Options& options) {
    struct stat input_stat{};
    if (stat(options.input.c_str(), &input_stat) < 0)
        syscall_error("cannot stat input ELF");
    if (!S_ISREG(input_stat.st_mode) || !(input_stat.st_mode & 0111) ||
        (input_stat.st_mode & (S_ISUID | S_ISGID)))
        fail("input must be an executable regular file without set-ID bits");
    check_output_path(options);

    const auto input_bytes = read_file(options.input);
    const auto object_bytes = read_file(options.object);
    const Elf input(input_bytes);
    const Elf object(object_bytes, ElfKind::object);
    std::vector<Library> libraries;
    std::vector<fs::path> loaded;
    for (const auto& path : options.libraries) {
        if (std::ranges::any_of(loaded, [&path](const auto& existing) {
                std::error_code error;
                return fs::equivalent(path, existing, error);
            }))
            continue;
        libraries.emplace_back(input, path);
        loaded.push_back(path);
    }
    auto image = link_hook(input, object, options.symbol, libraries);
    const auto detour = relocate(input, options.va, image.trampoline, image.hook,
                                 options.allow_unwind_overlap);
    auto output = input_bytes;
    const auto patch_bytes = input.at(detour.patch, detour.replacement.size(), PF_X);
    const auto file_offset = static_cast<std::size_t>(patch_bytes.data() - input_bytes.data());
    std::ranges::copy(detour.replacement, slice(Mutable(output), file_offset, patch_bytes.size()).begin());
    std::ranges::copy(detour.trampoline,
                      slice(Mutable(image.rx), image.trampoline - image.placement.rx_va,
                            detour.trampoline.size()).begin());
    append_loads(output, input, image.placement, image.rx, image.rw);
    image.dynamic.apply(output, input);

    StagedFile staged(options.output);
    staged.save(output, input_stat.st_mode);
    const auto reopened = read_file(staged.path());
    if (reopened != output)
        fail("staged output differs from generated ELF");
    const Elf verified(reopened);
    verify_loads(input, verified, image.placement, image.rx, image.rw);
    if (image.dynamic.segment)
        image.dynamic.verify(verified);
    else if (verified.dependencies() != input.dependencies())
        fail("output dynamic dependencies changed");
    detour.verify(verified);

    check_output_path(options);
    staged.publish(options.output);
}

} // namespace

int main(int argc, char** argv) {
    if (argc == 2 && std::string_view(argv[1]) == "--help") {
        std::cout << usage;
        return 0;
    }
    try {
        const auto options = arguments(argc, argv);
        const GumSession gum;
        patch_file(options);
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "static-detour: " << error.what() << '\n';
        return 1;
    }
}
