#include "unwind.hpp"

#include <algorithm>
#include <iostream>
#include <optional>
#include <unordered_map>

namespace detour {
namespace {

struct Cursor {
    View bytes;
    std::uint64_t va;
    std::size_t pos = 0;

    template<class T> T take() {
        const auto value = read<T>(bytes, pos);
        pos += sizeof(T);
        return value;
    }

    Wide leb(bool sign) {
        Wide value = 0;
        for (unsigned shift = 0; shift < 70; shift += 7) {
            const auto byte = take<std::uint8_t>();
            value |= Wide{byte & 127} << shift;
            if (!(byte & 128)) {
                if (sign && (byte & 64))
                    value -= Wide{1} << (shift + 7);
                return value;
            }
        }
        fail("invalid unwind LEB128");
    }

    void skip(Wide size) {
        if (size < 0 || size > bytes.size() - pos)
            fail("invalid unwind augmentation size");
        pos += static_cast<std::size_t>(size);
    }

    Wide encoded(std::uint8_t encoding, bool ignore_indirect = false) {
        const auto place = add(va, pos);
        Wide value;
        switch (encoding & 15) {
        case 0: value = take<std::uint64_t>(); break;
        case 1: value = leb(false); break;
        case 2: value = take<std::uint16_t>(); break;
        case 3: value = take<std::uint32_t>(); break;
        case 4: value = take<std::uint64_t>(); break;
        case 9: value = leb(true); break;
        case 10: value = take<std::int16_t>(); break;
        case 11: value = take<std::int32_t>(); break;
        case 12: value = take<std::int64_t>(); break;
        default: fail("unsupported unwind pointer encoding");
        }
        if ((encoding & 0x80) && !ignore_indirect)
            fail("indirect FDE address is unsupported");
        switch (encoding & 0x70) {
        case 0: return value;
        case 0x10: return value + place;
        default: fail("unsupported unwind pointer base");
        }
    }
};

std::uint8_t cie_encoding(Cursor record) {
    const auto version = record.take<std::uint8_t>();
    if (version != 1 && version != 3 && version != 4)
        fail("unsupported unwind CIE version");
    std::string augmentation;
    while (const auto ch = record.take<char>())
        augmentation += ch;
    if (version == 4 && (record.take<std::uint8_t>() != 8 || record.take<std::uint8_t>() != 0))
        fail("unsupported unwind address format");
    record.leb(false);
    record.leb(true);
    if (version == 1)
        record.take<std::uint8_t>();
    else
        record.leb(false);

    if (augmentation.empty())
        return 0;
    if (augmentation.front() != 'z')
        fail("unsupported unwind CIE augmentation");
    const auto payload = record.leb(false);
    const auto before = record.pos;
    std::uint8_t encoding = 0;
    for (const char field : augmentation.substr(1)) {
        switch (field) {
        case 'L': record.take<std::uint8_t>(); break;
        case 'R': encoding = record.take<std::uint8_t>(); break;
        case 'P': {
            const auto personality = record.take<std::uint8_t>();
            record.encoded(personality, true);
            break;
        }
        case 'S': break;
        default: fail("unsupported unwind CIE augmentation field");
        }
    }
    if (record.pos - before != payload)
        fail("unwind CIE augmentation length mismatch");
    return encoding;
}

void check_eh_frame(View bytes, std::uint64_t va, std::uint64_t start, std::uint64_t end,
                    bool allow_unwind_overlap) {
    std::unordered_map<std::size_t, std::uint8_t> cies;
    Cursor stream{bytes, va};
    while (stream.pos < bytes.size()) {
        const auto offset = stream.pos;
        std::uint64_t length = stream.take<std::uint32_t>();
        if (!length) {
            if (std::ranges::any_of(bytes.subspan(stream.pos), [](auto value) { return value != 0; }))
                fail("data after .eh_frame terminator");
            return;
        }
        const bool extended = length == UINT32_MAX;
        if (extended)
            length = stream.take<std::uint64_t>();
        const auto id_offset = stream.pos;
        Cursor record{slice(bytes, stream.pos, length), add(va, stream.pos)};
        stream.skip(length);
        const std::uint64_t id = extended ? record.take<std::uint64_t>() : record.take<std::uint32_t>();
        if (!id) {
            cies.emplace(offset, cie_encoding(record));
            continue;
        }
        if (id > id_offset || !cies.contains(id_offset - id))
            fail("invalid unwind FDE CIE reference");
        const auto encoding = cies.at(id_offset - id);
        const auto begin = record.encoded(encoding);
        const auto size = record.encoded(encoding & 15);
        if (begin < 0 || size < 0 || begin + size > UINT64_MAX)
            fail("invalid unwind FDE range");
        if (size && begin < end && begin + size > start) {
            if (!allow_unwind_overlap)
                fail("unwind FDE overlaps the detour entry at " + hex(start));
            std::cerr << "static-detour: warning: unwind FDE ["
                      << hex(static_cast<std::uint64_t>(begin)) << ", "
                      << hex(static_cast<std::uint64_t>(begin + size))
                      << ") overlaps the detour entry inspection range [" << hex(start) << ", "
                      << hex(end)
                      << "). Stack unwinding through hooks or trampolines is unsupported.\n";
        }
    }
}

} // namespace

void check_unwind(const Elf& input, std::uint64_t start, std::uint64_t end,
                  bool allow_unwind_overlap) {
    std::optional<std::uint64_t> eh_frame;
    std::optional<std::uint64_t> indexed_frame;
    for (std::size_t i = 1; i < input.sections.size(); ++i) {
        const auto& section = input.sections[i];
        if (!section.sh_size)
            continue;
        const auto name = input.name(i);
        if (name == ".eh_frame") {
            const auto data = input.at(section.sh_addr, section.sh_size, PF_R);
            if (data.data() != input.content(i).data())
                fail("unwind section has an inconsistent file mapping");
            check_eh_frame(data, section.sh_addr, start, end, allow_unwind_overlap);
            if (eh_frame)
                fail("duplicate .eh_frame sections");
            eh_frame = section.sh_addr;
        }
        if (name == ".eh_frame_hdr") {
            for (const auto& program : input.programs) {
                if (program.p_type == PT_GNU_EH_FRAME && program.p_vaddr == section.sh_addr &&
                    program.p_offset == section.sh_offset && program.p_filesz == section.sh_size) {
                    Cursor header{input.at(section.sh_addr, section.sh_size, PF_R), section.sh_addr};
                    if (header.bytes.data() != input.content(i).data() || header.take<std::uint8_t>() != 1)
                        fail("invalid .eh_frame_hdr mapping or version");
                    const auto encoding = header.take<std::uint8_t>();
                    header.skip(2); // FDE count and search table encodings.
                    const auto target = header.encoded(encoding);
                    if (target < 0 || target > UINT64_MAX)
                        fail("invalid .eh_frame_hdr target");
                    indexed_frame = static_cast<std::uint64_t>(target);
                }
            }
        }
        if (name == ".sframe" || name == ".debug_frame" || name == ".zdebug_frame" ||
            name == ".ARM.exidx" || name == ".ARM.extab")
            fail("cannot verify unwind consistency with " + name);
    }
    for (const auto& program : input.programs) {
        if (program.p_type == PT_GNU_EH_FRAME && (!eh_frame || eh_frame != indexed_frame))
            fail("PT_GNU_EH_FRAME has no supported unwind sections");
#ifdef PT_GNU_SFRAME
        if (program.p_type == PT_GNU_SFRAME)
            fail("cannot verify unwind consistency with PT_GNU_SFRAME");
#endif
    }
}

} // namespace detour
