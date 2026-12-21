// SPDX-License-Identifier: GPL-3.0-or-later
#include "windows_driver_archive.h"
#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <stdexcept>
#include <vector>
#include <zlib.h>

namespace droidvm::pkg {
namespace {

constexpr size_t kMaxArchiveBytes = 512ULL * 1024ULL * 1024ULL;
constexpr size_t kMaxTotalUnpacked = 1024ULL * 1024ULL * 1024ULL;
constexpr size_t kMaxEntries = 8192;

std::string lower_ascii(std::string s) {
    for (char& c : s) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return s;
}

uint16_t le16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}

uint32_t le32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0])
        | (static_cast<uint32_t>(p[1]) << 8)
        | (static_cast<uint32_t>(p[2]) << 16)
        | (static_cast<uint32_t>(p[3]) << 24);
}

std::filesystem::path safe_member_path(const std::string& dest_dir, const std::string& raw_name) {
    std::string norm = raw_name;
    for (char& c : norm) {
        if (c == '\\') c = '/';
    }
    while (!norm.empty() && norm.front() == '/') norm.erase(norm.begin());
    if (norm.empty()) throw std::runtime_error("Empty archive member path");

    std::filesystem::path rel;
    size_t pos = 0;
    while (pos < norm.size()) {
        size_t slash = norm.find('/', pos);
        std::string part = (slash == std::string::npos) ? norm.substr(pos) : norm.substr(pos, slash - pos);
        if (part.empty() || part == ".") {
            if (slash == std::string::npos) break;
            pos = slash + 1;
            continue;
        }
        if (part == ".." || part.find('\0') != std::string::npos || part.find(':') != std::string::npos) {
            throw std::runtime_error("Unsafe archive member path: " + raw_name);
        }
        rel /= part;
        if (slash == std::string::npos) break;
        pos = slash + 1;
    }
    if (rel.empty()) throw std::runtime_error("Empty archive member path");
    return std::filesystem::path(dest_dir) / rel;
}

void write_file_bytes(const std::filesystem::path& target, const uint8_t* data, size_t len) {
    std::error_code ec;
    std::filesystem::create_directories(target.parent_path(), ec);
    if (ec) throw std::runtime_error("Failed to create directory: " + ec.message());
    std::ofstream out(target, std::ios::binary | std::ios::trunc);
    if (!out) throw std::runtime_error("Failed to write extracted file: " + target.string());
    if (len > 0) {
        out.write(reinterpret_cast<const char*>(data), static_cast<std::streamsize>(len));
        if (!out) throw std::runtime_error("Failed to flush extracted file: " + target.string());
    }
}

std::vector<uint8_t> read_whole_file(const std::string& path) {
    std::ifstream in(path, std::ios::binary | std::ios::ate);
    if (!in) throw std::runtime_error("Failed to open driver archive: " + path);
    auto sz = in.tellg();
    if (sz < 0 || static_cast<size_t>(sz) > kMaxArchiveBytes) {
        throw std::runtime_error("Driver archive is empty or exceeds size limit");
    }
    std::vector<uint8_t> buf(static_cast<size_t>(sz));
    in.seekg(0);
    if (!buf.empty() && !in.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(buf.size()))) {
        throw std::runtime_error("Failed to read driver archive: " + path);
    }
    return buf;
}

std::vector<uint8_t> raw_inflate(
    const uint8_t* src,
    size_t src_len,
    size_t expected_len,
    const std::vector<uint8_t>* dict) {
    z_stream zs{};
    if (inflateInit2(&zs, -MAX_WBITS) != Z_OK) {
        throw std::runtime_error("Failed to initialize zlib inflater");
    }
    if (dict && !dict->empty()) {
        inflateSetDictionary(&zs, dict->data(), static_cast<uInt>(dict->size()));
    }
    std::vector<uint8_t> out(expected_len);
    zs.next_in = const_cast<Bytef*>(src);
    zs.avail_in = static_cast<uInt>(src_len);
    zs.next_out = out.data();
    zs.avail_out = static_cast<uInt>(out.size());
    int rc = inflate(&zs, Z_FINISH);
    size_t produced = zs.total_out;
    inflateEnd(&zs);
    if (rc != Z_STREAM_END && rc != Z_OK) {
        throw std::runtime_error("Failed to decompress archive entry");
    }
    out.resize(produced);
    return out;
}

void extract_zip(const std::vector<uint8_t>& data, const std::string& dest_dir) {
    if (data.size() < 22) throw std::runtime_error("Invalid ZIP archive");
    size_t search_start = data.size() > 65557 ? data.size() - 65557 : 0;
    size_t eocd = std::string::npos;
    for (size_t i = data.size() - 22;; --i) {
        if (le32(data.data() + i) == 0x06054b50U) {
            eocd = i;
            break;
        }
        if (i == search_start) break;
    }
    if (eocd == std::string::npos) throw std::runtime_error("ZIP end-of-central-directory not found");

    uint16_t count = le16(data.data() + eocd + 10);
    uint32_t cd_size = le32(data.data() + eocd + 12);
    uint32_t cd_off = le32(data.data() + eocd + 16);
    if (count > kMaxEntries || static_cast<size_t>(cd_off) + cd_size > data.size()) {
        throw std::runtime_error("Invalid ZIP central directory");
    }

    size_t cursor = cd_off;
    size_t total_out = 0;
    for (uint16_t i = 0; i < count; ++i) {
        if (cursor + 46 > data.size() || le32(data.data() + cursor) != 0x02014b50U) {
            throw std::runtime_error("Corrupt ZIP central directory entry");
        }
        uint16_t method = le16(data.data() + cursor + 10);
        uint32_t comp_size = le32(data.data() + cursor + 20);
        uint32_t uncomp_size = le32(data.data() + cursor + 24);
        uint16_t name_len = le16(data.data() + cursor + 28);
        uint16_t extra_len = le16(data.data() + cursor + 30);
        uint16_t comment_len = le16(data.data() + cursor + 32);
        uint32_t local_off = le32(data.data() + cursor + 42);
        if (cursor + 46 + name_len + extra_len + comment_len > data.size()) {
            throw std::runtime_error("Truncated ZIP central directory entry");
        }
        std::string name(reinterpret_cast<const char*>(data.data() + cursor + 46), name_len);
        cursor += 46 + name_len + extra_len + comment_len;

        if (name.empty() || name.back() == '/' || name.back() == '\\') continue;
        if (total_out + uncomp_size > kMaxTotalUnpacked) {
            throw std::runtime_error("ZIP unpacked size exceeds limit");
        }
        if (static_cast<size_t>(local_off) + 30 > data.size() || le32(data.data() + local_off) != 0x04034b50U) {
            throw std::runtime_error("Invalid ZIP local header");
        }
        uint16_t l_name_len = le16(data.data() + local_off + 26);
        uint16_t l_extra_len = le16(data.data() + local_off + 28);
        size_t payload_off = static_cast<size_t>(local_off) + 30 + l_name_len + l_extra_len;
        if (payload_off + comp_size > data.size()) {
            throw std::runtime_error("Truncated ZIP entry payload");
        }

        auto target = safe_member_path(dest_dir, name);
        if (method == 0) {
            if (comp_size != uncomp_size) throw std::runtime_error("Invalid stored ZIP entry");
            write_file_bytes(target, data.data() + payload_off, uncomp_size);
        } else if (method == 8) {
            auto plain = raw_inflate(data.data() + payload_off, comp_size, uncomp_size, nullptr);
            write_file_bytes(target, plain.data(), plain.size());
        } else {
            throw std::runtime_error("Unsupported ZIP compression method");
        }
        total_out += uncomp_size;
    }
}

void extract_cab(const std::vector<uint8_t>& data, const std::string& dest_dir) {
    if (data.size() < 36 || std::memcmp(data.data(), "MSCF", 4) != 0) {
        throw std::runtime_error("Invalid CAB archive header");
    }
    uint32_t files_off = le32(data.data() + 16);
    uint16_t num_folders = le16(data.data() + 26);
    uint16_t num_files = le16(data.data() + 28);
    uint16_t flags = le16(data.data() + 30);
    if (num_files > kMaxEntries) throw std::runtime_error("CAB has too many entries");

    size_t pos = 36;
    uint16_t cb_cfheader = 0;
    uint8_t cb_cffolder = 0;
    uint8_t cb_cfdata = 0;
    if (flags & 0x0004) {
        if (pos + 4 > data.size()) throw std::runtime_error("Truncated CAB reserve header");
        cb_cfheader = le16(data.data() + pos);
        cb_cffolder = data[pos + 2];
        cb_cfdata = data[pos + 3];
        pos += 4 + cb_cfheader;
    }
    auto skip_cstr = [&]() {
        while (pos < data.size() && data[pos] != 0) ++pos;
        if (pos >= data.size()) throw std::runtime_error("Truncated CAB string");
        ++pos;
    };
    if (flags & 0x0001) { skip_cstr(); skip_cstr(); }
    if (flags & 0x0002) { skip_cstr(); skip_cstr(); }

    struct Folder {
        uint32_t data_off = 0;
        uint16_t num_blocks = 0;
        uint16_t comp_type = 0;
    };
    std::vector<Folder> folders(num_folders);
    for (uint16_t i = 0; i < num_folders; ++i) {
        if (pos + 8 + cb_cffolder > data.size()) throw std::runtime_error("Truncated CAB folder table");
        folders[i].data_off = le32(data.data() + pos);
        folders[i].num_blocks = le16(data.data() + pos + 4);
        folders[i].comp_type = static_cast<uint16_t>(le16(data.data() + pos + 6) & 0x000F);
        pos += 8 + cb_cffolder;
    }

    // Decompress each folder into a contiguous byte stream
    std::vector<std::vector<uint8_t>> folder_streams(num_folders);
    size_t total_out = 0;
    for (uint16_t fi = 0; fi < num_folders; ++fi) {
        const auto& f = folders[fi];
        if (f.comp_type != 0 && f.comp_type != 1) {
            throw std::runtime_error("Unsupported CAB compression (LZX/Quantum CAB requires wintool support)");
        }
        size_t dpos = f.data_off;
        std::vector<uint8_t> prev_dict;
        auto& stream = folder_streams[fi];
        for (uint16_t bi = 0; bi < f.num_blocks; ++bi) {
            if (dpos + 8 + cb_cfdata > data.size()) throw std::runtime_error("Truncated CAB data block");
            uint16_t cb_data = le16(data.data() + dpos + 4);
            uint16_t cb_uncomp = le16(data.data() + dpos + 6);
            dpos += 8 + cb_cfdata;
            if (dpos + cb_data > data.size()) throw std::runtime_error("Truncated CAB data payload");
            if (total_out + cb_uncomp > kMaxTotalUnpacked) {
                throw std::runtime_error("CAB unpacked size exceeds limit");
            }
            if (f.comp_type == 0) {
                stream.insert(stream.end(), data.begin() + static_cast<std::ptrdiff_t>(dpos),
                              data.begin() + static_cast<std::ptrdiff_t>(dpos + cb_data));
            } else {
                if (cb_data < 2 || data[dpos] != 'C' || data[dpos + 1] != 'K') {
                    throw std::runtime_error("Invalid MSZIP CAB block signature");
                }
                auto block = raw_inflate(
                    data.data() + dpos + 2, cb_data - 2, cb_uncomp,
                    prev_dict.empty() ? nullptr : &prev_dict);
                stream.insert(stream.end(), block.begin(), block.end());
                if (block.size() >= 32768) {
                    prev_dict.assign(block.end() - 32768, block.end());
                } else {
                    prev_dict.insert(prev_dict.end(), block.begin(), block.end());
                    if (prev_dict.size() > 32768) {
                        prev_dict.erase(prev_dict.begin(), prev_dict.end() - 32768);
                    }
                }
            }
            total_out += cb_uncomp;
            dpos += cb_data;
        }
    }

    size_t fpos = files_off;
    for (uint16_t i = 0; i < num_files; ++i) {
        if (fpos + 16 > data.size()) throw std::runtime_error("Truncated CAB file table");
        uint32_t cb_file = le32(data.data() + fpos);
        uint32_t uoff = le32(data.data() + fpos + 4);
        uint16_t ifolder = le16(data.data() + fpos + 8);
        fpos += 16;
        size_t name_start = fpos;
        while (fpos < data.size() && data[fpos] != 0) ++fpos;
        if (fpos >= data.size()) throw std::runtime_error("Truncated CAB filename");
        std::string name(reinterpret_cast<const char*>(data.data() + name_start), fpos - name_start);
        ++fpos;

        if (ifolder >= num_folders) continue;
        const auto& stream = folder_streams[ifolder];
        if (static_cast<size_t>(uoff) + cb_file > stream.size()) {
            throw std::runtime_error("CAB file out of folder bounds: " + name);
        }
        auto target = safe_member_path(dest_dir, name);
        write_file_bytes(target, stream.data() + uoff, cb_file);
    }
}

} // namespace

bool is_driver_archive_path(const std::string& path) {
    auto low = lower_ascii(path);
    return low.ends_with(".zip") || low.ends_with(".cab");
}

void extract_driver_archive(const std::string& archive_path, const std::string& dest_dir) {
    auto data = read_whole_file(archive_path);
    auto low = lower_ascii(archive_path);
    if (low.ends_with(".zip")) {
        extract_zip(data, dest_dir);
    } else if (low.ends_with(".cab")) {
        extract_cab(data, dest_dir);
    } else {
        throw std::runtime_error("Unsupported driver archive format");
    }
}

} // namespace droidvm::pkg
