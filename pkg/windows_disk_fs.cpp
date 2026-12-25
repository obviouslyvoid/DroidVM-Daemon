// SPDX-License-Identifier: GPL-3.0-or-later
#include "pkg/windows_disk_fs.h"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <stdexcept>
#include <unistd.h>

namespace droidvm::pkg {
namespace {

uint16_t le16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}

uint32_t le32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

uint64_t le64(const uint8_t* p) {
    return static_cast<uint64_t>(le32(p)) | (static_cast<uint64_t>(le32(p + 4)) << 32);
}

uint32_t be32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
}

uint64_t be64(const uint8_t* p) {
    return (static_cast<uint64_t>(be32(p)) << 32) | static_cast<uint64_t>(be32(p + 4));
}

std::string ascii_lower(std::string s) {
    for (auto& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

std::string utf16le_to_utf8(const uint8_t* data, size_t code_units) {
    std::string out;
    out.reserve(code_units);
    for (size_t i = 0; i < code_units; ++i) {
        uint32_t cp = le16(data + i * 2);
        if (cp == 0 || cp == 0xFFFF) break;
        if (cp >= 0xD800 && cp <= 0xDBFF && i + 1 < code_units) {
            uint32_t lo = le16(data + (i + 1) * 2);
            if (lo >= 0xDC00 && lo <= 0xDFFF) {
                cp = 0x10000 + (((cp - 0xD800) << 10) | (lo - 0xDC00));
                ++i;
            }
        }
        if (cp < 0x80) {
            out.push_back(static_cast<char>(cp));
        } else if (cp < 0x800) {
            out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else if (cp < 0x10000) {
            out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else {
            out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        }
    }
    return out;
}

std::vector<std::string> split_win_path(const std::string& raw) {
    std::vector<std::string> parts;
    std::string cur;
    for (char c : raw) {
        if (c == '\\' || c == '/') {
            if (!cur.empty() && cur != ".") {
                if (cur == "..") {
                    if (!parts.empty()) parts.pop_back();
                } else {
                    parts.push_back(cur);
                }
            }
            cur.clear();
        } else {
            cur.push_back(c);
        }
    }
    if (!cur.empty() && cur != ".") {
        if (cur == "..") {
            if (!parts.empty()) parts.pop_back();
        } else {
            parts.push_back(cur);
        }
    }
    return parts;
}

std::string join_win_path(const std::vector<std::string>& parts, const std::string& leaf = {}) {
    std::string out = "\\";
    for (size_t i = 0; i < parts.size(); ++i) {
        if (i > 0) out.push_back('\\');
        out += parts[i];
    }
    if (!leaf.empty()) {
        if (out.size() > 1) out.push_back('\\');
        out += leaf;
    }
    return out;
}

class VirtualDisk {
public:
    explicit VirtualDisk(const std::string& path, int depth = 0) {
        if (depth >= 32) throw std::runtime_error("QCOW2 backing chain is too deep");
        fd_ = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
        if (fd_ < 0) throw std::runtime_error("Cannot open disk image");
        try {
            off_t end = ::lseek(fd_, 0, SEEK_END);
            if (end <= 0) throw std::runtime_error("Disk image is empty");
            file_size_ = static_cast<uint64_t>(end);
            virtual_size_ = file_size_;

            uint8_t hdr[72]{};
            if (file_size_ >= sizeof(hdr) && pread_exact(0, hdr, sizeof(hdr)) &&
                std::memcmp(hdr, "QFI\xfb", 4) == 0) {
                uint32_t ver = be32(hdr + 4);
                if (ver != 2 && ver != 3) throw std::runtime_error("Unsupported QCOW2 version");
                uint32_t crypt = be32(hdr + 32);
                if (crypt != 0) throw std::runtime_error("Encrypted QCOW2 is not supported");
                cluster_bits_ = be32(hdr + 20);
                if (cluster_bits_ < 9 || cluster_bits_ > 21)
                    throw std::runtime_error("Invalid QCOW2 cluster size");
                cluster_size_ = 1ULL << cluster_bits_;
                l2_entries_ = cluster_size_ / 8;
                virtual_size_ = be64(hdr + 24);
                l1_size_ = be32(hdr + 36);
                l1_offset_ = be64(hdr + 40);
                if (l1_size_ == 0 || l1_size_ > (1u << 22))
                    throw std::runtime_error("Invalid QCOW2 L1 table");
                uint64_t backing_off = be64(hdr + 8);
                uint32_t backing_sz = be32(hdr + 16);
                if (backing_off != 0 || backing_sz != 0) {
                    if (backing_off < sizeof(hdr) || backing_sz == 0 || backing_sz > 1023 ||
                        backing_off + backing_sz > cluster_size_) {
                        throw std::runtime_error("Invalid QCOW2 backing file header");
                    }
                    std::string backing_raw(backing_sz, '\0');
                    if (!pread_exact(backing_off, reinterpret_cast<uint8_t*>(backing_raw.data()), backing_sz) ||
                        backing_raw.find('\0') != std::string::npos) {
                        throw std::runtime_error("Failed to read QCOW2 backing file path");
                    }
                    std::filesystem::path backing_path(backing_raw);
                    if (backing_path.is_relative()) {
                        backing_path = std::filesystem::path(path).parent_path() / backing_path;
                    } else if (path.starts_with("/data/media/")) {
                        constexpr std::string_view emulated = "/storage/emulated/";
                        constexpr std::string_view sdcard = "/sdcard/";
                        if (backing_raw.starts_with(emulated)) {
                            backing_path = "/data/media/" + backing_raw.substr(emulated.size());
                        } else if (backing_raw.starts_with(sdcard)) {
                            backing_path = "/data/media/0/" + backing_raw.substr(sdcard.size());
                        }
                    }
                    backing_ = std::make_unique<VirtualDisk>(backing_path.lexically_normal().string(), depth + 1);
                }
                l1_.resize(l1_size_);
                std::vector<uint8_t> raw_l1(static_cast<size_t>(l1_size_) * 8);
                if (!pread_exact(l1_offset_, raw_l1.data(), raw_l1.size()))
                    throw std::runtime_error("Failed to read QCOW2 L1 table");
                for (uint32_t i = 0; i < l1_size_; ++i) l1_[i] = be64(raw_l1.data() + static_cast<size_t>(i) * 8);
                is_qcow2_ = true;
            }
        } catch (...) {
            if (fd_ >= 0) {
                ::close(fd_);
                fd_ = -1;
            }
            throw;
        }
    }

    ~VirtualDisk() {
        if (fd_ >= 0) ::close(fd_);
    }

    VirtualDisk(const VirtualDisk&) = delete;
    VirtualDisk& operator=(const VirtualDisk&) = delete;

    uint64_t size() const { return virtual_size_; }

    void read(uint64_t offset, uint8_t* buf, size_t len) const {
        if (len == 0) return;
        if (offset > virtual_size_ || len > virtual_size_ - offset) {
            std::memset(buf, 0, len);
            if (offset >= virtual_size_) return;
            len = static_cast<size_t>(virtual_size_ - offset);
        }
        if (!is_qcow2_) {
            if (!pread_exact(offset, buf, len)) {
                throw std::runtime_error("Failed to read raw disk image");
            }
            return;
        }
        auto read_unallocated = [&](uint64_t cur, uint8_t* dst, size_t chunk) {
            if (backing_) {
                backing_->read(cur, dst, chunk);
            } else {
                std::memset(dst, 0, chunk);
            }
        };
        size_t done = 0;
        while (done < len) {
            uint64_t cur = offset + done;
            uint64_t cluster_idx = cur >> cluster_bits_;
            uint64_t in_cluster = cur & (cluster_size_ - 1);
            size_t chunk = static_cast<size_t>(std::min<uint64_t>(len - done, cluster_size_ - in_cluster));

            uint64_t l1_idx = cluster_idx / l2_entries_;
            uint64_t l2_idx = cluster_idx % l2_entries_;
            if (l1_idx >= l1_.size()) {
                read_unallocated(cur, buf + done, chunk);
                done += chunk;
                continue;
            }
            uint64_t l2_off = l1_[static_cast<size_t>(l1_idx)] & 0x00fffffffffffe00ULL;
            if (l2_off == 0) {
                read_unallocated(cur, buf + done, chunk);
                done += chunk;
                continue;
            }
            const auto& l2 = load_l2(l2_off);
            uint64_t entry = l2[static_cast<size_t>(l2_idx)];
            if (entry & (1ULL << 62)) {
                throw std::runtime_error("Compressed QCOW2 clusters are not supported for browsing");
            }
            if ((entry & 1ULL) != 0) {
                // Zero-flagged cluster (QCOW2 v3): must not fall through to backing.
                std::memset(buf + done, 0, chunk);
                done += chunk;
                continue;
            }
            uint64_t host_cluster = entry & 0x00fffffffffffe00ULL;
            if (host_cluster == 0) {
                read_unallocated(cur, buf + done, chunk);
            } else if (!pread_exact(host_cluster + in_cluster, buf + done, chunk)) {
                throw std::runtime_error("Failed to read QCOW2 cluster");
            }
            done += chunk;
        }
    }

private:
    bool pread_exact(uint64_t offset, uint8_t* buf, size_t len) const {
        size_t got = 0;
        while (got < len) {
            ssize_t n = ::pread(fd_, buf + got, len - got, static_cast<off_t>(offset + got));
            if (n <= 0) return false;
            got += static_cast<size_t>(n);
        }
        return true;
    }

    const std::vector<uint64_t>& load_l2(uint64_t l2_off) const {
        auto it = l2_cache_.find(l2_off);
        if (it != l2_cache_.end()) return it->second;
        if (l2_cache_.size() >= 64) l2_cache_.clear();
        std::vector<uint8_t> raw(static_cast<size_t>(cluster_size_));
        if (!pread_exact(l2_off, raw.data(), raw.size())) {
            throw std::runtime_error("Failed to read QCOW2 L2 table");
        }
        std::vector<uint64_t> entries(static_cast<size_t>(l2_entries_));
        for (size_t i = 0; i < entries.size(); ++i) {
            entries[i] = be64(raw.data() + i * 8);
        }
        return l2_cache_.emplace(l2_off, std::move(entries)).first->second;
    }

    int fd_ = -1;
    uint64_t file_size_ = 0;
    uint64_t virtual_size_ = 0;
    bool is_qcow2_ = false;
    uint32_t cluster_bits_ = 16;
    uint64_t cluster_size_ = 65536;
    uint64_t l2_entries_ = 8192;
    uint32_t l1_size_ = 0;
    uint64_t l1_offset_ = 0;
    std::vector<uint64_t> l1_;
    mutable std::map<uint64_t, std::vector<uint64_t>> l2_cache_;
    std::unique_ptr<VirtualDisk> backing_;
};

struct PartitionSlice {
    uint64_t offset = 0;
    uint64_t length = 0;
    bool is_esp = false;
    bool is_ntfs = false;
};

constexpr uint8_t kEspGuid[16] = {
    0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11,
    0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e, 0xc9, 0x3b
};

std::vector<PartitionSlice> parse_gpt(const VirtualDisk& disk) {
    std::vector<PartitionSlice> out;
    for (uint64_t sector_size : {512ULL, 4096ULL}) {
        if (disk.size() < sector_size * 4) continue;
        uint8_t hdr[92]{};
        disk.read(sector_size, hdr, sizeof(hdr));
        if (std::memcmp(hdr, "EFI PART", 8) != 0) continue;
        uint64_t part_lba = le64(hdr + 72);
        uint32_t num_parts = le32(hdr + 80);
        uint32_t entry_size = le32(hdr + 84);
        if (num_parts == 0 || num_parts > 256 || entry_size < 128 || entry_size > 1024) continue;
        std::vector<uint8_t> table(static_cast<size_t>(num_parts) * entry_size);
        disk.read(part_lba * sector_size, table.data(), table.size());
        for (uint32_t i = 0; i < num_parts; ++i) {
            const uint8_t* e = table.data() + static_cast<size_t>(i) * entry_size;
            bool empty = true;
            for (int b = 0; b < 16; ++b) {
                if (e[b] != 0) {
                    empty = false;
                    break;
                }
            }
            if (empty) continue;
            uint64_t first_lba = le64(e + 32);
            uint64_t last_lba = le64(e + 40);
            if (last_lba < first_lba) continue;
            PartitionSlice p;
            p.offset = first_lba * sector_size;
            p.length = (last_lba - first_lba + 1) * sector_size;
            p.is_esp = (std::memcmp(e, kEspGuid, 16) == 0);
            uint8_t boot[512]{};
            if (p.length >= 512) {
                disk.read(p.offset, boot, sizeof(boot));
                p.is_ntfs = (std::memcmp(boot + 3, "NTFS    ", 8) == 0);
            }
            out.push_back(p);
        }
        if (!out.empty()) break;
    }
    return out;
}

// ==================== FAT32 Reader (ESP) ====================

std::string decode_fat_short_name(const uint8_t* ent) {
    std::string base(reinterpret_cast<const char*>(ent), 8);
    while (!base.empty() && base.back() == ' ') base.pop_back();
    std::string ext(reinterpret_cast<const char*>(ent + 8), 3);
    while (!ext.empty() && ext.back() == ' ') ext.pop_back();
    uint8_t nt_case = ent[12];
    if (nt_case & 0x08) base = ascii_lower(base);
    if (nt_case & 0x10) ext = ascii_lower(ext);
    return ext.empty() ? base : (base + "." + ext);
}

struct FatItem {
    std::string name;
    bool is_dir = false;
    uint32_t cluster = 0;
    uint32_t size = 0;
};

DiskFsListing list_fat32(
    const VirtualDisk& disk,
    const PartitionSlice& part,
    const std::vector<std::string>& path_parts) {
    uint8_t bpb[512]{};
    disk.read(part.offset, bpb, sizeof(bpb));
    uint16_t bps = le16(bpb + 11);
    uint8_t spc = bpb[13];
    uint16_t reserved = le16(bpb + 14);
    uint8_t num_fats = bpb[16];
    uint32_t fat_sz = le32(bpb + 36);
    uint32_t root_cluster = le32(bpb + 44);
    if (bps < 512 || (bps & (bps - 1)) != 0 || spc == 0 || fat_sz == 0 || root_cluster < 2) {
        throw std::runtime_error("Unsupported or invalid FAT32 ESP partition");
    }
    const uint64_t fat_offset = part.offset + static_cast<uint64_t>(reserved) * bps;
    const uint64_t data_offset = fat_offset + static_cast<uint64_t>(num_fats) * fat_sz * bps;
    const uint64_t cluster_bytes = static_cast<uint64_t>(bps) * spc;

    auto read_dir_cluster_chain = [&](uint32_t start_cluster) -> std::vector<FatItem> {
        std::vector<FatItem> items;
        uint32_t cur = start_cluster;
        std::vector<uint8_t> buf(static_cast<size_t>(cluster_bytes));
        std::string lfn;
        int guard = 0;
        while (cur >= 2 && cur < 0x0FFFFFF8U && guard++ < 512) {
            uint64_t off = data_offset + static_cast<uint64_t>(cur - 2) * cluster_bytes;
            disk.read(off, buf.data(), buf.size());
            bool end_dir = false;
            for (size_t pos = 0; pos + 32 <= buf.size(); pos += 32) {
                const uint8_t* ent = buf.data() + pos;
                if (ent[0] == 0x00) {
                    end_dir = true;
                    break;
                }
                if (ent[0] == 0xE5) {
                    lfn.clear();
                    continue;
                }
                uint8_t attr = ent[11];
                if (attr == 0x0F) {
                    uint8_t chunk_u16[26];
                    std::memcpy(chunk_u16 + 0, ent + 1, 10);
                    std::memcpy(chunk_u16 + 10, ent + 14, 12);
                    std::memcpy(chunk_u16 + 22, ent + 28, 4);
                    std::string seg = utf16le_to_utf8(chunk_u16, 13);
                    lfn = seg + lfn;
                    continue;
                }
                if (attr & 0x08) { // Volume ID
                    lfn.clear();
                    continue;
                }
                std::string name = lfn.empty() ? decode_fat_short_name(ent) : lfn;
                lfn.clear();
                if (name.empty() || name == "." || name == "..") continue;
                FatItem item;
                item.name = std::move(name);
                item.is_dir = (attr & 0x10) != 0;
                item.cluster = (static_cast<uint32_t>(le16(ent + 20)) << 16) | le16(ent + 26);
                item.size = le32(ent + 28);
                items.push_back(std::move(item));
            }
            if (end_dir) break;
            uint8_t fat_ent[4]{};
            disk.read(fat_offset + static_cast<uint64_t>(cur) * 4, fat_ent, 4);
            cur = le32(fat_ent) & 0x0FFFFFFFU;
        }
        return items;
    };

    uint32_t dir_cluster = root_cluster;
    std::vector<std::string> resolved_parts;
    for (const auto& seg : path_parts) {
        auto entries = read_dir_cluster_chain(dir_cluster);
        std::string target = ascii_lower(seg);
        bool found = false;
        for (const auto& e : entries) {
            if (e.is_dir && ascii_lower(e.name) == target) {
                dir_cluster = e.cluster;
                resolved_parts.push_back(e.name);
                found = true;
                break;
            }
        }
        if (!found) throw std::runtime_error("Directory not found in EFI partition: " + seg);
    }

    auto raw_entries = read_dir_cluster_chain(dir_cluster);
    DiskFsListing listing;
    listing.partition = "esp";
    listing.path = join_win_path(resolved_parts);
    for (const auto& e : raw_entries) {
        DiskFsEntry item;
        item.name = e.name;
        item.path = join_win_path(resolved_parts, e.name);
        item.is_dir = e.is_dir;
        item.size = e.is_dir ? 0 : e.size;
        listing.entries.push_back(std::move(item));
    }
    return listing;
}

uint64_t stream_fat32_file(
    const VirtualDisk& disk,
    const PartitionSlice& part,
    const std::vector<std::string>& path_parts,
    std::string& resolved_out,
    uint64_t max_bytes,
    const std::function<void(const uint8_t*, size_t)>& sink) {
    if (path_parts.empty()) throw std::runtime_error("File path is empty");
    uint8_t bpb[512]{};
    disk.read(part.offset, bpb, sizeof(bpb));
    uint16_t bps = le16(bpb + 11);
    uint8_t spc = bpb[13];
    uint16_t reserved = le16(bpb + 14);
    uint8_t num_fats = bpb[16];
    uint32_t fat_sz = le32(bpb + 36);
    uint32_t root_cluster = le32(bpb + 44);
    if (bps < 512 || (bps & (bps - 1)) != 0 || spc == 0 || fat_sz == 0 || root_cluster < 2) {
        throw std::runtime_error("Unsupported or invalid FAT32 ESP partition");
    }
    const uint64_t fat_offset = part.offset + static_cast<uint64_t>(reserved) * bps;
    const uint64_t data_offset = fat_offset + static_cast<uint64_t>(num_fats) * fat_sz * bps;
    const uint64_t cluster_bytes = static_cast<uint64_t>(bps) * spc;

    auto read_dir_cluster_chain = [&](uint32_t start_cluster) -> std::vector<FatItem> {
        std::vector<FatItem> items;
        uint32_t cur = start_cluster;
        std::vector<uint8_t> buf(static_cast<size_t>(cluster_bytes));
        std::string lfn;
        int guard = 0;
        while (cur >= 2 && cur < 0x0FFFFFF8U && guard++ < 512) {
            uint64_t off = data_offset + static_cast<uint64_t>(cur - 2) * cluster_bytes;
            disk.read(off, buf.data(), buf.size());
            bool end_dir = false;
            for (size_t pos = 0; pos + 32 <= buf.size(); pos += 32) {
                const uint8_t* ent = buf.data() + pos;
                if (ent[0] == 0x00) { end_dir = true; break; }
                if (ent[0] == 0xE5) { lfn.clear(); continue; }
                uint8_t attr = ent[11];
                if (attr == 0x0F) {
                    uint8_t chunk_u16[26];
                    std::memcpy(chunk_u16 + 0, ent + 1, 10);
                    std::memcpy(chunk_u16 + 10, ent + 14, 12);
                    std::memcpy(chunk_u16 + 22, ent + 28, 4);
                    lfn = utf16le_to_utf8(chunk_u16, 13) + lfn;
                    continue;
                }
                if (attr & 0x08) { lfn.clear(); continue; }
                std::string name = lfn.empty() ? decode_fat_short_name(ent) : lfn;
                lfn.clear();
                if (name.empty() || name == "." || name == "..") continue;
                FatItem item;
                item.name = std::move(name);
                item.is_dir = (attr & 0x10) != 0;
                item.cluster = (static_cast<uint32_t>(le16(ent + 20)) << 16) | le16(ent + 26);
                item.size = le32(ent + 28);
                items.push_back(std::move(item));
            }
            if (end_dir) break;
            uint8_t fat_ent[4]{};
            disk.read(fat_offset + static_cast<uint64_t>(cur) * 4, fat_ent, 4);
            cur = le32(fat_ent) & 0x0FFFFFFFU;
        }
        return items;
    };

    uint32_t dir_cluster = root_cluster;
    std::vector<std::string> resolved_parts;
    for (size_t i = 0; i + 1 < path_parts.size(); ++i) {
        auto entries = read_dir_cluster_chain(dir_cluster);
        std::string target = ascii_lower(path_parts[i]);
        bool found = false;
        for (const auto& e : entries) {
            if (e.is_dir && ascii_lower(e.name) == target) {
                dir_cluster = e.cluster;
                resolved_parts.push_back(e.name);
                found = true;
                break;
            }
        }
        if (!found) throw std::runtime_error("Directory not found in EFI partition: " + path_parts[i]);
    }
    auto entries = read_dir_cluster_chain(dir_cluster);
    std::string target = ascii_lower(path_parts.back());
    const FatItem* file = nullptr;
    for (const auto& e : entries) {
        if (ascii_lower(e.name) == target) {
            if (e.is_dir) throw std::runtime_error("Path is a directory, not a file");
            file = &e;
            break;
        }
    }
    if (!file) throw std::runtime_error("File not found in EFI partition: " + path_parts.back());
    resolved_out = join_win_path(resolved_parts, file->name);

    uint64_t remaining = std::min<uint64_t>(file->size, max_bytes);
    uint32_t cur = file->cluster;
    std::vector<uint8_t> buf(static_cast<size_t>(cluster_bytes));
    uint64_t guard = 0;
    const uint64_t max_clusters = (file->size / cluster_bytes) + 64;
    while (remaining > 0 && cur >= 2 && cur < 0x0FFFFFF8U && guard++ < max_clusters) {
        size_t take = static_cast<size_t>(std::min<uint64_t>(remaining, cluster_bytes));
        uint64_t off = data_offset + static_cast<uint64_t>(cur - 2) * cluster_bytes;
        disk.read(off, buf.data(), take);
        sink(buf.data(), take);
        remaining -= take;
        if (remaining == 0) break;
        uint8_t fat_ent[4]{};
        disk.read(fat_offset + static_cast<uint64_t>(cur) * 4, fat_ent, 4);
        cur = le32(fat_ent) & 0x0FFFFFFFU;
    }
    return file->size;
}

// ==================== NTFS Reader (Windows partition) ====================

struct DataRun {
    uint64_t lcn = 0; // 0 if sparse
    uint64_t clusters = 0;
    bool sparse = false;
};

std::vector<DataRun> parse_data_runs(const uint8_t* p, size_t max_len) {
    std::vector<DataRun> runs;
    size_t pos = 0;
    int64_t cur_lcn = 0;
    while (pos < max_len && p[pos] != 0) {
        uint8_t hdr = p[pos++];
        uint8_t len_sz = hdr & 0x0F;
        uint8_t off_sz = (hdr >> 4) & 0x0F;
        if (len_sz == 0 || len_sz > 8 || off_sz > 8 || pos + len_sz + off_sz > max_len) break;
        uint64_t count = 0;
        for (uint8_t i = 0; i < len_sz; ++i) count |= static_cast<uint64_t>(p[pos + i]) << (i * 8);
        pos += len_sz;
        DataRun r;
        r.clusters = count;
        if (off_sz == 0) {
            r.sparse = true;
            r.lcn = 0;
        } else {
            int64_t delta = 0;
            for (uint8_t i = 0; i < off_sz; ++i) delta |= static_cast<int64_t>(p[pos + i]) << (i * 8);
            if (p[pos + off_sz - 1] & 0x80) {
                for (uint8_t i = off_sz; i < 8; ++i) delta |= static_cast<int64_t>(0xFF) << (i * 8);
            }
            pos += off_sz;
            cur_lcn += delta;
            if (cur_lcn < 0) break;
            r.lcn = static_cast<uint64_t>(cur_lcn);
        }
        runs.push_back(r);
    }
    return runs;
}

bool apply_usa_fixup(uint8_t* buf, size_t len, uint32_t sector_size) {
    if (len < 48 || sector_size < 512) return false;
    uint16_t usa_off = le16(buf + 4);
    uint16_t usa_cnt = le16(buf + 6);
    if (usa_cnt < 2 || static_cast<size_t>(usa_off) + static_cast<size_t>(usa_cnt) * 2 > len) return false;
    uint16_t usn = le16(buf + usa_off);
    for (uint16_t i = 1; i < usa_cnt; ++i) {
        size_t end_off = static_cast<size_t>(i) * sector_size;
        if (end_off > len) break;
        if (le16(buf + end_off - 2) != usn) return false;
        buf[end_off - 2] = buf[usa_off + i * 2];
        buf[end_off - 1] = buf[usa_off + i * 2 + 1];
    }
    return true;
}

struct NtfsDirItem {
    uint64_t mft_ref = 0;
    std::string name;
    bool is_dir = false;
    uint64_t size = 0;
    uint8_t name_space = 0;
};

// How much of a directory's index is read. WinSxS alone needs about 5 MiB; a
// damaged run list must not make this go on for ever.
constexpr uint64_t max_index_bytes = 64ULL << 20;

void parse_index_entries(const uint8_t* start, size_t avail, std::map<uint64_t, NtfsDirItem>& out) {
    size_t pos = 0;
    while (pos + 16 <= avail) {
        const uint8_t* e = start + pos;
        uint64_t mft_ref = le64(e) & 0x0000FFFFFFFFFFFFULL;
        uint16_t ent_len = le16(e + 8);
        uint16_t key_len = le16(e + 10);
        uint32_t flags = le32(e + 12);
        if (ent_len < 16 || pos + ent_len > avail) break;
        if (flags & 0x02) break; // Last entry in node
        if (key_len >= 66 && 16u + key_len <= ent_len) {
            const uint8_t* fn = e + 16;
            uint64_t real_size = le64(fn + 48);
            uint32_t file_attrs = le32(fn + 56);
            uint8_t name_len = fn[64];
            uint8_t ns = fn[65];
            if (66u + static_cast<size_t>(name_len) * 2 <= key_len) {
                std::string name = utf16le_to_utf8(fn + 66, name_len);
                if (!name.empty() && name != "." && name != "..") {
                    auto it = out.find(mft_ref);
                    // Prefer Win32 (1) or Win32&DOS (3) or POSIX (0) over DOS-only (2)
                    if (it == out.end() || (it->second.name_space == 2 && ns != 2)) {
                        NtfsDirItem item;
                        item.mft_ref = mft_ref;
                        item.name = std::move(name);
                        item.is_dir = (file_attrs & 0x10000000U) != 0;
                        item.size = item.is_dir ? 0 : real_size;
                        item.name_space = ns;
                        out[mft_ref] = std::move(item);
                    }
                }
            }
        }
        pos += ent_len;
    }
}

DiskFsListing list_ntfs(
    const VirtualDisk& disk,
    const PartitionSlice& part,
    const std::vector<std::string>& path_parts) {
    uint8_t bpb[512]{};
    disk.read(part.offset, bpb, sizeof(bpb));
    uint16_t bps = le16(bpb + 11);
    uint8_t spc = bpb[13];
    uint64_t mft_cluster = le64(bpb + 48);
    int8_t raw_mft_sz = static_cast<int8_t>(bpb[64]);
    if (bps < 512 || (bps & (bps - 1)) != 0 || spc == 0) {
        throw std::runtime_error("Invalid NTFS boot sector");
    }
    const uint64_t cluster_bytes = static_cast<uint64_t>(bps) * spc;
    const uint32_t mft_record_size = raw_mft_sz < 0
        ? (1u << static_cast<uint32_t>(-raw_mft_sz))
        : static_cast<uint32_t>(raw_mft_sz) * static_cast<uint32_t>(cluster_bytes);
    if (mft_record_size < 512 || mft_record_size > 16384) {
        throw std::runtime_error("Unsupported NTFS MFT record size");
    }

    // Read MFT record #0 ($MFT) to get the MFT runlist
    std::vector<uint8_t> mft0(mft_record_size);
    disk.read(part.offset + mft_cluster * cluster_bytes, mft0.data(), mft0.size());
    if (std::memcmp(mft0.data(), "FILE", 4) != 0 || !apply_usa_fixup(mft0.data(), mft0.size(), bps)) {
        throw std::runtime_error("Invalid NTFS $MFT record");
    }
    std::vector<DataRun> mft_runs;
    {
        uint16_t attr_off = le16(mft0.data() + 20);
        while (attr_off + 16 <= mft0.size()) {
            uint32_t type = le32(mft0.data() + attr_off);
            if (type == 0xFFFFFFFFU) break;
            uint32_t alen = le32(mft0.data() + attr_off + 4);
            if (alen < 16 || attr_off + alen > mft0.size()) break;
            uint8_t non_res = mft0[attr_off + 8];
            if (type == 0x80 && non_res != 0 && attr_off + 34 <= mft0.size()) {
                uint16_t run_off = le16(mft0.data() + attr_off + 32);
                if (run_off < alen) {
                    mft_runs = parse_data_runs(mft0.data() + attr_off + run_off, alen - run_off);
                }
                break;
            }
            attr_off = static_cast<uint16_t>(attr_off + alen);
        }
    }

    auto read_mft_record = [&](uint64_t index) -> std::vector<uint8_t> {
        std::vector<uint8_t> rec(mft_record_size);
        uint64_t byte_off = index * mft_record_size;
        uint64_t disk_off = 0;
        bool located = false;
        if (!mft_runs.empty()) {
            uint64_t voff = 0;
            for (const auto& r : mft_runs) {
                uint64_t rbytes = r.clusters * cluster_bytes;
                if (byte_off >= voff && byte_off + mft_record_size <= voff + rbytes) {
                    if (!r.sparse) {
                        disk_off = part.offset + r.lcn * cluster_bytes + (byte_off - voff);
                        located = true;
                    }
                    break;
                }
                voff += rbytes;
            }
        } else {
            disk_off = part.offset + mft_cluster * cluster_bytes + byte_off;
            located = true;
        }
        if (!located) throw std::runtime_error("Cannot locate NTFS MFT record");
        disk.read(disk_off, rec.data(), rec.size());
        if (std::memcmp(rec.data(), "FILE", 4) != 0 || !apply_usa_fixup(rec.data(), rec.size(), bps)) {
            throw std::runtime_error("Corrupt NTFS MFT record");
        }
        return rec;
    };

    auto list_mft_dir = [&](uint64_t dir_mft_idx) -> std::vector<NtfsDirItem> {
        auto rec = read_mft_record(dir_mft_idx);
        std::map<uint64_t, NtfsDirItem> by_ref;
        uint32_t index_block_size = 4096;
        std::vector<DataRun> alloc_runs;

        uint16_t attr_off = le16(rec.data() + 20);
        while (attr_off + 16 <= rec.size()) {
            uint32_t type = le32(rec.data() + attr_off);
            if (type == 0xFFFFFFFFU) break;
            uint32_t alen = le32(rec.data() + attr_off + 4);
            if (alen < 16 || attr_off + alen > rec.size()) break;
            uint8_t non_res = rec[attr_off + 8];
            uint8_t name_len = rec[attr_off + 9];
            uint16_t name_off = le16(rec.data() + attr_off + 10);
            std::string attr_name;
            if (name_len > 0 && name_off + static_cast<size_t>(name_len) * 2 <= alen) {
                attr_name = utf16le_to_utf8(rec.data() + attr_off + name_off, name_len);
            }
            if (type == 0x90 && non_res == 0 && (attr_name.empty() || attr_name == "$I30")) {
                uint32_t val_len = le32(rec.data() + attr_off + 16);
                uint16_t val_off = le16(rec.data() + attr_off + 20);
                if (val_off + val_len <= alen && val_len >= 32) {
                    const uint8_t* ir = rec.data() + attr_off + val_off;
                    index_block_size = le32(ir + 8);
                    if (index_block_size < 512 || index_block_size > 65536) index_block_size = 4096;
                    uint32_t first_off = le32(ir + 16);
                    uint32_t total_sz = le32(ir + 20);
                    if (16u + first_off < val_len && total_sz <= val_len - 16u) {
                        parse_index_entries(ir + 16 + first_off, total_sz - first_off, by_ref);
                    }
                }
            } else if (type == 0xA0 && non_res != 0 && (attr_name.empty() || attr_name == "$I30")) {
                if (attr_off + 34 <= rec.size()) {
                    uint16_t run_off = le16(rec.data() + attr_off + 32);
                    if (run_off < alen) {
                        auto runs = parse_data_runs(rec.data() + attr_off + run_off, alen - run_off);
                        alloc_runs.insert(alloc_runs.end(), runs.begin(), runs.end());
                    }
                }
            }
            attr_off = static_cast<uint16_t>(attr_off + alen);
        }

        if (!alloc_runs.empty()) {
            std::vector<uint8_t> block(index_block_size);
            uint64_t index_bytes = 0;
            for (const auto& r : alloc_runs) {
                if (r.sparse) continue;
                uint64_t rbytes = r.clusters * cluster_bytes;
                for (uint64_t off = 0; off + index_block_size <= rbytes && index_bytes < max_index_bytes;
                     off += index_block_size, index_bytes += index_block_size) {
                    disk.read(part.offset + r.lcn * cluster_bytes + off, block.data(), block.size());
                    if (std::memcmp(block.data(), "INDX", 4) != 0) continue;
                    if (!apply_usa_fixup(block.data(), block.size(), bps)) continue;
                    uint32_t first_off = le32(block.data() + 24);
                    uint32_t total_sz = le32(block.data() + 28);
                    if (24u + first_off < block.size() && total_sz <= block.size() - 24u) {
                        parse_index_entries(block.data() + 24 + first_off, total_sz - first_off, by_ref);
                    }
                }
            }
        }

        std::vector<NtfsDirItem> result;
        result.reserve(by_ref.size());
        for (auto& kv : by_ref) {
            if (dir_mft_idx == 5 && !kv.second.name.empty() && kv.second.name[0] == '$') continue;
            result.push_back(std::move(kv.second));
        }
        return result;
    };

    uint64_t cur_dir = 5; // NTFS root directory MFT #5
    std::vector<std::string> resolved_parts;
    for (const auto& seg : path_parts) {
        auto entries = list_mft_dir(cur_dir);
        std::string target = ascii_lower(seg);
        bool found = false;
        for (const auto& e : entries) {
            if (e.is_dir && ascii_lower(e.name) == target) {
                cur_dir = e.mft_ref;
                resolved_parts.push_back(e.name);
                found = true;
                break;
            }
        }
        if (!found) throw std::runtime_error("Directory not found in Windows partition: " + seg);
    }

    auto raw_entries = list_mft_dir(cur_dir);
    DiskFsListing listing;
    listing.partition = "windows";
    listing.path = join_win_path(resolved_parts);
    for (const auto& e : raw_entries) {
        DiskFsEntry item;
        item.name = e.name;
        item.path = join_win_path(resolved_parts, e.name);
        item.is_dir = e.is_dir;
        item.size = e.size;
        listing.entries.push_back(std::move(item));
    }
    return listing;
}

uint64_t stream_ntfs_file(
    const VirtualDisk& disk,
    const PartitionSlice& part,
    const std::vector<std::string>& path_parts,
    std::string& resolved_out,
    uint64_t max_bytes,
    const std::function<void(const uint8_t*, size_t)>& sink) {
    if (path_parts.empty()) throw std::runtime_error("File path is empty");
    uint8_t bpb[512]{};
    disk.read(part.offset, bpb, sizeof(bpb));
    uint16_t bps = le16(bpb + 11);
    uint8_t spc = bpb[13];
    uint64_t mft_cluster = le64(bpb + 48);
    int8_t raw_mft_sz = static_cast<int8_t>(bpb[64]);
    if (bps < 512 || (bps & (bps - 1)) != 0 || spc == 0) {
        throw std::runtime_error("Invalid NTFS boot sector");
    }
    const uint64_t cluster_bytes = static_cast<uint64_t>(bps) * spc;
    const uint32_t mft_record_size = raw_mft_sz < 0
        ? (1u << static_cast<uint32_t>(-raw_mft_sz))
        : static_cast<uint32_t>(raw_mft_sz) * static_cast<uint32_t>(cluster_bytes);
    if (mft_record_size < 512 || mft_record_size > 16384) {
        throw std::runtime_error("Unsupported NTFS MFT record size");
    }

    std::vector<uint8_t> mft0(mft_record_size);
    disk.read(part.offset + mft_cluster * cluster_bytes, mft0.data(), mft0.size());
    if (std::memcmp(mft0.data(), "FILE", 4) != 0 || !apply_usa_fixup(mft0.data(), mft0.size(), bps)) {
        throw std::runtime_error("Invalid NTFS $MFT record");
    }
    std::vector<DataRun> mft_runs;
    {
        uint16_t attr_off = le16(mft0.data() + 20);
        while (attr_off + 16 <= mft0.size()) {
            uint32_t type = le32(mft0.data() + attr_off);
            if (type == 0xFFFFFFFFU) break;
            uint32_t alen = le32(mft0.data() + attr_off + 4);
            if (alen < 16 || attr_off + alen > mft0.size()) break;
            uint8_t non_res = mft0[attr_off + 8];
            if (type == 0x80 && non_res != 0 && attr_off + 34 <= mft0.size()) {
                uint16_t run_off = le16(mft0.data() + attr_off + 32);
                if (run_off < alen) {
                    mft_runs = parse_data_runs(mft0.data() + attr_off + run_off, alen - run_off);
                }
                break;
            }
            attr_off = static_cast<uint16_t>(attr_off + alen);
        }
    }

    auto read_mft_record = [&](uint64_t index) -> std::vector<uint8_t> {
        std::vector<uint8_t> rec(mft_record_size);
        uint64_t byte_off = index * mft_record_size;
        uint64_t disk_off = 0;
        bool located = false;
        if (!mft_runs.empty()) {
            uint64_t voff = 0;
            for (const auto& r : mft_runs) {
                uint64_t rbytes = r.clusters * cluster_bytes;
                if (byte_off >= voff && byte_off + mft_record_size <= voff + rbytes) {
                    if (!r.sparse) {
                        disk_off = part.offset + r.lcn * cluster_bytes + (byte_off - voff);
                        located = true;
                    }
                    break;
                }
                voff += rbytes;
            }
        } else {
            disk_off = part.offset + mft_cluster * cluster_bytes + byte_off;
            located = true;
        }
        if (!located) throw std::runtime_error("Cannot locate NTFS MFT record");
        disk.read(disk_off, rec.data(), rec.size());
        if (std::memcmp(rec.data(), "FILE", 4) != 0 || !apply_usa_fixup(rec.data(), rec.size(), bps)) {
            throw std::runtime_error("Corrupt NTFS MFT record");
        }
        return rec;
    };

    auto list_mft_dir = [&](uint64_t dir_mft_idx) -> std::vector<NtfsDirItem> {
        auto rec = read_mft_record(dir_mft_idx);
        std::map<uint64_t, NtfsDirItem> by_ref;
        uint32_t index_block_size = 4096;
        std::vector<DataRun> alloc_runs;
        uint16_t attr_off = le16(rec.data() + 20);
        while (attr_off + 16 <= rec.size()) {
            uint32_t type = le32(rec.data() + attr_off);
            if (type == 0xFFFFFFFFU) break;
            uint32_t alen = le32(rec.data() + attr_off + 4);
            if (alen < 16 || attr_off + alen > rec.size()) break;
            uint8_t non_res = rec[attr_off + 8];
            uint8_t name_len = rec[attr_off + 9];
            uint16_t name_off = le16(rec.data() + attr_off + 10);
            std::string attr_name;
            if (name_len > 0 && name_off + static_cast<size_t>(name_len) * 2 <= alen) {
                attr_name = utf16le_to_utf8(rec.data() + attr_off + name_off, name_len);
            }
            if (type == 0x90 && non_res == 0 && (attr_name.empty() || attr_name == "$I30")) {
                uint32_t val_len = le32(rec.data() + attr_off + 16);
                uint16_t val_off = le16(rec.data() + attr_off + 20);
                if (val_off + val_len <= alen && val_len >= 32) {
                    const uint8_t* ir = rec.data() + attr_off + val_off;
                    index_block_size = le32(ir + 8);
                    if (index_block_size < 512 || index_block_size > 65536) index_block_size = 4096;
                    uint32_t first_off = le32(ir + 16);
                    uint32_t total_sz = le32(ir + 20);
                    if (16u + first_off < val_len && total_sz <= val_len - 16u) {
                        parse_index_entries(ir + 16 + first_off, total_sz - first_off, by_ref);
                    }
                }
            } else if (type == 0xA0 && non_res != 0 && (attr_name.empty() || attr_name == "$I30")) {
                if (attr_off + 34 <= rec.size()) {
                    uint16_t run_off = le16(rec.data() + attr_off + 32);
                    if (run_off < alen) {
                        auto runs = parse_data_runs(rec.data() + attr_off + run_off, alen - run_off);
                        alloc_runs.insert(alloc_runs.end(), runs.begin(), runs.end());
                    }
                }
            }
            attr_off = static_cast<uint16_t>(attr_off + alen);
        }
        if (!alloc_runs.empty()) {
            std::vector<uint8_t> block(index_block_size);
            uint64_t index_bytes = 0;
            for (const auto& r : alloc_runs) {
                if (r.sparse) continue;
                uint64_t rbytes = r.clusters * cluster_bytes;
                for (uint64_t off = 0; off + index_block_size <= rbytes && index_bytes < max_index_bytes;
                     off += index_block_size, index_bytes += index_block_size) {
                    disk.read(part.offset + r.lcn * cluster_bytes + off, block.data(), block.size());
                    if (std::memcmp(block.data(), "INDX", 4) != 0) continue;
                    if (!apply_usa_fixup(block.data(), block.size(), bps)) continue;
                    uint32_t first_off = le32(block.data() + 24);
                    uint32_t total_sz = le32(block.data() + 28);
                    if (24u + first_off < block.size() && total_sz <= block.size() - 24u) {
                        parse_index_entries(block.data() + 24 + first_off, total_sz - first_off, by_ref);
                    }
                }
            }
        }
        std::vector<NtfsDirItem> result;
        for (auto& kv : by_ref) result.push_back(std::move(kv.second));
        return result;
    };

    uint64_t cur_dir = 5;
    std::vector<std::string> resolved_parts;
    for (size_t i = 0; i + 1 < path_parts.size(); ++i) {
        auto entries = list_mft_dir(cur_dir);
        std::string target = ascii_lower(path_parts[i]);
        bool found = false;
        for (const auto& e : entries) {
            if (e.is_dir && ascii_lower(e.name) == target) {
                cur_dir = e.mft_ref;
                resolved_parts.push_back(e.name);
                found = true;
                break;
            }
        }
        if (!found) throw std::runtime_error("Directory not found in Windows partition: " + path_parts[i]);
    }
    auto entries = list_mft_dir(cur_dir);
    std::string target = ascii_lower(path_parts.back());
    NtfsDirItem found_item{};
    bool found = false;
    for (const auto& e : entries) {
        if (ascii_lower(e.name) == target) {
            if (e.is_dir) throw std::runtime_error("Path is a directory, not a file");
            found_item = e;
            found = true;
            break;
        }
    }
    if (!found) throw std::runtime_error("File not found in Windows partition: " + path_parts.back());
    resolved_out = join_win_path(resolved_parts, found_item.name);

    auto collect_data_from_record = [&](const std::vector<uint8_t>& rec,
                                        bool& has_data,
                                        bool& is_resident,
                                        std::vector<uint8_t>& res_bytes,
                                        uint64_t& real_size,
                                        std::vector<DataRun>& runs,
                                        std::vector<uint64_t>& ext_mft_refs) {
        uint16_t attr_off = le16(rec.data() + 20);
        while (attr_off + 16 <= rec.size()) {
            uint32_t type = le32(rec.data() + attr_off);
            if (type == 0xFFFFFFFFU) break;
            uint32_t alen = le32(rec.data() + attr_off + 4);
            if (alen < 16 || attr_off + alen > rec.size()) break;
            uint8_t non_res = rec[attr_off + 8];
            uint8_t name_len = rec[attr_off + 9];
            uint16_t flags = le16(rec.data() + attr_off + 12);
            if (type == 0x80 && name_len == 0) {
                if (flags & 0x0001) {
                    throw std::runtime_error("NTFS-compressed files are not yet supported for extraction");
                }
                if (non_res == 0) {
                    uint32_t val_len = le32(rec.data() + attr_off + 16);
                    uint16_t val_off = le16(rec.data() + attr_off + 20);
                    if (val_off + val_len <= alen) {
                        has_data = true;
                        is_resident = true;
                        real_size = val_len;
                        res_bytes.assign(rec.data() + attr_off + val_off, rec.data() + attr_off + val_off + val_len);
                    }
                } else if (attr_off + 56 <= rec.size()) {
                    uint64_t start_vcn = le64(rec.data() + attr_off + 16);
                    if (start_vcn == 0) {
                        real_size = le64(rec.data() + attr_off + 48);
                    }
                    uint16_t run_off = le16(rec.data() + attr_off + 32);
                    if (run_off < alen) {
                        auto r = parse_data_runs(rec.data() + attr_off + run_off, alen - run_off);
                        runs.insert(runs.end(), r.begin(), r.end());
                        has_data = true;
                        is_resident = false;
                    }
                }
            } else if (type == 0x20 && non_res == 0) {
                uint32_t val_len = le32(rec.data() + attr_off + 16);
                uint16_t val_off = le16(rec.data() + attr_off + 20);
                if (val_off + val_len <= alen) {
                    const uint8_t* p = rec.data() + attr_off + val_off;
                    size_t off = 0;
                    while (off + 26 <= val_len) {
                        uint32_t etype = le32(p + off);
                        uint16_t elen = le16(p + off + 4);
                        uint8_t ename_len = p[off + 6];
                        if (elen < 26 || off + elen > val_len) break;
                        if (etype == 0x80 && ename_len == 0) {
                            uint64_t ref = le64(p + off + 16) & 0x0000FFFFFFFFFFFFULL;
                            if (ref != found_item.mft_ref &&
                                std::find(ext_mft_refs.begin(), ext_mft_refs.end(), ref) == ext_mft_refs.end()) {
                                ext_mft_refs.push_back(ref);
                            }
                        }
                        off += elen;
                    }
                }
            }
            attr_off = static_cast<uint16_t>(attr_off + alen);
        }
    };

    auto base_rec = read_mft_record(found_item.mft_ref);
    bool has_data = false;
    bool is_resident = false;
    std::vector<uint8_t> res_bytes;
    uint64_t real_size = found_item.size;
    std::vector<DataRun> runs;
    std::vector<uint64_t> ext_refs;
    collect_data_from_record(base_rec, has_data, is_resident, res_bytes, real_size, runs, ext_refs);
    for (uint64_t ref : ext_refs) {
        auto ext_rec = read_mft_record(ref);
        std::vector<uint64_t> ignored;
        collect_data_from_record(ext_rec, has_data, is_resident, res_bytes, real_size, runs, ignored);
    }

    if (!has_data) return 0;
    if (is_resident) {
        size_t take = static_cast<size_t>(std::min<uint64_t>(res_bytes.size(), max_bytes));
        if (take > 0) sink(res_bytes.data(), take);
        return res_bytes.size();
    }

    uint64_t remaining = std::min<uint64_t>(real_size, max_bytes);
    constexpr size_t kChunk = 65536;
    std::vector<uint8_t> buf(kChunk);
    std::vector<uint8_t> zeros(kChunk, 0);
    for (const auto& r : runs) {
        if (remaining == 0) break;
        uint64_t rbytes = r.clusters * cluster_bytes;
        uint64_t off = 0;
        while (off < rbytes && remaining > 0) {
            size_t take = static_cast<size_t>(std::min<uint64_t>({remaining, rbytes - off, kChunk}));
            if (r.sparse) {
                sink(zeros.data(), take);
            } else {
                disk.read(part.offset + r.lcn * cluster_bytes + off, buf.data(), take);
                sink(buf.data(), take);
            }
            off += take;
            remaining -= take;
        }
    }
    return real_size;
}

} // namespace

DiskFsListing list_windows_disk_directory(
    const std::string& image_path,
    const std::string& partition,
    const std::string& raw_dir_path,
    const std::string& query) {
    VirtualDisk disk(image_path);
    auto parts = parse_gpt(disk);
    if (parts.empty()) {
        throw std::runtime_error("No GPT partitions found in disk image");
    }
    const auto path_parts = split_win_path(raw_dir_path);

    DiskFsListing listing;
    if (partition == "esp") {
        const PartitionSlice* esp = nullptr;
        for (const auto& p : parts) {
            if (p.is_esp) {
                esp = &p;
                break;
            }
        }
        if (!esp) throw std::runtime_error("EFI System Partition not found in disk image");
        listing = list_fat32(disk, *esp, path_parts);
    } else {
        const PartitionSlice* ntfs = nullptr;
        for (const auto& p : parts) {
            if (p.is_ntfs) {
                ntfs = &p;
                break;
            }
        }
        if (!ntfs) throw std::runtime_error("Windows NTFS partition not found in disk image");
        listing = list_ntfs(disk, *ntfs, path_parts);
    }

    std::sort(listing.entries.begin(), listing.entries.end(), [](const DiskFsEntry& a, const DiskFsEntry& b) {
        if (a.is_dir != b.is_dir) return a.is_dir > b.is_dir;
        return ascii_lower(a.name) < ascii_lower(b.name);
    });
    if (!query.empty()) {
        const std::string needle = ascii_lower(query);
        std::vector<DiskFsEntry> filtered;
        for (auto& e : listing.entries) {
            if (ascii_lower(e.name).find(needle) != std::string::npos) {
                filtered.push_back(std::move(e));
            }
        }
        listing.entries = std::move(filtered);
    }
    listing.total_count = static_cast<uint32_t>(listing.entries.size());
    constexpr size_t kMaxEntries = 1500;
    if (listing.entries.size() > kMaxEntries) {
        listing.entries.resize(kMaxEntries);
        listing.truncated = true;
    }
    return listing;
}

DiskFsFilePreview read_windows_disk_file_preview(
    const std::string& image_path,
    const std::string& partition,
    const std::string& raw_file_path,
    size_t max_bytes) {
    VirtualDisk disk(image_path);
    auto parts = parse_gpt(disk);
    if (parts.empty()) throw std::runtime_error("No GPT partitions found in disk image");
    const auto path_parts = split_win_path(raw_file_path);

    std::vector<uint8_t> raw;
    raw.reserve(std::min<size_t>(max_bytes, 65536));
    std::string resolved;
    uint64_t total_size = 0;
    auto sink = [&](const uint8_t* data, size_t n) { raw.insert(raw.end(), data, data + n); };
    if (partition == "esp") {
        const PartitionSlice* esp = nullptr;
        for (const auto& p : parts) { if (p.is_esp) { esp = &p; break; } }
        if (!esp) throw std::runtime_error("EFI System Partition not found in disk image");
        total_size = stream_fat32_file(disk, *esp, path_parts, resolved, max_bytes, sink);
    } else {
        const PartitionSlice* ntfs = nullptr;
        for (const auto& p : parts) { if (p.is_ntfs) { ntfs = &p; break; } }
        if (!ntfs) throw std::runtime_error("Windows NTFS partition not found in disk image");
        total_size = stream_ntfs_file(disk, *ntfs, path_parts, resolved, max_bytes, sink);
    }

    DiskFsFilePreview out;
    out.partition = partition == "esp" ? "esp" : "windows";
    out.path = resolved;
    out.size = total_size;
    out.truncated = total_size > raw.size();

    if (raw.size() >= 2 && raw[0] == 0xFF && raw[1] == 0xFE) {
        out.content = utf16le_to_utf8(raw.data() + 2, (raw.size() - 2) / 2);
        out.is_binary = false;
        return out;
    }

    size_t non_text = 0;
    size_t check_len = std::min<size_t>(raw.size(), 4096);
    for (size_t i = 0; i < check_len; ++i) {
        uint8_t b = raw[i];
        if (b == 0) { non_text = check_len; break; }
        if (b < 0x09 || (b > 0x0D && b < 0x20 && b != 0x1B)) ++non_text;
    }
    if (check_len > 0 && non_text * 10 > check_len) {
        out.is_binary = true;
    } else {
        size_t start = (raw.size() >= 3 && raw[0] == 0xEF && raw[1] == 0xBB && raw[2] == 0xBF) ? 3 : 0;
        out.content.assign(reinterpret_cast<const char*>(raw.data() + start), raw.size() - start);
        out.is_binary = false;
    }
    return out;
}

uint64_t extract_windows_disk_file(
    const std::string& image_path,
    const std::string& partition,
    const std::string& raw_file_path,
    const std::string& host_dest_path) {
    VirtualDisk disk(image_path);
    auto parts = parse_gpt(disk);
    if (parts.empty()) throw std::runtime_error("No GPT partitions found in disk image");
    const auto path_parts = split_win_path(raw_file_path);

    std::filesystem::path dest(host_dest_path);
    if (dest.has_parent_path()) {
        std::error_code ec;
        std::filesystem::create_directories(dest.parent_path(), ec);
        if (ec) throw std::runtime_error("Cannot create destination directory: " + ec.message());
    }
    std::ofstream out(host_dest_path, std::ios::binary | std::ios::trunc);
    if (!out) throw std::runtime_error("Cannot open destination file for writing: " + host_dest_path);

    uint64_t written = 0;
    std::string resolved;
    auto sink = [&](const uint8_t* data, size_t n) {
        out.write(reinterpret_cast<const char*>(data), static_cast<std::streamsize>(n));
        if (!out) throw std::runtime_error("Failed writing extracted file");
        written += n;
    };
    if (partition == "esp") {
        const PartitionSlice* esp = nullptr;
        for (const auto& p : parts) { if (p.is_esp) { esp = &p; break; } }
        if (!esp) throw std::runtime_error("EFI System Partition not found in disk image");
        (void)stream_fat32_file(disk, *esp, path_parts, resolved, UINT64_MAX, sink);
    } else {
        const PartitionSlice* ntfs = nullptr;
        for (const auto& p : parts) { if (p.is_ntfs) { ntfs = &p; break; } }
        if (!ntfs) throw std::runtime_error("Windows NTFS partition not found in disk image");
        (void)stream_ntfs_file(disk, *ntfs, path_parts, resolved, UINT64_MAX, sink);
    }
    out.flush();
    if (!out) throw std::runtime_error("Failed flushing extracted file");
    return written;
}

namespace {

std::string format_gpt_guid(const uint8_t* g) {
    char buf[40];
    std::snprintf(
        buf, sizeof(buf),
        "{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
        le32(g + 0), le16(g + 4), le16(g + 6),
        g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15]);
    return std::string(buf);
}

std::string gpt_type_name(const std::string& guid) {
    if (guid == "{C12A7328-F81F-11D2-BA4B-00A0C93EC93B}") return "EFI System Partition";
    if (guid == "{E3C9E316-0B5C-4DB8-817D-F92DF00215AE}") return "Microsoft Reserved";
    if (guid == "{EBD0A0A2-B9E5-4433-87C0-68B6B72699C7}") return "Basic Data";
    if (guid == "{DE94BBA4-06D1-4D40-A16A-BFD50179D6AC}") return "Windows Recovery";
    if (guid == "{0FC63DAF-8483-4772-8E79-3D69D8477DE4}") return "Linux Filesystem";
    if (guid == "{0657FD6D-A4AB-43C4-84E5-0933C84B4F4F}") return "Linux Swap";
    if (guid == "{E6D6D379-F507-44C2-A23C-238F2A3DF928}") return "Linux LVM";
    if (guid == "{AF9B60A0-1431-4F62-BC68-3311714A69AD}") return "LDM Data";
    if (guid == "{5808C8AA-7E8F-42E0-85D2-E1E90434CFB3}") return "LDM Metadata";
    if (guid == "{21686148-6449-6E6F-744E-656564454649}") return "BIOS Boot";
    return "Partition";
}

std::string mbr_type_name(uint8_t type) {
    switch (type) {
    case 0x01: return "FAT12";
    case 0x04:
    case 0x06:
    case 0x0E: return "FAT16";
    case 0x07: return "NTFS / exFAT";
    case 0x0B:
    case 0x0C: return "FAT32";
    case 0x27: return "Windows Recovery";
    case 0x82: return "Linux Swap";
    case 0x83: return "Linux Filesystem";
    case 0x8E: return "Linux LVM";
    case 0xEF: return "EFI System Partition";
    default: return "MBR Partition";
    }
}

std::string probe_filesystem(const VirtualDisk& disk, uint64_t offset, uint64_t length, bool is_msr) {
    if (is_msr) return {};
    if (length < 512 || offset >= disk.size()) return {};
    const size_t to_read = static_cast<size_t>(std::min<uint64_t>(4096ULL, std::min<uint64_t>(length, disk.size() - offset)));
    if (to_read < 512) return {};
    std::vector<uint8_t> buf(to_read, 0);
    disk.read(offset, buf.data(), buf.size());

    if (std::memcmp(buf.data() + 3, "NTFS    ", 8) == 0) return "NTFS";
    if (std::memcmp(buf.data() + 3, "EXFAT   ", 8) == 0) return "exFAT";
    if (std::memcmp(buf.data() + 3, "ReFS", 4) == 0) return "ReFS";
    if (std::memcmp(buf.data() + 82, "FAT32   ", 8) == 0) return "FAT32";
    if (std::memcmp(buf.data() + 54, "FAT16   ", 8) == 0) return "FAT16";
    if (std::memcmp(buf.data() + 54, "FAT12   ", 8) == 0) return "FAT12";
    if (std::memcmp(buf.data() + 54, "FAT     ", 8) == 0) return "FAT";
    if (buf.size() >= 1024 + 100 && le16(buf.data() + 1024 + 56) == 0xEF53) {
        const uint32_t compat = le32(buf.data() + 1024 + 92);
        const uint32_t incompat = le32(buf.data() + 1024 + 96);
        if ((incompat & 0x40U) != 0 || (incompat & 0x80U) != 0) return "ext4";
        if ((compat & 0x04U) != 0) return "ext3";
        return "ext2";
    }
    if (buf.size() >= 4096 &&
        (std::memcmp(buf.data() + 4086, "SWAPSPACE2", 10) == 0 ||
         std::memcmp(buf.data() + 4086, "SWAP-SPACE", 10) == 0)) {
        return "Linux swap";
    }
    return "Raw";
}

} // namespace

DiskPartitionTable list_disk_partitions(const std::string& image_path) {
    VirtualDisk disk(image_path);
    DiskPartitionTable result;
    result.disk_size = disk.size();
    result.scheme = "raw";
    result.sector_size = 512;

    for (uint64_t sector_size : {512ULL, 4096ULL}) {
        if (disk.size() < sector_size * 4) continue;
        uint8_t hdr[92]{};
        disk.read(sector_size, hdr, sizeof(hdr));
        if (std::memcmp(hdr, "EFI PART", 8) != 0) continue;
        const uint64_t part_lba = le64(hdr + 72);
        const uint32_t num_parts = le32(hdr + 80);
        const uint32_t entry_size = le32(hdr + 84);
        if (num_parts == 0 || num_parts > 256 || entry_size < 128 || entry_size > 1024) continue;
        result.scheme = "gpt";
        result.disk_guid = format_gpt_guid(hdr + 56);
        result.sector_size = static_cast<uint32_t>(sector_size);
        std::vector<uint8_t> table(static_cast<size_t>(num_parts) * entry_size);
        disk.read(part_lba * sector_size, table.data(), table.size());
        uint32_t idx = 0;
        for (uint32_t i = 0; i < num_parts; ++i) {
            const uint8_t* e = table.data() + static_cast<size_t>(i) * entry_size;
            bool empty = true;
            for (int b = 0; b < 16; ++b) {
                if (e[b] != 0) {
                    empty = false;
                    break;
                }
            }
            if (empty) continue;
            const uint64_t first_lba = le64(e + 32);
            const uint64_t last_lba = le64(e + 40);
            if (last_lba < first_lba) continue;
            ++idx;
            DiskPartitionInfo info;
            info.index = idx;
            info.type_guid = format_gpt_guid(e + 0);
            info.unique_guid = format_gpt_guid(e + 16);
            info.type_name = gpt_type_name(info.type_guid);
            info.name = utf16le_to_utf8(e + 56, 36);
            if (info.name.empty()) info.name = info.type_name;
            info.start_bytes = first_lba * sector_size;
            info.size_bytes = (last_lba - first_lba + 1) * sector_size;
            const bool is_msr = (info.type_guid == "{E3C9E316-0B5C-4DB8-817D-F92DF00215AE}");
            info.bootable = (info.type_guid == "{C12A7328-F81F-11D2-BA4B-00A0C93EC93B}");
            info.filesystem = probe_filesystem(disk, info.start_bytes, info.size_bytes, is_msr);
            result.partitions.push_back(std::move(info));
        }
        return result;
    }

    if (disk.size() >= 512) {
        uint8_t mbr[512]{};
        disk.read(0, mbr, sizeof(mbr));
        if (mbr[510] == 0x55 && mbr[511] == 0xAA) {
            uint32_t idx = 0;
            for (int i = 0; i < 4; ++i) {
                const uint8_t* ent = mbr + 446 + i * 16;
                const uint8_t type = ent[4];
                const uint32_t start_lba = le32(ent + 8);
                const uint32_t sectors = le32(ent + 12);
                if (type == 0 || type == 0xEE || sectors == 0) continue;
                ++idx;
                DiskPartitionInfo info;
                info.index = idx;
                char type_hex[8];
                std::snprintf(type_hex, sizeof(type_hex), "0x%02X", type);
                info.type_guid = type_hex;
                info.type_name = mbr_type_name(type);
                info.name = info.type_name;
                info.start_bytes = static_cast<uint64_t>(start_lba) * 512ULL;
                info.size_bytes = static_cast<uint64_t>(sectors) * 512ULL;
                info.bootable = (ent[0] == 0x80 || type == 0xEF);
                info.filesystem = probe_filesystem(disk, info.start_bytes, info.size_bytes, false);
                result.partitions.push_back(std::move(info));
            }
            if (!result.partitions.empty()) {
                result.scheme = "mbr";
                char sig_hex[16];
                std::snprintf(sig_hex, sizeof(sig_hex), "0x%08X", le32(mbr + 440));
                result.disk_guid = sig_hex;
            }
        }
    }
    return result;
}

} // namespace droidvm::pkg
