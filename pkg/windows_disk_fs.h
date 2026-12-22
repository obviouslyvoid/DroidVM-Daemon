// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace droidvm::pkg {

struct DiskFsEntry {
    std::string name;
    std::string path; // Windows-style backslash path, e.g. \Windows\System32\winload.efi
    bool is_dir = false;
    uint64_t size = 0;
};

struct DiskFsListing {
    std::string partition; // "windows" or "esp"
    std::string path;      // Normalized Windows-style path, e.g. "\" or "\Windows\System32"
    std::vector<DiskFsEntry> entries;
    uint32_t total_count = 0;
    bool truncated = false;
};

struct DiskFsFilePreview {
    std::string partition;
    std::string path;
    uint64_t size = 0;
    bool truncated = false;
    bool is_binary = false;
    std::string content; // UTF-8 text (or empty when is_binary is true)
};

struct DiskPartitionInfo {
    uint32_t index = 0;      // 1-based partition number
    std::string name;        // GPT UTF-16LE name or MBR type label
    std::string type_guid;   // GPT Type GUID "{XXXXXXXX-...}" or MBR type "0x07"
    std::string type_name;   // Friendly type name (e.g. "EFI System Partition", "Basic Data")
    std::string unique_guid; // GPT Unique Partition GUID (empty for MBR)
    std::string filesystem;  // Detected filesystem: FAT32/FAT16/NTFS/exFAT/ReFS/ext4/ext3/ext2/Linux swap/Raw
    uint64_t start_bytes = 0;
    uint64_t size_bytes = 0;
    bool bootable = false;
};

struct DiskPartitionTable {
    std::string scheme;    // "gpt", "mbr", or "raw"
    std::string disk_guid; // GPT DiskGUID "{XXXXXXXX-...}" or MBR "0xXXXXXXXX"
    uint32_t sector_size = 512;
    uint64_t disk_size = 0;
    std::vector<DiskPartitionInfo> partitions;
};

// Read-only directory listing inside a raw or QCOW2 v2/v3 Windows disk image
// (including backing-file overlay chains).
// Supports GPT ESP (FAT32) and Windows NTFS partitions without external dependencies.
// Optional query filters entry names case-insensitively before applying the result cap.
// Throws std::runtime_error on I/O, format, or path errors.
DiskFsListing list_windows_disk_directory(
    const std::string& image_path,
    const std::string& partition,
    const std::string& raw_dir_path,
    const std::string& query = {});

// Read-only text/binary file preview (up to max_bytes) from an offline Windows disk image.
DiskFsFilePreview read_windows_disk_file_preview(
    const std::string& image_path,
    const std::string& partition,
    const std::string& raw_file_path,
    size_t max_bytes = 65536);

// Extract a single file from an offline Windows disk image to host_dest_path.
// Returns total bytes written.
uint64_t extract_windows_disk_file(
    const std::string& image_path,
    const std::string& partition,
    const std::string& raw_file_path,
    const std::string& host_dest_path);

// Read-only GPT / MBR partition table and filesystem probe for a raw or QCOW2 v2/v3 disk image.
// Throws std::runtime_error on I/O or format errors.
DiskPartitionTable list_disk_partitions(const std::string& image_path);

} // namespace droidvm::pkg
