// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <string>

namespace droidvm::pkg {

// Returns true if the path ends with .zip or .cab (case-insensitive).
bool is_driver_archive_path(const std::string& path);

// Extracts a .zip (STORE/DEFLATE) or .cab (NONE/MSZIP) driver archive into dest_dir.
// Rejects path traversal and oversized archives. Throws std::runtime_error on failure.
void extract_driver_archive(const std::string& archive_path, const std::string& dest_dir);

} // namespace droidvm::pkg
