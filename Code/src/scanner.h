#pragma once

#include <string>

// ClamAV-backed file scanner.
//
// The project builds in two modes:
//   * WITH ClamAV (POLYMORPH_AV_WITH_CLAMAV defined at build time when
//     libclamav is found via pkg-config): real signature scanning.
//   * WITHOUT ClamAV: every call degrades gracefully and reports
//     unavailable(), so the polymorphic/watchdog machinery can still run.
class Scanner
{
public:
    Scanner();
    ~Scanner();

    bool available() const;

    // Recursively scan a directory. Returns the number of infected files,
    // or -1 if scanning is unavailable or the directory cannot be read.
    int scan_directory(const std::string &path);

    // Scan a single file. Returns 1 (infected), 0 (clean), or -1 (error /
    // unavailable).
    int scan_file(const std::string &file);

private:
#ifdef POLYMORPH_AV_WITH_CLAMAV
    bool engine_ready_ = false;
    void *engine_ = nullptr; // cl_engine* (kept opaque to avoid leaking the header)
#endif
};