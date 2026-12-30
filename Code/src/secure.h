#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>

// Primitives behind the self-protection logic: the per-run key, HMAC-SHA256,
// and file helpers that either verify what they read or replace atomically.
namespace polymorph
{

    // Per-run secret that authenticates lineage records. It exists only in
    // the memory of the watchdog and its child.
    using RunKey = std::array<uint8_t, 32>;

    // Fill buf from the OS CSPRNG. Returns false on failure (callers must
    // refuse to run rather than fall back to a weaker source).
    bool os_random(void *buf, size_t len);

    // Lowercase-hex HMAC-SHA256 (RFC 2104).
    std::string hmac_sha256_hex(const uint8_t *key, size_t key_len, const std::string &msg);

    // Comparison whose duration does not depend on where the inputs differ.
    bool equal_constant_time(const std::string &a, const std::string &b);

    // "" if hex is not valid lowercase/uppercase hex.
    std::string hex_to_bytes(const std::string &hex);

    // Whole-file read into memory.
    bool read_file(const std::string &path, std::string &out);

    // Create path (which must not exist yet) with the given contents.
    bool write_new_file(const std::string &path, const std::string &data);

    // Replace path with the given contents; readers see the old or the new
    // file, never a partial one.
    bool atomic_replace(const std::string &path, const std::string &data);

    enum class FileState
    {
        Ok,
        Missing,
        Unreadable,
        Mismatch
    };

    // Hash path and compare with expected_sha256; *reason explains failures.
    FileState check_file(const std::string &path, const std::string &expected_sha256,
                         std::string *reason = nullptr);

    // check_file() for a file that is about to be executed. On Windows the
    // file stays open with writes, deletes and renames denied until close(),
    // so what was hashed is what CreateProcess maps. POSIX has no portable
    // equivalent, so a small check-to-exec window remains there.
    class VerifiedFile
    {
    public:
        VerifiedFile() = default;
        ~VerifiedFile() { close(); }
        VerifiedFile(const VerifiedFile &) = delete;
        VerifiedFile &operator=(const VerifiedFile &) = delete;

        FileState open(const std::string &path, const std::string &expected_sha256,
                       std::string *reason = nullptr);
        void close();

    private:
        void *handle_ = nullptr; // HANDLE on Windows, unused elsewhere
    };

} // namespace polymorph
