#pragma once

#include <stdint.h>
#include <string>
#include <vector>

namespace polymorph
{

    // Minimal portable SHA-256 (public-domain style reference implementation).
    // Used for mutation-lineage integrity verification; no external deps.
    class SHA256
    {
    public:
        SHA256();
        void update(const uint8_t *data, size_t len);
        std::string hexdigest(); // finalizes the hash

        // Convenience: hash a whole file, returns "" on I/O error.
        static std::string hash_file(const std::string &path);

        // Convenience: hash a buffer.
        static std::string hash_bytes(const std::string &data);

    private:
        void transform(const uint8_t block[64]);

        uint32_t state_[8];
        uint64_t bitlen_;
        uint8_t buffer_[64];
        size_t buflen_;
    };

} // namespace polymorph