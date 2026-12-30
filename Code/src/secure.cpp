#include "secure.h"
#include "sha256.h"

#include <chrono>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <thread>

#ifdef _WIN32
#define NOMINMAX
#include <windows.h>
#include <bcrypt.h>
#else
#include <cerrno>
#include <cstdio>
#include <fcntl.h>
#include <sys/random.h>
#include <unistd.h>
#endif

namespace polymorph
{

    namespace
    {

        FileState compare_hash(const std::string &data, const std::string &expected,
                               std::string *reason)
        {
            std::string actual = SHA256::hash_bytes(data);
            if (equal_constant_time(actual, expected))
                return FileState::Ok;
            if (reason)
                *reason = "hash mismatch (expected " + expected + ", got " + actual + ")";
            return FileState::Mismatch;
        }

        FileState open_failure(const std::string &path, std::string *reason)
        {
            std::error_code ec;
            if (!std::filesystem::exists(path, ec) && !ec)
            {
                if (reason)
                    *reason = "lineage file missing on disk: " + path;
                return FileState::Missing;
            }
            if (reason)
                *reason = "cannot hash file: " + path;
            return FileState::Unreadable;
        }

    } // namespace

    bool os_random(void *buf, size_t len)
    {
#ifdef _WIN32
        return BCryptGenRandom(nullptr, static_cast<PUCHAR>(buf), static_cast<ULONG>(len),
                               BCRYPT_USE_SYSTEM_PREFERRED_RNG) == 0;
#else
        return getentropy(buf, len) == 0; // len is always <= 256 here
#endif
    }

    std::string hex_to_bytes(const std::string &hex)
    {
        auto nibble = [](char c) -> int
        {
            if (c >= '0' && c <= '9')
                return c - '0';
            if (c >= 'a' && c <= 'f')
                return c - 'a' + 10;
            if (c >= 'A' && c <= 'F')
                return c - 'A' + 10;
            return -1;
        };
        if (hex.size() % 2 != 0)
            return "";
        std::string out;
        for (size_t i = 0; i < hex.size(); i += 2)
        {
            int hi = nibble(hex[i]), lo = nibble(hex[i + 1]);
            if (hi < 0 || lo < 0)
                return "";
            out.push_back(static_cast<char>(hi * 16 + lo));
        }
        return out;
    }

    std::string hmac_sha256_hex(const uint8_t *key, size_t key_len, const std::string &msg)
    {
        std::string k(reinterpret_cast<const char *>(key), key_len);
        if (k.size() > 64)
            k = hex_to_bytes(SHA256::hash_bytes(k));
        k.resize(64, '\0');

        std::string inner(64, '\0'), outer(64, '\0');
        for (size_t i = 0; i < 64; i++)
        {
            inner[i] = static_cast<char>(k[i] ^ 0x36);
            outer[i] = static_cast<char>(k[i] ^ 0x5c);
        }
        return SHA256::hash_bytes(outer + hex_to_bytes(SHA256::hash_bytes(inner + msg)));
    }

    bool equal_constant_time(const std::string &a, const std::string &b)
    {
        if (a.size() != b.size())
            return false;
        unsigned char diff = 0;
        for (size_t i = 0; i < a.size(); i++)
            diff = static_cast<unsigned char>(diff | (a[i] ^ b[i]));
        return diff == 0;
    }

    bool read_file(const std::string &path, std::string &out)
    {
        std::ifstream in(path, std::ios::binary);
        if (!in.is_open())
            return false;
        out.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
        return !in.bad();
    }

    bool write_new_file(const std::string &path, const std::string &data)
    {
#ifdef _WIN32
        HANDLE h = CreateFileA(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                               FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h == INVALID_HANDLE_VALUE)
            return false;
        DWORD written = 0;
        bool ok = WriteFile(h, data.data(), static_cast<DWORD>(data.size()), &written, nullptr) &&
                  written == data.size() && FlushFileBuffers(h);
        CloseHandle(h);
        if (!ok)
            DeleteFileA(path.c_str());
        return ok;
#else
        int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
        if (fd < 0)
            return false;
        size_t done = 0;
        bool ok = true;
        while (done < data.size())
        {
            ssize_t n = ::write(fd, data.data() + done, data.size() - done);
            if (n < 0 && errno == EINTR)
                continue;
            if (n <= 0)
            {
                ok = false;
                break;
            }
            done += static_cast<size_t>(n);
        }
        if (ok && ::fsync(fd) != 0)
            ok = false;
        if (::close(fd) != 0)
            ok = false;
        if (!ok)
            ::unlink(path.c_str());
        return ok;
#endif
    }

    bool atomic_replace(const std::string &path, const std::string &data)
    {
        uint64_t nonce = 0;
        if (!os_random(&nonce, sizeof(nonce)))
            return false;
        std::string tmp = path + ".tmp" + std::to_string(nonce);
        if (!write_new_file(tmp, data))
            return false;

#ifdef _WIN32
        // A reader that did not share delete access blocks the rename for as
        // long as it has the file open, so retry for about a second.
        for (int i = 0; i < 40; i++)
        {
            if (MoveFileExA(tmp.c_str(), path.c_str(),
                            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
                return true;
            std::this_thread::sleep_for(std::chrono::milliseconds(25));
        }
        DeleteFileA(tmp.c_str());
        return false;
#else
        if (std::rename(tmp.c_str(), path.c_str()) == 0)
            return true;
        ::unlink(tmp.c_str());
        return false;
#endif
    }

    FileState check_file(const std::string &path, const std::string &expected_sha256,
                         std::string *reason)
    {
        std::string data;
        if (!read_file(path, data))
            return open_failure(path, reason);
        return compare_hash(data, expected_sha256, reason);
    }

    FileState VerifiedFile::open(const std::string &path, const std::string &expected_sha256,
                                 std::string *reason)
    {
        close();
#ifdef _WIN32
        // Sharing only reads: fails if someone already has it open for
        // writing, and blocks new writers/renames while we hold it.
        HANDLE h = INVALID_HANDLE_VALUE;
        for (int i = 0; i < 10; i++)
        {
            h = CreateFileA(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                            FILE_ATTRIBUTE_NORMAL, nullptr);
            if (h != INVALID_HANDLE_VALUE || GetLastError() != ERROR_SHARING_VIOLATION)
                break;
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
        if (h == INVALID_HANDLE_VALUE)
            return open_failure(path, reason);

        std::string data;
        std::string buf(65536, '\0');
        DWORD got = 0;
        BOOL ok = FALSE;
        while ((ok = ReadFile(h, &buf[0], static_cast<DWORD>(buf.size()), &got, nullptr)) && got > 0)
            data.append(buf, 0, got);
        if (!ok)
        {
            CloseHandle(h);
            if (reason)
                *reason = "cannot hash file: " + path;
            return FileState::Unreadable;
        }
        FileState state = compare_hash(data, expected_sha256, reason);
        if (state == FileState::Ok)
            handle_ = h;
        else
            CloseHandle(h);
        return state;
#else
        return check_file(path, expected_sha256, reason);
#endif
    }

    void VerifiedFile::close()
    {
#ifdef _WIN32
        if (handle_ != nullptr)
            CloseHandle(static_cast<HANDLE>(handle_));
#endif
        handle_ = nullptr;
    }

} // namespace polymorph
