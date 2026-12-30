#include "scanner.h"
#include "logger.h"

#include <cstdlib>
#include <filesystem>
#include <iostream>

#ifdef POLYMORPH_AV_WITH_CLAMAV
#include <clamav.h>

namespace
{

    // Locate the ClamAV signature database directory. cl_load() in recent
    // ClamAV versions rejects a NULL path, so we probe the common locations
    // (freshclam's default install dirs) and honor CLAMAV_DB_DIR as an
    // explicit override.
    std::string find_database_dir()
    {
        if (const char *env = std::getenv("CLAMAV_DB_DIR"))
        {
            if (std::filesystem::is_directory(env))
                return env;
        }
        const char *candidates[] = {
            "/opt/homebrew/var/lib/clamav", // Homebrew (Apple Silicon) default
            "/usr/local/var/lib/clamav",    // Homebrew (Intel) default
            "/var/lib/clamav",              // Linux / source installs
            "/opt/homebrew/share/clamav",
            "/usr/local/share/clamav",
        };
        for (const char *c : candidates)
        {
            if (std::filesystem::is_directory(c))
                return c;
        }
        return "";
    }

} // namespace
#endif

Scanner::Scanner()
{
#ifdef POLYMORPH_AV_WITH_CLAMAV
    if (cl_init(CL_INIT_DEFAULT) != CL_SUCCESS)
    {
        polymorph::error("cl_init failed - ClamAV engine unavailable");
        return;
    }

    cl_engine *engine = cl_engine_new();
    if (engine == nullptr)
    {
        polymorph::error("cl_engine_new failed");
        return;
    }

    std::string db_dir = find_database_dir();
    if (db_dir.empty())
    {
        polymorph::warn("no ClamAV signature database directory found. "
                        "Run 'freshclam' (or set CLAMAV_DB_DIR) to install signatures.");
        cl_engine_free(engine);
        return;
    }

    unsigned int signo = 0;
    if (cl_load(db_dir.c_str(), engine, &signo, 0) != CL_SUCCESS)
    {
        polymorph::warn("cl_load failed on " + db_dir + " - signatures may be corrupt. "
                        "Try re-running 'freshclam'.");
        cl_engine_free(engine);
        return;
    }

    if (cl_engine_compile(engine) != CL_SUCCESS)
    {
        polymorph::error("cl_engine_compile failed");
        cl_engine_free(engine);
        return;
    }

    engine_ = engine;
    engine_ready_ = true;
    polymorph::log("ClamAV engine ready (" + std::to_string(signo) + " signatures loaded)");
#else
    polymorph::warn("Built without ClamAV - scanning disabled. "
                    "Install ClamAV (brew install clamav) and reconfigure to enable.");
#endif
}

Scanner::~Scanner()
{
#ifdef POLYMORPH_AV_WITH_CLAMAV
    if (engine_ != nullptr)
    {
        cl_engine_free(static_cast<cl_engine *>(engine_));
        engine_ = nullptr;
    }
#endif
}

bool Scanner::available() const
{
#ifdef POLYMORPH_AV_WITH_CLAMAV
    return engine_ready_;
#else
    return false;
#endif
}

int Scanner::scan_directory(const std::string &path)
{
    if (!available())
        return -1;

    namespace fs = std::filesystem;
    std::error_code ec;
    if (!fs::is_directory(path, ec))
    {
        polymorph::error("scan_directory: not a directory: " + path);
        return -1;
    }

    int threats = 0;
    for (const auto &entry : fs::recursive_directory_iterator(path, ec))
    {
        if (ec)
            break;
        if (fs::is_regular_file(entry.path()))
        {
            if (scan_file(entry.path().string()) == 1)
                threats++;
        }
    }
    return threats;
}

int Scanner::scan_file(const std::string &file)
{
    if (!available())
        return -1;

#ifdef POLYMORPH_AV_WITH_CLAMAV
    const char *virname = nullptr;
    unsigned long int scanned = 0;
    // Zeroed options = ClamAV defaults; the API rejects a NULL pointer here.
    cl_scan_options opts = {};
    cl_error_t ret = cl_scanfile(file.c_str(), &virname, &scanned,
                                  static_cast<const cl_engine *>(engine_), &opts);
    if (ret == CL_VIRUS)
    {
        std::cout << "[!] INFECTED: " << file << " (" << (virname ? virname : "unknown") << ")" << std::endl;
        return 1;
    }
    else if (ret == CL_SUCCESS)
    {
        std::cout << "[+] clean: " << file << std::endl;
        return 0;
    }
    else
    {
        std::cout << "[?] scan error (code " << static_cast<int>(ret) << ") on " << file << std::endl;
        return -1;
    }
#else
    return -1;
#endif
}