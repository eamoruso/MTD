#include "mutator.h"
#include "logger.h"
#include "process.h"
#include "random_utils.h"
#include "sha256.h"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <utility>
#include <vector>

#ifdef __APPLE__
#include <mach-o/dyld.h>
#elif defined(_WIN32)
#include <windows.h>
#else
#include <unistd.h>
#include <limits.h>
#endif

namespace polymorph
{

    namespace
    {

        const char *kRejectedLogName = "lineage.rejected.log";
        const char *kQuarantineDir = "quarantine";

        std::string iso_timestamp()
        {
            auto now = std::chrono::system_clock::now();
            std::time_t t = std::chrono::system_clock::to_time_t(now);
            char buf[32];
            std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%S", std::localtime(&t));
            return buf;
        }

        // A random-length block of random bytes (plus a small marker) that is
        // appended to the image. This changes the file's size, content hash,
        // and byte layout without touching any loaded code or data segment.
        std::string make_padding(RandomGen &rng)
        {
            std::string pad = "POLYMORPHPAD\n";
            uint32_t len = 64 + (rng.rand32() % 449); // 64..512 bytes
            for (uint32_t i = 0; i < len; i++)
                pad += static_cast<char>(rng.rand8());
            return pad;
        }

        bool by_generation(const LineageRecord &a, const LineageRecord &b)
        {
            return a.generation < b.generation;
        }

        // On Apple Silicon every executable must carry a valid code signature.
        // Mutating the file invalidates it, so re-sign ad-hoc ('codesign -s -')
        // to keep the mutant runnable. This is the prototype's answer to the
        // "code signing / OS trust" challenge raised in the paper.
        bool resign_adhoc(const std::string &path)
        {
#ifdef __APPLE__
            std::string cmd = "codesign --force --sign - ";
            // Quote the path defensively (spaces in OneDrive paths are common).
            cmd += "\"" + path + "\" 2>/dev/null";
            int rc = std::system(cmd.c_str());
            return rc == 0;
#else
            (void)path;
            return true;
#endif
        }

    } // namespace

    int Mutator::max_generations_ = 0;

    void Mutator::set_max_generations(int n)
    {
        if (n < 0)
            n = 0;
        max_generations_ = n;
    }

    // Drop all but the newest max_generations_ records and delete their files.
    int Mutator::prune_records()
    {
        if (max_generations_ <= 0 || records_.size() <= static_cast<size_t>(max_generations_))
            return 0;

        std::stable_sort(records_.begin(), records_.end(), by_generation);

        int removed = 0;
        std::error_code ec;
        size_t drop = records_.size() - static_cast<size_t>(max_generations_);
        for (size_t i = 0; i < drop; i++)
        {
            // Safety: only remove files that look like our own mutants.
            std::string name = std::filesystem::path(records_[i].path).filename().string();
            if (name.rfind("polymorph_g", 0) != 0)
                continue;
            if (is_running_image(records_[i].path))
                running_path_.clear(); // we are deleting it ourselves
            if (std::filesystem::remove(records_[i].path, ec))
                removed++;
        }
        records_.erase(records_.begin(), records_.begin() + static_cast<std::ptrdiff_t>(drop));
        return removed;
    }

    const char *strategy_name(MutationStrategy s)
    {
        switch (s)
        {
        case MutationStrategy::CopyRename:
            return "copy_rename";
        case MutationStrategy::PadMutate:
            return "pad_mutate";
        }
        return "unknown";
    }

    bool strategy_from_name(const std::string &name, MutationStrategy &out)
    {
        if (name == "copy_rename")
        {
            out = MutationStrategy::CopyRename;
            return true;
        }
        if (name == "pad_mutate")
        {
            out = MutationStrategy::PadMutate;
            return true;
        }
        return false;
    }

    Mutator::Mutator(MutationStrategy strategy, std::string image, const RunKey &key,
                     std::string dir, bool trust_existing)
        : strategy_(strategy), image_(std::move(image)), key_(key), dir_(std::move(dir))
    {
        if (trust_existing)
            records_ = load_lineage(dir_, nullptr).records;
    }

    std::string Mutator::current_executable_path()
    {
        std::string raw;

#ifdef __APPLE__
        char buf[4096];
        uint32_t size = sizeof(buf);
        if (_NSGetExecutablePath(buf, &size) == 0)
            raw = buf;
#elif defined(_WIN32)
        char buf[MAX_PATH];
        if (GetModuleFileNameA(nullptr, buf, MAX_PATH) > 0)
            raw = buf;
#else
        char buf[PATH_MAX];
        ssize_t len = readlink("/proc/self/exe", buf, sizeof(buf) - 1);
        if (len != -1)
        {
            buf[len] = '\0';
            raw = buf;
        }
#endif

        if (raw.empty())
            return "";

        // Canonicalize (resolves symlinks and relative launches).
        std::error_code ec;
        std::filesystem::path canonical = std::filesystem::canonical(raw, ec);
        if (ec)
            return raw;
        return canonical.string();
    }

    void Mutator::reload(const char *log_prefix)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        LineageFile file = load_lineage(dir_, &key_);
        for (const std::string &why : file.rejected_reason)
            warn(std::string(log_prefix) + " rejected lineage record, " + why);
        if (!file.rejected.empty())
            keep_rejected(dir_, file.rejected);
        records_ = std::move(file.records);
        // A reordered log must not promote an older generation to newest.
        std::stable_sort(records_.begin(), records_.end(), by_generation);
        // Take refused lines out now so they are not reported again.
        if (!file.rejected.empty())
            write_log();
    }

    std::vector<LineageRecord> Mutator::records() const
    {
        std::lock_guard<std::mutex> lock(mutex_);
        return records_;
    }

    bool Mutator::write_log()
    {
        log_contents_ = serialize_lineage(records_);
        log_written_ = true;
        if (atomic_replace(lineage_path(dir_), log_contents_))
            return true;
        // Memory stays authoritative: the monitor sees the stale file as
        // altered on its next heartbeat and writes it again.
        error("could not write lineage log");
        return false;
    }

    void Mutator::quarantine(const std::string &path)
    {
        namespace fs = std::filesystem;
        std::error_code ec;
        if (!fs::exists(path, ec))
            return;
        fs::path qdir = fs::path(dir_) / kQuarantineDir;
        fs::create_directories(qdir, ec);
        uint32_t nonce = 0;
        os_random(&nonce, sizeof(nonce));
        // The .bad suffix keeps it from being run by accident.
        fs::path dst = qdir / (fs::path(path).filename().string() + "." + std::to_string(nonce) + ".bad");
        fs::rename(path, dst, ec);
        if (ec)
            error("[QUARANTINE] could not move " + path + ": " + ec.message());
        else
            warn("[QUARANTINE] " + path + " -> " + dst.string());
    }

    void Mutator::discard(const LineageRecord &rec)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        quarantine(rec.path);
        records_.erase(std::remove_if(records_.begin(), records_.end(),
                                      [&](const LineageRecord &r)
                                      { return r.hmac == rec.hmac; }),
                       records_.end());
        write_log();
    }

    void Mutator::watch_running_image(const std::string &path, const std::string &sha256)
    {
        std::lock_guard<std::mutex> lock(mutex_);
        running_path_ = path;
        running_sha256_ = sha256;
    }

    // Compared by name: mutant names are unique, and records hold relative
    // paths while the running path is absolute.
    bool Mutator::is_running_image(const std::string &path) const
    {
        return !running_path_.empty() && std::filesystem::path(path).filename() ==
                                             std::filesystem::path(running_path_).filename();
    }

    Mutator::Check Mutator::check_integrity()
    {
        std::lock_guard<std::mutex> lock(mutex_);
        Check c;
        if (records_.empty())
        {
            // Even before the first mutant exists, the file this process runs
            // from can be checked (and repaired from memory).
            if (!running_path_.empty() &&
                check_file(running_path_, running_sha256_, &c.reason) != FileState::Ok)
            {
                c.fault = Fault::Mutant;
                c.reason = "running image: " + c.reason;
                c.damaged.path = running_path_; // generation 0: not in the lineage
                c.damaged.sha256 = running_sha256_;
                return c;
            }
            // A fresh start has nothing recorded until its first mutation,
            // which follows the first scan. That is expected, not a failure.
            // It stops being "pending" once a mutation was tried, or after a
            // grace period in case the first scan never finishes.
            constexpr auto kStartupGrace = std::chrono::seconds(120);
            if (!mutation_tried_ && std::chrono::steady_clock::now() - started_ < kStartupGrace)
            {
                c.fault = Fault::Pending;
                c.reason = "no mutant yet (startup)";
                return c;
            }
            c.fault = Fault::NoRecord;
            c.reason = "no lineage record found";
            return c;
        }

        // 1) The newest mutant: what the watchdog would launch next.
        const LineageRecord &newest = records_.back();
        c.generation = newest.generation;
        if (check_file(newest.path, newest.sha256, &c.reason) != FileState::Ok)
        {
            c.fault = Fault::Mutant;
            c.damaged = newest;
            return c;
        }

        // 2) The file this process was started from.
        if (!running_path_.empty() &&
            check_file(running_path_, running_sha256_, &c.reason) != FileState::Ok)
        {
            c.fault = Fault::Mutant;
            c.reason = "running image: " + c.reason;
            c.damaged.path = running_path_; // generation 0: not in the lineage
            c.damaged.sha256 = running_sha256_;
            for (const LineageRecord &r : records_)
                if (is_running_image(r.path))
                    c.damaged = r;
            c.generation = c.damaged.generation;
            return c;
        }

        // 3) The signed log, byte for byte.
        std::string on_disk;
        if (log_written_ && (!read_file(lineage_path(dir_), on_disk) || on_disk != log_contents_))
        {
            c.fault = Fault::LineageLog;
            c.reason = "lineage log altered or missing";
        }
        return c;
    }

    bool Mutator::repair(const Check &found)
    {
        auto start = std::chrono::steady_clock::now();
        auto elapsed = [&start]()
        {
            return std::to_string(std::chrono::duration_cast<std::chrono::milliseconds>(
                                      std::chrono::steady_clock::now() - start)
                                      .count());
        };
        std::lock_guard<std::mutex> lock(mutex_);

        if (found.fault == Fault::LineageLog)
        {
            LineageFile file = load_lineage(dir_, &key_);
            for (const std::string &why : file.rejected_reason)
                warn("[Monitor] rejected lineage record, " + why);
            if (!file.rejected.empty())
                keep_rejected(dir_, file.rejected);
            if (!write_log())
                return false;
            log("[REPAIR] restored lineage log (" + std::to_string(records_.size()) +
                " record(s)) in " + elapsed() + " ms");
            return true;
        }
        if (found.fault != Fault::Mutant)
            return false;

        // Same generation number, new file and hash, made from memory. A
        // running image that is not in the lineage becomes a new generation.
        int gen = found.damaged.generation;
        if (gen == 0)
            gen = records_.empty() ? 1 : records_.back().generation + 1;
        LineageRecord fresh;
        if (!create_mutant(gen, fresh))
        {
            error("[REPAIR] failed for generation " + std::to_string(gen) + " - will retry");
            return false;
        }
        bool replaced = false;
        for (LineageRecord &r : records_)
        {
            if (r.generation == gen && r.hmac == found.damaged.hmac)
            {
                r = fresh;
                replaced = true;
            }
        }
        if (!replaced)
        {
            // Not in the lineage, or pruned since the check: keep the order.
            records_.push_back(fresh);
            std::stable_sort(records_.begin(), records_.end(), by_generation);
        }
        write_log();
        log("[REPAIR] restored generation " + std::to_string(gen) + " in " + elapsed() + " ms");
        log("[REPAIR] replacement: " + fresh.path + " sha256: " + fresh.sha256);

        // Our own code keeps running from memory; stop reporting its old file.
        if (is_running_image(found.damaged.path))
            running_path_.clear();
        // Never move the original executable, only files this program made.
        if (std::filesystem::path(found.damaged.path).filename().string().rfind("polymorph_g", 0) == 0)
            quarantine(found.damaged.path);
        return true;
    }

    bool Mutator::kill_switch_present()
    {
        // Explicit override wins (handy for demos/tests without root).
        if (const char *env = std::getenv("POLYMORPH_AV_KILL_SWITCH"))
        {
            if (*env != '\0')
                return std::filesystem::exists(env);
        }

        std::string trigger;
#ifdef _WIN32
        char sysdrive[MAX_PATH] = {0};
        if (GetEnvironmentVariableA("SystemDrive", sysdrive, MAX_PATH) > 0)
            trigger = std::string(sysdrive) + "\\remove-poly";
        else
            return false;
#else
        trigger = "/remove-poly";
#endif

        std::error_code ec;
        return std::filesystem::is_directory(trigger, ec);
    }

    int Mutator::purge_self(const std::string &dir)
    {
        int removed = 0;
        std::error_code ec;

        // 1) Lineage logs and quarantined files
        if (std::filesystem::remove(lineage_path(dir), ec))
            removed++;
        if (std::filesystem::remove(std::filesystem::path(dir) / kRejectedLogName, ec))
            removed++;
        std::filesystem::path qdir = std::filesystem::path(dir) / kQuarantineDir;
        for (const auto &entry : std::filesystem::directory_iterator(qdir, ec))
        {
            if (entry.path().filename().string().rfind("polymorph_g", 0) == 0 &&
                std::filesystem::remove(entry.path(), ec))
                removed++;
        }
        std::filesystem::remove(qdir, ec); // only succeeds when empty

        // 2) Every mutant in the directory
        for (const auto &entry : std::filesystem::directory_iterator(dir, ec))
        {
            if (!entry.is_regular_file())
                continue;
            std::string name = entry.path().filename().string();
            if (name.rfind("polymorph_g", 0) == 0)
            {
                if (std::filesystem::remove(entry.path(), ec))
                    removed++;
            }
        }

        // 3) The running executable itself. On POSIX a running binary can be
        //    unlinked immediately; on Windows the file is locked while the
        //    process runs, so schedule deletion at next reboot instead.
        std::string exe = current_executable_path();
        if (!exe.empty())
        {
            if (std::filesystem::remove(exe, ec))
            {
                removed++;
            }
            else
            {
#ifdef _WIN32
                if (MoveFileExA(exe.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT))
                    log("[KillSwitch] executable locked while running - scheduled for deletion at next reboot");
                else
                    warn("[KillSwitch] could not remove or schedule executable: " + exe);
#else
                warn("[KillSwitch] could not remove executable: " + exe);
#endif
            }
        }

        return removed;
    }

    // Write, self-test, verify and sign one mutant. Nothing is recorded here.
    bool Mutator::create_mutant(int generation, LineageRecord &out)
    {
        RandomGen rng;
        std::string name = "polymorph_g" + std::to_string(generation) + "_" + RandomGen::random_hex(rng, 8);
#ifdef _WIN32
        name += ".exe";
#endif
        std::string dst = (std::filesystem::path(dir_) / name).string();

        std::string data = image_;
        if (strategy_ == MutationStrategy::PadMutate)
            data += make_padding(rng);

        if (!write_new_file(dst, data))
        {
            error("failed to write mutant: " + dst);
            return false;
        }

        // Ensure the mutant is executable.
        std::error_code ec;
        std::filesystem::permissions(dst,
                                     std::filesystem::perms::owner_all | std::filesystem::perms::group_exec | std::filesystem::perms::others_exec,
                                     std::filesystem::perm_options::add, ec);

        if (strategy_ == MutationStrategy::PadMutate)
        {
#ifdef __APPLE__
            if (resign_adhoc(dst))
            {
                log("re-signed mutant ad-hoc (codesign)");
                // codesign rewrote the file, so its result is the new truth.
                if (!read_file(dst, data))
                {
                    error("failed to read back re-signed mutant");
                    quarantine(dst);
                    return false;
                }
            }
            else
                // Expected on macOS: appended trailing bytes fail codesign's
                // *strict* validation, but the kernel validates signatures
                // page-by-page, so a trailing append outside the mapped pages
                // usually leaves the mutant executable. The self-test below
                // confirms this empirically instead of assuming.
                log("ad-hoc re-signing rejected strict validation (expected for trailing padding); self-test will confirm executability");
#endif
        }

        // The expected hash comes from memory, not from re-reading the disk.
        std::string hash = SHA256::hash_bytes(data);

        // Self-test: empirically confirm the mutant is still executable.
        if (!run_self_test(dst))
        {
            error("mutant self-test: FAILED - not recorded: " + dst);
            quarantine(dst);
            return false;
        }
        std::string reason;
        if (check_file(dst, hash, &reason) != FileState::Ok)
        {
            error("mutant changed while being created - not recorded: " + reason);
            quarantine(dst);
            return false;
        }

        out = LineageRecord();
        out.generation = generation;
        out.timestamp = iso_timestamp();
        out.strategy = strategy_name(strategy_);
        out.sha256 = hash;
        out.path = dst;
        sign_record(out, key_);
        log("mutant self-test: OK (mutant executed successfully)");
        return true;
    }

    std::string Mutator::mutate_self()
    {
        std::lock_guard<std::mutex> lock(mutex_);
        mutation_tried_ = true; // from now on an empty lineage is a failure

        // Generation number = one past the highest recorded generation.
        int gen = 1;
        for (const LineageRecord &r : records_)
            if (r.generation >= gen)
                gen = r.generation + 1;

        LineageRecord rec;
        if (!create_mutant(gen, rec))
            return "";

        // Record lineage, and bound disk growth to the newest generations.
        records_.push_back(rec);
        int pruned = prune_records();
        write_log();

        log("mutant created: gen " + std::to_string(gen) + " [" + strategy_name(strategy_) + "] " + rec.path);
        log("sha256: " + rec.sha256);
        if (pruned > 0)
            log("lineage pruned: removed " + std::to_string(pruned) +
                " old mutant(s), keeping " + std::to_string(max_generations_) +
                " generation(s)");
        return rec.path;
    }
} // namespace polymorph