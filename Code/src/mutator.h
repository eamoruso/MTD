#pragma once

#include "lineage.h"
#include "secure.h"

#include <chrono>
#include <mutex>
#include <string>
#include <vector>

namespace polymorph
{

    // Self-mutation strategies.
    enum class MutationStrategy
    {
        CopyRename, // baseline: byte-identical copy under a random name
        PadMutate   // real byte mutation: random padding appended, then
                    // re-signed ad-hoc on macOS so the mutant still runs
    };

    const char *strategy_name(MutationStrategy s);
    bool strategy_from_name(const std::string &name, MutationStrategy &out);

    // The self-mutation engine.
    //
    // Mutants are always produced from a verified image held in memory, never
    // from whatever is on disk now, so tampering with files cannot propagate.
    // The in-memory lineage is authoritative; lineage.log is its signed copy,
    // which the watchdog verifies before relaunching anything. Safe to call
    // from the mutation loop and the monitor thread at the same time.
    class Mutator
    {
    public:
        // image: bytes to mutate from. key: signs every record.
        // trust_existing: accept records already in the log without checking
        // their HMAC (one-shot --mutate-once chains only, where each process
        // has its own key and nothing is launched from the log).
        Mutator(MutationStrategy strategy, std::string image, const RunKey &key,
                std::string dir = ".", bool trust_existing = false);

        // Absolute path of the currently running executable ("" on failure).
        static std::string current_executable_path();

        // Produce a mutant. Returns its path, or "" on failure. It is recorded
        // only after its self-test passed and its bytes on disk were verified.
        std::string mutate_self();

        // Re-read lineage.log, keeping only authentic records. Refused lines
        // are logged with the given prefix and kept as evidence.
        void reload(const char *log_prefix);

        std::vector<LineageRecord> records() const;

        // Forget a generation whose file failed verification, quarantining
        // the file if it is still there.
        void discard(const LineageRecord &rec);

        // ---- Integrity (used by the monitor) ----
        enum class Fault
        {
            None,
            Pending,   // fresh start: no record yet and no mutation tried yet
            NoRecord,  // no record although a mutation was due (counts)
            Mutant,    // a mutant file is missing, unreadable or altered
            LineageLog // lineage.log differs from what we wrote
        };
        struct Check
        {
            Fault fault = Fault::None;
            int generation = 0; // newest, or the damaged one for Fault::Mutant
            std::string reason;
            LineageRecord damaged;
        };

        // Also watch the file this process runs from, not just the newest one.
        void watch_running_image(const std::string &path, const std::string &sha256);

        Check check_integrity();

        // Undo a fault found by check_integrity() and log [REPAIR] lines.
        bool repair(const Check &found);

        // ---- Lineage pruning (bounds disk growth for long runs) ----
        // Set the maximum number of recent generations to retain. 0 = unlimited
        // (pruning disabled). Defaults to 0.
        static void set_max_generations(int n);

        // ---- Kill switch ----
        // True when the "remove-poly" trigger folder exists at the drive root
        // (%SystemDrive%\remove-poly on Windows, /remove-poly on Unix).
        // Override the location with the POLYMORPH_AV_KILL_SWITCH env var.
        static bool kill_switch_present();

        // Remove every program artifact from disk: the lineage logs, all
        // polymorph_g* mutants in dir, quarantined files, and the running
        // executable itself (best effort; on Windows a running .exe is
        // scheduled for deletion at next reboot via MoveFileEx). Returns the
        // number of files removed.
        static int purge_self(const std::string &dir);

    private:
        bool create_mutant(int generation, LineageRecord &out);
        int prune_records();
        bool write_log();
        void quarantine(const std::string &path);
        bool is_running_image(const std::string &path) const;

        const MutationStrategy strategy_;
        const std::string image_;
        const RunKey key_;
        const std::string dir_;

        mutable std::mutex mutex_;           // guards everything below
        std::vector<LineageRecord> records_; // oldest first
        std::string log_contents_;           // what lineage.log should hold
        bool log_written_ = false;
        bool mutation_tried_ = false; // set by the first mutate_self() call
        const std::chrono::steady_clock::time_point started_ = std::chrono::steady_clock::now();
        std::string running_path_; // "" = not watched
        std::string running_sha256_;

        static int max_generations_;
    };
} // namespace polymorph