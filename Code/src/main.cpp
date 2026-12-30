// PolymorphicAV — integrated prototype
//
// A self-mutating, self-protecting antimalware scanner:
//   * Scanner  : ClamAV-backed signature scanning (optional at build time)
//   * Mutator  : real self-mutation with lineage tracking
//   * Monitor  : heartbeat + integrity verification and repair
//   * Watchdog : relaunches the newest *verified* mutant when the child dies
//
// Usage:
//   polymorphic_av [--watchdog] [--mutate-once] [--scan-dir DIR]
//                  [--interval SEC] [--strategy copy_rename|pad_mutate]
//
// Kill switch: if a "remove-poly" folder exists at the drive root
// (Windows: %SystemDrive%\remove-poly, Unix: /remove-poly; override with
// POLYMORPH_AV_KILL_SWITCH=/path), the program removes itself from memory
// and startup: it shuts down and purges every artifact (mutants, lineage
// log, and the executable itself) from disk.

#include <algorithm>
#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <set>
#include <string>
#include <thread>
#include <vector>

#include "logger.h"
#include "monitor.h"
#include "mutator.h"
#include "process.h"
#include "scanner.h"
#include "secure.h"
#include "sha256.h"
#include "util.h"

namespace fs = std::filesystem;

// Set by SIGINT/SIGTERM for graceful shutdown.
static std::atomic<bool> keep_running{true};

static void signal_handler(int)
{
    keep_running = false;
}

struct Options
{
    bool watchdog = false;
    bool mutate_once = false;
    bool self_test = false;
    bool key_stdin = false; // internal: launched by the watchdog
    std::string scan_dir = "./samples";
    int interval_sec = 30;
    polymorph::MutationStrategy strategy = polymorph::MutationStrategy::PadMutate;
    int max_generations = 0; // 0 = unlimited (lineage pruning disabled)
};

static void print_usage(const char *argv0)
{
    std::cout
        << "Usage: " << argv0 << " [options]\n"
        << "  --watchdog              run as the watchdog (twin monitor) that\n"
        << "                          spawns and restarts the child process\n"
        << "  --mutate-once           produce a single mutant and exit\n"
        << "  --self-test             print a status line and exit (used to\n"
        << "                          verify mutants are still executable)\n"
        << "  --scan-dir DIR          directory to scan (default: ./samples)\n"
        << "  --interval SEC          seconds between mutation cycles (default: 30)\n"
        << "  --strategy NAME         copy_rename | pad_mutate (default: pad_mutate)\n"
        << "  --max-generations N     keep only the N most recent generations in the\n"
        << "                          lineage log (older mutants are deleted; 0 = unlimited,\n"
        << "                          the default)\n"
        << "  --help                  show this message\n"
        << "\n"
        << "Kill switch: creating a 'remove-poly' folder at the drive root\n"
        << "(/remove-poly on Unix, %SystemDrive%\\remove-poly on Windows) makes\n"
        << "the program shut down and purge all of its artifacts from disk.\n"
        << "Set POLYMORPH_AV_KILL_SWITCH=/path to override the trigger location.\n";
}

static bool parse_args(int argc, char *argv[], Options &opt)
{
    for (int i = 1; i < argc; i++)
    {
        std::string arg = argv[i];
        if (arg == "--watchdog")
            opt.watchdog = true;
        else if (arg == "--mutate-once")
            opt.mutate_once = true;
        else if (arg == "--self-test")
            opt.self_test = true;
        else if (arg == "--key-stdin")
            opt.key_stdin = true;
        else if (arg == "--scan-dir" && i + 1 < argc)
            opt.scan_dir = argv[++i];
        else if (arg == "--interval" && i + 1 < argc)
            opt.interval_sec = std::max(1, std::atoi(argv[++i]));
        else if (arg == "--strategy" && i + 1 < argc)
        {
            if (!polymorph::strategy_from_name(argv[++i], opt.strategy))
            {
                polymorph::error("unknown strategy: " + arg + " (use copy_rename or pad_mutate)");
                return false;
            }
        }
        else if (arg == "--max-generations" && i + 1 < argc)
        {
            int v = std::atoi(argv[++i]);
            if (v < 0)
                v = 0;
            opt.max_generations = v;
            polymorph::Mutator::set_max_generations(v);
        }
        else if (arg == "--help")
        {
            print_usage(argv[0]);
            std::exit(0);
        }
        else
        {
            std::cerr << "Unknown argument: " << arg << "\n";
            print_usage(argv[0]);
            return false;
        }
    }
    return true;
}

// Arguments for the child the watchdog launches. The secret itself goes
// through the stdin pipe; the flag only says to expect it.
static std::vector<std::string> child_args(const Options &opt)
{
    std::vector<std::string> args = {
        "--key-stdin",
        "--scan-dir", opt.scan_dir,
        "--interval", std::to_string(opt.interval_sec),
        "--strategy", polymorph::strategy_name(opt.strategy),
    };
    if (opt.max_generations > 0)
    {
        args.push_back("--max-generations");
        args.push_back(std::to_string(opt.max_generations));
    }
    return args;
}

// What the watchdog sends its child: run key, then the SHA-256 of the image
// the child should be running, both raw.
constexpr size_t kLaunchSecretSize = 32 + 32;

// Shared kill-switch handling: log once, purge every artifact from disk,
// and report what was removed. The process exiting removes it from memory;
// purging the binaries + lineage removes every way to start it again.
static void handle_kill_switch()
{
    polymorph::warn("[KillSwitch] 'remove-poly' trigger detected at drive root - "
                    "removing program from memory and startup");
    int removed = polymorph::Mutator::purge_self(".");
    polymorph::log("[KillSwitch] purge complete: " + std::to_string(removed) +
                   " artifact(s) removed; process exiting");
}

// Choose what to launch: the newest generation whose record is authentic and
// whose file still matches it, else a fresh mutant made from the seed image
// in memory. On success file is verified (and held, on Windows) and rec
// describes it.
static bool pick_child(polymorph::Mutator &factory, const std::set<std::string> &unlaunchable,
                       polymorph::VerifiedFile &file, polymorph::LineageRecord &rec)
{
    using polymorph::FileState;
    factory.reload("[Watcher]");
    std::vector<polymorph::LineageRecord> known = factory.records();
    for (auto it = known.rbegin(); it != known.rend(); ++it)
    {
        std::string gen = "gen " + std::to_string(it->generation);
        if (unlaunchable.count(it->sha256))
        {
            polymorph::warn("[Watcher] rejected " + gen + ": it failed to launch before");
            continue;
        }
        std::string reason;
        FileState state = file.open(it->path, it->sha256, &reason);
        if (state == FileState::Ok)
        {
            rec = *it;
            polymorph::log("[Watcher] lineage current: " + gen + " (verified)");
            return true;
        }
        polymorph::warn("[Watcher] rejected " + gen + ": " + reason);
        if (state != FileState::Unreadable) // unreadable may be temporary
            factory.discard(*it);
    }

    polymorph::warn("[Watcher] no verified generation left - writing a fresh mutant from memory");
    if (factory.mutate_self().empty())
        return false;
    rec = factory.records().back();
    std::string reason;
    if (file.open(rec.path, rec.sha256, &reason) == FileState::Ok)
        return true;
    polymorph::error("[Watcher] fresh mutant rejected: " + reason);
    return false;
}

// Watchdog (all platforms): run one child at a time and relaunch it when it
// dies. Nothing is executed unless its hash was checked just before, against
// either the seed hash pinned in memory or an authentic lineage record.
static int run_watchdog(const Options &opt)
{
    using Clock = std::chrono::steady_clock;
    polymorph::log("[Watcher] starting watchdog loop...");

    // Kill switch: refuse to start (and purge) if the trigger is present.
    if (polymorph::Mutator::kill_switch_present())
    {
        handle_kill_switch();
        return 0;
    }

    // Pin the seed: from here on the copy on disk is not trusted.
    const std::string seed_path = polymorph::Mutator::current_executable_path();
    std::string seed;
    if (seed_path.empty() || !polymorph::read_file(seed_path, seed) || seed.empty())
    {
        polymorph::error("[Watcher] cannot read own executable");
        return 1;
    }
    const std::string seed_sha256 = polymorph::SHA256::hash_bytes(seed);
    polymorph::RunKey key;
    if (!polymorph::os_random(key.data(), key.size()))
    {
        polymorph::error("[Watcher] OS random generator unavailable - refusing to run");
        return 1;
    }
    polymorph::log("[Watcher] seed image pinned, sha256: " + seed_sha256);
    polymorph::Mutator factory(opt.strategy, std::move(seed), key, ".");

    auto kill_switch_stop = []() { return polymorph::Mutator::kill_switch_present(); };

    // Restarts after a healthy run wait kBaseDelayMs. From the third quick
    // failure in a row the wait doubles up to kMaxDelayMs.
    constexpr int kBaseDelayMs = 2000;
    constexpr int kMaxDelayMs = 30000;
    constexpr auto kHealthyRun = std::chrono::seconds(10);

    std::set<std::string> unlaunchable; // sha256 of verified files that would not start
    int restarts = 0;
    int quick_failures = 0;
    bool first_launch = true;

    while (keep_running.load() && !kill_switch_stop())
    {
        polymorph::VerifiedFile file;
        polymorph::LineageRecord rec;
        std::string exe, sha256;
        // The very first child is the seed itself, if it is still intact.
        if (first_launch && file.open(seed_path, seed_sha256) == polymorph::FileState::Ok)
        {
            factory.reload("[Watcher]"); // reports records left by other runs
            exe = seed_path;
            sha256 = seed_sha256;
            polymorph::log("[Watcher] first launch - using the pinned seed");
        }
        else if (pick_child(factory, unlaunchable, file, rec))
        {
            exe = rec.path;
            sha256 = rec.sha256;
        }
        first_launch = false;

        Clock::time_point started = Clock::now();
        if (exe.empty())
        {
            polymorph::error("[Watcher] nothing safe to launch");
        }
        else
        {
            std::vector<std::string> args = child_args(opt);
            std::string shown = exe;
            for (const std::string &a : args)
                shown += " " + a;
            polymorph::log("[Watcher] launching child: " + shown);

            std::string secret(reinterpret_cast<const char *>(key.data()), key.size());
            secret += polymorph::hex_to_bytes(sha256);
            polymorph::ChildProcess child;
            std::string why;
            bool launched = child.start(exe, args, secret, &why);
            file.close();

            if (!launched)
            {
                polymorph::error("[Watcher] launch failed: " + why);
                unlaunchable.insert(sha256);
            }
            else
            {
                // Wait for the child, but stay responsive to signals and the
                // kill switch.
                int code = -1;
                bool exited = false;
                while (!exited && keep_running.load() && !kill_switch_stop())
                    exited = child.wait(100, &code);
                if (!exited)
                    child.stop(5000);
                if (exited && code == 127) // POSIX: exec failed
                    unlaunchable.insert(sha256);

                restarts++;
                polymorph::log("[Watcher] child exited (code " + std::to_string(code) +
                               ", restart #" + std::to_string(restarts) + ")");
            }
        }

        if (Clock::now() - started < kHealthyRun)
            quick_failures++;
        else
            quick_failures = 0;
        int delay = kBaseDelayMs;
        for (int i = 2; i < quick_failures && delay < kMaxDelayMs; i++)
            delay = std::min(delay * 2, kMaxDelayMs);
        if (delay > kBaseDelayMs)
            polymorph::warn("[Watcher] " + std::to_string(quick_failures) +
                            " quick failures in a row - backing off " + std::to_string(delay) + " ms");
        polymorph::sleep_interruptible(keep_running, delay, kill_switch_stop);
    }

    if (keep_running.load() || kill_switch_stop())
    {
        // The child has stopped; now remove every artifact from disk.
        handle_kill_switch();
        return 0;
    }

    polymorph::log("[Watcher] shutting down watchdog.");
    return 0;
}

// Child mode: scan -> mutate -> sleep, with a background monitor thread.
static int run_child(const Options &opt)
{
    polymorph::log("PolymorphicAV starting (strategy: " +
                   std::string(polymorph::strategy_name(opt.strategy)) + ")");

    // Load the image to mutate from and the key that signs the lineage. Under
    // a watchdog both are checked against what it sent; standalone, the file
    // at startup is trusted and the key is our own.
    const std::string self_path = polymorph::Mutator::current_executable_path();
    std::string image;
    if (self_path.empty() || !polymorph::read_file(self_path, image) || image.empty())
    {
        polymorph::error("cannot read own executable: " + self_path);
        return 3;
    }
    const std::string image_sha256 = polymorph::SHA256::hash_bytes(image);
    polymorph::RunKey key;
    if (opt.key_stdin)
    {
        std::string secret;
        if (!polymorph::read_launch_secret(secret, kLaunchSecretSize))
        {
            polymorph::error("no launch secret from the watchdog - exiting");
            return 3;
        }
        std::copy(secret.begin(), secret.begin() + 32, reinterpret_cast<char *>(key.data()));
        if (polymorph::hex_to_bytes(image_sha256) != secret.substr(32))
        {
            polymorph::error("own image does not match what the watchdog verified - exiting");
            return 3;
        }
        polymorph::exit_when_parent_dies(keep_running);
    }
    else if (!polymorph::os_random(key.data(), key.size()))
    {
        polymorph::error("OS random generator unavailable - refusing to run");
        return 3;
    }

    polymorph::Mutator mutator(opt.strategy, std::move(image), key, ".", opt.mutate_once);

    // One-shot mode: mutate once and exit (no background monitor needed).
    if (opt.mutate_once)
    {
        if (polymorph::Mutator::kill_switch_present())
        {
            handle_kill_switch();
            return 0;
        }
        std::string mutant = mutator.mutate_self();
        return mutant.empty() ? 1 : 0;
    }

    // Kill switch: refuse to start (and purge) if the trigger is present.
    if (polymorph::Mutator::kill_switch_present())
    {
        handle_kill_switch();
        return 0;
    }

    mutator.reload("[Monitor]");
    mutator.watch_running_image(self_path, image_sha256);

    Scanner scanner;
    if (!scanner.available())
        polymorph::warn("scanning unavailable - mutation/watchdog components still active");

    Monitor monitor(keep_running, mutator);
    std::thread monitor_thread([&]() { monitor.run(); });

    std::atomic<bool> kill_switch{false};
    auto kill_switch_stop = []() { return polymorph::Mutator::kill_switch_present(); };

    while (keep_running.load() && !kill_switch.load())
    {
        // 1) Scan the target directory
        if (scanner.available())
        {
            int threats = scanner.scan_directory(opt.scan_dir);
            if (threats >= 0)
                polymorph::log("[Scanner] cycle complete: " + std::to_string(threats) + " threat(s) found");
        }

        // 2) Self-mutate: produce a new mutant and record it in the lineage
        std::string mutant = mutator.mutate_self();
        if (mutant.empty())
            polymorph::error("mutation cycle failed");

        // 3) Sleep before the next cycle; wake early on signal or kill switch
        polymorph::sleep_interruptible(keep_running, opt.interval_sec * 1000, kill_switch_stop);
        if (kill_switch_stop())
            kill_switch = true;
    }

    // Wind down every thread now: the monitor's 10-second heartbeat sleep
    // must not delay the kill-switch purge.
    keep_running = false;
    monitor_thread.join();

    if (kill_switch.load())
    {
        handle_kill_switch();
        return 0;
    }

    polymorph::log("shutting down PolymorphicAV.");
    return 0;
}

int main(int argc, char *argv[])
{
    std::signal(SIGINT, signal_handler);
    std::signal(SIGTERM, signal_handler);

    Options opt;
    if (!parse_args(argc, argv, opt))
        return 1;

    if (opt.self_test)
    {
        std::cout << "self-test OK" << std::endl;
        return 0;
    }

    if (opt.watchdog)
        return run_watchdog(opt);
    return run_child(opt);
}