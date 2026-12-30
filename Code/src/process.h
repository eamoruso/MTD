#pragma once

#include <atomic>
#include <string>
#include <vector>

// Process control shared by the watchdog (supervised child) and the mutator
// (self-test runs). Nothing here goes through a shell.
namespace polymorph
{

    // A child whose lifetime is tied to ours.
    //   Windows: placed in a Job Object with KILL_ON_JOB_CLOSE before it runs,
    //            so the OS ends it when this process ends for any reason.
    //   POSIX:   the child watches its stdin pipe (exit_when_parent_dies).
    class ChildProcess
    {
    public:
        ChildProcess() = default;
        ~ChildProcess();
        ChildProcess(const ChildProcess &) = delete;
        ChildProcess &operator=(const ChildProcess &) = delete;

        // Start exe with args; secret is delivered through its stdin pipe.
        bool start(const std::string &exe, const std::vector<std::string> &args,
                   const std::string &secret, std::string *error);

        // Wait up to ms for exit. Returns true once exited, with *code set
        // (POSIX: 128+signal if it was killed, 127 if exec failed).
        bool wait(int ms, int *code);

        // Ask for shutdown (SIGTERM; on Windows the child sees Ctrl+C or the
        // kill switch itself), really wait up to grace_ms, then force it.
        void stop(int grace_ms);

    private:
#ifdef _WIN32
        void *process_ = nullptr;
#else
        int pid_ = -1;
        int pipe_ = -1; // write end; closing it tells the child we are gone
#endif
    };

    // Run "exe --self-test" with no inherited handles; true on exit code 0.
    bool run_self_test(const std::string &exe);

    // Child side: read exactly len secret bytes from stdin.
    bool read_launch_secret(std::string &out, size_t len);

    // Child side, after read_launch_secret(): when the watchdog disappears,
    // clear running, then force an exit if shutdown stalls. No-op on Windows,
    // where the Job Object does this.
    void exit_when_parent_dies(std::atomic<bool> &running);

} // namespace polymorph
