#include "process.h"
#include "logger.h"

#include <chrono>
#include <thread>

#ifdef _WIN32
#define NOMINMAX
#include <windows.h>
#else
#include <cerrno>
#include <csignal>
#include <fcntl.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

namespace polymorph
{

    namespace
    {
        // Generous: the first run of a new binary can be slow under OS checks.
        constexpr int kSelfTestTimeoutMs = 30000;
    }

#ifdef _WIN32

    namespace
    {

        // Quote one argument the way the MSVC runtime parses it back.
        std::string quote_arg(const std::string &arg)
        {
            std::string out = "\"";
            size_t backslashes = 0;
            for (char c : arg)
            {
                if (c == '\\')
                {
                    backslashes++;
                    continue;
                }
                out.append(c == '"' ? backslashes * 2 + 1 : backslashes, '\\');
                backslashes = 0;
                out += c;
            }
            out.append(backslashes * 2, '\\');
            return out + "\"";
        }

        // Never closed on purpose: the handle closing with this process is
        // exactly what makes the OS kill the child.
        HANDLE watchdog_job()
        {
            static HANDLE job = []() -> HANDLE
            {
                HANDLE h = CreateJobObjectA(nullptr, nullptr); // not inheritable
                if (h == nullptr)
                    return nullptr;
                JOBOBJECT_EXTENDED_LIMIT_INFORMATION info;
                ZeroMemory(&info, sizeof(info));
                info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                if (!SetInformationJobObject(h, JobObjectExtendedLimitInformation, &info, sizeof(info)))
                {
                    CloseHandle(h);
                    return nullptr;
                }
                return h;
            }();
            return job;
        }

        bool fail(std::string *error, const char *what)
        {
            if (error)
                *error = std::string(what) + " failed (error " + std::to_string(GetLastError()) + ")";
            return false;
        }

    } // namespace

    ChildProcess::~ChildProcess()
    {
        if (process_ != nullptr)
            CloseHandle(static_cast<HANDLE>(process_));
    }

    bool ChildProcess::start(const std::string &exe, const std::vector<std::string> &args,
                             const std::string &secret, std::string *error)
    {
        HANDLE in_read = nullptr, in_write = nullptr;
        if (!CreatePipe(&in_read, &in_write, nullptr, 0))
            return fail(error, "CreatePipe");
        SetHandleInformation(in_read, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);

        STARTUPINFOA si;
        PROCESS_INFORMATION pi;
        ZeroMemory(&si, sizeof(si));
        ZeroMemory(&pi, sizeof(pi));
        si.cb = sizeof(si);
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdInput = in_read;
        si.hStdOutput = GetStdHandle(STD_OUTPUT_HANDLE);
        si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
        for (HANDLE h : {si.hStdOutput, si.hStdError})
            if (h != nullptr && h != INVALID_HANDLE_VALUE)
                SetHandleInformation(h, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);

        std::string cmd = quote_arg(exe);
        for (const std::string &a : args)
            cmd += " " + quote_arg(a);
        cmd.push_back('\0');

        // Suspended, so it is inside the job before it can run anything.
        if (!CreateProcessA(exe.c_str(), &cmd[0], nullptr, nullptr, TRUE, CREATE_SUSPENDED,
                            nullptr, nullptr, &si, &pi))
        {
            fail(error, "CreateProcess");
            CloseHandle(in_read);
            CloseHandle(in_write);
            return false;
        }
        CloseHandle(in_read);

        HANDLE job = watchdog_job();
        if (job == nullptr || !AssignProcessToJobObject(job, pi.hProcess))
            polymorph::error("[Watcher] no job object (error " + std::to_string(GetLastError()) +
                             ") - child would outlive a killed watchdog");

        // The secret is far smaller than the pipe buffer, so this cannot block.
        DWORD written = 0;
        bool ok = WriteFile(in_write, secret.data(), static_cast<DWORD>(secret.size()), &written, nullptr) &&
                  written == secret.size();
        if (!ok)
            fail(error, "writing launch secret");
        CloseHandle(in_write);
        if (ok && ResumeThread(pi.hThread) == static_cast<DWORD>(-1))
            ok = fail(error, "ResumeThread");
        CloseHandle(pi.hThread);
        if (!ok)
        {
            TerminateProcess(pi.hProcess, 1);
            CloseHandle(pi.hProcess);
            return false;
        }
        process_ = pi.hProcess;
        return true;
    }

    bool ChildProcess::wait(int ms, int *code)
    {
        HANDLE h = static_cast<HANDLE>(process_);
        if (h == nullptr)
            return true;
        if (WaitForSingleObject(h, static_cast<DWORD>(ms)) != WAIT_OBJECT_0)
            return false;
        DWORD c = 0;
        GetExitCodeProcess(h, &c);
        if (code)
            *code = static_cast<int>(c);
        CloseHandle(h);
        process_ = nullptr;
        return true;
    }

    void ChildProcess::stop(int grace_ms)
    {
        if (wait(grace_ms, nullptr))
            return;
        TerminateProcess(static_cast<HANDLE>(process_), 1);
        wait(5000, nullptr);
    }

    bool run_self_test(const std::string &exe)
    {
        STARTUPINFOA si;
        PROCESS_INFORMATION pi;
        ZeroMemory(&si, sizeof(si));
        ZeroMemory(&pi, sizeof(pi));
        si.cb = sizeof(si);
        std::string cmd = quote_arg(exe) + " --self-test";
        cmd.push_back('\0');
        if (!CreateProcessA(exe.c_str(), &cmd[0], nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
                            nullptr, nullptr, &si, &pi))
            return false;
        DWORD code = 1;
        if (WaitForSingleObject(pi.hProcess, kSelfTestTimeoutMs) == WAIT_OBJECT_0)
        {
            GetExitCodeProcess(pi.hProcess, &code);
        }
        else
        {
            TerminateProcess(pi.hProcess, 1);
            WaitForSingleObject(pi.hProcess, 5000);
        }
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        return code == 0;
    }

    bool read_launch_secret(std::string &out, size_t len)
    {
        HANDLE h = GetStdHandle(STD_INPUT_HANDLE);
        out.assign(len, '\0');
        size_t done = 0;
        while (done < len)
        {
            DWORD got = 0;
            if (!ReadFile(h, &out[done], static_cast<DWORD>(len - done), &got, nullptr) || got == 0)
                return false;
            done += got;
        }
        return true;
    }

    void exit_when_parent_dies(std::atomic<bool> &) {}

#else // POSIX

    namespace
    {

        // Set by read_launch_secret(); EOF on it means the watchdog is gone.
        int parent_pipe = -1;

        pid_t waitpid_retry(pid_t pid, int *status, int flags)
        {
            pid_t r;
            do
            {
                r = waitpid(pid, status, flags);
            } while (r < 0 && errno == EINTR);
            return r;
        }

        // Poll for exit against a real clock, independent of keep_running.
        // Also returns true if the pid can no longer be waited for.
        bool wait_until(pid_t pid, int ms, int *status)
        {
            auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(ms);
            for (;;)
            {
                if (waitpid_retry(pid, status, WNOHANG) != 0)
                    return true;
                if (std::chrono::steady_clock::now() >= deadline)
                    return false;
                std::this_thread::sleep_for(std::chrono::milliseconds(20));
            }
        }

        int exit_code(int status)
        {
            return WIFSIGNALED(status) ? 128 + WTERMSIG(status) : WEXITSTATUS(status);
        }

    } // namespace

    ChildProcess::~ChildProcess()
    {
        if (pipe_ >= 0)
            close(pipe_);
    }

    bool ChildProcess::start(const std::string &exe, const std::vector<std::string> &args,
                             const std::string &secret, std::string *error)
    {
        int p[2];
        if (pipe(p) != 0)
        {
            if (error)
                *error = "pipe failed";
            return false;
        }
        // The child must not inherit the write end, or it would never see EOF.
        fcntl(p[0], F_SETFD, FD_CLOEXEC);
        fcntl(p[1], F_SETFD, FD_CLOEXEC);
        std::signal(SIGPIPE, SIG_IGN); // a child that dies early must not kill us

        std::vector<char *> argv;
        argv.push_back(const_cast<char *>(exe.c_str()));
        for (const std::string &a : args)
            argv.push_back(const_cast<char *>(a.c_str()));
        argv.push_back(nullptr);

        pid_t pid = fork();
        if (pid < 0)
        {
            close(p[0]);
            close(p[1]);
            if (error)
                *error = "fork failed";
            return false;
        }
        if (pid == 0)
        {
            if (p[0] == STDIN_FILENO)
                fcntl(p[0], F_SETFD, 0);
            else
                dup2(p[0], STDIN_FILENO);
            std::signal(SIGPIPE, SIG_DFL);
            execv(argv[0], argv.data());
            _exit(127);
        }

        close(p[0]);
        pid_ = pid;
        pipe_ = p[1];
        // Smaller than PIPE_BUF, so it is written whole. If it fails the child
        // sees a short read and exits, which the caller handles as a failure.
        if (write(pipe_, secret.data(), secret.size()) != static_cast<ssize_t>(secret.size()))
            polymorph::warn("[Watcher] could not deliver launch secret");
        return true;
    }

    bool ChildProcess::wait(int ms, int *code)
    {
        if (pid_ < 0)
            return true;
        int status = 0;
        if (!wait_until(pid_, ms, &status))
            return false;
        if (code)
            *code = exit_code(status);
        pid_ = -1;
        close(pipe_);
        pipe_ = -1;
        return true;
    }

    void ChildProcess::stop(int grace_ms)
    {
        if (pid_ < 0)
            return;
        kill(pid_, SIGTERM);
        if (wait(grace_ms, nullptr))
            return;
        polymorph::warn("[Watcher] child ignored SIGTERM - sending SIGKILL");
        kill(pid_, SIGKILL);
        waitpid_retry(pid_, nullptr, 0);
        pid_ = -1;
        close(pipe_);
        pipe_ = -1;
    }

    bool run_self_test(const std::string &exe)
    {
        char flag[] = "--self-test";
        char *argv[] = {const_cast<char *>(exe.c_str()), flag, nullptr};
        pid_t pid = fork();
        if (pid < 0)
            return false;
        if (pid == 0)
        {
            // Only async-signal-safe calls here: the caller has threads.
            int null_fd = open("/dev/null", O_RDWR);
            if (null_fd >= 0)
            {
                dup2(null_fd, STDIN_FILENO);
                dup2(null_fd, STDOUT_FILENO);
                dup2(null_fd, STDERR_FILENO);
            }
            execv(argv[0], argv);
            _exit(127);
        }
        int status = 0;
        if (!wait_until(pid, kSelfTestTimeoutMs, &status))
        {
            kill(pid, SIGKILL);
            waitpid_retry(pid, nullptr, 0);
            return false;
        }
        return WIFEXITED(status) && WEXITSTATUS(status) == 0;
    }

    bool read_launch_secret(std::string &out, size_t len)
    {
        out.assign(len, '\0');
        size_t done = 0;
        while (done < len)
        {
            ssize_t n = read(STDIN_FILENO, &out[done], len - done);
            if (n < 0 && errno == EINTR)
                continue;
            if (n <= 0)
                return false;
            done += static_cast<size_t>(n);
        }
        // Keep the pipe for exit_when_parent_dies(), away from stdin.
        parent_pipe = fcntl(STDIN_FILENO, F_DUPFD_CLOEXEC, 3);
        int null_fd = open("/dev/null", O_RDONLY);
        if (null_fd >= 0)
        {
            dup2(null_fd, STDIN_FILENO);
            close(null_fd);
        }
        return parent_pipe >= 0;
    }

    void exit_when_parent_dies(std::atomic<bool> &running)
    {
        std::thread([&running]()
                    {
                        char c;
                        ssize_t n;
                        do
                        {
                            n = read(parent_pipe, &c, 1);
                        } while (n > 0 || (n < 0 && errno == EINTR));
                        running = false; // must refer to a static (it does)
                        std::this_thread::sleep_for(std::chrono::seconds(5));
                        _exit(4);
                    })
            .detach();
    }

#endif

} // namespace polymorph
