#pragma once

#include <atomic>
#include <chrono>
#include <thread>

namespace polymorph
{

    // Sleep in small increments so SIGINT/SIGTERM are honored quickly.
    inline void sleep_interruptible(const std::atomic<bool> &flag, int milliseconds)
    {
        auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(milliseconds);
        while (flag.load() && std::chrono::steady_clock::now() < deadline)
        {
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
    }

    // Same, but also wakes early when an extra stop condition fires
    // (used by the kill switch: e.g. trigger folder appears at drive root).
    template <typename StopCond>
    inline void sleep_interruptible(const std::atomic<bool> &flag, int milliseconds, StopCond extra_stop)
    {
        auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(milliseconds);
        while (flag.load() && !extra_stop() && std::chrono::steady_clock::now() < deadline)
        {
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
    }

} // namespace polymorph