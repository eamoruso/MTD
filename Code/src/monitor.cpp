#include "monitor.h"
#include "logger.h"
#include "mutator.h"
#include "util.h"

namespace
{
    constexpr int kHeartbeatIntervalMs = 10000;
}

int Monitor::max_consecutive_failures_ = 3;

void Monitor::set_max_consecutive_failures(int n)
{
    if (n < 0)
        n = 0;
    max_consecutive_failures_ = n;
}

Monitor::Monitor(std::atomic<bool> &running, polymorph::Mutator &mutator)
    : keep_running_(running), mutator_(mutator)
{
}

void Monitor::run()
{
    while (keep_running_.load())
    {
        // Heartbeat
        polymorph::log("[Monitor] heartbeat");

        // Integrity verification of the newest mutant, the running image and
        // the lineage log
        using Fault = polymorph::Mutator::Fault;
        polymorph::Mutator::Check check = mutator_.check_integrity();
        if (check.fault == Fault::None)
        {
            polymorph::log("[Monitor] integrity OK (gen " + std::to_string(check.generation) + ")");
            consecutive_failures_ = 0;
        }
        else if (check.fault == Fault::Pending)
        {
            // Fresh start, before the first mutation: there is no mutant to
            // check yet. Not a failure, so it does not count toward [CRITICAL].
            // (The running image was still checked.)
            polymorph::log("[Monitor] integrity pending (startup, no mutant yet; not counted)");
        }
        else
        {
            consecutive_failures_++;
            total_failures_++;
            polymorph::warn("[Monitor] integrity check failed (" +
                            std::to_string(consecutive_failures_) + " consecutive): " + check.reason);

            // Escalation: repeated failures indicate possible tampering or
            // corruption of the current mutant - surface a CRITICAL anomaly.
            if (max_consecutive_failures_ > 0 &&
                consecutive_failures_ >= max_consecutive_failures_)
            {
                polymorph::log("[Monitor] [CRITICAL] anomaly: integrity check failed " +
                               std::to_string(consecutive_failures_) +
                               " consecutive time(s); current mutant may be compromised");
            }

            // Nothing to repair before the first mutant exists.
            if (check.fault != Fault::NoRecord)
                mutator_.repair(check);
        }

        polymorph::sleep_interruptible(keep_running_, kHeartbeatIntervalMs);
    }
}