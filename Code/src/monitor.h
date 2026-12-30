#pragma once

#include <atomic>
#include <string>

namespace polymorph
{
    class Mutator;
}

// Heartbeat + integrity monitor ("twin monitoring" component).
//
// Runs on a background thread inside the child process. Unlike the original
// prototype (which only printed a heartbeat), each cycle it also verifies the
// newest mutation-lineage record against the file on disk, so tampering with
// or substituting the current mutant is detected while the AV is running, and
// repaired at once from the verified image in memory.
class Monitor
{
public:
    Monitor(std::atomic<bool> &running, polymorph::Mutator &mutator);
    void run();

    // Number of integrity checks that have failed in a row (resets to 0 on
    // each successful check).
    int consecutive_failures() const { return consecutive_failures_; }
    // Total number of integrity-check failures since this monitor started.
    int total_failures() const { return total_failures_; }

    // Set the number of consecutive integrity failures after which the
    // monitor logs a [CRITICAL] anomaly alert. Defaults to 3; 0 disables the
    // alert (failures are still counted and warned).
    static void set_max_consecutive_failures(int n);

private:
    std::atomic<bool> &keep_running_;
    polymorph::Mutator &mutator_;

    int consecutive_failures_ = 0;
    int total_failures_ = 0;
    static int max_consecutive_failures_;
};