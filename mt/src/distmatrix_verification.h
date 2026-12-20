#pragma once

#include <atomic>
#include <cstdint>

namespace mts {

// Per-module verification budget. Call reserve after input validation and
// before modifying the game's matrices. It does not serialize matrix writers.
class DistMatrixVerification {
public:
    struct Decision {
        uint64_t index = 0;                 // One-based shadow check, zero for no check.
        const char* fallback = nullptr;
    };

    Decision reserve(uint64_t limit) noexcept {
        if (!limit) return {};
        uint64_t used = started_.load(std::memory_order_relaxed);
        while (used < limit) {
            if (started_.compare_exchange_weak(used, used + 1, std::memory_order_relaxed)) {
                return {used + 1, nullptr};
            }
        }
        // A pending or failed comparison cannot authorize an unchecked result.
        if (completed() < limit) return {0, "verification_pending"};
        if (failed_.load(std::memory_order_relaxed)) return {0, "verification_mismatch"};
        return {};
    }

    void finish(bool exact) noexcept {
        if (!exact) failed_.store(true, std::memory_order_relaxed);
        completed_.fetch_add(1, std::memory_order_acq_rel);
    }

    uint64_t completed() const noexcept {
        return completed_.load(std::memory_order_acquire);
    }

private:
    std::atomic<uint64_t> started_{0};
    std::atomic<uint64_t> completed_{0};
    std::atomic<bool> failed_{false};
};

} // namespace mts
