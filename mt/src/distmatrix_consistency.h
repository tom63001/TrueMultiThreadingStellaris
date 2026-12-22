#pragma once

#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#endif

namespace mts::distmatrix {

// Missing or 0 enables relaxed single-player mode. Other values fail closed.
// Verification always requires strict preflight, even after its budget runs out.
// Win32 INI values live in the process environment,
// which the statically linked CRT's getenv need not see.
inline bool strict_mode(uint64_t verify_limit) noexcept {
    if (verify_limit) return true;
#ifdef _WIN32
    wchar_t value[2]{};
    const DWORD len = GetEnvironmentVariableW(L"MTS_DISTMATRIX_STRICT", value, 2);
    if (!len) return GetLastError() != ERROR_ENVVAR_NOT_FOUND;
    return len != 1 || value[0] != L'0';
#else
    const char* value = std::getenv("MTS_DISTMATRIX_STRICT");
    return value && std::strcmp(value, "0") != 0;
#endif
}

inline constexpr char kUnproven[] = "astar_consistency_unproven";

struct Position {
    int64_t x, y; // CFixedPoint, 100000 units per map unit
};

// Require w(u,v) > |h(u,t) - h(v,t)| for EVERY possible target t.
// Then every optimal predecessor is expanded strictly before its successor.
// Equal-cost, fewer-hop improvements arrive while the node is still open.
// Every subpath has the same optimal (distance,hops), independent of write order.
//
// Both Win64 builds use trunc(90000 * hypotf(dx,dy)) on float map units.
// For |raw| <= 2^27, rounding to float then dividing costs < 32 raw units
// per coordinate. Subtraction costs < 32 more. The norm error from the two
// components is < 136 raw units. Rounding the double norm to float and the
// final product costs < 65 more including truncation. Allow 256 per h.
// By the reverse triangle inequality a single integer test per edge suffices.
inline constexpr int64_t kCoordinateLimit = 1LL << 27;
inline constexpr int64_t kHeuristicMargin = 512;

inline bool strictly_consistent_edge(Position a, Position b, int64_t weight) noexcept {
    // Caller checks the coordinate range. 81 * 2 * (2^28)^2 fits uint64_t.
    if (weight <= kHeuristicMargin) return false;
    if (weight >= 400000000) return true; // exceeds 0.9 * 2^28 * sqrt(2) + margin
    const int64_t dx = a.x - b.x, dy = a.y - b.y;
    const uint64_t scaled = 10ULL * static_cast<uint64_t>(weight - kHeuristicMargin);
    return scaled * scaled > 81ULL * static_cast<uint64_t>(dx * dx + dy * dy);
}

// Requires the validated, symmetric, deduplicated CSR. Ignore unused pool slots.
// Re-evaluate each rebuild, including after the last successful shadow check.
template<class Graph, class ReadPosition>
const char* consistency_failure(const Graph& graph, ReadPosition read) {
    std::vector<Position> positions(graph.is_endpoint.size());
    for (uint32_t u = 0; u < positions.size(); ++u) {
        if (graph.row_ptr[u] == graph.row_ptr[u + 1]) continue;
        auto& p = positions[u];
        if (!read(u, p)) return "missing_coordinates";
        if (p.x < -kCoordinateLimit || p.x > kCoordinateLimit ||
            p.y < -kCoordinateLimit || p.y > kCoordinateLimit) return "coordinate_range";
    }
    for (uint32_t u = 0; u < positions.size(); ++u) {
        for (auto i = graph.row_ptr[u]; i < graph.row_ptr[u + 1]; ++i) {
            const auto& e = graph.edges[i];
            if (u < e.to && !strictly_consistent_edge(positions[u], positions[e.to], e.weight))
                return kUnproven;
        }
    }
    return nullptr;
}

} // namespace mts::distmatrix
