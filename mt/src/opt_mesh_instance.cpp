#include "opt_mesh_instance.h"

#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstdarg>
#include <cstdio>
#include <cstring>

#include "mts_sdk/units.h"
#include "win64_v462_9281/layouts.g.h"

namespace mts::mesh_inst {

namespace {

using namespace mts::sdk::gen::win64_v462_9281;

// ============================================================================
// Pure COM Typed Vtable Dispatch Helpers (ZERO d3d11.lib / d3dcompiler.lib)
// ============================================================================
inline const mts::mesh_cb::detail_com::ComUnknownVtbl* com_unk(void* p) noexcept {
    return *static_cast<const mts::mesh_cb::detail_com::ComUnknownVtbl* const*>(p);
}

inline const detail_com::ComDeviceInstVtbl* com_dev(void* p) noexcept {
    return *static_cast<const detail_com::ComDeviceInstVtbl* const*>(p);
}

inline const mts::mesh_cb::detail_com::ComDeviceContext1Vtbl* com_ctx(void* p) noexcept {
    return *static_cast<const mts::mesh_cb::detail_com::ComDeviceContext1Vtbl* const*>(p);
}

inline void com_safe_release(void*& obj) noexcept {
    if (obj != nullptr) {
        void* p = obj;
        obj = nullptr;
        com_unk(p)->Release(p);
    }
}

inline bool is_device_lost_hr(HRESULT hr) noexcept {
    return hr == mts::mesh_cb::d3d_const::kDxgiErrorDeviceRemoved ||
           hr == mts::mesh_cb::d3d_const::kDxgiErrorDeviceHung    ||
           hr == mts::mesh_cb::d3d_const::kDxgiErrorDeviceReset;
}

// ============================================================================
// Pure C++20 SHA-256 (for shader audit telemetry; zero bcrypt import)
// ============================================================================
inline uint32_t rotr32(uint32_t x, uint32_t n) noexcept {
    return (x >> n) | (x << (32u - n));
}

inline uint32_t rotl32(uint32_t x, uint32_t n) noexcept {
    return (x << n) | (x >> (32u - n));
}

inline uint32_t read_u32_le(const uint8_t* p) noexcept {
    uint32_t v = 0u;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

inline void write_u32_le(uint8_t* p, uint32_t v) noexcept {
    std::memcpy(p, &v, sizeof(v));
}

inline uint32_t read_u32_be(const uint8_t* p) noexcept {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8)  |
           static_cast<uint32_t>(p[3]);
}

inline void write_u32_be(uint8_t* p, uint32_t v) noexcept {
    p[0] = static_cast<uint8_t>((v >> 24) & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 8)  & 0xFFu);
    p[3] = static_cast<uint8_t>(v & 0xFFu);
}

// ============================================================================
// SM4.0 / SM5.0 DXBC Constants
// ============================================================================
constexpr uint32_t kFourCC_DXBC = 0x43425844u; // 'DXBC'
constexpr uint32_t kFourCC_ISGN = 0x4E475349u; // 'ISGN'
constexpr uint32_t kFourCC_OSGN = 0x4E47534Fu; // 'OSGN'
constexpr uint32_t kFourCC_PCSG = 0x47534350u; // 'PCSG'
constexpr uint32_t kFourCC_SHDR = 0x52444853u; // 'SHDR'
constexpr uint32_t kFourCC_SHEX = 0x58454853u; // 'SHEX'
constexpr uint32_t kFourCC_RDEF = 0x46454452u; // 'RDEF'
constexpr uint32_t kFourCC_STAT = 0x54415453u; // 'STAT'

constexpr uint32_t kShaderTypePS = 0u;
constexpr uint32_t kShaderTypeVS = 1u;

constexpr uint32_t kOpCustomData        = 0x35u;
constexpr uint32_t kOpIshl              = 0x29u;
constexpr uint32_t kOpMov               = 0x36u;
constexpr uint32_t kOpDclResource       = 0x58u;
constexpr uint32_t kOpDclConstantBuffer = 0x59u;
constexpr uint32_t kOpDclSampler        = 0x5Au;
constexpr uint32_t kOpDclInput          = 0x5Fu;
constexpr uint32_t kOpDclInputSgv       = 0x60u;
constexpr uint32_t kOpDclInputSiv       = 0x61u;
constexpr uint32_t kOpDclInputPs        = 0x62u;
constexpr uint32_t kOpDclInputPsSgv     = 0x63u;
constexpr uint32_t kOpDclInputPsSiv     = 0x64u;
constexpr uint32_t kOpDclOutput         = 0x65u;
constexpr uint32_t kOpDclOutputSgv      = 0x66u;
constexpr uint32_t kOpDclOutputSiv      = 0x67u;
constexpr uint32_t kOpDclTemps          = 0x68u;
constexpr uint32_t kOpDclIndexableTemp  = 0x69u;
constexpr uint32_t kOpDclGlobalFlags    = 0x6Au;
constexpr uint32_t kOpDclMaxOutputVtx   = 0x5Cu;
constexpr uint32_t kOpDclGsInputPrim    = 0x5Du;
constexpr uint32_t kOpDclGsOutputTopo   = 0x5Eu;
constexpr uint32_t kOpDclIndexRange     = 0x5Bu;
constexpr uint32_t kOpDclGsInstCount    = 0x8Bu;

constexpr uint32_t kOperandTemp          = 0u;
constexpr uint32_t kOperandInput         = 1u;
constexpr uint32_t kOperandImm32         = 4u;
constexpr uint32_t kOperandImm64         = 5u;
constexpr uint32_t kOperandConstantBuf   = 8u;

constexpr uint32_t kIdxDim0              = 0u;
constexpr uint32_t kIdxDim1              = 1u;
constexpr uint32_t kIdxDim2              = 2u;
constexpr uint32_t kIdxDim3              = 3u;

constexpr uint32_t kIdxReprImm32         = 0u;
constexpr uint32_t kIdxReprImm64         = 1u;
constexpr uint32_t kIdxReprRel           = 2u;
constexpr uint32_t kIdxReprImm32PlusRel  = 3u;
constexpr uint32_t kIdxReprImm64PlusRel  = 4u;

constexpr uint32_t kD3dNameInstanceId    = 8u; // D3D_NAME_INSTANCE_ID
constexpr uint32_t kD3dCompTypeUInt32    = 1u; // D3D_REGISTER_COMPONENT_UINT32

inline bool is_declaration_opcode(uint32_t op) noexcept {
    // SM4.0 / SM5.0 declaration opcodes
    if (op >= 0x58u && op <= 0x6Du) {
        return true;
    }
    if (op >= 0x8Bu && op <= 0xA6u) {
        return true;
    }
    return false;
}

inline bool is_input_dcl_opcode(uint32_t op) noexcept {
    return op == kOpDclInput      ||
           op == kOpDclInputSgv   ||
           op == kOpDclInputSiv   ||
           op == kOpDclInputPs    ||
           op == kOpDclInputPsSgv ||
           op == kOpDclInputPsSiv;
}

struct ParsedChunkRef {
    uint32_t fourcc = 0u;
    uint32_t offset = 0u;
    uint32_t size   = 0u;
};

struct DxbcContainerView {
    const uint8_t* data = nullptr;
    size_t         size = 0u;
    uint32_t       chunk_count = 0u;
    ParsedChunkRef chunks[32]{};
};

struct DxbcFileHeader {
    uint32_t magic;
    uint8_t  digest[16];
    uint32_t version;
    uint32_t total_size;
    uint32_t chunk_count;
};
static_assert(sizeof(DxbcFileHeader) == 32u);

struct DxbcChunkHeader {
    uint32_t fourcc;
    uint32_t size;
};
static_assert(sizeof(DxbcChunkHeader) == 8u);

struct DxbcSigHeader {
    uint32_t elem_count;
    uint32_t unk;
};
static_assert(sizeof(DxbcSigHeader) == 8u);

struct DxbcSigElement {
    uint32_t name_off;
    uint32_t sem_idx;
    uint32_t sys_val;
    uint32_t comp_type;
    uint32_t reg;
    uint8_t  mask;
    uint8_t  rw_mask;
    uint8_t  pad[2];
};
static_assert(sizeof(DxbcSigElement) == 24u);

bool parse_dxbc_container(const uint8_t* dxbc, size_t size, DxbcContainerView* out) noexcept {
    if (dxbc == nullptr || size < sizeof(DxbcFileHeader) || out == nullptr) {
        return false;
    }
    DxbcFileHeader hdr{};
    std::memcpy(&hdr, dxbc, sizeof(hdr));
    if (hdr.magic != kFourCC_DXBC) {
        return false;
    }
    if (hdr.version != 1u || hdr.total_size != size || hdr.chunk_count == 0u || hdr.chunk_count > 32u) {
        return false;
    }
    const size_t table_bytes = static_cast<size_t>(hdr.chunk_count) * sizeof(uint32_t);
    if (sizeof(DxbcFileHeader) + table_bytes > size) {
        return false;
    }
    std::vector<uint32_t> chunk_offs(hdr.chunk_count);
    std::memcpy(chunk_offs.data(), dxbc + sizeof(DxbcFileHeader), table_bytes);

    out->data        = dxbc;
    out->size        = size;
    out->chunk_count = hdr.chunk_count;
    for (uint32_t i = 0u; i < hdr.chunk_count; ++i) {
        const uint32_t off = chunk_offs[i];
        if (static_cast<size_t>(off) + sizeof(DxbcChunkHeader) > size) {
            return false;
        }
        DxbcChunkHeader ch{};
        std::memcpy(&ch, dxbc + off, sizeof(ch));
        if (static_cast<size_t>(off) + sizeof(DxbcChunkHeader) + static_cast<size_t>(ch.size) > size) {
            return false;
        }
        out->chunks[i] = { ch.fourcc, off, ch.size };
    }
    return true;
}

const ParsedChunkRef* find_chunk(const DxbcContainerView& c, uint32_t fourcc) noexcept {
    for (uint32_t i = 0u; i < c.chunk_count; ++i) {
        if (c.chunks[i].fourcc == fourcc) {
            return &c.chunks[i];
        }
    }
    return nullptr;
}

struct OperandSpan {
    uint32_t start = 0u;
    uint32_t end   = 0u;
    uint32_t tok0  = 0u;
    uint32_t ext_count = 0u;
    uint32_t op_type   = 0u;
    uint32_t idx_dim   = 0u;
    uint32_t idx0_repr = 0u;
    uint32_t idx1_repr = 0u;
    uint32_t idx0_imm  = 0u;
    uint32_t idx1_imm  = 0u;
    bool     has_nested_cb1_issue = false;
    DxbcStatus nested_issue = DxbcStatus::Ok;
};

// Recursively parses one SM4.0 / SM5.0 operand starting at `pos` inside [pos, limit).
// Flags any dynamic CB bank or cb1[0..3] / dynamic cb1 access anywhere (including inside relative index operands!).
bool parse_operand(
    const uint32_t* dws,
    uint32_t        pos,
    uint32_t        limit,
    OperandSpan*    out,
    int             depth = 0) noexcept
{
    if (pos >= limit || depth > 4) {
        return false;
    }
    const uint32_t start = pos;
    const uint32_t tok0  = dws[pos++];
    uint32_t ext_count   = 0u;
    uint32_t cur_tok     = tok0;
    while ((cur_tok & 0x80000000u) != 0u) {
        if (pos >= limit || ext_count >= 4u) {
            return false;
        }
        cur_tok = dws[pos++];
        ++ext_count;
    }

    const uint32_t num_comp = tok0 & 0x3u;
    const uint32_t op_type  = (tok0 >> 12) & 0xFFu;
    const uint32_t idx_dim  = (tok0 >> 20) & 0x3u;

    uint32_t idx_repr[3] = {
        (tok0 >> 22) & 0x7u,
        (tok0 >> 25) & 0x7u,
        (tok0 >> 28) & 0x7u
    };
    uint32_t idx_imm[3]{};
    bool has_issue = false;
    DxbcStatus issue = DxbcStatus::Ok;

    if (op_type == kOperandImm32) {
        if (idx_dim != 0u) {
            return false;
        }
        const uint32_t nvals = (num_comp == 1u) ? 1u : (num_comp == 2u ? 4u : 0u);
        if (nvals == 0u || pos + nvals > limit) {
            return false;
        }
        pos += nvals;
    } else if (op_type == kOperandImm64) {
        if (idx_dim != 0u) {
            return false;
        }
        const uint32_t nvals = (num_comp == 1u) ? 2u : (num_comp == 2u ? 8u : 0u);
        if (nvals == 0u || pos + nvals > limit) {
            return false;
        }
        pos += nvals;
    } else {
        for (uint32_t d = 0u; d < idx_dim; ++d) {
            const uint32_t r = idx_repr[d];
            if (r == kIdxReprImm32) {
                if (pos >= limit) return false;
                idx_imm[d] = dws[pos++];
            } else if (r == kIdxReprImm64) {
                if (pos + 2u > limit) return false;
                idx_imm[d] = dws[pos];
                pos += 2u;
            } else if (r == kIdxReprRel) {
                OperandSpan sub{};
                if (!parse_operand(dws, pos, limit, &sub, depth + 1)) return false;
                if (sub.has_nested_cb1_issue && !has_issue) {
                    has_issue = true;
                    issue = sub.nested_issue;
                }
                pos = sub.end;
            } else if (r == kIdxReprImm32PlusRel) {
                if (pos >= limit) return false;
                idx_imm[d] = dws[pos++];
                OperandSpan sub{};
                if (!parse_operand(dws, pos, limit, &sub, depth + 1)) return false;
                if (sub.has_nested_cb1_issue && !has_issue) {
                    has_issue = true;
                    issue = sub.nested_issue;
                }
                pos = sub.end;
            } else if (r == kIdxReprImm64PlusRel) {
                if (pos + 2u > limit) return false;
                idx_imm[d] = dws[pos];
                pos += 2u;
                OperandSpan sub{};
                if (!parse_operand(dws, pos, limit, &sub, depth + 1)) return false;
                if (sub.has_nested_cb1_issue && !has_issue) {
                    has_issue = true;
                    issue = sub.nested_issue;
                }
                pos = sub.end;
            } else {
                return false;
            }
        }
    }

    if (out != nullptr) {
        if (op_type == kOperandConstantBuf) {
            if (idx_dim != kIdxDim2) {
                has_issue = true;
                issue = DxbcStatus::ParseError;
            } else if (idx_repr[0] != kIdxReprImm32) {
                has_issue = true;
                issue = DxbcStatus::DynamicCbBankIndex;
            } else if (idx_imm[0] == 1u) {
                if (depth > 0 && idx_repr[1] != kIdxReprImm32) {
                    has_issue = true;
                    issue = DxbcStatus::VsDynamicCb1Index;
                } else if (depth > 0 && idx_imm[1] <= 3u) {
                    has_issue = true;
                    issue = DxbcStatus::VsDynamicCb1Index;
                }
            }
        }
        out->start     = start;
        out->end       = pos;
        out->tok0      = tok0;
        out->ext_count = ext_count;
        out->op_type   = op_type;
        out->idx_dim   = idx_dim;
        out->idx0_repr = idx_repr[0];
        out->idx1_repr = idx_repr[1];
        out->idx0_imm  = idx_imm[0];
        out->idx1_imm  = idx_imm[1];
        out->has_nested_cb1_issue = has_issue;
        out->nested_issue         = issue;
    }
    return true;
}

bool scan_sig_chunk(
    const uint8_t* sig_data,
    uint32_t       sig_size,
    int32_t*       out_max_reg,
    int32_t*       out_max_tc_idx,
    bool*          out_has_inst_id) noexcept
{
    if (sig_data == nullptr || sig_size < sizeof(DxbcSigHeader)) {
        return false;
    }
    DxbcSigHeader shdr{};
    std::memcpy(&shdr, sig_data, sizeof(shdr));
    if (shdr.elem_count > 64u ||
        sizeof(DxbcSigHeader) + static_cast<size_t>(shdr.elem_count) * sizeof(DxbcSigElement) > sig_size) {
        return false;
    }
    std::vector<DxbcSigElement> elems(shdr.elem_count);
    if (shdr.elem_count > 0u) {
        std::memcpy(elems.data(), sig_data + sizeof(DxbcSigHeader), shdr.elem_count * sizeof(DxbcSigElement));
    }
    int32_t max_reg = -1;
    int32_t max_tc  = -1;
    bool has_iid    = false;
    for (uint32_t i = 0u; i < shdr.elem_count; ++i) {
        const DxbcSigElement& el = elems[i];
        if (el.sys_val == kD3dNameInstanceId) {
            has_iid = true;
        }
        if (static_cast<int32_t>(el.reg) > max_reg) {
            max_reg = static_cast<int32_t>(el.reg);
        }
        if (el.name_off < sig_size) {
            const size_t max_len = sig_size - el.name_off;
            size_t slen = 0u;
            while (slen < max_len && sig_data[el.name_off + slen] != 0u) ++slen;
            if (slen == 8u && std::memcmp(sig_data + el.name_off, "TEXCOORD", 8u) == 0) {
                if (static_cast<int32_t>(el.sem_idx) > max_tc) {
                    max_tc = static_cast<int32_t>(el.sem_idx);
                }
            }
        }
    }
    if (out_max_reg)     *out_max_reg     = max_reg;
    if (out_max_tc_idx)  *out_max_tc_idx  = max_tc;
    if (out_has_inst_id) *out_has_inst_id = has_iid;
    return true;
}

bool append_chunk_sig_entry(
    const uint8_t*        sig_data,
    uint32_t              sig_size,
    const char*           sem_name,
    uint32_t              sem_idx,
    uint32_t              sys_val,
    uint32_t              comp_type,
    uint32_t              reg,
    uint8_t               mask,
    uint8_t               rw_mask,
    std::vector<uint8_t>* out_chunk_data) noexcept
{
    if (sig_data == nullptr || sig_size < sizeof(DxbcSigHeader) || sem_name == nullptr || out_chunk_data == nullptr) {
        return false;
    }
    DxbcSigHeader shdr{};
    std::memcpy(&shdr, sig_data, sizeof(shdr));
    if (shdr.elem_count > 64u) {
        return false;
    }
    const size_t table_bytes = static_cast<size_t>(shdr.elem_count) * sizeof(DxbcSigElement);
    if (sizeof(DxbcSigHeader) + table_bytes > sig_size) {
        return false;
    }
    std::vector<DxbcSigElement> raw_elems(shdr.elem_count);
    if (shdr.elem_count > 0u) {
        std::memcpy(raw_elems.data(), sig_data + sizeof(DxbcSigHeader), table_bytes);
    }

    struct SigEntry {
        std::vector<char> name;
        DxbcSigElement    elem{};
    };

    std::vector<SigEntry> entries;
    entries.reserve(shdr.elem_count + 1u);
    for (uint32_t i = 0u; i < shdr.elem_count; ++i) {
        const DxbcSigElement& raw = raw_elems[i];
        if (raw.name_off >= sig_size) {
            return false;
        }
        const size_t max_len = sig_size - raw.name_off;
        size_t slen = 0u;
        while (slen < max_len && sig_data[raw.name_off + slen] != 0u) ++slen;
        if (slen == max_len) {
            return false;
        }
        SigEntry ent{};
        ent.name.resize(slen + 1u);
        std::memcpy(ent.name.data(), sig_data + raw.name_off, slen + 1u);
        ent.elem = raw;
        entries.push_back(std::move(ent));
    }

    {
        const size_t nlen = std::strlen(sem_name);
        SigEntry add{};
        add.name.assign(sem_name, sem_name + nlen + 1u);
        add.elem.sem_idx   = sem_idx;
        add.elem.sys_val   = sys_val;
        add.elem.comp_type = comp_type;
        add.elem.reg       = reg;
        add.elem.mask      = mask;
        add.elem.rw_mask   = rw_mask;
        entries.push_back(std::move(add));
    }

    const uint32_t new_count = static_cast<uint32_t>(entries.size());
    const uint32_t str_base  = static_cast<uint32_t>(sizeof(DxbcSigHeader)) + new_count * static_cast<uint32_t>(sizeof(DxbcSigElement));
    std::vector<uint8_t> str_pool;
    std::vector<DxbcSigElement> out_elems(new_count);

    for (uint32_t i = 0u; i < new_count; ++i) {
        out_elems[i]          = entries[i].elem;
        out_elems[i].name_off = str_base + static_cast<uint32_t>(str_pool.size());
        str_pool.insert(str_pool.end(), entries[i].name.begin(), entries[i].name.end());
    }
    while ((str_pool.size() & 3u) != 0u) {
        str_pool.push_back(0xABu); // matches fxc/d3dcompiler padding convention
    }

    out_chunk_data->assign(str_base + str_pool.size(), 0u);
    DxbcSigHeader out_shdr{ new_count, shdr.unk };
    std::memcpy(out_chunk_data->data(), &out_shdr, sizeof(out_shdr));
    std::memcpy(out_chunk_data->data() + sizeof(DxbcSigHeader), out_elems.data(), new_count * sizeof(DxbcSigElement));
    if (!str_pool.empty()) {
        std::memcpy(out_chunk_data->data() + str_base, str_pool.data(), str_pool.size());
    }
    return true;
}

bool append_chunk_isgn_with_instance_id(
    const uint8_t*        isgn_data,
    uint32_t              isgn_size,
    uint32_t              inst_v_reg,
    std::vector<uint8_t>* out_chunk_data) noexcept
{
    return append_chunk_sig_entry(
        isgn_data, isgn_size,
        "SV_InstanceID", 0u, kD3dNameInstanceId, kD3dCompTypeUInt32,
        inst_v_reg, 0x01u, 0x01u, out_chunk_data);
}

bool build_dxbc_container(
    const std::vector<std::pair<uint32_t, std::vector<uint8_t>>>& chunks,
    std::vector<uint8_t>* out_dxbc) noexcept
{
    if (chunks.empty() || out_dxbc == nullptr) {
        return false;
    }
    const uint32_t nchunk = static_cast<uint32_t>(chunks.size());
    uint32_t cur_off = static_cast<uint32_t>(sizeof(DxbcFileHeader)) + nchunk * static_cast<uint32_t>(sizeof(uint32_t));
    std::vector<uint32_t> offsets(nchunk, 0u);
    for (uint32_t i = 0u; i < nchunk; ++i) {
        offsets[i] = cur_off;
        cur_off += static_cast<uint32_t>(sizeof(DxbcChunkHeader)) + static_cast<uint32_t>(chunks[i].second.size());
    }
    out_dxbc->assign(cur_off, 0u);
    uint8_t* dst = out_dxbc->data();

    DxbcFileHeader hdr{};
    hdr.magic       = kFourCC_DXBC;
    hdr.version     = 1u;
    hdr.total_size  = cur_off;
    hdr.chunk_count = nchunk;
    std::memcpy(dst, &hdr, sizeof(hdr));
    std::memcpy(dst + sizeof(DxbcFileHeader), offsets.data(), nchunk * sizeof(uint32_t));

    for (uint32_t i = 0u; i < nchunk; ++i) {
        DxbcChunkHeader ch{ chunks[i].first, static_cast<uint32_t>(chunks[i].second.size()) };
        std::memcpy(dst + offsets[i], &ch, sizeof(ch));
        if (!chunks[i].second.empty()) {
            std::memcpy(dst + offsets[i] + sizeof(DxbcChunkHeader), chunks[i].second.data(), chunks[i].second.size());
        }
    }
    if (!compute_dxbc_digest(dst, cur_off, hdr.digest)) {
        return false;
    }
    std::memcpy(dst, &hdr, sizeof(hdr));
    return true;
}

} // namespace

// ============================================================================
// Public DXBC Helpers
// ============================================================================

const char* dxbc_status_name(DxbcStatus st) noexcept {
    switch (st) {
        case DxbcStatus::Ok:                     return "ok";
        case DxbcStatus::InvalidHeader:          return "invalid_header";
        case DxbcStatus::UnsupportedShaderType:  return "unsupported_shader_type";
        case DxbcStatus::UnsupportedShaderModel: return "unsupported_shader_model";
        case DxbcStatus::ParseError:             return "parse_error";
        case DxbcStatus::MissingChunk:           return "missing_chunk";
        case DxbcStatus::PsReadsCb1World:        return "ps_reads_cb1_world";
        case DxbcStatus::PsDynamicCb1Index:      return "ps_dynamic_cb1_index";
        case DxbcStatus::DynamicCbBankIndex:     return "dynamic_cb_bank_index";
        case DxbcStatus::VsNoCb1:                return "vs_no_cb1";
        case DxbcStatus::VsCb1DynamicDeclared:   return "vs_cb1_dynamic_declared";
        case DxbcStatus::VsDynamicCb1Index:      return "vs_dynamic_cb1_index";
        case DxbcStatus::VsNoCb1WorldReads:      return "vs_no_cb1_world_reads";
        case DxbcStatus::VsAlreadyInstanced:     return "vs_already_instanced";
        case DxbcStatus::VsNoFreeCbSlot:         return "vs_no_free_cb_slot";
        case DxbcStatus::VsNoFreeInputReg:       return "vs_no_free_input_reg";
        case DxbcStatus::VsTempOverflow:         return "vs_temp_overflow";
        case DxbcStatus::SigLinkRegOverflow:     return "sig_link_reg_overflow";
        case DxbcStatus::NoCommonCbSlot:         return "no_common_cb_slot";
        case DxbcStatus::PsDynamicCb1Unsupported:return "ps_dyn_cb1_unsupported";
    }
    return "unknown";
}

bool compute_dxbc_digest(const uint8_t* dxbc, size_t size, uint8_t out_digest[16]) noexcept {
    if (dxbc == nullptr || size < 20u || out_digest == nullptr) {
        return false;
    }
    static constexpr uint32_t kS[64] = {
        7,12,17,22, 7,12,17,22, 7,12,17,22, 7,12,17,22,
        5, 9,14,20, 5, 9,14,20, 5, 9,14,20, 5, 9,14,20,
        4,11,16,23, 4,11,16,23, 4,11,16,23, 4,11,16,23,
        6,10,15,21, 6,10,15,21, 6,10,15,21, 6,10,15,21
    };
    static constexpr uint32_t kK[64] = {
        0xd76aa478u,0xe8c7b756u,0x242070dbu,0xc1bdceeeu,0xf57c0fafu,0x4787c62au,0xa8304613u,0xfd469501u,
        0x698098d8u,0x8b44f7afu,0xffff5bb1u,0x895cd7beu,0x6b901122u,0xfd987193u,0xa679438eu,0x49b40821u,
        0xf61e2562u,0xc040b340u,0x265e5a51u,0xe9b6c7aau,0xd62f105du,0x02441453u,0xd8a1e681u,0xe7d3fbc8u,
        0x21e1cde6u,0xc33707d6u,0xf4d50d87u,0x455a14edu,0xa9e3e905u,0xfcefa3f8u,0x676f02d9u,0x8d2a4c8au,
        0xfffa3942u,0x8771f681u,0x6d9d6122u,0xfde5380cu,0xa4beea44u,0x4bdecfa9u,0xf6bb4b60u,0xbebfbc70u,
        0x289b7ec6u,0xeaa127fau,0xd4ef3085u,0x04881d05u,0xd9d4d039u,0xe6db99e5u,0x1fa27cf8u,0xc4ac5665u,
        0xf4292244u,0x432aff97u,0xab9423a7u,0xfc93a039u,0x655b59c3u,0x8f0ccc92u,0xffeff47du,0x85845dd1u,
        0x6fa87e4fu,0xfe2ce6e0u,0xa3014314u,0x4e0811a1u,0xf7537e82u,0xbd3af235u,0x2ad7d2bbu,0xeb86d391u
    };

    uint32_t h0 = 0x67452301u;
    uint32_t h1 = 0xefcdab89u;
    uint32_t h2 = 0x98badcfeu;
    uint32_t h3 = 0x10325476u;

    auto compress = [&](const uint8_t blk[64]) noexcept {
        uint32_t m[16]{};
        for (size_t i = 0u; i < 16u; ++i) {
            m[i] = read_u32_le(blk + i * 4u);
        }
        uint32_t a = h0, b = h1, c = h2, d = h3;
        for (uint32_t i = 0u; i < 64u; ++i) {
            uint32_t f = 0u, g = 0u;
            if (i < 16u) {
                f = (b & c) | ((~b) & d);
                g = i;
            } else if (i < 32u) {
                f = (d & b) | ((~d) & c);
                g = (5u * i + 1u) & 15u;
            } else if (i < 48u) {
                f = b ^ c ^ d;
                g = (3u * i + 5u) & 15u;
            } else {
                f = c ^ (b | (~d));
                g = (7u * i) & 15u;
            }
            const uint32_t tmp = a + f + kK[i] + m[g];
            a = d;
            d = c;
            c = b;
            b = b + rotl32(tmp, kS[i]);
        }
        h0 += a;
        h1 += b;
        h2 += c;
        h3 += d;
    };

    constexpr size_t kDigestInputStart = offsetof(DxbcFileHeader, version);
    const uint8_t* msg = dxbc + kDigestInputStart;
    const size_t msg_len = size - kDigestInputStart;
    const uint32_t bits = static_cast<uint32_t>(msg_len * 8u);
    const size_t n_full = msg_len / 64u;

    for (size_t i = 0u; i < n_full; ++i) {
        compress(msg + i * 64u);
    }
    const uint8_t* rem = msg + n_full * 64u;
    const size_t rem_len = msg_len - n_full * 64u;

    // Microsoft DXBC MD5-variant padding
    if (rem_len >= 56u) {
        uint8_t b1[64]{};
        std::memcpy(b1, rem, rem_len);
        b1[rem_len] = 0x80u;
        compress(b1);

        uint8_t b2[64]{};
        write_u32_le(b2 + 0u, bits);
        write_u32_le(b2 + 60u, (bits >> 2u) | 1u);
        compress(b2);
    } else {
        uint8_t b1[64]{};
        write_u32_le(b1 + 0u, bits);
        if (rem_len > 0u) {
            std::memcpy(b1 + 4u, rem, rem_len);
        }
        b1[4u + rem_len] = 0x80u;
        write_u32_le(b1 + 60u, (bits >> 2u) | 1u);
        compress(b1);
    }

    write_u32_le(out_digest + 0u, h0);
    write_u32_le(out_digest + 4u, h1);
    write_u32_le(out_digest + 8u, h2);
    write_u32_le(out_digest + 12u, h3);
    return true;
}

void compute_sha256(const uint8_t* data, size_t size, uint8_t out_hash[32]) noexcept {
    static constexpr uint32_t kK[64] = {
        0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
        0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
        0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
        0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
        0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
        0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
        0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
        0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
    };

    uint32_t h[8] = {
        0x6a09e667u,0xbb67ae85u,0x3c6ef372u,0xa54ff53au,
        0x510e527fu,0x9b05688cu,0x1f83d9abu,0x5be0cd19u
    };

    auto compress = [&](const uint8_t blk[64]) noexcept {
        uint32_t w[64]{};
        for (size_t i = 0u; i < 16u; ++i) w[i] = read_u32_be(blk + i * 4u);
        for (size_t i = 16u; i < 64u; ++i) {
            const uint32_t s0 = rotr32(w[i - 15u], 7u) ^ rotr32(w[i - 15u], 18u) ^ (w[i - 15u] >> 3u);
            const uint32_t s1 = rotr32(w[i - 2u], 17u) ^ rotr32(w[i - 2u], 19u) ^ (w[i - 2u] >> 10u);
            w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
        }
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
        for (size_t i = 0u; i < 64u; ++i) {
            const uint32_t S1 = rotr32(e, 6u) ^ rotr32(e, 11u) ^ rotr32(e, 25u);
            const uint32_t ch = (e & f) ^ ((~e) & g);
            const uint32_t t1 = hh + S1 + ch + kK[i] + w[i];
            const uint32_t S0 = rotr32(a, 2u) ^ rotr32(a, 13u) ^ rotr32(a, 22u);
            const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
            const uint32_t t2 = S0 + maj;
            hh = g; g = f; f = e; e = d + t1;
            d = c; c = b; b = a; a = t1 + t2;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d;
        h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    };

    const size_t n_full = size / 64u;
    for (size_t i = 0u; i < n_full; ++i) compress(data + i * 64u);

    uint8_t tail[128]{};
    const size_t rem = size - n_full * 64u;
    if (rem > 0u) std::memcpy(tail, data + n_full * 64u, rem);
    tail[rem] = 0x80u;
    const size_t total_tail = (rem < 56u) ? 64u : 128u;
    const uint64_t bit_len = static_cast<uint64_t>(size) * 8ULL;
    write_u32_be(tail + total_tail - 8u, static_cast<uint32_t>(bit_len >> 32));
    write_u32_be(tail + total_tail - 4u, static_cast<uint32_t>(bit_len & 0xFFFFFFFFu));
    compress(tail);
    if (total_tail == 128u) compress(tail + 64u);
    for (size_t i = 0u; i < 8u; ++i) write_u32_be(out_hash + i * 4u, h[i]);
}

PsAuditResult audit_ps_dxbc_for_m1(const uint8_t* dxbc, size_t size) noexcept {
    PsAuditResult res{};
    if (dxbc == nullptr || size < 32u) {
        return res;
    }
    compute_sha256(dxbc, size, res.sha256);

    DxbcContainerView c{};
    if (!parse_dxbc_container(dxbc, size, &c)) {
        res.status = DxbcStatus::InvalidHeader;
        return res;
    }
    const ParsedChunkRef* sh = find_chunk(c, kFourCC_SHEX);
    if (sh == nullptr) sh = find_chunk(c, kFourCC_SHDR);
    if (sh == nullptr || sh->size < 8u || (sh->size & 3u) != 0u) {
        res.status = DxbcStatus::MissingChunk;
        return res;
    }

    const uint32_t total_dw = sh->size / 4u;
    std::vector<uint32_t> dws(total_dw);
    std::memcpy(dws.data(), dxbc + sh->offset + sizeof(DxbcChunkHeader), sh->size);

    const uint32_t ver_tok = dws[0];
    const uint32_t sh_type = (ver_tok >> 16) & 0xFFFFu;
    const uint32_t sh_maj  = (ver_tok >> 4) & 0xFu;
    const uint32_t sh_min  = ver_tok & 0xFu;
    res.shader_major = sh_maj;
    res.shader_minor = sh_min;

    if (sh_type != kShaderTypePS) {
        res.status = DxbcStatus::UnsupportedShaderType;
        return res;
    }
    if (sh_maj != 4u && sh_maj != 5u) {
        res.status = DxbcStatus::UnsupportedShaderModel;
        return res;
    }
    if (dws[1] != total_dw) {
        res.status = DxbcStatus::ParseError;
        return res;
    }

    if (const ParsedChunkRef* isgn = find_chunk(c, kFourCC_ISGN)) {
        (void)scan_sig_chunk(dxbc + isgn->offset + sizeof(DxbcChunkHeader), isgn->size, &res.max_v_reg, &res.max_tc_idx, nullptr);
    }

    bool cb1_dyn_declared = false;
    uint32_t pos = 2u;
    while (pos < total_dw) {
        const uint32_t tok = dws[pos];
        const uint32_t op  = tok & 0x7FFu;
        uint32_t len = (op == kOpCustomData) ? ((pos + 1u < total_dw) ? dws[pos + 1u] : 0u) : ((tok >> 24) & 0x7Fu);
        if (len == 0u || pos + len > total_dw) {
            res.status = DxbcStatus::ParseError;
            return res;
        }
        ++res.instructions_walked;

        if (op == kOpCustomData || is_declaration_opcode(op)) {
            if (op == kOpDclConstantBuffer && len >= 4u) {
                const uint32_t cb_slot = dws[pos + 2u];
                const bool is_dyn = ((tok >> 11) & 1u) != 0u;
                if (cb_slot < 32u) {
                    res.used_cb_mask |= (1u << cb_slot);
                }
                if (cb_slot == 1u && is_dyn) {
                    cb1_dyn_declared = true;
                }
            } else if (is_input_dcl_opcode(op) && len >= 3u) {
                const uint32_t vreg = dws[pos + 2u];
                if (static_cast<int32_t>(vreg) > res.max_v_reg) {
                    res.max_v_reg = static_cast<int32_t>(vreg);
                }
            }
            pos += len;
            continue;
        }

        // Skip extended opcode tokens
        uint32_t op_pos = pos + 1u;
        uint32_t cur_tok = tok;
        while ((cur_tok & 0x80000000u) != 0u) {
            if (op_pos >= pos + len) {
                res.status = DxbcStatus::ParseError;
                return res;
            }
            cur_tok = dws[op_pos++];
        }

        // Walk all operands of this executable instruction
        while (op_pos < pos + len) {
            OperandSpan span{};
            if (!parse_operand(dws.data(), op_pos, pos + len, &span)) {
                res.status = DxbcStatus::ParseError;
                return res;
            }
            if (span.has_nested_cb1_issue) {
                if (span.nested_issue == DxbcStatus::DynamicCbBankIndex) {
                    res.status = DxbcStatus::DynamicCbBankIndex;
                    return res;
                }
                ++res.cb1_dyn_reads;
            }
            if (span.op_type == kOperandConstantBuf) {
                if (span.idx_dim != kIdxDim2) {
                    res.status = DxbcStatus::ParseError;
                    return res;
                }
                if (span.idx0_repr != kIdxReprImm32) {
                    res.status = DxbcStatus::DynamicCbBankIndex;
                    return res;
                }
                if (span.idx0_imm == 1u) {
                    if (span.idx1_repr != kIdxReprImm32) {
                        ++res.cb1_dyn_reads;
                    } else if (span.idx1_imm <= 3u) {
                        ++res.cb1_world_reads;
                    } else {
                        ++res.cb1_non_world_reads;
                    }
                }
            }
            op_pos = span.end;
        }

        pos += len;
    }

    if (res.cb1_dyn_reads > 0u || cb1_dyn_declared) {
        res.status           = DxbcStatus::PsDynamicCb1Index;
        res.safe_for_m1      = false;
        res.needs_ps_rewrite = true;
        return res;
    }
    if (res.cb1_world_reads > 0u) {
        res.status           = DxbcStatus::PsReadsCb1World;
        res.safe_for_m1      = false;
        res.needs_ps_rewrite = true;
        return res;
    }
    res.status           = DxbcStatus::Ok;
    res.safe_for_m1      = true;
    res.needs_ps_rewrite = false;
    return res;
}

namespace {

VsRewriteResult rewrite_vs_dxbc_impl(
    const uint8_t* dxbc,
    size_t         size,
    int32_t        forced_cb_slot,
    bool           emit_inst_id_out,
    uint32_t       link_o_reg,
    uint32_t       link_tc_idx) noexcept
{
    VsRewriteResult res{};
    if (dxbc == nullptr || size < 32u) {
        return res;
    }
    compute_sha256(dxbc, size, res.orig_sha256);

    DxbcContainerView c{};
    if (!parse_dxbc_container(dxbc, size, &c)) {
        res.status = DxbcStatus::InvalidHeader;
        return res;
    }
    const ParsedChunkRef* isgn = find_chunk(c, kFourCC_ISGN);
    const ParsedChunkRef* osgn = find_chunk(c, kFourCC_OSGN);
    const ParsedChunkRef* sh   = find_chunk(c, kFourCC_SHEX);
    const uint32_t sh_fourcc   = (sh != nullptr) ? kFourCC_SHEX : kFourCC_SHDR;
    if (sh == nullptr) sh = find_chunk(c, kFourCC_SHDR);

    if (isgn == nullptr || osgn == nullptr || sh == nullptr || sh->size < 8u || (sh->size & 3u) != 0u) {
        res.status = DxbcStatus::MissingChunk;
        return res;
    }

    const uint32_t total_dw = sh->size / 4u;
    std::vector<uint32_t> dws(total_dw);
    std::memcpy(dws.data(), dxbc + sh->offset + sizeof(DxbcChunkHeader), sh->size);

    const uint32_t ver_tok = dws[0];
    const uint32_t sh_type = (ver_tok >> 16) & 0xFFFFu;
    const uint32_t sh_maj  = (ver_tok >> 4) & 0xFu;
    const uint32_t sh_min  = ver_tok & 0xFu;
    res.shader_major = sh_maj;
    res.shader_minor = sh_min;

    if (sh_type != kShaderTypeVS) {
        res.status = DxbcStatus::UnsupportedShaderType;
        return res;
    }
    if (sh_maj != 4u && sh_maj != 5u) {
        res.status = DxbcStatus::UnsupportedShaderModel;
        return res;
    }
    if (dws[1] != total_dw) {
        res.status = DxbcStatus::ParseError;
        return res;
    }

    int32_t max_v_reg = -1;
    bool has_iid_isgn = false;
    if (!scan_sig_chunk(dxbc + isgn->offset + sizeof(DxbcChunkHeader), isgn->size, &max_v_reg, nullptr, &has_iid_isgn)) {
        res.status = DxbcStatus::ParseError;
        return res;
    }
    if (has_iid_isgn) {
        res.status = DxbcStatus::VsAlreadyInstanced;
        return res;
    }

    uint32_t used_cb_mask     = 0u;
    bool     has_cb1_decl     = false;
    bool     has_temps_decl   = false;
    uint32_t old_temps        = 0u;
    uint32_t first_exec_pos   = total_dw;
    uint32_t pos              = 2u;

    while (pos < total_dw) {
        const uint32_t tok = dws[pos];
        const uint32_t op  = tok & 0x7FFu;
        const uint32_t len = (op == kOpCustomData) ? ((pos + 1u < total_dw) ? dws[pos + 1u] : 0u) : ((tok >> 24) & 0x7Fu);
        if (len == 0u || pos + len > total_dw) {
            res.status = DxbcStatus::ParseError;
            return res;
        }
        ++res.instructions_walked;

        if (op == kOpCustomData || is_declaration_opcode(op)) {
            if (first_exec_pos != total_dw && op != kOpCustomData) {
                res.status = DxbcStatus::ParseError;
                return res;
            }
            if (op == kOpDclConstantBuffer && len >= 4u) {
                const uint32_t cb_slot = dws[pos + 2u];
                const bool is_dyn = ((tok >> 11) & 1u) != 0u;
                if (cb_slot < 32u) {
                    used_cb_mask |= (1u << cb_slot);
                }
                if (cb_slot == 1u) {
                    has_cb1_decl = true;
                    if (is_dyn) {
                        res.status = DxbcStatus::VsCb1DynamicDeclared;
                        return res;
                    }
                }
            } else if (op == kOpDclTemps && len >= 2u) {
                has_temps_decl = true;
                old_temps = dws[pos + 1u];
            } else if (is_input_dcl_opcode(op) && len >= 3u) {
                const uint32_t vreg = dws[pos + 2u];
                if (static_cast<int32_t>(vreg) > max_v_reg) {
                    max_v_reg = static_cast<int32_t>(vreg);
                }
                if ((op == kOpDclInputSgv || op == kOpDclInputSiv) && len >= 4u && dws[pos + 3u] == kD3dNameInstanceId) {
                    res.status = DxbcStatus::VsAlreadyInstanced;
                    return res;
                }
            }
            pos += len;
            continue;
        }
        if (first_exec_pos == total_dw) {
            first_exec_pos = pos;
        }
        pos += len;
    }

    if (!has_cb1_decl) {
        res.status = DxbcStatus::VsNoCb1;
        return res;
    }
    if (first_exec_pos == total_dw) {
        res.status = DxbcStatus::ParseError;
        return res;
    }

    int32_t chosen_cb = -1;
    if (forced_cb_slot >= static_cast<int32_t>(kMinFreeCbSlot) &&
        forced_cb_slot <= static_cast<int32_t>(kMaxFreeCbSlot)) {
        if ((used_cb_mask & (1u << static_cast<uint32_t>(forced_cb_slot))) == 0u) {
            chosen_cb = forced_cb_slot;
        }
    } else {
        for (int32_t s = static_cast<int32_t>(kMaxFreeCbSlot); s >= static_cast<int32_t>(kMinFreeCbSlot); --s) {
            if ((used_cb_mask & (1u << static_cast<uint32_t>(s))) == 0u) {
                chosen_cb = s;
                break;
            }
        }
    }
    if (chosen_cb < 0) {
        res.status = DxbcStatus::VsNoFreeCbSlot;
        return res;
    }

    const uint32_t inst_v_reg = static_cast<uint32_t>(max_v_reg + 1);
    if (inst_v_reg >= 32u) {
        res.status = DxbcStatus::VsNoFreeInputReg;
        return res;
    }
    if (emit_inst_id_out && link_o_reg >= 32u) {
        res.status = DxbcStatus::SigLinkRegOverflow;
        return res;
    }
    if (old_temps + 5u > 4096u) {
        res.status = DxbcStatus::VsTempOverflow;
        return res;
    }

    const uint32_t inst_cb_slot = static_cast<uint32_t>(chosen_cb);
    const uint32_t r_base       = old_temps + 0u;
    const uint32_t r_m0         = old_temps + 1u;
    const uint32_t new_temps    = old_temps + 5u;

    std::vector<uint32_t> out_dws;
    out_dws.reserve(total_dw + 64u);
    out_dws.push_back(ver_tok);
    out_dws.push_back(0u);

    pos = 2u;
    while (pos < first_exec_pos) {
        const uint32_t tok = dws[pos];
        const uint32_t op  = tok & 0x7FFu;
        const uint32_t len = (op == kOpCustomData) ? dws[pos + 1u] : ((tok >> 24) & 0x7Fu);
        if (op == kOpDclTemps && len == 2u) {
            out_dws.push_back(tok);
            out_dws.push_back(new_temps);
        } else {
            out_dws.insert(out_dws.end(), dws.begin() + pos, dws.begin() + pos + len);
        }
        pos += len;
    }

    out_dws.push_back(0x04000859u);
    out_dws.push_back(0x00208E46u);
    out_dws.push_back(inst_cb_slot);
    out_dws.push_back(kMaxCbFloat4s);

    out_dws.push_back(0x04000060u);
    out_dws.push_back(0x00101012u);
    out_dws.push_back(inst_v_reg);
    out_dws.push_back(kD3dNameInstanceId);

    if (emit_inst_id_out) {
        // dcl_output o{link_o_reg}.x
        out_dws.push_back(0x03000065u);
        out_dws.push_back(0x00102012u);
        out_dws.push_back(link_o_reg);
    }

    if (!has_temps_decl) {
        out_dws.push_back(0x02000068u);
        out_dws.push_back(new_temps);
    }

    // ishl r_base.x, v{inst_v_reg}.x, l(2)
    out_dws.push_back(0x07000029u);
    out_dws.push_back(0x00100012u);
    out_dws.push_back(r_base);
    out_dws.push_back(0x0010100Au);
    out_dws.push_back(inst_v_reg);
    out_dws.push_back(0x00004001u);
    out_dws.push_back(2u);

    if (emit_inst_id_out) {
        // mov o{link_o_reg}.x, v{inst_v_reg}.x
        out_dws.push_back(0x05000036u);
        out_dws.push_back(0x00102012u);
        out_dws.push_back(link_o_reg);
        out_dws.push_back(0x0010100Au);
        out_dws.push_back(inst_v_reg);
    }

    // mov rM{k}.xyzw, cb{inst_cb_slot}[r_base.x + k].xyzw  (k = 0..3)
    for (uint32_t k = 0u; k < 4u; ++k) {
        out_dws.push_back(0x08000036u);
        out_dws.push_back(0x001000F2u);
        out_dws.push_back(r_m0 + k);
        out_dws.push_back(0x06208E46u);
        out_dws.push_back(inst_cb_slot);
        out_dws.push_back(k);
        out_dws.push_back(0x0010000Au);
        out_dws.push_back(r_base);
    }

    uint32_t world_rewrites = 0u;
    uint32_t tail_kept      = 0u;

    while (pos < total_dw) {
        const uint32_t tok = dws[pos];
        const uint32_t op  = tok & 0x7FFu;
        const uint32_t len = (op == kOpCustomData) ? ((pos + 1u < total_dw) ? dws[pos + 1u] : 0u) : ((tok >> 24) & 0x7Fu);
        if (len == 0u || pos + len > total_dw) {
            res.status = DxbcStatus::ParseError;
            return res;
        }
        if (op == kOpCustomData) {
            out_dws.insert(out_dws.end(), dws.begin() + pos, dws.begin() + pos + len);
            pos += len;
            continue;
        }
        if (is_declaration_opcode(op)) {
            res.status = DxbcStatus::ParseError;
            return res;
        }

        const size_t ins_out_idx = out_dws.size();
        out_dws.push_back(tok);

        uint32_t op_pos = pos + 1u;
        uint32_t cur_tok = tok;
        while ((cur_tok & 0x80000000u) != 0u) {
            if (op_pos >= pos + len) {
                res.status = DxbcStatus::ParseError;
                return res;
            }
            cur_tok = dws[op_pos++];
            out_dws.push_back(cur_tok);
        }

        while (op_pos < pos + len) {
            OperandSpan span{};
            if (!parse_operand(dws.data(), op_pos, pos + len, &span)) {
                res.status = DxbcStatus::ParseError;
                return res;
            }
            if (span.has_nested_cb1_issue) {
                res.status = span.nested_issue;
                return res;
            }
            if (span.op_type == kOperandConstantBuf) {
                if (span.idx_dim != kIdxDim2) {
                    res.status = DxbcStatus::ParseError;
                    return res;
                }
                if (span.idx0_repr != kIdxReprImm32) {
                    res.status = DxbcStatus::DynamicCbBankIndex;
                    return res;
                }
                if (span.idx0_imm == 1u) {
                    if (span.idx1_repr != kIdxReprImm32) {
                        res.status = DxbcStatus::VsDynamicCb1Index;
                        return res;
                    }
                    if (span.idx1_imm <= 3u) {
                        uint32_t new_tok0 = span.tok0;
                        new_tok0 &= ~(0xFFu << 12);
                        new_tok0 |= (kOperandTemp << 12);
                        new_tok0 &= ~(0x3u << 20);
                        new_tok0 |= (kIdxDim1 << 20);
                        new_tok0 &= ~(0x7u << 22);
                        new_tok0 &= ~(0x7u << 25);
                        new_tok0 &= ~(0x7u << 28);

                        out_dws.push_back(new_tok0);
                        for (uint32_t ei = 0u; ei < span.ext_count; ++ei) {
                            out_dws.push_back(dws[span.start + 1u + ei]);
                        }
                        out_dws.push_back(r_m0 + span.idx1_imm);
                        ++world_rewrites;
                        op_pos = span.end;
                        continue;
                    }
                    ++tail_kept;
                }
            }
            out_dws.insert(out_dws.end(), dws.begin() + span.start, dws.begin() + span.end);
            op_pos = span.end;
        }

        const uint32_t new_len = static_cast<uint32_t>(out_dws.size() - ins_out_idx);
        if (new_len == 0u || new_len > 127u) {
            res.status = DxbcStatus::ParseError;
            return res;
        }
        out_dws[ins_out_idx] = (out_dws[ins_out_idx] & 0x80FFFFFFu) | (new_len << 24);
        pos += len;
    }

    if (world_rewrites == 0u) {
        res.status = DxbcStatus::VsNoCb1WorldReads;
        return res;
    }

    out_dws[1] = static_cast<uint32_t>(out_dws.size());

    std::vector<uint8_t> new_isgn;
    if (!append_chunk_isgn_with_instance_id(dxbc + isgn->offset + sizeof(DxbcChunkHeader), isgn->size, inst_v_reg, &new_isgn)) {
        res.status = DxbcStatus::ParseError;
        return res;
    }

    std::vector<uint8_t> new_osgn;
    if (emit_inst_id_out) {
        if (!append_chunk_sig_entry(
                dxbc + osgn->offset + sizeof(DxbcChunkHeader), osgn->size,
                "TEXCOORD", link_tc_idx, 0u, kD3dCompTypeUInt32,
                link_o_reg, 0x01u, 0x01u, &new_osgn)) {
            res.status = DxbcStatus::ParseError;
            return res;
        }
    } else {
        new_osgn.assign(dxbc + osgn->offset + sizeof(DxbcChunkHeader), dxbc + osgn->offset + sizeof(DxbcChunkHeader) + osgn->size);
    }

    std::vector<uint8_t> new_sh(out_dws.size() * 4u);
    std::memcpy(new_sh.data(), out_dws.data(), new_sh.size());

    std::vector<std::pair<uint32_t, std::vector<uint8_t>>> out_chunks;
    out_chunks.emplace_back(kFourCC_ISGN, std::move(new_isgn));
    out_chunks.emplace_back(kFourCC_OSGN, std::move(new_osgn));
    if (const ParsedChunkRef* pcsg = find_chunk(c, kFourCC_PCSG)) {
        out_chunks.emplace_back(
            kFourCC_PCSG,
            std::vector<uint8_t>(dxbc + pcsg->offset + sizeof(DxbcChunkHeader), dxbc + pcsg->offset + sizeof(DxbcChunkHeader) + pcsg->size));
    }
    out_chunks.emplace_back(sh_fourcc, std::move(new_sh));

    if (!build_dxbc_container(out_chunks, &res.derived_dxbc)) {
        res.status = DxbcStatus::ParseError;
        return res;
    }

    compute_sha256(res.derived_dxbc.data(), res.derived_dxbc.size(), res.derived_sha256);
    res.inst_cb_slot       = inst_cb_slot;
    res.inst_v_reg         = inst_v_reg;
    res.link_o_reg         = link_o_reg;
    res.link_tc_idx        = link_tc_idx;
    res.passed_inst_id_out = emit_inst_id_out;
    res.old_temps          = old_temps;
    res.new_temps          = new_temps;
    res.cb1_world_rewrites = world_rewrites;
    res.cb1_tail_kept      = tail_kept;
    res.status             = DxbcStatus::Ok;
    res.ok                 = true;
    return res;
}

PsRewriteResult rewrite_ps_dxbc_impl(
    const uint8_t* dxbc,
    size_t         size,
    uint32_t       inst_cb_slot,
    uint32_t       link_v_reg,
    uint32_t       link_tc_idx) noexcept
{
    PsRewriteResult res{};
    if (dxbc == nullptr || size < 32u) {
        return res;
    }
    compute_sha256(dxbc, size, res.orig_sha256);

    DxbcContainerView c{};
    if (!parse_dxbc_container(dxbc, size, &c)) {
        res.status = DxbcStatus::InvalidHeader;
        return res;
    }
    const ParsedChunkRef* isgn = find_chunk(c, kFourCC_ISGN);
    const ParsedChunkRef* osgn = find_chunk(c, kFourCC_OSGN);
    const ParsedChunkRef* sh   = find_chunk(c, kFourCC_SHEX);
    const uint32_t sh_fourcc   = (sh != nullptr) ? kFourCC_SHEX : kFourCC_SHDR;
    if (sh == nullptr) sh = find_chunk(c, kFourCC_SHDR);

    if (isgn == nullptr || osgn == nullptr || sh == nullptr || sh->size < 8u || (sh->size & 3u) != 0u) {
        res.status = DxbcStatus::MissingChunk;
        return res;
    }
    if (link_v_reg >= 32u) {
        res.status = DxbcStatus::SigLinkRegOverflow;
        return res;
    }

    const uint32_t total_dw = sh->size / 4u;
    std::vector<uint32_t> dws(total_dw);
    std::memcpy(dws.data(), dxbc + sh->offset + sizeof(DxbcChunkHeader), sh->size);

    const uint32_t ver_tok = dws[0];
    const uint32_t sh_type = (ver_tok >> 16) & 0xFFFFu;
    const uint32_t sh_maj  = (ver_tok >> 4) & 0xFu;
    const uint32_t sh_min  = ver_tok & 0xFu;
    res.shader_major = sh_maj;
    res.shader_minor = sh_min;
    if (sh_type != kShaderTypePS) {
        res.status = DxbcStatus::UnsupportedShaderType;
        return res;
    }
    if (sh_maj != 4u && sh_maj != 5u) {
        res.status = DxbcStatus::UnsupportedShaderModel;
        return res;
    }
    if (dws[1] != total_dw) {
        res.status = DxbcStatus::ParseError;
        return res;
    }

    // Pass 1: find declarations end, old_temps, used CB mask, and whether dynamic cb1 exists
    bool     has_temps_decl = false;
    uint32_t old_temps      = 0u;
    uint32_t first_exec_pos = total_dw;
    uint32_t pos            = 2u;
    while (pos < total_dw) {
        const uint32_t tok = dws[pos];
        const uint32_t op  = tok & 0x7FFu;
        const uint32_t len = (op == kOpCustomData) ? ((pos + 1u < total_dw) ? dws[pos + 1u] : 0u) : ((tok >> 24) & 0x7Fu);
        if (len == 0u || pos + len > total_dw) {
            res.status = DxbcStatus::ParseError;
            return res;
        }
        ++res.instructions_walked;
        if (op == kOpCustomData || is_declaration_opcode(op)) {
            if (first_exec_pos != total_dw && op != kOpCustomData) {
                res.status = DxbcStatus::ParseError;
                return res;
            }
            if (op == kOpDclConstantBuffer && len >= 4u && dws[pos + 2u] == inst_cb_slot) {
                res.status = DxbcStatus::NoCommonCbSlot;
                return res;
            }
            if (op == kOpDclTemps && len >= 2u) {
                has_temps_decl = true;
                old_temps = dws[pos + 1u];
            }
            pos += len;
            continue;
        }
        if (first_exec_pos == total_dw) {
            first_exec_pos = pos;
        }
        pos += len;
    }
    if (first_exec_pos == total_dw) {
        res.status = DxbcStatus::ParseError;
        return res;
    }
    // Allocate 9 fresh temps: rBase, rM0..3, rIdx, rCmp, rDyn0, rDyn1 (handles up to 2 dynamic cb1 operands per instruction!)
    if (old_temps + 9u > 4096u) {
        res.status = DxbcStatus::VsTempOverflow;
        return res;
    }
    const uint32_t r_base = old_temps + 0u;
    const uint32_t r_m0   = old_temps + 1u;
    const uint32_t r_idx  = old_temps + 5u;
    const uint32_t r_cmp  = old_temps + 6u;
    const uint32_t r_dyn0 = old_temps + 7u;
    const uint32_t new_temps = old_temps + 9u;

    std::vector<uint32_t> out_dws;
    out_dws.reserve(total_dw + 128u);
    out_dws.push_back(ver_tok);
    out_dws.push_back(0u);

    pos = 2u;
    while (pos < first_exec_pos) {
        const uint32_t tok = dws[pos];
        const uint32_t op  = tok & 0x7FFu;
        const uint32_t len = (op == kOpCustomData) ? dws[pos + 1u] : ((tok >> 24) & 0x7Fu);
        if (op == kOpDclTemps && len == 2u) {
            out_dws.push_back(tok);
            out_dws.push_back(new_temps);
        } else {
            out_dws.insert(out_dws.end(), dws.begin() + pos, dws.begin() + pos + len);
        }
        pos += len;
    }

    // dcl_constantbuffer cb{inst_cb_slot}[4096], dynamicIndexed
    out_dws.push_back(0x04000859u);
    out_dws.push_back(0x00208E46u);
    out_dws.push_back(inst_cb_slot);
    out_dws.push_back(kMaxCbFloat4s);

    // dcl_input_ps constant v{link_v_reg}.x  (nointerpolation uint!)
    out_dws.push_back(0x03000862u);
    out_dws.push_back(0x00101012u);
    out_dws.push_back(link_v_reg);

    if (!has_temps_decl) {
        out_dws.push_back(0x02000068u);
        out_dws.push_back(new_temps);
    }

    // Preload per-instance WorldMatrix rows into rM0..rM3 at top of PS main():
    //   ishl r_base.x, v{link_v_reg}.x, l(2)
    out_dws.push_back(0x07000029u);
    out_dws.push_back(0x00100012u);
    out_dws.push_back(r_base);
    out_dws.push_back(0x0010100Au);
    out_dws.push_back(link_v_reg);
    out_dws.push_back(0x00004001u);
    out_dws.push_back(2u);

    for (uint32_t k = 0u; k < 4u; ++k) {
        out_dws.push_back(0x08000036u);
        out_dws.push_back(0x001000F2u);
        out_dws.push_back(r_m0 + k);
        out_dws.push_back(0x06208E46u);
        out_dws.push_back(inst_cb_slot);
        out_dws.push_back(k);
        out_dws.push_back(0x0010000Au);
        out_dws.push_back(r_base);
    }

    uint32_t world_rewrites = 0u;
    uint32_t dyn_rewrites   = 0u;
    uint32_t tail_kept      = 0u;

    auto emit_movc_row = [&](uint32_t dst_reg, uint32_t cmp_comp_idx, uint32_t row_reg) noexcept {
        // movc dst.xyzw, r_cmp.<comp>, row_reg.xyzw, dst.xyzw  (9 DWORDs: op+dst+src0+src1+src2)
        // SELECT_1 (0x0A) encodes component index 0..3 in bits [5:4].
        out_dws.push_back(0x09000037u);
        out_dws.push_back(0x001000F2u);
        out_dws.push_back(dst_reg);
        out_dws.push_back(0x0010000Au | (cmp_comp_idx << 4));
        out_dws.push_back(r_cmp);
        out_dws.push_back(0x00100E46u);
        out_dws.push_back(row_reg);
        out_dws.push_back(0x00100E46u);
        out_dws.push_back(dst_reg);
    };

    while (pos < total_dw) {
        const uint32_t tok = dws[pos];
        const uint32_t op  = tok & 0x7FFu;
        const uint32_t len = (op == kOpCustomData) ? ((pos + 1u < total_dw) ? dws[pos + 1u] : 0u) : ((tok >> 24) & 0x7Fu);
        if (len == 0u || pos + len > total_dw) {
            res.status = DxbcStatus::ParseError;
            return res;
        }
        if (op == kOpCustomData) {
            out_dws.insert(out_dws.end(), dws.begin() + pos, dws.begin() + pos + len);
            pos += len;
            continue;
        }
        if (is_declaration_opcode(op)) {
            res.status = DxbcStatus::ParseError;
            return res;
        }

        // Gather extended opcode tokens + operands of this instruction first
        uint32_t op_pos = pos + 1u;
        std::vector<uint32_t> ext_ops;
        uint32_t cur_tok = tok;
        while ((cur_tok & 0x80000000u) != 0u) {
            if (op_pos >= pos + len) {
                res.status = DxbcStatus::ParseError;
                return res;
            }
            cur_tok = dws[op_pos++];
            ext_ops.push_back(cur_tok);
        }

        std::vector<OperandSpan> spans;
        while (op_pos < pos + len) {
            OperandSpan span{};
            if (!parse_operand(dws.data(), op_pos, pos + len, &span)) {
                res.status = DxbcStatus::ParseError;
                return res;
            }
            if (span.has_nested_cb1_issue) {
                res.status = DxbcStatus::PsDynamicCb1Unsupported;
                return res;
            }
            spans.push_back(span);
            op_pos = span.end;
        }

        // Emit dynamic cb1 resolution sequences BEFORE the instruction so destination aliasing cannot corrupt indices!
        uint32_t dyn_used = 0u;
        std::vector<uint32_t> dyn_regs(spans.size(), 0xFFFFFFFFu);

        for (size_t si = 0u; si < spans.size(); ++si) {
            const OperandSpan& sp = spans[si];
            if (sp.op_type != kOperandConstantBuf || sp.idx0_repr != kIdxReprImm32 || sp.idx0_imm != 1u) {
                continue;
            }
            if (sp.idx1_repr == kIdxReprImm32) {
                continue;
            }
            if (sp.idx1_repr != kIdxReprRel && sp.idx1_repr != kIdxReprImm32PlusRel) {
                res.status = DxbcStatus::PsDynamicCb1Unsupported;
                return res;
            }
            if (dyn_used >= 2u) {
                res.status = DxbcStatus::PsDynamicCb1Unsupported;
                return res;
            }
            const uint32_t r_dyn = r_dyn0 + dyn_used++;
            dyn_regs[si] = r_dyn;

            // Locate relative index operand inside `sp`:
            // layout: tok0, ext_tokens[ext_count], idx0_imm(1 dw), [idx1_imm(1 dw) if IMM32_PLUS_REL], rel_operand[...]
            uint32_t rel_off = sp.start + 1u + sp.ext_count + 1u;
            uint32_t imm_add = 0u;
            if (sp.idx1_repr == kIdxReprImm32PlusRel) {
                imm_add = dws[rel_off++];
            }
            const uint32_t rel_len = sp.end - rel_off;
            if (rel_len == 0u || rel_off >= sp.end) {
                res.status = DxbcStatus::ParseError;
                return res;
            }

            if (sp.idx1_repr == kIdxReprImm32PlusRel && imm_add != 0u) {
                // iadd r_idx.x, <rel>, l(imm_add)
                const uint32_t ins_len = 1u + 2u + rel_len + 2u;
                if (ins_len > 127u) {
                    res.status = DxbcStatus::ParseError;
                    return res;
                }
                out_dws.push_back(0x0000001Eu | (ins_len << 24));
                out_dws.push_back(0x00100012u);
                out_dws.push_back(r_idx);
                for (uint32_t ri = 0u; ri < rel_len; ++ri) out_dws.push_back(dws[rel_off + ri]);
                out_dws.push_back(0x00004001u);
                out_dws.push_back(imm_add);
            } else {
                // mov r_idx.x, <rel>
                const uint32_t ins_len = 1u + 2u + rel_len;
                if (ins_len > 127u) {
                    res.status = DxbcStatus::ParseError;
                    return res;
                }
                out_dws.push_back(0x00000036u | (ins_len << 24));
                out_dws.push_back(0x00100012u);
                out_dws.push_back(r_idx);
                for (uint32_t ri = 0u; ri < rel_len; ++ri) out_dws.push_back(dws[rel_off + ri]);
            }

            // ieq r_cmp.xyzw, r_idx.xxxx, l(0, 1, 2, 3)
            out_dws.push_back(0x0A000020u);
            out_dws.push_back(0x001000F2u);
            out_dws.push_back(r_cmp);
            out_dws.push_back(0x00100006u); // r_idx.xxxx (swizzle 0x00)
            out_dws.push_back(r_idx);
            out_dws.push_back(0x00004002u);
            out_dws.push_back(0u);
            out_dws.push_back(1u);
            out_dws.push_back(2u);
            out_dws.push_back(3u);

            // mov r_dyn.xyzw, cb1[rel + imm].xyzw  (raw unmodified float4!)
            const uint32_t raw_cb_tok = (sp.tok0 & 0x7FFFF000u) | 0x00000E46u;
            const uint32_t cb_tail_len = sp.end - (sp.start + 1u + sp.ext_count);
            const uint32_t mov_len = 1u + 2u + 1u + cb_tail_len;
            if (mov_len > 127u) {
                res.status = DxbcStatus::ParseError;
                return res;
            }
            out_dws.push_back(0x00000036u | (mov_len << 24));
            out_dws.push_back(0x001000F2u);
            out_dws.push_back(r_dyn);
            out_dws.push_back(raw_cb_tok);
            for (uint32_t ti = sp.start + 1u + sp.ext_count; ti < sp.end; ++ti) {
                out_dws.push_back(dws[ti]);
            }

            // Override with exact per-instance WorldMatrix row if effective cb1 index in {0, 1, 2, 3}!
            emit_movc_row(r_dyn, 0u, r_m0 + 0u); // r_cmp.x (idx==0)
            emit_movc_row(r_dyn, 1u, r_m0 + 1u); // r_cmp.y (idx==1)
            emit_movc_row(r_dyn, 2u, r_m0 + 2u); // r_cmp.z (idx==2)
            emit_movc_row(r_dyn, 3u, r_m0 + 3u); // r_cmp.w (idx==3)
            ++dyn_rewrites;
        }

        // Emit original instruction with static cb1[0..3] -> rM{k} and dynamic cb1 -> r_dyn!
        const size_t ins_out_idx = out_dws.size();
        out_dws.push_back(tok);
        for (uint32_t eo : ext_ops) out_dws.push_back(eo);

        for (size_t si = 0u; si < spans.size(); ++si) {
            const OperandSpan& sp = spans[si];
            if (sp.op_type == kOperandConstantBuf && sp.idx0_repr == kIdxReprImm32 && sp.idx0_imm == 1u) {
                uint32_t repl_reg = 0xFFFFFFFFu;
                if (dyn_regs[si] != 0xFFFFFFFFu) {
                    repl_reg = dyn_regs[si];
                } else if (sp.idx1_repr == kIdxReprImm32 && sp.idx1_imm <= 3u) {
                    repl_reg = r_m0 + sp.idx1_imm;
                    ++world_rewrites;
                } else {
                    ++tail_kept;
                }
                if (repl_reg != 0xFFFFFFFFu) {
                    uint32_t new_tok0 = sp.tok0;
                    new_tok0 &= ~(0xFFu << 12);
                    new_tok0 |= (kOperandTemp << 12);
                    new_tok0 &= ~(0x3u << 20);
                    new_tok0 |= (kIdxDim1 << 20);
                    new_tok0 &= ~(0x7u << 22);
                    new_tok0 &= ~(0x7u << 25);
                    new_tok0 &= ~(0x7u << 28);
                    out_dws.push_back(new_tok0);
                    for (uint32_t ei = 0u; ei < sp.ext_count; ++ei) {
                        out_dws.push_back(dws[sp.start + 1u + ei]);
                    }
                    out_dws.push_back(repl_reg);
                    continue;
                }
            }
            out_dws.insert(out_dws.end(), dws.begin() + sp.start, dws.begin() + sp.end);
        }

        const uint32_t new_len = static_cast<uint32_t>(out_dws.size() - ins_out_idx);
        if (new_len == 0u || new_len > 127u) {
            res.status = DxbcStatus::ParseError;
            return res;
        }
        out_dws[ins_out_idx] = (out_dws[ins_out_idx] & 0x80FFFFFFu) | (new_len << 24);
        pos += len;
    }

    out_dws[1] = static_cast<uint32_t>(out_dws.size());

    std::vector<uint8_t> new_isgn;
    if (!append_chunk_sig_entry(
            dxbc + isgn->offset + sizeof(DxbcChunkHeader), isgn->size,
            "TEXCOORD", link_tc_idx, 0u, kD3dCompTypeUInt32,
            link_v_reg, 0x01u, 0x01u, &new_isgn)) {
        res.status = DxbcStatus::ParseError;
        return res;
    }
    std::vector<uint8_t> new_sh(out_dws.size() * 4u);
    std::memcpy(new_sh.data(), out_dws.data(), new_sh.size());

    std::vector<std::pair<uint32_t, std::vector<uint8_t>>> out_chunks;
    out_chunks.emplace_back(kFourCC_ISGN, std::move(new_isgn));
    out_chunks.emplace_back(
        kFourCC_OSGN,
        std::vector<uint8_t>(dxbc + osgn->offset + sizeof(DxbcChunkHeader), dxbc + osgn->offset + sizeof(DxbcChunkHeader) + osgn->size));
    if (const ParsedChunkRef* pcsg = find_chunk(c, kFourCC_PCSG)) {
        out_chunks.emplace_back(
            kFourCC_PCSG,
            std::vector<uint8_t>(dxbc + pcsg->offset + sizeof(DxbcChunkHeader), dxbc + pcsg->offset + sizeof(DxbcChunkHeader) + pcsg->size));
    }
    out_chunks.emplace_back(sh_fourcc, std::move(new_sh));

    if (!build_dxbc_container(out_chunks, &res.derived_dxbc)) {
        res.status = DxbcStatus::ParseError;
        return res;
    }

    compute_sha256(res.derived_dxbc.data(), res.derived_dxbc.size(), res.derived_sha256);
    res.inst_cb_slot       = inst_cb_slot;
    res.link_v_reg         = link_v_reg;
    res.link_tc_idx        = link_tc_idx;
    res.old_temps          = old_temps;
    res.new_temps          = new_temps;
    res.cb1_world_rewrites = world_rewrites;
    res.cb1_dyn_rewrites   = dyn_rewrites;
    res.cb1_tail_kept      = tail_kept;
    res.status             = DxbcStatus::Ok;
    res.ok                 = true;
    return res;
}

bool scan_vs_outputs_and_cbs(
    const uint8_t* dxbc,
    size_t         size,
    uint32_t*      out_cb_mask,
    int32_t*       out_max_o_reg,
    int32_t*       out_max_tc_idx) noexcept
{
    DxbcContainerView c{};
    if (!parse_dxbc_container(dxbc, size, &c)) return false;
    const ParsedChunkRef* osgn = find_chunk(c, kFourCC_OSGN);
    const ParsedChunkRef* sh   = find_chunk(c, kFourCC_SHEX);
    if (!sh) sh = find_chunk(c, kFourCC_SHDR);
    if (!osgn || !sh || sh->size < 8u || (sh->size & 3u) != 0u) return false;

    int32_t max_o = -1, max_tc = -1;
    if (!scan_sig_chunk(dxbc + osgn->offset + sizeof(DxbcChunkHeader), osgn->size, &max_o, &max_tc, nullptr)) {
        return false;
    }
    const uint32_t total_dw = sh->size / 4u;
    std::vector<uint32_t> dws(total_dw);
    std::memcpy(dws.data(), dxbc + sh->offset + sizeof(DxbcChunkHeader), sh->size);
    uint32_t cb_mask = 0u;
    uint32_t pos = 2u;
    while (pos < total_dw) {
        const uint32_t tok = dws[pos];
        const uint32_t op  = tok & 0x7FFu;
        const uint32_t len = (op == kOpCustomData) ? ((pos + 1u < total_dw) ? dws[pos + 1u] : 0u) : ((tok >> 24) & 0x7Fu);
        if (len == 0u || pos + len > total_dw) return false;
        if (op == kOpDclConstantBuffer && len >= 4u && dws[pos + 2u] < 32u) {
            cb_mask |= (1u << dws[pos + 2u]);
        } else if ((op == kOpDclOutput || op == kOpDclOutputSgv || op == kOpDclOutputSiv) && len >= 3u) {
            if (static_cast<int32_t>(dws[pos + 2u]) > max_o) {
                max_o = static_cast<int32_t>(dws[pos + 2u]);
            }
        } else if (!is_declaration_opcode(op) && op != kOpCustomData) {
            break;
        }
        pos += len;
    }
    *out_cb_mask    = cb_mask;
    *out_max_o_reg  = max_o;
    *out_max_tc_idx = max_tc;
    return true;
}

} // namespace

VsRewriteResult rewrite_vs_dxbc_for_m1(const uint8_t* dxbc, size_t size) noexcept {
    return rewrite_vs_dxbc_impl(dxbc, size, -1, false, 0u, 0u);
}

bool rewrite_vs_ps_pair_for_m1(
    const uint8_t*   vs_dxbc,
    size_t           vs_size,
    const uint8_t*   ps_dxbc,
    size_t           ps_size,
    VsRewriteResult* out_vs,
    PsRewriteResult* out_ps,
    DxbcStatus*      out_fail_status) noexcept
{
    if (out_fail_status) *out_fail_status = DxbcStatus::ParseError;
    if (!vs_dxbc || !ps_dxbc || !out_vs || !out_ps) return false;

    uint32_t vs_cb_mask = 0u;
    int32_t  vs_max_o = -1, vs_max_tc = -1;
    if (!scan_vs_outputs_and_cbs(vs_dxbc, vs_size, &vs_cb_mask, &vs_max_o, &vs_max_tc)) {
        if (out_fail_status) *out_fail_status = DxbcStatus::ParseError;
        return false;
    }

    const PsAuditResult ps_aud = audit_ps_dxbc_for_m1(ps_dxbc, ps_size);
    if (ps_aud.status == DxbcStatus::ParseError ||
        ps_aud.status == DxbcStatus::InvalidHeader ||
        ps_aud.status == DxbcStatus::MissingChunk ||
        ps_aud.status == DxbcStatus::UnsupportedShaderType ||
        ps_aud.status == DxbcStatus::UnsupportedShaderModel ||
        ps_aud.status == DxbcStatus::DynamicCbBankIndex) {
        if (out_fail_status) *out_fail_status = ps_aud.status;
        return false;
    }

    const uint32_t combined_cb_mask = vs_cb_mask | ps_aud.used_cb_mask;
    int32_t common_cb = -1;
    for (int32_t s = static_cast<int32_t>(kMaxFreeCbSlot); s >= static_cast<int32_t>(kMinFreeCbSlot); --s) {
        if ((combined_cb_mask & (1u << static_cast<uint32_t>(s))) == 0u) {
            common_cb = s;
            break;
        }
    }
    if (common_cb < 0) {
        if (out_fail_status) *out_fail_status = DxbcStatus::NoCommonCbSlot;
        return false;
    }

    const int32_t link_reg = std::max(vs_max_o, ps_aud.max_v_reg) + 1;
    const int32_t link_tc  = std::max(vs_max_tc, ps_aud.max_tc_idx) + 1;
    if (link_reg < 0 || link_reg >= 32 || link_tc < 0) {
        if (out_fail_status) *out_fail_status = DxbcStatus::SigLinkRegOverflow;
        return false;
    }

    *out_vs = rewrite_vs_dxbc_impl(
        vs_dxbc, vs_size, common_cb, true, static_cast<uint32_t>(link_reg), static_cast<uint32_t>(link_tc));
    if (!out_vs->ok) {
        if (out_fail_status) *out_fail_status = out_vs->status;
        return false;
    }

    *out_ps = rewrite_ps_dxbc_impl(
        ps_dxbc, ps_size, static_cast<uint32_t>(common_cb), static_cast<uint32_t>(link_reg), static_cast<uint32_t>(link_tc));
    if (!out_ps->ok) {
        if (out_fail_status) *out_fail_status = out_ps->status;
        return false;
    }

    if (out_fail_status) *out_fail_status = DxbcStatus::Ok;
    return true;
}

namespace {

inline void emit_rv2_ld_struct128_from_temp(
    std::vector<uint32_t>& out_dws,
    uint32_t               dst_temp,
    uint32_t               slot_temp,
    uint32_t               byte_off) noexcept
{
    // ld_structured_indexable(structured_buffer, stride=128)(mixed,mixed,mixed,mixed) r{dst}.xyzw, r{slot}.x, l(byte_off), t15.xyzw
    out_dws.push_back(0x8B0000A7u);
    out_dws.push_back(0x80040302u);
    out_dws.push_back(0x00199983u);
    out_dws.push_back(0x001000F2u);
    out_dws.push_back(dst_temp);
    out_dws.push_back(0x0010000Au);
    out_dws.push_back(slot_temp);
    out_dws.push_back(0x00004001u);
    out_dws.push_back(byte_off);
    out_dws.push_back(0x00107E46u);
    out_dws.push_back(15u);
}

inline void emit_rv2_ld_struct128_from_input(
    std::vector<uint32_t>& out_dws,
    uint32_t               dst_temp,
    uint32_t               slot_vreg,
    uint32_t               byte_off) noexcept
{
    // ld_structured_indexable(structured_buffer, stride=128)(mixed,mixed,mixed,mixed) r{dst}.xyzw, v{slot}.x, l(byte_off), t15.xyzw
    out_dws.push_back(0x8B0000A7u);
    out_dws.push_back(0x80040302u);
    out_dws.push_back(0x00199983u);
    out_dws.push_back(0x001000F2u);
    out_dws.push_back(dst_temp);
    out_dws.push_back(0x0010100Au);
    out_dws.push_back(slot_vreg);
    out_dws.push_back(0x00004001u);
    out_dws.push_back(byte_off);
    out_dws.push_back(0x00107E46u);
    out_dws.push_back(15u);
}

inline void emit_rv2_transpose_3x4_to_cols(
    std::vector<uint32_t>& out_dws,
    uint32_t               r_c0,
    uint32_t               r_w0,
    uint32_t               r_w1,
    uint32_t               r_w2) noexcept
{
    // Transpose 3x4 affine rows (world_r0..r2) into 4 column-vector cb1[0..3] float4s:
    //   r_c0 = (r_w0.x, r_w1.x, r_w2.x, 0.0)
    //   r_c1 = (r_w0.y, r_w1.y, r_w2.y, 0.0)
    //   r_c2 = (r_w0.z, r_w1.z, r_w2.z, 0.0)
    //   r_c3 = (r_w0.w, r_w1.w, r_w2.w, 1.0)
    const uint32_t src_sel[4] = { 0x0010000Au, 0x0010001Au, 0x0010002Au, 0x0010003Au };
    const uint32_t w_imm[4]   = { 0x00000000u, 0x00000000u, 0x00000000u, 0x3F800000u };
    for (uint32_t c = 0u; c < 4u; ++c) {
        const uint32_t dst = r_c0 + c;
        // mov dst.x, r_w0.<c>
        out_dws.push_back(0x05000036u); out_dws.push_back(0x00100012u); out_dws.push_back(dst); out_dws.push_back(src_sel[c]); out_dws.push_back(r_w0);
        // mov dst.y, r_w1.<c>
        out_dws.push_back(0x05000036u); out_dws.push_back(0x00100022u); out_dws.push_back(dst); out_dws.push_back(src_sel[c]); out_dws.push_back(r_w1);
        // mov dst.z, r_w2.<c>
        out_dws.push_back(0x05000036u); out_dws.push_back(0x00100042u); out_dws.push_back(dst); out_dws.push_back(src_sel[c]); out_dws.push_back(r_w2);
        // mov dst.w, l(0.0 or 1.0)
        out_dws.push_back(0x05000036u); out_dws.push_back(0x00100082u); out_dws.push_back(dst); out_dws.push_back(0x00004001u); out_dws.push_back(w_imm[c]);
    }
}

bool scan_dcl_t_slot_used(const std::vector<uint32_t>& dws, uint32_t first_exec, uint32_t target_t) noexcept {
    uint32_t pos = 2u;
    while (pos < first_exec) {
        const uint32_t tok = dws[pos];
        const uint32_t op  = tok & 0x7FFu;
        const uint32_t len = (op == kOpCustomData) ? ((pos + 1u < first_exec) ? dws[pos + 1u] : 0u) : ((tok >> 24) & 0x7Fu);
        if (len == 0u || pos + len > first_exec) return true;
        if ((op == kOpDclResource || op == 0xA1u || op == 0xA2u) && len >= 3u) {
            if (dws[pos + 2u] == target_t) return true;
        }
        pos += len;
    }
    return false;
}

VsRewriteResult rewrite_vs_dxbc_for_rv2_impl(
    const uint8_t* dxbc,
    size_t         size,
    uint32_t       link_o_reg,
    uint32_t       link_tc_idx) noexcept
{
    VsRewriteResult res{};
    if (!dxbc || size < 32u) return res;
    compute_sha256(dxbc, size, res.orig_sha256);

    DxbcContainerView c{};
    if (!parse_dxbc_container(dxbc, size, &c)) { res.status = DxbcStatus::InvalidHeader; return res; }
    const ParsedChunkRef* isgn = find_chunk(c, kFourCC_ISGN);
    const ParsedChunkRef* osgn = find_chunk(c, kFourCC_OSGN);
    const ParsedChunkRef* sh   = find_chunk(c, kFourCC_SHEX);
    if (!sh) sh = find_chunk(c, kFourCC_SHDR);
    if (!isgn || !osgn || !sh || sh->size < 8u || (sh->size & 3u) != 0u) { res.status = DxbcStatus::MissingChunk; return res; }

    const uint32_t total_dw = sh->size / 4u;
    std::vector<uint32_t> dws(total_dw);
    std::memcpy(dws.data(), dxbc + sh->offset + sizeof(DxbcChunkHeader), sh->size);
    const uint32_t sh_type = (dws[0] >> 16) & 0xFFFFu;
    const uint32_t sh_maj  = (dws[0] >> 4) & 0xFu;
    if (sh_type != kShaderTypeVS) { res.status = DxbcStatus::UnsupportedShaderType; return res; }
    if (sh_maj != 4u && sh_maj != 5u) { res.status = DxbcStatus::UnsupportedShaderModel; return res; }
    if (dws[1] != total_dw) { res.status = DxbcStatus::ParseError; return res; }

    int32_t max_v_reg = -1;
    bool has_iid_isgn = false;
    if (!scan_sig_chunk(dxbc + isgn->offset + sizeof(DxbcChunkHeader), isgn->size, &max_v_reg, nullptr, &has_iid_isgn)) {
        res.status = DxbcStatus::ParseError; return res;
    }
    if (has_iid_isgn) { res.status = DxbcStatus::VsAlreadyInstanced; return res; }

    uint32_t used_cb_mask = 0u;
    bool has_cb1_decl = false, has_temps_decl = false;
    uint32_t old_temps = 0u, first_exec = total_dw, pos = 2u;
    while (pos < total_dw) {
        const uint32_t tok = dws[pos];
        const uint32_t op  = tok & 0x7FFu;
        const uint32_t len = (op == kOpCustomData) ? ((pos + 1u < total_dw) ? dws[pos + 1u] : 0u) : ((tok >> 24) & 0x7Fu);
        if (len == 0u || pos + len > total_dw) { res.status = DxbcStatus::ParseError; return res; }
        if (op == kOpCustomData || is_declaration_opcode(op)) {
            if (first_exec != total_dw && op != kOpCustomData) { res.status = DxbcStatus::ParseError; return res; }
            if (op == kOpDclConstantBuffer && len >= 4u) {
                const uint32_t cb_slot = dws[pos + 2u];
                if (cb_slot < 32u) used_cb_mask |= (1u << cb_slot);
                if (cb_slot == 1u) {
                    has_cb1_decl = true;
                    if (((tok >> 11) & 1u) != 0u) { res.status = DxbcStatus::VsCb1DynamicDeclared; return res; }
                }
            } else if (op == kOpDclTemps && len >= 2u) {
                has_temps_decl = true;
                old_temps = dws[pos + 1u];
            } else if (is_input_dcl_opcode(op) && len >= 3u) {
                if (static_cast<int32_t>(dws[pos + 2u]) > max_v_reg) max_v_reg = static_cast<int32_t>(dws[pos + 2u]);
                if ((op == kOpDclInputSgv || op == kOpDclInputSiv) && len >= 4u && dws[pos + 3u] == kD3dNameInstanceId) {
                    res.status = DxbcStatus::VsAlreadyInstanced; return res;
                }
            }
            pos += len;
            continue;
        }
        if (first_exec == total_dw) first_exec = pos;
        pos += len;
    }
    if (!has_cb1_decl || first_exec == total_dw) { res.status = DxbcStatus::VsNoCb1; return res; }
    // Reject genuinely skinned VS (declares cb2 Animation bone palette) -> stays on CPU fallback path!
    if ((used_cb_mask & (1u << 2u)) != 0u) {
        res.status = DxbcStatus::VsNoFreeCbSlot;
        return res;
    }
    if ((used_cb_mask & (1u << 5u)) != 0u ||
        scan_dcl_t_slot_used(dws, first_exec, 13u) ||
        scan_dcl_t_slot_used(dws, first_exec, 15u)) {
        res.status = DxbcStatus::VsNoFreeCbSlot;
        return res;
    }
    if (max_v_reg + 1 >= 32) { res.status = DxbcStatus::VsNoFreeInputReg; return res; }
    const uint32_t inst_v_reg = static_cast<uint32_t>(max_v_reg + 1);
    if (old_temps + 9u > 4096u) { res.status = DxbcStatus::VsTempOverflow; return res; }

    const uint32_t r_slot = old_temps + 0u;
    const uint32_t r_c0   = old_temps + 1u; // r_c0..r_c7 hold cb1[0..7]
    const uint32_t new_temps = old_temps + 9u;

    std::vector<uint32_t> out_dws;
    out_dws.reserve(total_dw + 220u);
    out_dws.push_back(0x00010050u); // vs_5_0 (SM5.0 required for ld_structured)
    out_dws.push_back(0u);

    pos = 2u;
    while (pos < first_exec) {
        const uint32_t tok = dws[pos];
        const uint32_t op  = tok & 0x7FFu;
        const uint32_t len = (op == kOpCustomData) ? dws[pos + 1u] : ((tok >> 24) & 0x7Fu);
        if (op == kOpDclTemps && len >= 2u) {
            out_dws.push_back(tok);
            out_dws.push_back(new_temps);
        } else {
            out_dws.insert(out_dws.end(), dws.begin() + pos, dws.begin() + pos + len);
        }
        pos += len;
    }

    // dcl_constantbuffer cb5[1], immediateIndexed
    out_dws.push_back(0x04000059u); out_dws.push_back(0x00208E46u); out_dws.push_back(5u); out_dws.push_back(1u);
    // dcl_resource_structured t13, 4
    out_dws.push_back(0x040000A2u); out_dws.push_back(0x00107000u); out_dws.push_back(13u); out_dws.push_back(4u);
    // dcl_resource_structured t15, 128
    out_dws.push_back(0x040000A2u); out_dws.push_back(0x00107000u); out_dws.push_back(15u); out_dws.push_back(128u);
    // dcl_input_sgv v{inst_v_reg}.x, instance_id
    out_dws.push_back(0x04000060u); out_dws.push_back(0x00101012u); out_dws.push_back(inst_v_reg); out_dws.push_back(kD3dNameInstanceId);
    // dcl_output o{link_o_reg}.x
    out_dws.push_back(0x03000065u); out_dws.push_back(0x00102012u); out_dws.push_back(link_o_reg);
    if (!has_temps_decl) {
        out_dws.push_back(0x02000068u); out_dws.push_back(new_temps);
    }

    // ld_structured r_slot.x, cb5[0].x, l(0), t13.xxxx
    out_dws.push_back(0x8C0000A7u); out_dws.push_back(0x80002302u); out_dws.push_back(0x00199983u);
    out_dws.push_back(0x00100012u); out_dws.push_back(r_slot);
    out_dws.push_back(0x0020800Au); out_dws.push_back(5u); out_dws.push_back(0u);
    out_dws.push_back(0x00004001u); out_dws.push_back(0u);
    out_dws.push_back(0x00107006u); out_dws.push_back(13u);
    // iadd r_slot.x, r_slot.x, v{inst_v_reg}.x
    out_dws.push_back(0x0700001Eu); out_dws.push_back(0x00100012u); out_dws.push_back(r_slot);
    out_dws.push_back(0x0010000Au); out_dws.push_back(r_slot);
    out_dws.push_back(0x0010100Au); out_dws.push_back(inst_v_reg);
    // mov o{link_o_reg}.x, r_slot.x
    out_dws.push_back(0x05000036u); out_dws.push_back(0x00102012u); out_dws.push_back(link_o_reg);
    out_dws.push_back(0x0010000Au); out_dws.push_back(r_slot);

    // Load world_r0..r2 into r_c4..r_c6, transpose to r_c0..r_c3, then load cb1[4..7]
    emit_rv2_ld_struct128_from_temp(out_dws, r_c0 + 4u, r_slot, 0u);
    emit_rv2_ld_struct128_from_temp(out_dws, r_c0 + 5u, r_slot, 16u);
    emit_rv2_ld_struct128_from_temp(out_dws, r_c0 + 6u, r_slot, 32u);
    emit_rv2_transpose_3x4_to_cols(out_dws, r_c0, r_c0 + 4u, r_c0 + 5u, r_c0 + 6u);
    emit_rv2_ld_struct128_from_temp(out_dws, r_c0 + 4u, r_slot, 64u); // cb1[4] Erosion (secondary_color)
    emit_rv2_ld_struct128_from_temp(out_dws, r_c0 + 5u, r_slot, 96u); // cb1[5] UVAnim (emblem_and_uv)
    emit_rv2_ld_struct128_from_temp(out_dws, r_c0 + 6u, r_slot, 48u); // cb1[6] PrimaryColor (primary_color)
    emit_rv2_ld_struct128_from_temp(out_dws, r_c0 + 7u, r_slot, 80u); // cb1[7] ShipVars (obj_vars)

    uint32_t rewrites = 0u, tail_kept = 0u;
    while (pos < total_dw) {
        const uint32_t tok = dws[pos];
        const uint32_t op  = tok & 0x7FFu;
        const uint32_t len = (op == kOpCustomData) ? ((pos + 1u < total_dw) ? dws[pos + 1u] : 0u) : ((tok >> 24) & 0x7Fu);
        if (len == 0u || pos + len > total_dw) { res.status = DxbcStatus::ParseError; return res; }
        if (op == kOpCustomData) {
            out_dws.insert(out_dws.end(), dws.begin() + pos, dws.begin() + pos + len);
            pos += len;
            continue;
        }
        if (is_declaration_opcode(op)) { res.status = DxbcStatus::ParseError; return res; }

        const size_t ins_out_idx = out_dws.size();
        out_dws.push_back(tok);
        uint32_t op_pos = pos + 1u;
        uint32_t cur_tok = tok;
        while ((cur_tok & 0x80000000u) != 0u) {
            if (op_pos >= pos + len) { res.status = DxbcStatus::ParseError; return res; }
            cur_tok = dws[op_pos++];
            out_dws.push_back(cur_tok);
        }
        while (op_pos < pos + len) {
            OperandSpan span{};
            if (!parse_operand(dws.data(), op_pos, pos + len, &span)) { res.status = DxbcStatus::ParseError; return res; }
            if (span.has_nested_cb1_issue) { res.status = span.nested_issue; return res; }
            if (span.op_type == kOperandConstantBuf) {
                if (span.idx_dim != kIdxDim2) { res.status = DxbcStatus::ParseError; return res; }
                if (span.idx0_repr != kIdxReprImm32) { res.status = DxbcStatus::DynamicCbBankIndex; return res; }
                if (span.idx0_imm == 1u) {
                    if (span.idx1_repr != kIdxReprImm32) { res.status = DxbcStatus::VsDynamicCb1Index; return res; }
                    if (span.idx1_imm <= 7u) {
                        uint32_t new_tok0 = span.tok0;
                        new_tok0 &= ~(0xFFu << 12); new_tok0 |= (kOperandTemp << 12);
                        new_tok0 &= ~(0x3u << 20);  new_tok0 |= (kIdxDim1 << 20);
                        new_tok0 &= ~(0x7u << 22);  new_tok0 &= ~(0x7u << 25); new_tok0 &= ~(0x7u << 28);
                        out_dws.push_back(new_tok0);
                        for (uint32_t ei = 0u; ei < span.ext_count; ++ei) out_dws.push_back(dws[span.start + 1u + ei]);
                        out_dws.push_back(r_c0 + span.idx1_imm);
                        ++rewrites;
                        op_pos = span.end;
                        continue;
                    }
                    ++tail_kept;
                }
            }
            out_dws.insert(out_dws.end(), dws.begin() + span.start, dws.begin() + span.end);
            op_pos = span.end;
        }
        const uint32_t new_len = static_cast<uint32_t>(out_dws.size() - ins_out_idx);
        if (new_len == 0u || new_len > 127u) { res.status = DxbcStatus::ParseError; return res; }
        out_dws[ins_out_idx] = (out_dws[ins_out_idx] & 0x80FFFFFFu) | (new_len << 24);
        pos += len;
    }

    if (rewrites == 0u) { res.status = DxbcStatus::VsNoCb1WorldReads; return res; }
    out_dws[1] = static_cast<uint32_t>(out_dws.size());

    std::vector<uint8_t> new_isgn;
    if (!append_chunk_isgn_with_instance_id(dxbc + isgn->offset + sizeof(DxbcChunkHeader), isgn->size, inst_v_reg, &new_isgn)) {
        res.status = DxbcStatus::ParseError; return res;
    }
    std::vector<uint8_t> new_osgn;
    if (!append_chunk_sig_entry(
            dxbc + osgn->offset + sizeof(DxbcChunkHeader), osgn->size,
            "TEXCOORD", link_tc_idx, 0u, kD3dCompTypeUInt32,
            link_o_reg, 0x01u, 0x01u, &new_osgn)) {
        res.status = DxbcStatus::ParseError; return res;
    }
    std::vector<uint8_t> new_sh(out_dws.size() * 4u);
    std::memcpy(new_sh.data(), out_dws.data(), new_sh.size());

    std::vector<std::pair<uint32_t, std::vector<uint8_t>>> out_chunks;
    out_chunks.emplace_back(kFourCC_ISGN, std::move(new_isgn));
    out_chunks.emplace_back(kFourCC_OSGN, std::move(new_osgn));
    if (const ParsedChunkRef* pcsg = find_chunk(c, kFourCC_PCSG)) {
        out_chunks.emplace_back(
            kFourCC_PCSG,
            std::vector<uint8_t>(dxbc + pcsg->offset + sizeof(DxbcChunkHeader), dxbc + pcsg->offset + sizeof(DxbcChunkHeader) + pcsg->size));
    }
    out_chunks.emplace_back(kFourCC_SHEX, std::move(new_sh));

    if (!build_dxbc_container(out_chunks, &res.derived_dxbc)) { res.status = DxbcStatus::ParseError; return res; }
    compute_sha256(res.derived_dxbc.data(), res.derived_dxbc.size(), res.derived_sha256);
    res.shader_major = 5u; res.shader_minor = 0u;
    res.inst_cb_slot = 5u; res.inst_v_reg = inst_v_reg;
    res.link_o_reg = link_o_reg; res.link_tc_idx = link_tc_idx; res.passed_inst_id_out = true;
    res.old_temps = old_temps; res.new_temps = new_temps;
    res.cb1_world_rewrites = rewrites; res.cb1_tail_kept = tail_kept;
    res.status = DxbcStatus::Ok; res.ok = true;
    return res;
}

PsRewriteResult rewrite_ps_dxbc_for_rv2_impl(
    const uint8_t* dxbc,
    size_t         size,
    uint32_t       link_v_reg,
    uint32_t       link_tc_idx) noexcept
{
    PsRewriteResult res{};
    if (!dxbc || size < 32u) return res;
    compute_sha256(dxbc, size, res.orig_sha256);

    DxbcContainerView c{};
    if (!parse_dxbc_container(dxbc, size, &c)) { res.status = DxbcStatus::InvalidHeader; return res; }
    const ParsedChunkRef* isgn = find_chunk(c, kFourCC_ISGN);
    const ParsedChunkRef* osgn = find_chunk(c, kFourCC_OSGN);
    const ParsedChunkRef* sh   = find_chunk(c, kFourCC_SHEX);
    if (!sh) sh = find_chunk(c, kFourCC_SHDR);
    if (!isgn || !osgn || !sh || sh->size < 8u || (sh->size & 3u) != 0u) { res.status = DxbcStatus::MissingChunk; return res; }

    const uint32_t total_dw = sh->size / 4u;
    std::vector<uint32_t> dws(total_dw);
    std::memcpy(dws.data(), dxbc + sh->offset + sizeof(DxbcChunkHeader), sh->size);
    const uint32_t sh_type = (dws[0] >> 16) & 0xFFFFu;
    const uint32_t sh_maj  = (dws[0] >> 4) & 0xFu;
    if (sh_type != kShaderTypePS) { res.status = DxbcStatus::UnsupportedShaderType; return res; }
    if (sh_maj != 4u && sh_maj != 5u) { res.status = DxbcStatus::UnsupportedShaderModel; return res; }
    if (dws[1] != total_dw) { res.status = DxbcStatus::ParseError; return res; }

    bool has_temps_decl = false;
    uint32_t old_temps = 0u, first_exec = total_dw, pos = 2u;
    while (pos < total_dw) {
        const uint32_t tok = dws[pos];
        const uint32_t op  = tok & 0x7FFu;
        const uint32_t len = (op == kOpCustomData) ? ((pos + 1u < total_dw) ? dws[pos + 1u] : 0u) : ((tok >> 24) & 0x7Fu);
        if (len == 0u || pos + len > total_dw) { res.status = DxbcStatus::ParseError; return res; }
        if (op == kOpCustomData || is_declaration_opcode(op)) {
            if (first_exec != total_dw && op != kOpCustomData) { res.status = DxbcStatus::ParseError; return res; }
            if (op == kOpDclTemps && len >= 2u) { has_temps_decl = true; old_temps = dws[pos + 1u]; }
            pos += len;
            continue;
        }
        if (first_exec == total_dw) first_exec = pos;
        pos += len;
    }
    if (first_exec == total_dw) { res.status = DxbcStatus::ParseError; return res; }
    if (scan_dcl_t_slot_used(dws, first_exec, 15u)) { res.status = DxbcStatus::NoCommonCbSlot; return res; }
    if (old_temps + 15u > 4096u) { res.status = DxbcStatus::VsTempOverflow; return res; }

    const uint32_t r_c0   = old_temps + 0u;  // r_c0..r_c7 hold cb1[0..7]
    const uint32_t r_idx  = old_temps + 8u;
    const uint32_t r_cmp0 = old_temps + 9u;
    const uint32_t r_cmp1 = old_temps + 10u;
    const uint32_t r_dyn0 = old_temps + 11u; // up to 4 dynamic cb1 operands per instruction
    const uint32_t new_temps = old_temps + 15u;

    std::vector<uint32_t> out_dws;
    out_dws.reserve(total_dw + 320u);
    out_dws.push_back(0x00000050u); // ps_5_0
    out_dws.push_back(0u);

    pos = 2u;
    while (pos < first_exec) {
        const uint32_t tok = dws[pos];
        const uint32_t op  = tok & 0x7FFu;
        const uint32_t len = (op == kOpCustomData) ? dws[pos + 1u] : ((tok >> 24) & 0x7Fu);
        if (op == kOpDclTemps && len >= 2u) {
            out_dws.push_back(tok);
            out_dws.push_back(new_temps);
        } else {
            out_dws.insert(out_dws.end(), dws.begin() + pos, dws.begin() + pos + len);
        }
        pos += len;
    }

    // dcl_resource_structured t15, 128
    out_dws.push_back(0x040000A2u); out_dws.push_back(0x00107000u); out_dws.push_back(15u); out_dws.push_back(128u);
    // dcl_input_ps constant v{link_v_reg}.x
    out_dws.push_back(0x03000862u); out_dws.push_back(0x00101012u); out_dws.push_back(link_v_reg);
    if (!has_temps_decl) {
        out_dws.push_back(0x02000068u); out_dws.push_back(new_temps);
    }

    // Preload cb1[0..7] from t15[v{link_v_reg}.x]
    emit_rv2_ld_struct128_from_input(out_dws, r_c0 + 4u, link_v_reg, 0u);
    emit_rv2_ld_struct128_from_input(out_dws, r_c0 + 5u, link_v_reg, 16u);
    emit_rv2_ld_struct128_from_input(out_dws, r_c0 + 6u, link_v_reg, 32u);
    emit_rv2_transpose_3x4_to_cols(out_dws, r_c0, r_c0 + 4u, r_c0 + 5u, r_c0 + 6u);
    emit_rv2_ld_struct128_from_input(out_dws, r_c0 + 4u, link_v_reg, 64u);
    emit_rv2_ld_struct128_from_input(out_dws, r_c0 + 5u, link_v_reg, 96u);
    emit_rv2_ld_struct128_from_input(out_dws, r_c0 + 6u, link_v_reg, 48u);
    emit_rv2_ld_struct128_from_input(out_dws, r_c0 + 7u, link_v_reg, 80u);

    auto emit_movc = [&](uint32_t dst_reg, uint32_t cmp_reg, uint32_t comp_idx, uint32_t row_reg) noexcept {
        out_dws.push_back(0x09000037u);
        out_dws.push_back(0x001000F2u); out_dws.push_back(dst_reg);
        out_dws.push_back(0x0010000Au | (comp_idx << 4)); out_dws.push_back(cmp_reg);
        out_dws.push_back(0x00100E46u); out_dws.push_back(row_reg);
        out_dws.push_back(0x00100E46u); out_dws.push_back(dst_reg);
    };

    uint32_t static_rewrites = 0u, dyn_rewrites = 0u, tail_kept = 0u;
    while (pos < total_dw) {
        const uint32_t tok = dws[pos];
        const uint32_t op  = tok & 0x7FFu;
        const uint32_t len = (op == kOpCustomData) ? ((pos + 1u < total_dw) ? dws[pos + 1u] : 0u) : ((tok >> 24) & 0x7Fu);
        if (len == 0u || pos + len > total_dw) { res.status = DxbcStatus::ParseError; return res; }
        if (op == kOpCustomData) {
            out_dws.insert(out_dws.end(), dws.begin() + pos, dws.begin() + pos + len);
            pos += len;
            continue;
        }
        if (is_declaration_opcode(op)) { res.status = DxbcStatus::ParseError; return res; }

        uint32_t op_pos = pos + 1u;
        std::vector<uint32_t> ext_ops;
        uint32_t cur_tok = tok;
        while ((cur_tok & 0x80000000u) != 0u) {
            if (op_pos >= pos + len) { res.status = DxbcStatus::ParseError; return res; }
            cur_tok = dws[op_pos++];
            ext_ops.push_back(cur_tok);
        }

        std::vector<OperandSpan> spans;
        while (op_pos < pos + len) {
            OperandSpan sp{};
            if (!parse_operand(dws.data(), op_pos, pos + len, &sp)) { res.status = DxbcStatus::ParseError; return res; }
            if (sp.has_nested_cb1_issue) { res.status = DxbcStatus::PsDynamicCb1Unsupported; return res; }
            spans.push_back(sp);
            op_pos = sp.end;
        }

        uint32_t dyn_used = 0u;
        std::vector<uint32_t> dyn_regs(spans.size(), 0xFFFFFFFFu);
        for (size_t si = 0u; si < spans.size(); ++si) {
            const OperandSpan& sp = spans[si];
            if (sp.op_type != kOperandConstantBuf || sp.idx0_repr != kIdxReprImm32 || sp.idx0_imm != 1u) continue;
            if (sp.idx1_repr == kIdxReprImm32) continue;
            if (sp.idx1_repr != kIdxReprRel && sp.idx1_repr != kIdxReprImm32PlusRel) {
                res.status = DxbcStatus::PsDynamicCb1Unsupported; return res;
            }
            if (dyn_used >= 4u) { res.status = DxbcStatus::PsDynamicCb1Unsupported; return res; }
            const uint32_t r_dyn = r_dyn0 + dyn_used++;
            dyn_regs[si] = r_dyn;

            const uint32_t idx1_pos = sp.start + 1u + sp.ext_count + 1u;
            uint32_t imm_base = 0u;
            uint32_t rel_off  = idx1_pos;
            if (sp.idx1_repr == kIdxReprImm32PlusRel) {
                imm_base = dws[idx1_pos];
                rel_off  = idx1_pos + 1u;
            }
            const uint32_t rel_len = sp.end - rel_off;
            if (rel_len == 0u || rel_len > 32u) { res.status = DxbcStatus::PsDynamicCb1Unsupported; return res; }

            if (imm_base != 0u) {
                const uint32_t ins_len = 1u + 2u + rel_len + 2u;
                out_dws.push_back(0x0000001Eu | (ins_len << 24));
                out_dws.push_back(0x00100012u); out_dws.push_back(r_idx);
                for (uint32_t ri = 0u; ri < rel_len; ++ri) out_dws.push_back(dws[rel_off + ri]);
                out_dws.push_back(0x00004001u); out_dws.push_back(imm_base);
            } else {
                const uint32_t ins_len = 1u + 2u + rel_len;
                out_dws.push_back(0x00000036u | (ins_len << 24));
                out_dws.push_back(0x00100012u); out_dws.push_back(r_idx);
                for (uint32_t ri = 0u; ri < rel_len; ++ri) out_dws.push_back(dws[rel_off + ri]);
            }

            // ieq r_cmp0.xyzw, r_idx.xxxx, l(0, 1, 2, 3)
            out_dws.push_back(0x0A000020u); out_dws.push_back(0x001000F2u); out_dws.push_back(r_cmp0);
            out_dws.push_back(0x00100006u); out_dws.push_back(r_idx);
            out_dws.push_back(0x00004002u); out_dws.push_back(0u); out_dws.push_back(1u); out_dws.push_back(2u); out_dws.push_back(3u);
            // ieq r_cmp1.xyzw, r_idx.xxxx, l(4, 5, 6, 7)
            out_dws.push_back(0x0A000020u); out_dws.push_back(0x001000F2u); out_dws.push_back(r_cmp1);
            out_dws.push_back(0x00100006u); out_dws.push_back(r_idx);
            out_dws.push_back(0x00004002u); out_dws.push_back(4u); out_dws.push_back(5u); out_dws.push_back(6u); out_dws.push_back(7u);

            const uint32_t raw_cb_tok = (sp.tok0 & 0x7FFFF000u) | 0x00000E46u;
            const uint32_t cb_tail_len = sp.end - (sp.start + 1u + sp.ext_count);
            const uint32_t mov_len = 1u + 2u + 1u + cb_tail_len;
            out_dws.push_back(0x00000036u | (mov_len << 24));
            out_dws.push_back(0x001000F2u); out_dws.push_back(r_dyn);
            out_dws.push_back(raw_cb_tok);
            for (uint32_t ti = sp.start + 1u + sp.ext_count; ti < sp.end; ++ti) out_dws.push_back(dws[ti]);

            for (uint32_t k = 0u; k < 4u; ++k) emit_movc(r_dyn, r_cmp0, k, r_c0 + k);
            for (uint32_t k = 0u; k < 4u; ++k) emit_movc(r_dyn, r_cmp1, k, r_c0 + 4u + k);
            ++dyn_rewrites;
        }

        const size_t ins_out_idx = out_dws.size();
        out_dws.push_back(tok);
        for (uint32_t eo : ext_ops) out_dws.push_back(eo);
        for (size_t si = 0u; si < spans.size(); ++si) {
            const OperandSpan& sp = spans[si];
            if (sp.op_type == kOperandConstantBuf && sp.idx0_repr == kIdxReprImm32 && sp.idx0_imm == 1u) {
                uint32_t repl = 0xFFFFFFFFu;
                if (dyn_regs[si] != 0xFFFFFFFFu) {
                    repl = dyn_regs[si];
                } else if (sp.idx1_repr == kIdxReprImm32 && sp.idx1_imm <= 7u) {
                    repl = r_c0 + sp.idx1_imm;
                    ++static_rewrites;
                } else {
                    ++tail_kept;
                }
                if (repl != 0xFFFFFFFFu) {
                    uint32_t new_tok0 = sp.tok0;
                    new_tok0 &= ~(0xFFu << 12); new_tok0 |= (kOperandTemp << 12);
                    new_tok0 &= ~(0x3u << 20);  new_tok0 |= (kIdxDim1 << 20);
                    new_tok0 &= ~(0x7u << 22);  new_tok0 &= ~(0x7u << 25); new_tok0 &= ~(0x7u << 28);
                    out_dws.push_back(new_tok0);
                    for (uint32_t ei = 0u; ei < sp.ext_count; ++ei) out_dws.push_back(dws[sp.start + 1u + ei]);
                    out_dws.push_back(repl);
                    continue;
                }
            }
            out_dws.insert(out_dws.end(), dws.begin() + sp.start, dws.begin() + sp.end);
        }
        const uint32_t new_len = static_cast<uint32_t>(out_dws.size() - ins_out_idx);
        if (new_len == 0u || new_len > 127u) { res.status = DxbcStatus::ParseError; return res; }
        out_dws[ins_out_idx] = (out_dws[ins_out_idx] & 0x80FFFFFFu) | (new_len << 24);
        pos += len;
    }

    out_dws[1] = static_cast<uint32_t>(out_dws.size());
    std::vector<uint8_t> new_isgn;
    if (!append_chunk_sig_entry(
            dxbc + isgn->offset + sizeof(DxbcChunkHeader), isgn->size,
            "TEXCOORD", link_tc_idx, 0u, kD3dCompTypeUInt32,
            link_v_reg, 0x01u, 0x01u, &new_isgn)) {
        res.status = DxbcStatus::ParseError; return res;
    }
    std::vector<uint8_t> new_sh(out_dws.size() * 4u);
    std::memcpy(new_sh.data(), out_dws.data(), new_sh.size());

    std::vector<std::pair<uint32_t, std::vector<uint8_t>>> out_chunks;
    out_chunks.emplace_back(kFourCC_ISGN, std::move(new_isgn));
    out_chunks.emplace_back(
        kFourCC_OSGN,
        std::vector<uint8_t>(dxbc + osgn->offset + sizeof(DxbcChunkHeader), dxbc + osgn->offset + sizeof(DxbcChunkHeader) + osgn->size));
    if (const ParsedChunkRef* pcsg = find_chunk(c, kFourCC_PCSG)) {
        out_chunks.emplace_back(
            kFourCC_PCSG,
            std::vector<uint8_t>(dxbc + pcsg->offset + sizeof(DxbcChunkHeader), dxbc + pcsg->offset + sizeof(DxbcChunkHeader) + pcsg->size));
    }
    out_chunks.emplace_back(kFourCC_SHEX, std::move(new_sh));

    if (!build_dxbc_container(out_chunks, &res.derived_dxbc)) { res.status = DxbcStatus::ParseError; return res; }
    compute_sha256(res.derived_dxbc.data(), res.derived_dxbc.size(), res.derived_sha256);
    res.shader_major = 5u; res.shader_minor = 0u;
    res.inst_cb_slot = 5u; res.link_v_reg = link_v_reg; res.link_tc_idx = link_tc_idx;
    res.old_temps = old_temps; res.new_temps = new_temps;
    res.cb1_world_rewrites = static_rewrites; res.cb1_dyn_rewrites = dyn_rewrites; res.cb1_tail_kept = tail_kept;
    res.status = DxbcStatus::Ok; res.ok = true;
    return res;
}

} // namespace

bool rewrite_vs_ps_pair_for_rv2_scene(
    const uint8_t*   vs_dxbc,
    size_t           vs_size,
    const uint8_t*   ps_dxbc,
    size_t           ps_size,
    VsRewriteResult* out_vs,
    PsRewriteResult* out_ps,
    DxbcStatus*      out_fail_status) noexcept
{
    if (out_fail_status) *out_fail_status = DxbcStatus::ParseError;
    if (!vs_dxbc || !ps_dxbc || !out_vs || !out_ps) return false;

    uint32_t vs_cb_mask = 0u;
    int32_t  vs_max_o = -1, vs_max_tc = -1;
    if (!scan_vs_outputs_and_cbs(vs_dxbc, vs_size, &vs_cb_mask, &vs_max_o, &vs_max_tc)) {
        if (out_fail_status) *out_fail_status = DxbcStatus::ParseError;
        return false;
    }

    const PsAuditResult ps_aud = audit_ps_dxbc_for_m1(ps_dxbc, ps_size);
    if (ps_aud.status == DxbcStatus::ParseError ||
        ps_aud.status == DxbcStatus::InvalidHeader ||
        ps_aud.status == DxbcStatus::MissingChunk ||
        ps_aud.status == DxbcStatus::UnsupportedShaderType ||
        ps_aud.status == DxbcStatus::UnsupportedShaderModel ||
        ps_aud.status == DxbcStatus::DynamicCbBankIndex) {
        if (out_fail_status) *out_fail_status = ps_aud.status;
        return false;
    }

    const int32_t link_reg = std::max(vs_max_o, ps_aud.max_v_reg) + 1;
    const int32_t link_tc  = std::max(vs_max_tc, ps_aud.max_tc_idx) + 1;
    if (link_reg < 0 || link_reg >= 32 || link_tc < 0) {
        if (out_fail_status) *out_fail_status = DxbcStatus::SigLinkRegOverflow;
        return false;
    }

    *out_vs = rewrite_vs_dxbc_for_rv2_impl(
        vs_dxbc, vs_size, static_cast<uint32_t>(link_reg), static_cast<uint32_t>(link_tc));
    if (!out_vs->ok) {
        if (out_fail_status) *out_fail_status = out_vs->status;
        return false;
    }

    *out_ps = rewrite_ps_dxbc_for_rv2_impl(
        ps_dxbc, ps_size, static_cast<uint32_t>(link_reg), static_cast<uint32_t>(link_tc));
    if (!out_ps->ok) {
        if (out_fail_status) *out_fail_status = out_ps->status;
        return false;
    }

    if (out_fail_status) *out_fail_status = DxbcStatus::Ok;
    return true;
}

// ============================================================================
// MeshInstanceCore Implementation
// ============================================================================

void MeshInstanceCore::configure(const MeshInstanceConfig& cfg) noexcept {
    AcquireSRWLockExclusive(&lock_);
    release_device_resources_locked(true);
    release_all_derived_vs_locked(true);
    vs_entries_.clear();
    ps_entries_.clear();
    pair_entries_.clear();
    rv2_pair_entries_.clear();

    cfg_ = cfg;
    if (cfg_.max_instances_per_draw < kMinInstancesPerDraw) cfg_.max_instances_per_draw = kMinInstancesPerDraw;
    if (cfg_.max_instances_per_draw > kMaxInstancesPerDraw) cfg_.max_instances_per_draw = kMaxInstancesPerDraw;

    stats_                        = {};
    stats_.enabled                = cfg_.enabled;
    stats_.verify_mode            = cfg_.verify_mode;
    stats_.max_instances_per_draw = cfg_.max_instances_per_draw;
    bound_dev_                    = nullptr;
    ring_cap_failed_              = false;
    discards_this_batch_          = 0u;

    enabled_flag_.store(cfg_.enabled, std::memory_order_release);
    circuit_breaker_flag_.store(false, std::memory_order_release);
    ReleaseSRWLockExclusive(&lock_);
}

void MeshInstanceCore::set_enabled(bool en) noexcept {
    enabled_flag_.store(en, std::memory_order_release);
    cfg_.enabled   = en;
    stats_.enabled = en;
}

void MeshInstanceCore::release_all_derived_vs_locked(bool allow_com_release) noexcept {
    for (auto& e : vs_entries_) {
        if (allow_com_release) {
            com_safe_release(e.derived_vs);
        } else {
            e.derived_vs = nullptr;
        }
        e.derived_dev   = nullptr;
        e.create_failed = false;
    }
    for (auto& p : pair_entries_) {
        if (allow_com_release) {
            com_safe_release(p.derived_vs);
            com_safe_release(p.derived_ps);
        } else {
            p.derived_vs = nullptr;
            p.derived_ps = nullptr;
        }
        p.derived_dev   = nullptr;
        p.create_failed = false;
    }
    for (auto& p : rv2_pair_entries_) {
        if (allow_com_release) {
            com_safe_release(p.derived_vs);
            com_safe_release(p.derived_ps);
        } else {
            p.derived_vs = nullptr;
            p.derived_ps = nullptr;
        }
        p.derived_dev   = nullptr;
        p.create_failed = false;
    }
}

void MeshInstanceCore::release_pairs_for_vs_locked(void* orig_vs, bool allow_com_release) noexcept {
    for (size_t i = 0u; i < pair_entries_.size(); ) {
        if (pair_entries_[i].orig_vs == orig_vs) {
            if (allow_com_release) {
                com_safe_release(pair_entries_[i].derived_vs);
                com_safe_release(pair_entries_[i].derived_ps);
            }
            pair_entries_[i] = std::move(pair_entries_.back());
            pair_entries_.pop_back();
        } else {
            ++i;
        }
    }
    for (size_t i = 0u; i < rv2_pair_entries_.size(); ) {
        if (rv2_pair_entries_[i].orig_vs == orig_vs) {
            if (allow_com_release) {
                com_safe_release(rv2_pair_entries_[i].derived_vs);
                com_safe_release(rv2_pair_entries_[i].derived_ps);
            }
            rv2_pair_entries_[i] = std::move(rv2_pair_entries_.back());
            rv2_pair_entries_.pop_back();
        } else {
            ++i;
        }
    }
}

void MeshInstanceCore::release_pairs_for_ps_locked(void* orig_ps, bool allow_com_release) noexcept {
    for (size_t i = 0u; i < pair_entries_.size(); ) {
        if (pair_entries_[i].orig_ps == orig_ps) {
            if (allow_com_release) {
                com_safe_release(pair_entries_[i].derived_vs);
                com_safe_release(pair_entries_[i].derived_ps);
            }
            pair_entries_[i] = std::move(pair_entries_.back());
            pair_entries_.pop_back();
        } else {
            ++i;
        }
    }
    for (size_t i = 0u; i < rv2_pair_entries_.size(); ) {
        if (rv2_pair_entries_[i].orig_ps == orig_ps) {
            if (allow_com_release) {
                com_safe_release(rv2_pair_entries_[i].derived_vs);
                com_safe_release(rv2_pair_entries_[i].derived_ps);
            }
            rv2_pair_entries_[i] = std::move(rv2_pair_entries_.back());
            rv2_pair_entries_.pop_back();
        } else {
            ++i;
        }
    }
}

void MeshInstanceCore::record_pair_fail_locked(DxbcStatus st, const char* tag) noexcept {
    if (stats_.first_pair_fail_reason[0] == '\0') {
        stats_.first_pair_fail_code = static_cast<uint32_t>(st);
        std::snprintf(
            stats_.first_pair_fail_reason,
            sizeof(stats_.first_pair_fail_reason),
            "%s:%s",
            tag ? tag : "pair",
            dxbc_status_name(st));
    }
}

void MeshInstanceCore::release_device_resources_locked(bool allow_com_release) noexcept {
    if (allow_com_release) {
        com_safe_release(staging_verify_buf_);
        com_safe_release(ring_buf_);
    } else {
        staging_verify_buf_ = nullptr;
        ring_buf_           = nullptr;
    }
    ring_cap_matrices_          = 0u;
    write_cursor_matrices_      = 0u;
    ring_needs_init_discard_    = true;
    ring_cap_failed_            = false;
    shadow_matrices_.clear();
    stats_.ring_capacity_bytes    = 0u;
    stats_.ring_capacity_matrices = 0u;
}

void MeshInstanceCore::handle_device_change_locked(void* live_dev, bool allow_com_release) noexcept {
    if (bound_dev_ != nullptr && live_dev != bound_dev_) {
        release_device_resources_locked(allow_com_release);
        release_all_derived_vs_locked(allow_com_release);
        ++stats_.device_recreations;
    }
    bound_dev_ = live_dev;
}

void MeshInstanceCore::register_captured_vs(void* orig_vs, const uint8_t* dxbc, size_t size) noexcept {
    if (orig_vs == nullptr || dxbc == nullptr || size < 32u) {
        return;
    }
    // Rewrite purely in RAM off the lock first so shader load threads stay parallel!
    VsRewriteResult rw = rewrite_vs_dxbc_for_m1(dxbc, size);

    AcquireSRWLockExclusive(&lock_);
    ++stats_.vs_captured;
    switch (rw.status) {
        case DxbcStatus::Ok:                   ++stats_.vs_derived_ok; break;
        case DxbcStatus::VsNoCb1:              ++stats_.vs_rejected_no_cb1; ++stats_.vs_derived_failed; break;
        case DxbcStatus::VsAlreadyInstanced:   ++stats_.vs_rejected_already_inst; ++stats_.vs_derived_failed; break;
        case DxbcStatus::VsCb1DynamicDeclared:
        case DxbcStatus::VsDynamicCb1Index:
        case DxbcStatus::DynamicCbBankIndex:   ++stats_.vs_rejected_dyn_cb1; ++stats_.vs_derived_failed; break;
        case DxbcStatus::VsNoFreeCbSlot:       ++stats_.vs_rejected_no_free_cb; ++stats_.vs_derived_failed; break;
        default:                               ++stats_.vs_rejected_parse; ++stats_.vs_derived_failed; break;
    }

    VsEntry* slot = nullptr;
    for (auto& e : vs_entries_) {
        if (e.orig_vs == orig_vs) {
            com_safe_release(e.derived_vs);
            release_pairs_for_vs_locked(orig_vs, true);
            slot = &e;
            break;
        }
    }
    if (slot == nullptr) {
        vs_entries_.emplace_back();
        slot = &vs_entries_.back();
    }
    slot->orig_vs        = orig_vs;
    slot->derived_vs     = nullptr;
    slot->derived_dev    = nullptr;
    slot->inst_cb_slot   = rw.inst_cb_slot;
    slot->variant_id     = rw.ok ? next_variant_id_++ : 0u;
    slot->rewrite_status = rw.status;
    slot->rewrite_done   = true;
    slot->rewrite_ok     = rw.ok;
    slot->create_failed  = false;
    slot->orig_dxbc.assign(dxbc, dxbc + size);
    slot->derived_dxbc   = std::move(rw.derived_dxbc);
    ReleaseSRWLockExclusive(&lock_);
}

void MeshInstanceCore::register_captured_ps(void* orig_ps, const uint8_t* dxbc, size_t size) noexcept {
    if (orig_ps == nullptr || dxbc == nullptr || size < 32u) {
        return;
    }
    const PsAuditResult audit = audit_ps_dxbc_for_m1(dxbc, size);

    AcquireSRWLockExclusive(&lock_);
    ++stats_.ps_captured;
    switch (audit.status) {
        case DxbcStatus::Ok:                 ++stats_.ps_audited_safe; break;
        case DxbcStatus::PsReadsCb1World:    ++stats_.ps_rejected_reads_world; break;
        case DxbcStatus::PsDynamicCb1Index:
        case DxbcStatus::DynamicCbBankIndex: ++stats_.ps_rejected_dyn_cb1; break;
        default:                             ++stats_.ps_rejected_parse; break;
    }

    PsEntry* slot = nullptr;
    for (auto& e : ps_entries_) {
        if (e.orig_ps == orig_ps) {
            release_pairs_for_ps_locked(orig_ps, true);
            slot = &e;
            break;
        }
    }
    if (slot == nullptr) {
        ps_entries_.emplace_back();
        slot = &ps_entries_.back();
    }
    slot->orig_ps          = orig_ps;
    slot->audit_status     = audit.status;
    slot->safe_for_m1      = audit.safe_for_m1;
    slot->needs_ps_rewrite = audit.needs_ps_rewrite;
    slot->orig_dxbc.assign(dxbc, dxbc + size);
    ReleaseSRWLockExclusive(&lock_);
}

void MeshInstanceCore::evict_vs(void* orig_vs) noexcept {
    if (orig_vs == nullptr) {
        return;
    }
    AcquireSRWLockExclusive(&lock_);
    release_pairs_for_vs_locked(orig_vs, true);
    for (size_t i = 0u; i < vs_entries_.size(); ++i) {
        if (vs_entries_[i].orig_vs == orig_vs) {
            com_safe_release(vs_entries_[i].derived_vs);
            vs_entries_[i] = std::move(vs_entries_.back());
            vs_entries_.pop_back();
            ++stats_.vs_evicted_on_recreate;
            break;
        }
    }
    ReleaseSRWLockExclusive(&lock_);
}

void MeshInstanceCore::evict_ps(void* orig_ps) noexcept {
    if (orig_ps == nullptr) {
        return;
    }
    AcquireSRWLockExclusive(&lock_);
    release_pairs_for_ps_locked(orig_ps, true);
    for (size_t i = 0u; i < ps_entries_.size(); ++i) {
        if (ps_entries_[i].orig_ps == orig_ps) {
            ps_entries_[i] = std::move(ps_entries_.back());
            ps_entries_.pop_back();
            ++stats_.ps_evicted_on_recreate;
            break;
        }
    }
    ReleaseSRWLockExclusive(&lock_);
}

void MeshInstanceCore::begin_batch(void* live_dev) noexcept {
    discards_this_batch_ = 0u;
    if (live_dev == nullptr) {
        return;
    }
    AcquireSRWLockExclusive(&lock_);
    handle_device_change_locked(live_dev, true);
    ReleaseSRWLockExclusive(&lock_);
}

bool MeshInstanceCore::ensure_ring_ready(void* live_dev) noexcept {
    if (live_dev == nullptr) {
        return false;
    }
    AcquireSRWLockExclusive(&lock_);
    handle_device_change_locked(live_dev, true);

    if (ring_cap_failed_) {
        ReleaseSRWLockExclusive(&lock_);
        return false;
    }

    if (ring_buf_ != nullptr) {
        ReleaseSRWLockExclusive(&lock_);
        return true;
    }
    if (FAILED(com_dev(live_dev)->GetDeviceRemovedReason(live_dev))) {
        ring_cap_failed_ = true;
        ++stats_.device_lost_events;
        ReleaseSRWLockExclusive(&lock_);
        return false;
    }

    mts::mesh_cb::ComFeatureDataD3d11Options opts{};
    if (FAILED(com_dev(live_dev)->CheckFeatureSupport(
            live_dev,
            mts::mesh_cb::d3d_const::kFeatureD3d11Options,
            &opts,
            static_cast<uint32_t>(sizeof(opts)))) ||
        opts.ConstantBufferOffsetting == 0 ||
        opts.MapNoOverwriteOnDynamicConstantBuffer == 0) {
        ring_cap_failed_ = true;
        ReleaseSRWLockExclusive(&lock_);
        return false;
    }
    partial_copy_supported_ = (opts.ConstantBufferPartialUpdate != 0);

    const uint32_t min_aligned = std::max<uint32_t>(
        kCbAlignBytes * 4u,
        (cfg_.min_ring_bytes + kCbAlignBytes - 1u) & ~(kCbAlignBytes - 1u));
    const uint32_t pref_aligned = std::max<uint32_t>(
        min_aligned,
        (cfg_.preferred_ring_bytes + kCbAlignBytes - 1u) & ~(kCbAlignBytes - 1u));

    uint32_t candidates[6]{};
    size_t ncand = 0u;
    candidates[ncand++] = pref_aligned;
    const uint32_t fallbacks[] = {
        16u * 1024u * 1024u,
        8u  * 1024u * 1024u,
        4u  * 1024u * 1024u,
        1u  * 1024u * 1024u,
        min_aligned
    };
    for (uint32_t fb : fallbacks) {
        if (fb < candidates[ncand - 1u] && fb >= min_aligned) {
            candidates[ncand++] = fb;
        }
    }

    void*    created = nullptr;
    uint32_t chosen  = 0u;
    for (size_t i = 0u; i < ncand; ++i) {
        mts::mesh_cb::ComBufferDesc desc{};
        desc.ByteWidth      = candidates[i];
        desc.Usage          = mts::mesh_cb::d3d_const::kUsageDynamic;
        desc.BindFlags      = mts::mesh_cb::d3d_const::kBindConstantBuffer;
        desc.CPUAccessFlags = mts::mesh_cb::d3d_const::kCpuAccessWrite;
        void* buf = nullptr;
        if (SUCCEEDED(com_dev(live_dev)->CreateBuffer(live_dev, &desc, nullptr, &buf)) && buf != nullptr) {
            created = buf;
            chosen  = candidates[i];
            break;
        }
    }
    if (created == nullptr) {
        ring_cap_failed_ = true;
        ReleaseSRWLockExclusive(&lock_);
        return false;
    }

    const uint32_t cap_mats = chosen / kMatrixBytes;
    if (cfg_.verify_mode) {
        mts::mesh_cb::ComBufferDesc st_desc{};
        st_desc.ByteWidth      = kMaxInstancesPerDraw * kMatrixBytes; // 64 KiB max single batch readback
        st_desc.Usage          = mts::mesh_cb::d3d_const::kUsageStaging;
        st_desc.BindFlags      = 0u;
        st_desc.CPUAccessFlags = mts::mesh_cb::d3d_const::kCpuAccessRead;
        void* st_buf = nullptr;
        if (SUCCEEDED(com_dev(live_dev)->CreateBuffer(live_dev, &st_desc, nullptr, &st_buf)) && st_buf != nullptr) {
            staging_verify_buf_ = st_buf;
        }
        shadow_matrices_.assign(static_cast<size_t>(cap_mats) * kMatrixBytes, 0xCCu);
    }

    ring_buf_                     = created;
    ring_cap_matrices_            = cap_mats;
    write_cursor_matrices_        = 0u;
    ring_needs_init_discard_      = true;
    stats_.ring_capacity_bytes    = chosen;
    stats_.ring_capacity_matrices = cap_mats;
    ReleaseSRWLockExclusive(&lock_);
    return true;
}

void MeshInstanceCore::count_segment_reuses(uint64_t original_ps, uint64_t derived_ps) noexcept {
    if (!(original_ps | derived_ps)) return;
    AcquireSRWLockExclusive(&lock_);
    stats_.pair_ok_ps_untouched += original_ps;
    stats_.pair_ok_vs_ps_derived += derived_ps;
    stats_.pair_segment_hits += original_ps + derived_ps;
    ReleaseSRWLockExclusive(&lock_);
}

bool MeshInstanceCore::resolve_instanced_pair(
    void*                  live_dev,
    void*                  orig_vs,
    void*                  orig_ps,
    ResolvedInstancedPair* out_pair) noexcept
{
    if (!is_enabled() || live_dev == nullptr || orig_vs == nullptr || orig_ps == nullptr || out_pair == nullptr) {
        return false;
    }

    auto tally_fail = [&](DxbcStatus st, bool is_ps, const char* tag) noexcept {
        switch (st) {
            case DxbcStatus::VsNoCb1:              ++stats_.pair_fail_vs_no_cb1; break;
            case DxbcStatus::VsCb1DynamicDeclared:
            case DxbcStatus::VsDynamicCb1Index:
            case DxbcStatus::DynamicCbBankIndex:   if (is_ps) ++stats_.pair_fail_ps_derive; else ++stats_.pair_fail_vs_dyn_cb1; break;
            case DxbcStatus::NoCommonCbSlot:       ++stats_.pair_fail_no_common_cb; break;
            case DxbcStatus::SigLinkRegOverflow:   ++stats_.pair_fail_link_overflow; break;
            default:                               if (is_ps) ++stats_.pair_fail_ps_derive; else ++stats_.pair_fail_vs_other; break;
        }
        record_pair_fail_locked(st, tag);
    };

    // Fast path: check cached pair entry & safe-PS VS entry under shared lock
    AcquireSRWLockShared(&lock_);
    const PsEntry* pe = nullptr;
    for (const auto& p : ps_entries_) {
        if (p.orig_ps == orig_ps) {
            pe = &p;
            break;
        }
    }
    if (pe != nullptr && pe->safe_for_m1) {
        for (const auto& v : vs_entries_) {
            if (v.orig_vs == orig_vs) {
                if (v.rewrite_ok && !v.create_failed && v.derived_vs != nullptr && v.derived_dev == live_dev) {
                    out_pair->inst_vs      = v.derived_vs;
                    out_pair->inst_ps      = nullptr;
                    out_pair->inst_cb_slot = v.inst_cb_slot;
                    out_pair->ps_uses_cb   = false;
                    out_pair->variant_id   = v.variant_id;
                    ReleaseSRWLockShared(&lock_);
                    AcquireSRWLockExclusive(&lock_);
                    ++stats_.pair_ok_ps_untouched;
                    ReleaseSRWLockExclusive(&lock_);
                    return true;
                }
                break;
            }
        }
    } else if (pe != nullptr && pe->needs_ps_rewrite) {
        for (const auto& pr : pair_entries_) {
            if (pr.orig_vs == orig_vs && pr.orig_ps == orig_ps && pr.derived_dev == live_dev) {
                if (pr.ok && pr.derived_vs != nullptr && pr.derived_ps != nullptr) {
                    out_pair->inst_vs      = pr.derived_vs;
                    out_pair->inst_ps      = pr.derived_ps;
                    out_pair->inst_cb_slot = pr.inst_cb_slot;
                    out_pair->ps_uses_cb   = true;
                    out_pair->variant_id   = pr.variant_id;
                    ReleaseSRWLockShared(&lock_);
                    AcquireSRWLockExclusive(&lock_);
                    ++stats_.pair_ok_vs_ps_derived;
                    ReleaseSRWLockExclusive(&lock_);
                    return true;
                }
                if (!pr.ok) {
                    const DxbcStatus fst = pr.fail_status;
                    const bool cfail = pr.create_failed;
                    ReleaseSRWLockShared(&lock_);
                    AcquireSRWLockExclusive(&lock_);
                    if (cfail) {
                        ++stats_.pair_fail_d3d_create;
                    } else {
                        tally_fail(fst, true, "pair_cached");
                    }
                    ReleaseSRWLockExclusive(&lock_);
                    return false;
                }
                break;
            }
        }
    }
    ReleaseSRWLockShared(&lock_);

    // Slow path: lazy creation / linked VS+PS derivation under exclusive lock
    AcquireSRWLockExclusive(&lock_);
    handle_device_change_locked(live_dev, true);

    PsEntry* ps_mut = nullptr;
    for (auto& p : ps_entries_) {
        if (p.orig_ps == orig_ps) {
            ps_mut = &p;
            break;
        }
    }
    if (ps_mut == nullptr) {
        ++stats_.ps_unknown_fallback;
        ++stats_.pair_fail_ps_unknown;
        record_pair_fail_locked(DxbcStatus::MissingChunk, "ps_unknown");
        ReleaseSRWLockExclusive(&lock_);
        return false;
    }

    VsEntry* ve = nullptr;
    for (auto& v : vs_entries_) {
        if (v.orig_vs == orig_vs) {
            ve = &v;
            break;
        }
    }
    if (ve == nullptr) {
        ++stats_.vs_unknown_fallback;
        ++stats_.pair_fail_vs_unknown;
        record_pair_fail_locked(DxbcStatus::MissingChunk, "vs_unknown");
        ReleaseSRWLockExclusive(&lock_);
        return false;
    }

    // Branch A: PS is already proven M1-safe (no PS rewrite required)
    if (ps_mut->safe_for_m1) {
        if (!ve->rewrite_ok) {
            tally_fail(ve->rewrite_status, false, "vs_rewrite");
            ReleaseSRWLockExclusive(&lock_);
            return false;
        }
        if (ve->create_failed || ve->derived_dxbc.empty()) {
            ++stats_.pair_fail_d3d_create;
            record_pair_fail_locked(ve->rewrite_status, "vs_d3d_create");
            ReleaseSRWLockExclusive(&lock_);
            return false;
        }
        if (ve->derived_vs == nullptr || ve->derived_dev != live_dev) {
            com_safe_release(ve->derived_vs);
            void* new_vs = nullptr;
            const HRESULT hr = com_dev(live_dev)->CreateVertexShader(
                live_dev, ve->derived_dxbc.data(), ve->derived_dxbc.size(), nullptr, &new_vs);
            if (FAILED(hr) || new_vs == nullptr) {
                ve->create_failed = true;
                ++stats_.vs_rejected_d3d_create;
                ++stats_.pair_fail_d3d_create;
                record_pair_fail_locked(DxbcStatus::ParseError, "vs_create_hr");
                ReleaseSRWLockExclusive(&lock_);
                return false;
            }
            ve->derived_vs  = new_vs;
            ve->derived_dev = live_dev;
        }
        out_pair->inst_vs      = ve->derived_vs;
        out_pair->inst_ps      = nullptr;
        out_pair->inst_cb_slot = ve->inst_cb_slot;
        out_pair->ps_uses_cb   = false;
        out_pair->variant_id   = ve->variant_id;
        ++stats_.pair_ok_ps_untouched;
        ReleaseSRWLockExclusive(&lock_);
        return true;
    }

    // Branch B: PS reads cb1[0..3] or uses dynamic cb1 indexing (e.g. PixelPdxMeshShip CamLightDir[i]!)
    if (!ps_mut->needs_ps_rewrite || ps_mut->orig_dxbc.empty()) {
        tally_fail(ps_mut->audit_status, true, "ps_audit_reject");
        ReleaseSRWLockExclusive(&lock_);
        return false;
    }

    // Check pair cache again under exclusive lock
    for (const auto& pr : pair_entries_) {
        if (pr.orig_vs == orig_vs && pr.orig_ps == orig_ps && pr.derived_dev == live_dev) {
            if (pr.ok && pr.derived_vs && pr.derived_ps) {
                out_pair->inst_vs      = pr.derived_vs;
                out_pair->inst_ps      = pr.derived_ps;
                out_pair->inst_cb_slot = pr.inst_cb_slot;
                out_pair->ps_uses_cb   = true;
                out_pair->variant_id   = pr.variant_id;
                ++stats_.pair_ok_vs_ps_derived;
                ReleaseSRWLockExclusive(&lock_);
                return true;
            }
            if (pr.create_failed) ++stats_.pair_fail_d3d_create;
            else tally_fail(pr.fail_status, true, "pair_cached");
            ReleaseSRWLockExclusive(&lock_);
            return false;
        }
    }

    VsRewriteResult lvs{};
    PsRewriteResult lps{};
    DxbcStatus fail_st = DxbcStatus::ParseError;
    const bool rw_ok = rewrite_vs_ps_pair_for_m1(
        ve->orig_dxbc.data(), ve->orig_dxbc.size(),
        ps_mut->orig_dxbc.data(), ps_mut->orig_dxbc.size(),
        &lvs, &lps, &fail_st);

    PairEntry pe_new{};
    pe_new.orig_vs     = orig_vs;
    pe_new.orig_ps     = orig_ps;
    pe_new.derived_dev = live_dev;
    pe_new.fail_status = fail_st;

    if (!rw_ok) {
        pe_new.ok = false;
        pair_entries_.push_back(pe_new);
        tally_fail(fail_st, true, "vs_ps_rewrite");
        ReleaseSRWLockExclusive(&lock_);
        return false;
    }

    void* new_vs = nullptr;
    void* new_ps = nullptr;
    const HRESULT hr_vs = com_dev(live_dev)->CreateVertexShader(
        live_dev, lvs.derived_dxbc.data(), lvs.derived_dxbc.size(), nullptr, &new_vs);
    const HRESULT hr_ps = SUCCEEDED(hr_vs) && new_vs
        ? com_dev(live_dev)->CreatePixelShader(
            live_dev, lps.derived_dxbc.data(), lps.derived_dxbc.size(), nullptr, &new_ps)
        : E_FAIL;

    if (FAILED(hr_vs) || FAILED(hr_ps) || !new_vs || !new_ps) {
        com_safe_release(new_vs);
        com_safe_release(new_ps);
        pe_new.ok            = false;
        pe_new.create_failed = true;
        pe_new.fail_status   = FAILED(hr_vs) ? DxbcStatus::ParseError : DxbcStatus::PsDynamicCb1Unsupported;
        pair_entries_.push_back(pe_new);
        ++stats_.pair_fail_d3d_create;
        record_pair_fail_locked(pe_new.fail_status, FAILED(hr_vs) ? "pair_vs_create_hr" : "pair_ps_create_hr");
        ReleaseSRWLockExclusive(&lock_);
        return false;
    }

    pe_new.derived_vs   = new_vs;
    pe_new.derived_ps   = new_ps;
    pe_new.inst_cb_slot = lvs.inst_cb_slot;
    pe_new.variant_id   = next_variant_id_++;
    pe_new.ok           = true;
    pair_entries_.push_back(pe_new);
    ++stats_.pair_ps_derived_created;
    ++stats_.pair_ok_vs_ps_derived;

    out_pair->inst_vs      = new_vs;
    out_pair->inst_ps      = new_ps;
    out_pair->inst_cb_slot = lvs.inst_cb_slot;
    out_pair->ps_uses_cb   = true;
    out_pair->variant_id   = pe_new.variant_id;
    ReleaseSRWLockExclusive(&lock_);
    return true;
}

bool MeshInstanceCore::upload_matrices(
    void*                d3d_ctx,
    void*                live_dev,
    const uint8_t*       contiguous_matrices_64,
    uint32_t             count,
    UploadedMatrixSlice* out_slice) noexcept
{
    if (!is_enabled() || d3d_ctx == nullptr || live_dev == nullptr ||
        contiguous_matrices_64 == nullptr || out_slice == nullptr) {
        return false;
    }
    if (count < kMinInstancesPerDraw || count > cfg_.max_instances_per_draw) {
        return false;
    }
    if (!ensure_ring_ready(live_dev)) {
        return false;
    }

    // Align matrix cursor to 4 matrices (256 bytes = 16 float4 constants)
    const uint32_t aligned_mats = (count + kCbAlignMatrices - 1u) & ~(kCbAlignMatrices - 1u);
    if (aligned_mats > ring_cap_matrices_) {
        ++stats_.ring_fallback_discard_cap;
        return false;
    }

    bool need_discard = ring_needs_init_discard_ || (write_cursor_matrices_ + aligned_mats > ring_cap_matrices_);
    if (need_discard && !ring_needs_init_discard_ && discards_this_batch_ >= cfg_.max_discards_per_frame) {
        ++stats_.ring_fallback_discard_cap;
        return false;
    }

    const uint32_t map_type = need_discard
        ? mts::mesh_cb::d3d_const::kMapWriteDiscard
        : mts::mesh_cb::d3d_const::kMapWriteNoOverwrite;
    mts::mesh_cb::ComMappedSubresource mapped{};
    const HRESULT hr = com_ctx(d3d_ctx)->Map(d3d_ctx, ring_buf_, 0u, map_type, 0u, &mapped);
    if (FAILED(hr) || mapped.pData == nullptr) {
        if (is_device_lost_hr(hr)) {
            ring_cap_failed_ = true;
            ++stats_.device_lost_events;
        }
        ++stats_.ring_fallback_map_failure;
        return false;
    }

    if (need_discard) {
        ring_needs_init_discard_ = false;
        write_cursor_matrices_   = 0u;
        ++discards_this_batch_;
        ++stats_.ring_map_discard;
        if (cfg_.verify_mode && !shadow_matrices_.empty()) {
            std::memset(shadow_matrices_.data(), 0xCC, shadow_matrices_.size());
        }
    } else {
        ++stats_.ring_map_no_overwrite;
    }

    const uint32_t start_mat = write_cursor_matrices_;
    const size_t copy_bytes  = static_cast<size_t>(count) * kMatrixBytes;
    const size_t pad_bytes   = static_cast<size_t>(aligned_mats - count) * kMatrixBytes;
    auto* dst = static_cast<uint8_t*>(mapped.pData) + static_cast<size_t>(start_mat) * kMatrixBytes;

    std::memcpy(dst, contiguous_matrices_64, copy_bytes);
    if (pad_bytes > 0u) {
        std::memset(dst + copy_bytes, 0, pad_bytes);
    }

    if (cfg_.verify_mode && (static_cast<size_t>(start_mat) + aligned_mats) * kMatrixBytes <= shadow_matrices_.size()) {
        uint8_t* sh = shadow_matrices_.data() + static_cast<size_t>(start_mat) * kMatrixBytes;
        std::memcpy(sh, contiguous_matrices_64, copy_bytes);
        if (pad_bytes > 0u) std::memset(sh + copy_bytes, 0, pad_bytes);
    }

    com_ctx(d3d_ctx)->Unmap(d3d_ctx, ring_buf_, 0u);
    write_cursor_matrices_ += aligned_mats;

    ++stats_.ring_uploads;
    stats_.ring_matrices_uploaded += count;

    out_slice->ring_buf       = ring_buf_;
    out_slice->first_constant = start_mat * kMatrixFloat4s;
    out_slice->num_constants  = aligned_mats * kMatrixFloat4s;
    out_slice->start_matrix   = start_mat;
    out_slice->matrix_count   = count;
    return true;
}

void MeshInstanceCore::record_verify_mismatch(const char* fmt, ...) noexcept {
    ++stats_.verify_mismatches;
    if (stats_.first_mismatch_reason[0] == '\0') {
        va_list args;
        va_start(args, fmt);
        std::vsnprintf(stats_.first_mismatch_reason, sizeof(stats_.first_mismatch_reason), fmt, args);
        va_end(args);
    }
    stats_.circuit_breaker_tripped = true;
    circuit_breaker_flag_.store(true, std::memory_order_release);
}

void MeshInstanceCore::verify_and_record_instanced_draw(
    void*                      d3d_ctx,
    void*                      ctx1,
    const UploadedMatrixSlice& slice,
    uint32_t                   inst_cb_slot,
    bool                       ps_uses_cb,
    const uint8_t*             expected_matrices_64,
    bool                       has_distinct_matrices) noexcept
{
    ++stats_.inst_batches_emitted;
    stats_.inst_instances_emitted += slice.matrix_count;
    if (slice.matrix_count > 1u) {
        stats_.inst_draws_saved += (slice.matrix_count - 1u);
    }
    if (has_distinct_matrices) {
        ++stats_.inst_distinct_matrix_batches;
    }
    if (slice.matrix_count > stats_.inst_max_count_seen) {
        stats_.inst_max_count_seen = slice.matrix_count;
    }

    if (!cfg_.verify_mode || d3d_ctx == nullptr || ctx1 == nullptr) {
        return;
    }
    ++stats_.verify_batches_checked;

    if (slice.matrix_count < kMinInstancesPerDraw) {
        record_verify_mismatch("single-instance DrawIndexedInstanced count=%u", slice.matrix_count);
        return;
    }

    // 1. Verify bound VS (and PS when linked) CB slot matches slice
    void* got_buf = nullptr;
    uint32_t got_fc = 0xFFFFFFFFu, got_nc = 0xFFFFFFFFu;
    com_ctx(ctx1)->VSGetConstantBuffers1(ctx1, inst_cb_slot, 1u, &got_buf, &got_fc, &got_nc);
    void* got_id = got_buf;
    com_safe_release(got_buf);
    ++stats_.verify_vs_cb_slot_checks;
    if (got_id != slice.ring_buf || got_fc != slice.first_constant || got_nc != slice.num_constants) {
        record_verify_mismatch(
            "VS b%u mismatch: buf=%p(exp=%p) fc=%u(exp=%u) nc=%u(exp=%u)",
            inst_cb_slot, got_id, slice.ring_buf, got_fc, slice.first_constant, got_nc, slice.num_constants);
        return;
    }
    if (ps_uses_cb) {
        got_buf = nullptr; got_fc = 0xFFFFFFFFu; got_nc = 0xFFFFFFFFu;
        com_ctx(ctx1)->PSGetConstantBuffers1(ctx1, inst_cb_slot, 1u, &got_buf, &got_fc, &got_nc);
        got_id = got_buf;
        com_safe_release(got_buf);
        ++stats_.verify_ps_cb_slot_checks;
        if (got_id != slice.ring_buf || got_fc != slice.first_constant || got_nc != slice.num_constants) {
            record_verify_mismatch(
                "PS b%u mismatch: buf=%p(exp=%p) fc=%u(exp=%u) nc=%u(exp=%u)",
                inst_cb_slot, got_id, slice.ring_buf, got_fc, slice.first_constant, got_nc, slice.num_constants);
            return;
        }
    }

    // 2. Verify CPU shadow matrix bytes
    const size_t byte_off  = static_cast<size_t>(slice.start_matrix) * kMatrixBytes;
    const size_t byte_len  = static_cast<size_t>(slice.matrix_count) * kMatrixBytes;
    if (expected_matrices_64 != nullptr && byte_off + byte_len <= shadow_matrices_.size()) {
        ++stats_.verify_cpu_shadow_checks;
        if (std::memcmp(shadow_matrices_.data() + byte_off, expected_matrices_64, byte_len) != 0) {
            record_verify_mismatch("CPU matrix shadow mismatch at mat=%u cnt=%u", slice.start_matrix, slice.matrix_count);
            return;
        }
    }

    // 3. Periodic GPU STAGING readback of uploaded matrix slice
    const uint32_t stride = (cfg_.verify_gpu_readback_stride > 0u) ? cfg_.verify_gpu_readback_stride : 256u;
    if (staging_verify_buf_ != nullptr &&
        partial_copy_supported_ &&
        expected_matrices_64 != nullptr &&
        byte_len <= static_cast<size_t>(kMaxInstancesPerDraw) * kMatrixBytes &&
        (stats_.verify_batches_checked == 1u || (stats_.verify_batches_checked % stride) == 0u)) {
        mts::mesh_cb::ComBox box{};
        box.left   = static_cast<uint32_t>(byte_off);
        box.right  = static_cast<uint32_t>(byte_off + byte_len);
        box.bottom = 1u;
        box.back   = 1u;
        com_ctx(ctx1)->CopySubresourceRegion1(
            ctx1, staging_verify_buf_, 0u, 0u, 0u, 0u, slice.ring_buf, 0u, &box, 0u);
        mts::mesh_cb::ComMappedSubresource st{};
        if (SUCCEEDED(com_ctx(d3d_ctx)->Map(d3d_ctx, staging_verify_buf_, 0u, mts::mesh_cb::d3d_const::kMapRead, 0u, &st)) &&
            st.pData != nullptr) {
            const bool match = (std::memcmp(st.pData, expected_matrices_64, byte_len) == 0);
            com_ctx(d3d_ctx)->Unmap(d3d_ctx, staging_verify_buf_, 0u);
            ++stats_.verify_gpu_staging_readbacks;
            if (!match) {
                record_verify_mismatch("GPU STAGING matrix mismatch at mat=%u cnt=%u", slice.start_matrix, slice.matrix_count);
            }
        }
    }
}

void MeshInstanceCore::shutdown(bool process_terminating) noexcept {
    AcquireSRWLockExclusive(&lock_);
    release_device_resources_locked(!process_terminating);
    release_all_derived_vs_locked(!process_terminating);
    if (!process_terminating) {
        vs_entries_.clear();
        ps_entries_.clear();
        pair_entries_.clear();
        rv2_pair_entries_.clear();
    }
    bound_dev_ = nullptr;
    ReleaseSRWLockExclusive(&lock_);
}

bool MeshInstanceCore::resolve_rv2_instanced_pair(
    void*  live_dev,
    void*  orig_vs,
    void*  orig_ps,
    void** out_vs,
    void** out_ps,
    char*  out_diag,
    size_t diag_cap) noexcept
{
    if (!live_dev || !orig_vs || !orig_ps || !out_vs || !out_ps) return false;
    *out_vs = nullptr;
    *out_ps = nullptr;
    if (out_diag && diag_cap > 0u) out_diag[0] = '\0';

    AcquireSRWLockExclusive(&lock_);
    handle_device_change_locked(live_dev, true);

    for (auto& pe : rv2_pair_entries_) {
        if (pe.orig_vs == orig_vs && pe.orig_ps == orig_ps) {
            if (pe.ok && pe.derived_vs && pe.derived_ps && pe.derived_dev == live_dev) {
                *out_vs = pe.derived_vs;
                *out_ps = pe.derived_ps;
                ReleaseSRWLockExclusive(&lock_);
                return true;
            }
            if (pe.create_failed || pe.fail_status != DxbcStatus::Ok) {
                if (out_diag && diag_cap > 0u) {
                    std::snprintf(out_diag, diag_cap, "cached_fail(st=%u,cf=%d)",
                                  static_cast<unsigned>(pe.fail_status), pe.create_failed ? 1 : 0);
                }
                ReleaseSRWLockExclusive(&lock_);
                return false;
            }
        }
    }

    const VsEntry* vse = nullptr;
    for (const auto& e : vs_entries_) {
        if (e.orig_vs == orig_vs) { vse = &e; break; }
    }
    const PsEntry* pse = nullptr;
    for (const auto& e : ps_entries_) {
        if (e.orig_ps == orig_ps) { pse = &e; break; }
    }
    if (!vse || vse->orig_dxbc.empty() || !pse || pse->orig_dxbc.empty()) {
        if (out_diag && diag_cap > 0u) {
            std::snprintf(out_diag, diag_cap, "missing_capture(vs=%d/%zu ps=%d/%zu total_vs=%zu total_ps=%zu)",
                          vse ? 1 : 0, vse ? vse->orig_dxbc.size() : 0u,
                          pse ? 1 : 0, pse ? pse->orig_dxbc.size() : 0u,
                          vs_entries_.size(), ps_entries_.size());
        }
        ReleaseSRWLockExclusive(&lock_);
        return false;
    }

    std::vector<uint8_t> vs_copy = vse->orig_dxbc;
    std::vector<uint8_t> ps_copy = pse->orig_dxbc;
    ReleaseSRWLockExclusive(&lock_);

    VsRewriteResult vs_rw{};
    PsRewriteResult ps_rw{};
    DxbcStatus fail_st = DxbcStatus::ParseError;
    const bool rw_ok = rewrite_vs_ps_pair_for_rv2_scene(
        vs_copy.data(), vs_copy.size(),
        ps_copy.data(), ps_copy.size(),
        &vs_rw, &ps_rw, &fail_st);

    void* new_vs = nullptr;
    void* new_ps = nullptr;
    bool create_ok = false;
    HRESULT hr_vs = S_OK;
    HRESULT hr_ps = S_OK;
    if (rw_ok && !vs_rw.derived_dxbc.empty() && !ps_rw.derived_dxbc.empty()) {
        const auto* dev_vt = *reinterpret_cast<const detail_com::ComDeviceInstVtbl* const*>(live_dev);
        if (dev_vt && dev_vt->CreateVertexShader && dev_vt->CreatePixelShader) {
            hr_vs = dev_vt->CreateVertexShader(
                live_dev, vs_rw.derived_dxbc.data(), vs_rw.derived_dxbc.size(), nullptr, &new_vs);
            hr_ps = SUCCEEDED(hr_vs)
                ? dev_vt->CreatePixelShader(
                      live_dev, ps_rw.derived_dxbc.data(), ps_rw.derived_dxbc.size(), nullptr, &new_ps)
                : E_FAIL;
            if (SUCCEEDED(hr_vs) && SUCCEEDED(hr_ps) && new_vs && new_ps) {
                create_ok = true;
            } else {
                com_safe_release(new_vs);
                com_safe_release(new_ps);
                fail_st = DxbcStatus::ParseError;
            }
        }
    }
    if (!create_ok && out_diag && diag_cap > 0u) {
        std::snprintf(out_diag, diag_cap,
                      "rw_ok=%d fst=%u vs_st=%u ps_st=%u hr_vs=0x%08X hr_ps=0x%08X vs_sz=%zu->%zu ps_sz=%zu->%zu",
                      rw_ok ? 1 : 0,
                      static_cast<unsigned>(fail_st),
                      static_cast<unsigned>(vs_rw.status),
                      static_cast<unsigned>(ps_rw.status),
                      static_cast<unsigned>(hr_vs),
                      static_cast<unsigned>(hr_ps),
                      vs_copy.size(), vs_rw.derived_dxbc.size(),
                      ps_copy.size(), ps_rw.derived_dxbc.size());
    }

    AcquireSRWLockExclusive(&lock_);
    // Re-check if already inserted concurrently
    for (auto& pe : rv2_pair_entries_) {
        if (pe.orig_vs == orig_vs && pe.orig_ps == orig_ps) {
            if (pe.ok && pe.derived_vs && pe.derived_ps && pe.derived_dev == live_dev) {
                com_safe_release(new_vs);
                com_safe_release(new_ps);
                *out_vs = pe.derived_vs;
                *out_ps = pe.derived_ps;
                ReleaseSRWLockExclusive(&lock_);
                return true;
            }
            com_safe_release(pe.derived_vs);
            com_safe_release(pe.derived_ps);
            pe.derived_vs    = create_ok ? new_vs : nullptr;
            pe.derived_ps    = create_ok ? new_ps : nullptr;
            pe.derived_dev   = create_ok ? live_dev : nullptr;
            pe.inst_cb_slot  = 5u;
            pe.variant_id    = create_ok ? next_variant_id_++ : 0u;
            pe.fail_status   = create_ok ? DxbcStatus::Ok : fail_st;
            pe.ok            = create_ok;
            pe.create_failed = !create_ok;
            if (create_ok) {
                *out_vs = pe.derived_vs;
                *out_ps = pe.derived_ps;
            }
            ReleaseSRWLockExclusive(&lock_);
            return create_ok;
        }
    }

    PairEntry pe{};
    pe.orig_vs       = orig_vs;
    pe.orig_ps       = orig_ps;
    pe.derived_vs    = create_ok ? new_vs : nullptr;
    pe.derived_ps    = create_ok ? new_ps : nullptr;
    pe.derived_dev   = create_ok ? live_dev : nullptr;
    pe.inst_cb_slot  = 5u;
    pe.variant_id    = create_ok ? next_variant_id_++ : 0u;
    pe.fail_status   = create_ok ? DxbcStatus::Ok : fail_st;
    pe.ok            = create_ok;
    pe.create_failed = !create_ok;
    rv2_pair_entries_.push_back(pe);
    if (create_ok) {
        *out_vs = pe.derived_vs;
        *out_ps = pe.derived_ps;
    }
    ReleaseSRWLockExclusive(&lock_);
    return create_ok;
}

MeshInstanceStats MeshInstanceCore::stats() const noexcept {
    AcquireSRWLockShared(&lock_);
    MeshInstanceStats s       = stats_;
    ReleaseSRWLockShared(&lock_);
    s.enabled                 = enabled_flag_.load(std::memory_order_acquire);
    s.circuit_breaker_tripped = circuit_breaker_flag_.load(std::memory_order_acquire);
    return s;
}

// ============================================================================
// Live Stellaris v4.6.2 Shader Creation Capture Hooks
//   - 0x01eb6aa0: DX11_CreateVertexShader(master, prog, src)
//   - 0x01eb6c70: DX11_CreatePixelShader(master, prog, src)
//   - 0x01eb6540: DX11_CompileOrLoadShaderBytecode(src, profile, flags, out_blob)
// ============================================================================
namespace {

using FnCreateShader  = uint8_t (__fastcall*)(void* master, void* prog, const char* src);
using FnCompileShader = uint8_t (__fastcall*)(const char* src, const char* profile, uint32_t flags, void* out_blob);

struct SCompiledShaderBlob {
    void*          vtbl; // +0x00
    const uint8_t* data; // +0x08
    uint32_t       cap;  // +0x10
    uint32_t       size; // +0x14
};

struct LiveInstanceRuntime {
    bool            installed    = false;
    uint32_t        target_ver   = 0u;
    uint32_t        hooks_ok     = 0u;
    uint32_t        hooks_failed = 0u;
    FnCreateShader  orig_create_vs = nullptr;
    FnCreateShader  orig_create_ps = nullptr;
    FnCompileShader orig_compile   = nullptr;
    MeshInstanceCore core;
};

LiveInstanceRuntime g_inst_rt{};

struct TlsCaptureState {
    uint32_t             depth    = 0u;
    bool                 has_blob = false;
    std::vector<uint8_t> dxbc;
};

thread_local TlsCaptureState t_capture{};

inline bool read_pe_identity(uintptr_t base, uint32_t* out_ts, uint32_t* out_img_sz) noexcept {
    if (!mts_is_readable_range(base, 0x400u)) {
        return false;
    }
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 || dos->e_lfanew > 0x1000) {
        return false;
    }
    const uintptr_t nt_addr = base + static_cast<uintptr_t>(dos->e_lfanew);
    if (!mts_is_readable_range(nt_addr, sizeof(IMAGE_NT_HEADERS64))) {
        return false;
    }
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(nt_addr);
    if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        return false;
    }
    *out_ts     = nt->FileHeader.TimeDateStamp;
    *out_img_sz = nt->OptionalHeader.SizeOfImage;
    return true;
}

uint8_t __fastcall hk_CompileOrLoadShaderBytecode(
    const char* src,
    const char* profile,
    uint32_t    flags,
    void*       out_blob)
{
    const uint8_t ok = g_inst_rt.orig_compile(src, profile, flags, out_blob);
    if (ok != 0u && t_capture.depth > 0u && out_blob != nullptr) {
        const auto* blob = static_cast<const SCompiledShaderBlob*>(out_blob);
        if (blob->data != nullptr && blob->size >= 32u && blob->size <= 16u * 1024u * 1024u) {
            t_capture.dxbc.assign(blob->data, blob->data + blob->size);
            t_capture.has_blob = true;
        }
    }
    return ok;
}

uint8_t __fastcall hk_CreateVertexShader(void* master, void* prog, const char* src) {
    void* old_vs = nullptr;
    if (prog != nullptr) {
        old_vs = reinterpret_cast<void*>(
            mts::sdk::read_field<std::uintptr_t>(prog, SGfxShaderProgramLayout::kD3dVertexShaderOffset));
        if (old_vs != nullptr) {
            g_inst_rt.core.evict_vs(old_vs);
        }
    }

    t_capture.has_blob = false;
    t_capture.dxbc.clear();
    ++t_capture.depth;
    const uint8_t ok = g_inst_rt.orig_create_vs(master, prog, src);
    --t_capture.depth;

    if (ok != 0u && prog != nullptr && t_capture.has_blob) {
        void* new_vs = reinterpret_cast<void*>(
            mts::sdk::read_field<std::uintptr_t>(prog, SGfxShaderProgramLayout::kD3dVertexShaderOffset));
        if (new_vs != nullptr) {
            g_inst_rt.core.register_captured_vs(new_vs, t_capture.dxbc.data(), t_capture.dxbc.size());
        }
    }
    t_capture.has_blob = false;
    t_capture.dxbc.clear();
    return ok;
}

uint8_t __fastcall hk_CreatePixelShader(void* master, void* prog, const char* src) {
    void* old_ps = nullptr;
    if (prog != nullptr) {
        old_ps = reinterpret_cast<void*>(
            mts::sdk::read_field<std::uintptr_t>(prog, SGfxShaderProgramLayout::kD3dPixelShaderOffset));
        if (old_ps != nullptr) {
            g_inst_rt.core.evict_ps(old_ps);
        }
    }

    t_capture.has_blob = false;
    t_capture.dxbc.clear();
    ++t_capture.depth;
    const uint8_t ok = g_inst_rt.orig_create_ps(master, prog, src);
    --t_capture.depth;

    if (ok != 0u && prog != nullptr && t_capture.has_blob) {
        void* new_ps = reinterpret_cast<void*>(
            mts::sdk::read_field<std::uintptr_t>(prog, SGfxShaderProgramLayout::kD3dPixelShaderOffset));
        if (new_ps != nullptr) {
            g_inst_rt.core.register_captured_ps(new_ps, t_capture.dxbc.data(), t_capture.dxbc.size());
        }
    }
    t_capture.has_blob = false;
    t_capture.dxbc.clear();
    return ok;
}

} // namespace

MeshInstanceCore* get_live_mesh_instance_core() noexcept {
    return (g_inst_rt.installed && g_inst_rt.core.is_enabled()) ? &g_inst_rt.core : nullptr;
}

MeshInstanceCore* get_live_mesh_instance_capture_core() noexcept {
    return g_inst_rt.installed ? &g_inst_rt.core : nullptr;
}

MeshInstanceStats get_opt_mesh_instance_stats() noexcept {
    MeshInstanceStats s = g_inst_rt.core.stats();
    s.installed         = g_inst_rt.installed;
    s.target_version    = g_inst_rt.target_ver;
    s.hooks_ok          = g_inst_rt.hooks_ok;
    s.hooks_failed      = g_inst_rt.hooks_failed;
    return s;
}

OptModuleResult init_opt_mesh_instance(const MtContext& ctx) noexcept {
    OptModuleResult out{};
    out.name = "mesh_instance";

    g_inst_rt.installed    = false;
    g_inst_rt.target_ver   = 0u;
    g_inst_rt.hooks_ok     = 0u;
    g_inst_rt.hooks_failed = 0u;

    const bool enabled = mts_env_bool(L"MTS_OPT_MESH_INSTANCE", false);
    const bool rv2_capture =
        mts_env_bool(L"MTS_RV2_ENABLE", false) && mts_env_bool(L"MTS_RV2_GPUSCENE", false);
    if (!enabled && !rv2_capture) {
        g_inst_rt.core.configure(MeshInstanceConfig{});
        std::snprintf(out.summary, sizeof(out.summary), "disabled (MTS_OPT_MESH_INSTANCE=0)");
        return out;
    }
    out.enabled = enabled;

    uint32_t ts = 0u, img_sz = 0u;
    if (!read_pe_identity(ctx.exe_base, &ts, &img_sz)) {
        out.hooks_failed       = 1u;
        g_inst_rt.hooks_failed = 1u;
        std::snprintf(out.summary, sizeof(out.summary), "PE header unreadable");
        return out;
    }

    if (ts != kPeTimeDateStamp || img_sz != kPeSizeOfImage) {
        g_inst_rt.core.configure(MeshInstanceConfig{});
        std::snprintf(out.summary, sizeof(out.summary), "passthrough (ts=0x%08x sz=0x%08x)", ts, img_sz);
        return out;
    }
    g_inst_rt.target_ver = 462u;

    const bool verify_mode = mts_env_bool(L"MTS_OPT_MESH_INSTANCE_VERIFY", false);
    int ring_mb = mts_env_int(L"MTS_MESH_INSTANCE_RING_MB", 16);
    if (ring_mb < 1)  ring_mb = 1;
    if (ring_mb > 64) ring_mb = 64;

    int max_batch = mts_env_int(L"MTS_OPT_MESH_INSTANCE_MAX_BATCH", static_cast<int>(kMaxInstancesPerDraw));
    if (max_batch < 2)    max_batch = 2;
    if (max_batch > 1024) max_batch = 1024;

    int max_disc = mts_env_int(L"MTS_MESH_INSTANCE_MAX_DISCARDS", 8);
    if (max_disc < 1)  max_disc = 1;
    if (max_disc > 64) max_disc = 64;

    int verify_stride = mts_env_int(L"MTS_OPT_MESH_INSTANCE_VERIFY_STRIDE", 256);
    if (verify_stride < 1) verify_stride = 1;

    MeshInstanceConfig cfg{};
    cfg.enabled                    = enabled;
    cfg.verify_mode                = verify_mode;
    cfg.preferred_ring_bytes       = static_cast<uint32_t>(ring_mb) * 1024u * 1024u;
    cfg.min_ring_bytes             = 64u * 1024u;
    cfg.max_discards_per_frame     = static_cast<uint32_t>(max_disc);
    cfg.max_instances_per_draw     = static_cast<uint32_t>(max_batch);
    cfg.verify_gpu_readback_stride = static_cast<uint32_t>(verify_stride);
    g_inst_rt.core.configure(cfg);

    const HookTxMark tx = mts_hook_tx_begin();
    uint32_t ok = 0u, fail = 0u;

    if (mts_install_detour(
            "MeshInst_CreateVertexShader",
            ctx.exe_base + v462_rva::kCreateVertexShader,
            reinterpret_cast<void*>(&hk_CreateVertexShader),
            reinterpret_cast<void**>(&g_inst_rt.orig_create_vs),
            v462_rva::kSigCreateVertexShader,
            sizeof(v462_rva::kSigCreateVertexShader))) {
        ++ok;
    } else {
        ++fail;
    }

    if (fail == 0u && mts_install_detour(
            "MeshInst_CreatePixelShader",
            ctx.exe_base + v462_rva::kCreatePixelShader,
            reinterpret_cast<void*>(&hk_CreatePixelShader),
            reinterpret_cast<void**>(&g_inst_rt.orig_create_ps),
            v462_rva::kSigCreatePixelShader,
            sizeof(v462_rva::kSigCreatePixelShader))) {
        ++ok;
    } else if (fail == 0u) {
        ++fail;
    }

    if (fail == 0u && mts_install_detour(
            "MeshInst_CompileOrLoadBytecode",
            ctx.exe_base + v462_rva::kCompileOrLoadBytecode,
            reinterpret_cast<void*>(&hk_CompileOrLoadShaderBytecode),
            reinterpret_cast<void**>(&g_inst_rt.orig_compile),
            v462_rva::kSigCompileOrLoadBytecode,
            sizeof(v462_rva::kSigCompileOrLoadBytecode))) {
        ++ok;
    } else if (fail == 0u) {
        ++fail;
    }

    if (fail > 0u) {
        mts_hook_tx_rollback(tx);
        g_inst_rt.hooks_ok     = 0u;
        g_inst_rt.hooks_failed = fail;
        out.hooks_ok           = 0u;
        out.hooks_failed       = fail;
        std::snprintf(out.summary, sizeof(out.summary), "rolled back (%u hook failure)", fail);
        return out;
    }

    g_inst_rt.installed    = true;
    g_inst_rt.hooks_ok     = ok;
    g_inst_rt.hooks_failed = 0u;
    out.installed          = true;
    out.hooks_ok           = ok;
    out.hooks_failed       = 0u;
    std::snprintf(
        out.summary, sizeof(out.summary),
        "ring=%dMiB max_batch=%d verify=%d hooks=%u",
        ring_mb, max_batch, verify_mode ? 1 : 0, ok);
    return out;
}

void set_opt_mesh_instance_runtime_enabled(bool enabled) noexcept {
    if (g_inst_rt.installed) g_inst_rt.core.set_enabled(enabled);
}

bool is_opt_mesh_instance_runtime_enabled() noexcept {
    return g_inst_rt.installed && g_inst_rt.core.is_enabled();
}

bool is_opt_mesh_instance_installed() noexcept {
    return g_inst_rt.installed;
}

void shutdown_opt_mesh_instance(bool process_terminating) noexcept {
    if (!g_inst_rt.installed) {
        return;
    }
    g_inst_rt.core.shutdown(process_terminating);
    g_inst_rt.installed = false;
}

void append_opt_mesh_instance_json(char* buf, size_t buf_cap, size_t* pos) noexcept {
    if (!buf || !pos || buf_cap <= 1u || *pos >= buf_cap - 1u) {
        return;
    }
    const MeshInstanceStats s = get_opt_mesh_instance_stats();
    mts_json_appendf(
        buf, buf_cap, pos,
        "{"
        "\"enabled\": %s, "
        "\"installed\": %s, "
        "\"verify_mode\": %s, "
        "\"circuit_breaker_tripped\": %s, "
        "\"target_version\": %u, "
        "\"hooks_ok\": %u, "
        "\"hooks_failed\": %u, "
        "\"ring_capacity_bytes\": %u, "
        "\"ring_capacity_matrices\": %u, "
        "\"max_instances_per_draw\": %u, "
        "\"vs_captured\": %llu, "
        "\"ps_captured\": %llu, "
        "\"vs_evicted_on_recreate\": %llu, "
        "\"ps_evicted_on_recreate\": %llu, "
        "\"vs_derived_ok\": %llu, "
        "\"vs_derived_failed\": %llu, "
        "\"vs_rejected_no_cb1\": %llu, "
        "\"vs_rejected_already_inst\": %llu, "
        "\"vs_rejected_dyn_cb1\": %llu, "
        "\"vs_rejected_no_free_cb\": %llu, "
        "\"vs_rejected_parse\": %llu, "
        "\"vs_rejected_d3d_create\": %llu, "
        "\"ps_audited_safe\": %llu, "
        "\"ps_rejected_reads_world\": %llu, "
        "\"ps_rejected_dyn_cb1\": %llu, "
        "\"ps_rejected_parse\": %llu, "
        "\"vs_unknown_fallback\": %llu, "
        "\"ps_unknown_fallback\": %llu, "
        "\"pair_segment_hits\": %llu, "
        "\"pair_ok_ps_untouched\": %llu, "
        "\"pair_ok_vs_ps_derived\": %llu, "
        "\"pair_ps_derived_created\": %llu, "
        "\"pair_fail_vs_unknown\": %llu, "
        "\"pair_fail_ps_unknown\": %llu, "
        "\"pair_fail_vs_no_cb1\": %llu, "
        "\"pair_fail_vs_dyn_cb1\": %llu, "
        "\"pair_fail_vs_other\": %llu, "
        "\"pair_fail_ps_derive\": %llu, "
        "\"pair_fail_no_common_cb\": %llu, "
        "\"pair_fail_link_overflow\": %llu, "
        "\"pair_fail_d3d_create\": %llu, "
        "\"first_pair_fail_code\": %u, "
        "\"first_pair_fail_reason\": \"%s\", "
        "\"ring_map_no_overwrite\": %llu, "
        "\"ring_map_discard\": %llu, "
        "\"ring_uploads\": %llu, "
        "\"ring_matrices_uploaded\": %llu, "
        "\"ring_fallback_discard_cap\": %llu, "
        "\"ring_fallback_map_failure\": %llu, "
        "\"device_recreations\": %llu, "
        "\"device_lost_events\": %llu, "
        "\"inst_batches_emitted\": %llu, "
        "\"inst_instances_emitted\": %llu, "
        "\"inst_draws_saved\": %llu, "
        "\"inst_distinct_matrix_batches\": %llu, "
        "\"inst_max_count_seen\": %llu, "
        "\"inst_singletons_skipped\": %llu, "
        "\"verify_batches_checked\": %llu, "
        "\"verify_vs_cb_slot_checks\": %llu, "
        "\"verify_ps_cb_slot_checks\": %llu, "
        "\"verify_cpu_shadow_checks\": %llu, "
        "\"verify_gpu_staging_readbacks\": %llu, "
        "\"verify_tail_eq_checks\": %llu, "
        "\"verify_mismatches\": %llu"
        "}",
        s.enabled ? "true" : "false",
        s.installed ? "true" : "false",
        s.verify_mode ? "true" : "false",
        s.circuit_breaker_tripped ? "true" : "false",
        s.target_version,
        s.hooks_ok,
        s.hooks_failed,
        s.ring_capacity_bytes,
        s.ring_capacity_matrices,
        s.max_instances_per_draw,
        static_cast<unsigned long long>(s.vs_captured),
        static_cast<unsigned long long>(s.ps_captured),
        static_cast<unsigned long long>(s.vs_evicted_on_recreate),
        static_cast<unsigned long long>(s.ps_evicted_on_recreate),
        static_cast<unsigned long long>(s.vs_derived_ok),
        static_cast<unsigned long long>(s.vs_derived_failed),
        static_cast<unsigned long long>(s.vs_rejected_no_cb1),
        static_cast<unsigned long long>(s.vs_rejected_already_inst),
        static_cast<unsigned long long>(s.vs_rejected_dyn_cb1),
        static_cast<unsigned long long>(s.vs_rejected_no_free_cb),
        static_cast<unsigned long long>(s.vs_rejected_parse),
        static_cast<unsigned long long>(s.vs_rejected_d3d_create),
        static_cast<unsigned long long>(s.ps_audited_safe),
        static_cast<unsigned long long>(s.ps_rejected_reads_world),
        static_cast<unsigned long long>(s.ps_rejected_dyn_cb1),
        static_cast<unsigned long long>(s.ps_rejected_parse),
        static_cast<unsigned long long>(s.vs_unknown_fallback),
        static_cast<unsigned long long>(s.ps_unknown_fallback),
        static_cast<unsigned long long>(s.pair_segment_hits),
        static_cast<unsigned long long>(s.pair_ok_ps_untouched),
        static_cast<unsigned long long>(s.pair_ok_vs_ps_derived),
        static_cast<unsigned long long>(s.pair_ps_derived_created),
        static_cast<unsigned long long>(s.pair_fail_vs_unknown),
        static_cast<unsigned long long>(s.pair_fail_ps_unknown),
        static_cast<unsigned long long>(s.pair_fail_vs_no_cb1),
        static_cast<unsigned long long>(s.pair_fail_vs_dyn_cb1),
        static_cast<unsigned long long>(s.pair_fail_vs_other),
        static_cast<unsigned long long>(s.pair_fail_ps_derive),
        static_cast<unsigned long long>(s.pair_fail_no_common_cb),
        static_cast<unsigned long long>(s.pair_fail_link_overflow),
        static_cast<unsigned long long>(s.pair_fail_d3d_create),
        s.first_pair_fail_code,
        s.first_pair_fail_reason,
        static_cast<unsigned long long>(s.ring_map_no_overwrite),
        static_cast<unsigned long long>(s.ring_map_discard),
        static_cast<unsigned long long>(s.ring_uploads),
        static_cast<unsigned long long>(s.ring_matrices_uploaded),
        static_cast<unsigned long long>(s.ring_fallback_discard_cap),
        static_cast<unsigned long long>(s.ring_fallback_map_failure),
        static_cast<unsigned long long>(s.device_recreations),
        static_cast<unsigned long long>(s.device_lost_events),
        static_cast<unsigned long long>(s.inst_batches_emitted),
        static_cast<unsigned long long>(s.inst_instances_emitted),
        static_cast<unsigned long long>(s.inst_draws_saved),
        static_cast<unsigned long long>(s.inst_distinct_matrix_batches),
        static_cast<unsigned long long>(s.inst_max_count_seen),
        static_cast<unsigned long long>(s.inst_singletons_skipped),
        static_cast<unsigned long long>(s.verify_batches_checked),
        static_cast<unsigned long long>(s.verify_vs_cb_slot_checks),
        static_cast<unsigned long long>(s.verify_ps_cb_slot_checks),
        static_cast<unsigned long long>(s.verify_cpu_shadow_checks),
        static_cast<unsigned long long>(s.verify_gpu_staging_readbacks),
        static_cast<unsigned long long>(s.verify_tail_eq_checks),
        static_cast<unsigned long long>(s.verify_mismatches));
}

} // namespace mts::mesh_inst
