// Copyright (c) eBPF for Windows contributors
// SPDX-License-Identifier: MIT

// Build the exported definition instead of the header-only inline copy. ebpf_error.h keeps the
// inline copy by default so SDK/NuGet consumers of the header do not inherit a link dependency
// on a library that the package does not ship (review comment on PR #5771).
#define EBPF_RESULT_TO_NTSTATUS_NO_INLINE

#include "ebpf_result.h"

// Must be included last to avoid macro redefinition errors for ntstatus.
#include "ebpf_platform.h"
#include "ebpf_error.h"

/**
 * @brief Map an ebpf_result_t to a generic NTSTATUS code.
 *
 * This is the single exported definition of ebpf_result_to_ntstatus(). This translation unit
 * defines EBPF_RESULT_TO_NTSTATUS_NO_INLINE before including ebpf_error.h, so the header only
 * declares the prototype and __declspec(dllexport) on this definition exports the symbol when
 * linked into an image (ebpfcore.sys, the user mode test binaries, etc.) for consumers such as
 * extension drivers. All other translation units keep the header-only inline copy unless they
 * opt in to the exported symbol.
 *
 * @param[in] result ebpf_result_t to map.
 * @return The generic NTSTATUS code.
 */
__declspec(dllexport) NTSTATUS
ebpf_result_to_ntstatus(ebpf_result_t result)
{
    if (result < 0) {
        return (NTSTATUS)STATUS_UNSUCCESSFUL;
    }
    if (result >= ARRAYSIZE(_ebpf_result_mapping)) {
        return (NTSTATUS)STATUS_UNSUCCESSFUL;
    }
    return _ebpf_result_mapping[result];
}