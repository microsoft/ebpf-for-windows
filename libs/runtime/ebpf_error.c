// Copyright (c) eBPF for Windows contributors
// SPDX-License-Identifier: MIT

#include "ebpf_result.h"

// Must be included last to avoid macro redefinition errors for ntstatus.
#include "ebpf_platform.h"
#include "ebpf_error.h"

/**
 * @brief Map an ebpf_result_t to a generic NTSTATUS code.
 *
 * This is the single exported definition of ebpf_result_to_ntstatus(). The declaration in
 * include\ebpf_error.h carries __declspec(dllexport), so linking this translation unit into an
 * image (ebpfcore.sys, the user mode test binaries, etc.) exports the symbol for consumers such
 * as extension drivers.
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