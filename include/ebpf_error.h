// Copyright (c) eBPF for Windows contributors
// SPDX-License-Identifier: MIT

#pragma once

#include "ebpf_result.h"

typedef _Return_type_success_(return >= 0) LONG NTSTATUS;

// If status values are already defined, do not include ntstatus.h.
// This avoids macro redefinitions errors when ebpf_error.h is included in other files that include these status codes.
#ifndef STATUS_SUCCESS
#include <ntstatus.h>
#endif

#if !defined(_AMD64_)
#define _AMD64_
#endif

// Mapping from each eBPF result to NTSTATUS
// (and also show the Win32 error code that the NTSTATUS maps to).
// This should be consistent with win32_error_code_to_ebpf_result()
// in include\ebpf_utilities.h.
//
// The table below backs both directions of the conversion. The reverse mapping
// (_ntstatus_to_ebpf_result) is header-only. The forward mapping (ebpf_result_to_ntstatus) is
// header-only by default (so SDK/NuGet consumers that ship only this header plus ebpfapi.lib
// inherit no extra link dependency) and becomes an exported symbol from libs\runtime\ebpf_error.c
// when EBPF_RESULT_TO_NTSTATUS_NO_INLINE is defined before including this header, letting
// in-tree consumers such as extension drivers consume it from ebpfcore.sys instead of
// duplicating the mapping table.
static const NTSTATUS _ebpf_result_mapping[] = {
    /* EBPF_SUCCESS */ (NTSTATUS)STATUS_SUCCESS /* ERROR_SUCCESS */,
    /* EBPF_VERIFICATION_FAILED */ (NTSTATUS)STATUS_VERIFIER_STOP /* ERROR_VERIFIER_STOP */,
    /* EBPF_JIT_COMPILATION_FAILED */ (NTSTATUS)STATUS_NONE_MAPPED /* ERROR_NONE_MAPPED */,
    /* EBPF_PROGRAM_LOAD_FAILED */ (NTSTATUS)STATUS_GENERIC_COMMAND_FAILED /* ERROR_GENERIC_COMMAND_FAILED */,
    /* EBPF_INVALID_FD */ (NTSTATUS)STATUS_INVALID_HANDLE /* ERROR_INVALID_HANDLE */,
    /* EBPF_INVALID_OBJECT */ (NTSTATUS)STATUS_INVALID_DEVICE_REQUEST /* ERROR_INVALID_FUNCTION */,
    /* EBPF_INVALID_ARGUMENT */ (NTSTATUS)STATUS_INVALID_PARAMETER /* ERROR_INVALID_PARAMETER */,
    /* EBPF_OBJECT_NOT_FOUND */ (NTSTATUS)STATUS_OBJECT_PATH_NOT_FOUND /* ERROR_PATH_NOT_FOUND */,
    /* EBPF_OBJECT_ALREADY_EXISTS */ (NTSTATUS)STATUS_OBJECTID_EXISTS /* ERROR_OBJECT_ALREADY_EXISTS */,
    /* EBPF_FILE_NOT_FOUND */ (NTSTATUS)STATUS_NO_SUCH_FILE /* ERROR_FILE_NOT_FOUND */,
    /* EBPF_ALREADY_PINNED */ (NTSTATUS)STATUS_OBJECT_NAME_EXISTS /* ERROR_OBJECT_NAME_EXISTS */,
    /* EBPF_NOT_PINNED */ (NTSTATUS)STATUS_RESOURCE_NOT_OWNED /* ERROR_NOT_OWNER */,
    /* EBPF_NO_MEMORY */ (NTSTATUS)STATUS_NO_MEMORY /* ERROR_NOT_ENOUGH_MEMORY */,
    /* EBPF_PROGRAM_TOO_LARGE */ (NTSTATUS)STATUS_TOO_MANY_COMMANDS /* ERROR_TOO_MANY_CMDS */,
    /* EBPF_RPC_EXCEPTION */ (NTSTATUS)RPC_NT_CALL_FAILED /* RPC_S_CALL_FAILED */,
    /* EBPF_ALREADY_INITIALIZED */ (NTSTATUS)STATUS_ALREADY_INITIALIZED /* ERROR_ALREADY_INITIALIZED */,
    /* EBPF_ELF_PARSING_FAILED */ (NTSTATUS)STATUS_INVALID_IMAGE_FORMAT /* ERROR_BAD_EXE_FORMAT */,
    /* EBPF_FAILED */ (NTSTATUS)STATUS_UNSUCCESSFUL /* ERROR_GEN_FAILURE */,
    /* EBPF_OPERATION_NOT_SUPPORTED */ (NTSTATUS)STATUS_NOT_SUPPORTED /* ERROR_NOT_SUPPORTED */,
    /* EBPF_KEY_NOT_FOUND */ (NTSTATUS)STATUS_NOT_FOUND /* ERROR_NOT_FOUND */,
    /* EBPF_ACCESS_DENIED */ (NTSTATUS)STATUS_ACCESS_DENIED /* ERROR_ACCESS_DENIED */,
    /* EBPF_BLOCKED_BY_POLICY */ (NTSTATUS)STATUS_CONTENT_BLOCKED /* ERROR_CONTENT_BLOCKED */,
    /* EBPF_ARITHMETIC_OVERFLOW */ (NTSTATUS)STATUS_INTEGER_OVERFLOW /* ERROR_ARITHMETIC_OVERFLOW */,
    /* EBPF_EXTENSION_FAILED_TO_LOAD */ (NTSTATUS)STATUS_DRIVER_UNABLE_TO_LOAD /* ERROR_BAD_DRIVER */,
    /* EBPF_INSUFFICIENT_BUFFER */ (NTSTATUS)STATUS_BUFFER_OVERFLOW /* ERROR_MORE_DATA */,
    /* EBPF_NO_MORE_KEYS */ (NTSTATUS)STATUS_NO_MORE_MATCHES /* ERROR_NO_MORE_MATCHES */,
    /* EBPF_KEY_ALREADY_EXISTS */
    (NTSTATUS)STATUS_ALREADY_REGISTERED /* ERROR_INTERNAL_ERROR, but ought to be ERROR_ALREADY_REGISTERED */,
    /* EBPF_NO_MORE_TAIL_CALLS */ (NTSTATUS)STATUS_TOO_MANY_NODES /* ERROR_TOO_MANY_NAMES */,
    /* EBPF_PENDING */ (NTSTATUS)STATUS_PENDING /* ERROR_IO_PENDING */,
    /* EBPF_OUT_OF_SPACE */ (NTSTATUS)STATUS_INSUFFICIENT_RESOURCES /* ERROR_NO_SYSTEM_RESOURCES */,
    /* EBPF_CANCELED */ (NTSTATUS)STATUS_CANCELLED /* ERROR_OPERATION_ABORTED */,
    /* EBPF_INVALID_POINTER */ (NTSTATUS)STATUS_ACCESS_VIOLATION /* ERROR_NOACCESS */,
    /* EBPF_TIMEOUT */ (NTSTATUS)STATUS_TIMEOUT /* ERROR_TIMEOUT */,
    /* EBPF_STALE_ID */ (NTSTATUS)STATUS_INVALID_DEVICE_STATE /* ERROR_BAD_COMMAND */,
    /* EBPF_INVALID_STATE */ (NTSTATUS)STATUS_INVALID_STATE_TRANSITION /* ERROR_INVALID_STATE */,
};

static_assert(
    ARRAYSIZE(_ebpf_result_mapping) == EBPF_RESULT_COUNT, "_ebpf_result_mapping is out of sync with ebpf_result_t");

/**
 * @brief Map an ebpf_result_t to a generic NTSTATUS code.
 *
 * @param[in] result ebpf_result_t to map.
 * @return The generic NTSTATUS code.
 */
#ifndef EBPF_RESULT_TO_NTSTATUS_NO_INLINE
// Header-only fallback (default): source-compatible and link-free for SDK/NuGet consumers,
// which receive this header and ebpfapi.lib from the package but cannot link the platform
// static libraries.
static inline NTSTATUS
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
#else
// Opt-in declaration of the exported copy: define EBPF_RESULT_TO_NTSTATUS_NO_INLINE before
// including this header to consume the ebpf_result_to_ntstatus() symbol exported by the
// runtime (libs\runtime\ebpf_error.c, linked into ebpfcore.sys and the platform libraries)
// instead of compiling the inline copy above. Used by libs\runtime\ebpf_error.c itself.
#ifdef __cplusplus
extern "C"
{
#endif
    NTSTATUS
    ebpf_result_to_ntstatus(ebpf_result_t result);
#ifdef __cplusplus
}
#endif
#endif /* EBPF_RESULT_TO_NTSTATUS_NO_INLINE */

/**
 * @brief Map an NTSTATUS code to an ebpf_result_t.
 *
 * @param[in] status NTSTATUS code to map.
 * @return The corresponding ebpf_result_t.
 */
static inline ebpf_result_t
_ntstatus_to_ebpf_result(NTSTATUS status)
{
    switch (status) {
    case STATUS_SUCCESS:
        return EBPF_SUCCESS;
    case STATUS_VERIFIER_STOP:
        return EBPF_VERIFICATION_FAILED;
    case STATUS_NONE_MAPPED:
        return EBPF_JIT_COMPILATION_FAILED;
    case STATUS_GENERIC_COMMAND_FAILED:
        return EBPF_PROGRAM_LOAD_FAILED;
    case STATUS_INVALID_HANDLE:
        return EBPF_INVALID_FD;
    case STATUS_INVALID_DEVICE_REQUEST:
        return EBPF_INVALID_OBJECT;
    case STATUS_INVALID_PARAMETER:
        return EBPF_INVALID_ARGUMENT;
    case STATUS_OBJECT_PATH_NOT_FOUND:
        return EBPF_OBJECT_NOT_FOUND;
    case STATUS_OBJECTID_EXISTS:
        return EBPF_OBJECT_ALREADY_EXISTS;
    case STATUS_NO_SUCH_FILE:
        return EBPF_FILE_NOT_FOUND;
    case STATUS_OBJECT_NAME_EXISTS:
        return EBPF_ALREADY_PINNED;
    case STATUS_RESOURCE_NOT_OWNED:
        return EBPF_NOT_PINNED;
    case STATUS_NO_MEMORY:
        return EBPF_NO_MEMORY;
    case STATUS_TOO_MANY_COMMANDS:
        return EBPF_PROGRAM_TOO_LARGE;
    case RPC_NT_CALL_FAILED:
        return EBPF_RPC_EXCEPTION;
    case STATUS_ALREADY_INITIALIZED:
        return EBPF_ALREADY_INITIALIZED;
    case STATUS_INVALID_IMAGE_FORMAT:
        return EBPF_ELF_PARSING_FAILED;
    case STATUS_UNSUCCESSFUL:
        return EBPF_FAILED;
    case STATUS_NOT_SUPPORTED:
        return EBPF_OPERATION_NOT_SUPPORTED;
    case STATUS_NOT_FOUND:
        return EBPF_KEY_NOT_FOUND;
    case STATUS_ACCESS_DENIED:
        return EBPF_ACCESS_DENIED;
    case STATUS_CONTENT_BLOCKED:
        return EBPF_BLOCKED_BY_POLICY;
    case STATUS_INTEGER_OVERFLOW:
        return EBPF_ARITHMETIC_OVERFLOW;
    case STATUS_DRIVER_UNABLE_TO_LOAD:
        return EBPF_EXTENSION_FAILED_TO_LOAD;
    case STATUS_BUFFER_OVERFLOW:
        return EBPF_INSUFFICIENT_BUFFER;
    case STATUS_NO_MORE_MATCHES:
        return EBPF_NO_MORE_KEYS;
    case STATUS_ALREADY_REGISTERED:
        return EBPF_KEY_ALREADY_EXISTS;
    case STATUS_TOO_MANY_NODES:
        return EBPF_NO_MORE_TAIL_CALLS;
    case STATUS_PENDING:
        return EBPF_PENDING;
    case STATUS_INSUFFICIENT_RESOURCES:
        return EBPF_OUT_OF_SPACE;
    case STATUS_CANCELLED:
        return EBPF_CANCELED;
    case STATUS_ACCESS_VIOLATION:
        return EBPF_INVALID_POINTER;
    case STATUS_TIMEOUT:
        return EBPF_TIMEOUT;
    case STATUS_INVALID_DEVICE_STATE:
        return EBPF_STALE_ID;
    case STATUS_INVALID_STATE_TRANSITION:
        return EBPF_INVALID_STATE;
    default:
        return EBPF_FAILED;
    }
}