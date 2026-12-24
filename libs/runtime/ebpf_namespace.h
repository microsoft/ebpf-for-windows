// Copyright (c) eBPF for Windows contributors
// SPDX-License-Identifier: MIT
#pragma once

#include "ebpf_platform.h"

CXPLAT_EXTERN_C_BEGIN

typedef struct _ebpf_request_context
{
    GUID namespace_id;
} ebpf_request_context_t;

CXPLAT_EXTERN_C_END
