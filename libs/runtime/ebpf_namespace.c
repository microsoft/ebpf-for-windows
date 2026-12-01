// Copyright (c) eBPF for Windows contributors
// SPDX-License-Identifier: MIT

#include "ebpf_namespace.h"

void
ebpf_namespace_state_initialize(_Out_ ebpf_namespace_state_t* state)
{
    memset(state, 0, sizeof(*state));
}

void
ebpf_namespace_state_capture(_In_ const ebpf_namespace_state_t* state, _Out_ ebpf_request_context_t* context)
{
    context->namespace_id = state->namespace_id;
}

void
ebpf_namespace_state_set(_Inout_ ebpf_namespace_state_t* state, _In_ const GUID* namespace_id)
{
    state->namespace_id = *namespace_id;
}
