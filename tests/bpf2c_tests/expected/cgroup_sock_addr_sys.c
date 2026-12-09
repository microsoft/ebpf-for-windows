// Copyright (c) eBPF for Windows contributors
// SPDX-License-Identifier: MIT

// Do not alter this generated file.
// This file was generated from cgroup_sock_addr.o

#define NO_CRT
#include "bpf2c.h"

#include <guiddef.h>
#include <wdm.h>
#include <wsk.h>

DRIVER_INITIALIZE DriverEntry;
DRIVER_UNLOAD DriverUnload;
RTL_QUERY_REGISTRY_ROUTINE static _bpf2c_query_registry_routine;

#define metadata_table cgroup_sock_addr##_metadata_table

static GUID _bpf2c_npi_id = {/* c847aac8-a6f2-4b53-aea3-f4a94b9a80cb */
                             0xc847aac8,
                             0xa6f2,
                             0x4b53,
                             {0xae, 0xa3, 0xf4, 0xa9, 0x4b, 0x9a, 0x80, 0xcb}};
static NPI_MODULEID _bpf2c_module_id = {sizeof(_bpf2c_module_id), MIT_GUID, {0}};
static HANDLE _bpf2c_nmr_client_handle;
static HANDLE _bpf2c_nmr_provider_handle;
extern metadata_table_t metadata_table;

static NTSTATUS
_bpf2c_npi_client_attach_provider(
    _In_ HANDLE nmr_binding_handle,
    _In_ void* client_context,
    _In_ const NPI_REGISTRATION_INSTANCE* provider_registration_instance);

static NTSTATUS
_bpf2c_npi_client_detach_provider(_In_ void* client_binding_context);

static const NPI_CLIENT_CHARACTERISTICS _bpf2c_npi_client_characteristics = {
    0,                                  // Version
    sizeof(NPI_CLIENT_CHARACTERISTICS), // Length
    _bpf2c_npi_client_attach_provider,
    _bpf2c_npi_client_detach_provider,
    NULL,
    {0,                                 // Version
     sizeof(NPI_REGISTRATION_INSTANCE), // Length
     &_bpf2c_npi_id,
     &_bpf2c_module_id,
     0,
     NULL}};

static NTSTATUS
_bpf2c_query_npi_module_id(
    _In_ const wchar_t* value_name,
    unsigned long value_type,
    _In_ const void* value_data,
    unsigned long value_length,
    _Inout_ void* context,
    _Inout_ void* entry_context)
{
    UNREFERENCED_PARAMETER(value_name);
    UNREFERENCED_PARAMETER(context);
    UNREFERENCED_PARAMETER(entry_context);

    if (value_type != REG_BINARY) {
        return STATUS_INVALID_PARAMETER;
    }
    if (value_length != sizeof(_bpf2c_module_id.Guid)) {
        return STATUS_INVALID_PARAMETER;
    }

    memcpy(&_bpf2c_module_id.Guid, value_data, value_length);
    return STATUS_SUCCESS;
}

NTSTATUS
DriverEntry(_In_ DRIVER_OBJECT* driver_object, _In_ UNICODE_STRING* registry_path)
{
    NTSTATUS status;
    RTL_QUERY_REGISTRY_TABLE query_table[] = {
        {
            NULL,                      // Query routine
            RTL_QUERY_REGISTRY_SUBKEY, // Flags
            L"Parameters",             // Name
            NULL,                      // Entry context
            REG_NONE,                  // Default type
            NULL,                      // Default data
            0,                         // Default length
        },
        {
            _bpf2c_query_npi_module_id,  // Query routine
            RTL_QUERY_REGISTRY_REQUIRED, // Flags
            L"NpiModuleId",              // Name
            NULL,                        // Entry context
            REG_NONE,                    // Default type
            NULL,                        // Default data
            0,                           // Default length
        },
        {0}};

    status = RtlQueryRegistryValues(RTL_REGISTRY_ABSOLUTE, registry_path->Buffer, query_table, NULL, NULL);
    if (!NT_SUCCESS(status)) {
        goto Exit;
    }

    status = NmrRegisterClient(&_bpf2c_npi_client_characteristics, NULL, &_bpf2c_nmr_client_handle);

Exit:
    if (NT_SUCCESS(status)) {
        driver_object->DriverUnload = DriverUnload;
    }

    return status;
}

void
DriverUnload(_In_ DRIVER_OBJECT* driver_object)
{
    NTSTATUS status = NmrDeregisterClient(_bpf2c_nmr_client_handle);
    if (status == STATUS_PENDING) {
        NmrWaitForClientDeregisterComplete(_bpf2c_nmr_client_handle);
    }
    UNREFERENCED_PARAMETER(driver_object);
}

static NTSTATUS
_bpf2c_npi_client_attach_provider(
    _In_ HANDLE nmr_binding_handle,
    _In_ void* client_context,
    _In_ const NPI_REGISTRATION_INSTANCE* provider_registration_instance)
{
    NTSTATUS status = STATUS_SUCCESS;
    void* provider_binding_context = NULL;
    void* provider_dispatch_table = NULL;

    UNREFERENCED_PARAMETER(client_context);
    UNREFERENCED_PARAMETER(provider_registration_instance);

    if (_bpf2c_nmr_provider_handle != NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    status = NmrClientAttachProvider(
        nmr_binding_handle, client_context, &metadata_table, &provider_binding_context, &provider_dispatch_table);
    if (status != STATUS_SUCCESS) {
        goto Done;
    }
    _bpf2c_nmr_provider_handle = nmr_binding_handle;

Done:
    return status;
}

static NTSTATUS
_bpf2c_npi_client_detach_provider(_In_ void* client_binding_context)
{
    _bpf2c_nmr_provider_handle = NULL;
    UNREFERENCED_PARAMETER(client_binding_context);
    return STATUS_SUCCESS;
}

#include "bpf2c.h"
#include "ebpf_version.h"

static void
_get_hash(_Outptr_result_buffer_maybenull_(*size) const uint8_t** hash, _Out_ size_t* size)
{
    *hash = NULL;
    *size = 0;
}

#pragma data_seg(push, "maps")
static map_entry_t _maps[] = {
    {
     {0, 0},
     {
         1,                               // Current Version.
         84,                              // Struct size up to the last field.
         88,                              // Total struct size including padding.
     },
     {
         BPF_MAP_TYPE_HASH,               // Type of map.
         56,                              // Size in bytes of a map key.
         4,                               // Size in bytes of a map value.
         1,                               // Maximum number of entries allowed in the map.
         0,                               // Inner map index.
         LIBBPF_PIN_NONE,                 // Pinning type for the map.
         19,                              // Identifier for a map template.
         0,                               // The id of the inner map template.
     },
     "egress_connection_policy_map",  // Map name.
     0,                               // Map creation flags.
    },
    {
     {0, 0},
     {
         1,                                // Current Version.
         84,                               // Struct size up to the last field.
         88,                               // Total struct size including padding.
     },
     {
         BPF_MAP_TYPE_HASH,                // Type of map.
         56,                               // Size in bytes of a map key.
         4,                                // Size in bytes of a map value.
         1,                                // Maximum number of entries allowed in the map.
         0,                                // Inner map index.
         LIBBPF_PIN_NONE,                  // Pinning type for the map.
         21,                               // Identifier for a map template.
         0,                                // The id of the inner map template.
     },
     "ingress_connection_policy_map",  // Map name.
     0,                                // Map creation flags.
    },
    {
     {0, 0},
     {
         1,                               // Current Version.
         84,                              // Struct size up to the last field.
         88,                              // Total struct size including padding.
     },
     {
         BPF_MAP_TYPE_HASH,               // Type of map.
         56,                              // Size in bytes of a map key.
         4,                               // Size in bytes of a map value.
         1,                               // Maximum number of entries allowed in the map.
         0,                               // Inner map index.
         LIBBPF_PIN_NONE,                 // Pinning type for the map.
         23,                              // Identifier for a map template.
         0,                               // The id of the inner map template.
     },
     "listen_connection_policy_map",  // Map name.
     0,                               // Map creation flags.
    },
    {
     {0, 0},
     {
         1,                    // Current Version.
         84,                   // Struct size up to the last field.
         88,                   // Total struct size including padding.
     },
     {
         BPF_MAP_TYPE_HASH,    // Type of map.
         56,                   // Size in bytes of a map key.
         8,                    // Size in bytes of a map value.
         1000,                 // Maximum number of entries allowed in the map.
         0,                    // Inner map index.
         LIBBPF_PIN_NONE,      // Pinning type for the map.
         28,                   // Identifier for a map template.
         0,                    // The id of the inner map template.
     },
     "socket_cookie_map",  // Map name.
     0,                    // Map creation flags.
    },
};
#pragma data_seg(pop)

static void
_get_maps(_Outptr_result_buffer_maybenull_(*count) map_entry_t** maps, _Out_ size_t* count)
{
    *maps = _maps;
    *count = 4;
}

static void
_get_global_variable_sections(
    _Outptr_result_buffer_maybenull_(*count) global_variable_section_info_t** global_variable_sections,
    _Out_ size_t* count)
{
    *global_variable_sections = NULL;
    *count = 0;
}

static helper_function_entry_t authorize_connect4_helpers[] = {
    {
     {1, 40, 40}, // Version header.
     1,
     "helper_id_1",
    },
    {
     {1, 40, 40}, // Version header.
     26,
     "helper_id_26",
    },
    {
     {1, 40, 40}, // Version header.
     2,
     "helper_id_2",
    },
};

static GUID authorize_connect4_program_type_guid = {
    0x92ec8e39, 0xaeec, 0x11ec, {0x9a, 0x30, 0x18, 0x60, 0x24, 0x89, 0xbe, 0xee}};
static GUID authorize_connect4_attach_type_guid = {
    0xa82e37b1, 0xaee7, 0x11ec, {0x9a, 0x30, 0x18, 0x60, 0x24, 0x89, 0xbe, 0xee}};
static uint16_t authorize_connect4_maps[] = {
    0,
    3,
};

#pragma code_seg(push, "cgroup~8")
static uint64_t
authorize_connect4(void* context, const program_runtime_context_t* runtime_context)
#line 123 "sample/cgroup_sock_addr.c"
{
#line 123 "sample/cgroup_sock_addr.c"
    // Prologue.
#line 123 "sample/cgroup_sock_addr.c"
    uint64_t stack[(UBPF_STACK_SIZE + 7) / 8];
#line 123 "sample/cgroup_sock_addr.c"
    register uint64_t r0 = 0;
#line 123 "sample/cgroup_sock_addr.c"
    register uint64_t r1 = 0;
#line 123 "sample/cgroup_sock_addr.c"
    register uint64_t r2 = 0;
#line 123 "sample/cgroup_sock_addr.c"
    register uint64_t r3 = 0;
#line 123 "sample/cgroup_sock_addr.c"
    register uint64_t r4 = 0;
#line 123 "sample/cgroup_sock_addr.c"
    register uint64_t r5 = 0;
#line 123 "sample/cgroup_sock_addr.c"
    register uint64_t r6 = 0;
#line 123 "sample/cgroup_sock_addr.c"
    register uint64_t r7 = 0;
#line 123 "sample/cgroup_sock_addr.c"
    register uint64_t r10 = 0;

#line 123 "sample/cgroup_sock_addr.c"
    r1 = (uintptr_t)context;
#line 123 "sample/cgroup_sock_addr.c"
    r10 = (uintptr_t)((uint8_t*)stack + sizeof(stack));

    // EBPF_OP_MOV64_REG pc=0 dst=r6 src=r1 offset=0 imm=0
#line 123 "sample/cgroup_sock_addr.c"
    r6 = r1;
    // EBPF_OP_MOV64_IMM pc=1 dst=r1 src=r0 offset=0 imm=0
#line 123 "sample/cgroup_sock_addr.c"
    r1 = IMMEDIATE(0);
    // EBPF_OP_STXDW pc=2 dst=r10 src=r1 offset=-16 imm=0
#line 59 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_64(r10, (uint64_t)r1, OFFSET(-16));
    // EBPF_OP_STXDW pc=3 dst=r10 src=r1 offset=-24 imm=0
#line 59 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_64(r10, (uint64_t)r1, OFFSET(-24));
    // EBPF_OP_STXDW pc=4 dst=r10 src=r1 offset=-32 imm=0
#line 59 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_64(r10, (uint64_t)r1, OFFSET(-32));
    // EBPF_OP_STXDW pc=5 dst=r10 src=r1 offset=-40 imm=0
#line 59 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_64(r10, (uint64_t)r1, OFFSET(-40));
    // EBPF_OP_STXDW pc=6 dst=r10 src=r1 offset=-48 imm=0
#line 59 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_64(r10, (uint64_t)r1, OFFSET(-48));
    // EBPF_OP_STXDW pc=7 dst=r10 src=r1 offset=-56 imm=0
#line 59 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_64(r10, (uint64_t)r1, OFFSET(-56));
    // EBPF_OP_STXDW pc=8 dst=r10 src=r1 offset=-64 imm=0
#line 59 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_64(r10, (uint64_t)r1, OFFSET(-64));
    // EBPF_OP_LDXW pc=9 dst=r1 src=r6 offset=24 imm=0
#line 62 "sample/cgroup_sock_addr.c"
    READ_ONCE_32(r1, r6, OFFSET(24));
    // EBPF_OP_STXW pc=10 dst=r10 src=r1 offset=-44 imm=0
#line 62 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_32(r10, (uint32_t)r1, OFFSET(-44));
    // EBPF_OP_LDXH pc=11 dst=r1 src=r6 offset=40 imm=0
#line 63 "sample/cgroup_sock_addr.c"
    READ_ONCE_16(r1, r6, OFFSET(40));
    // EBPF_OP_STXH pc=12 dst=r10 src=r1 offset=-28 imm=0
#line 63 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_16(r10, (uint16_t)r1, OFFSET(-28));
    // EBPF_OP_LDXW pc=13 dst=r1 src=r6 offset=44 imm=0
#line 64 "sample/cgroup_sock_addr.c"
    READ_ONCE_32(r1, r6, OFFSET(44));
    // EBPF_OP_STXW pc=14 dst=r10 src=r1 offset=-24 imm=0
#line 64 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_32(r10, (uint32_t)r1, OFFSET(-24));
    // EBPF_OP_MOV64_REG pc=15 dst=r2 src=r10 offset=0 imm=0
#line 64 "sample/cgroup_sock_addr.c"
    r2 = r10;
    // EBPF_OP_ADD64_IMM pc=16 dst=r2 src=r0 offset=0 imm=-64
#line 64 "sample/cgroup_sock_addr.c"
    r2 += IMMEDIATE(-64);
    // EBPF_OP_LDDW pc=17 dst=r1 src=r1 offset=0 imm=1
#line 66 "sample/cgroup_sock_addr.c"
    r1 = POINTER(runtime_context->map_data[0].address);
    // EBPF_OP_CALL pc=19 dst=r0 src=r0 offset=0 imm=1
#line 66 "sample/cgroup_sock_addr.c"
    r0 = runtime_context->helper_data[0].address(r1, r2, r3, r4, r5, context);
    // EBPF_OP_MOV64_REG pc=20 dst=r7 src=r0 offset=0 imm=0
#line 66 "sample/cgroup_sock_addr.c"
    r7 = r0;
    // EBPF_OP_MOV64_IMM pc=21 dst=r0 src=r0 offset=0 imm=1
#line 66 "sample/cgroup_sock_addr.c"
    r0 = IMMEDIATE(1);
    // EBPF_OP_JEQ_IMM pc=22 dst=r7 src=r0 offset=12 imm=0
#line 67 "sample/cgroup_sock_addr.c"
    if (r7 == IMMEDIATE(0)) {
#line 67 "sample/cgroup_sock_addr.c"
        goto label_1;
#line 67 "sample/cgroup_sock_addr.c"
    }
    // EBPF_OP_MOV64_REG pc=23 dst=r1 src=r6 offset=0 imm=0
#line 52 "sample/cgroup_sock_addr.c"
    r1 = r6;
    // EBPF_OP_CALL pc=24 dst=r0 src=r0 offset=0 imm=26
#line 52 "sample/cgroup_sock_addr.c"
    r0 = runtime_context->helper_data[1].address(r1, r2, r3, r4, r5, context);
#line 52 "sample/cgroup_sock_addr.c"
    PreFetchCacheLine(PF_TEMPORAL_LEVEL_1, runtime_context->map_data[3].address);
    // EBPF_OP_STXDW pc=25 dst=r10 src=r0 offset=-8 imm=0
#line 52 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_64(r10, (uint64_t)r0, OFFSET(-8));
    // EBPF_OP_MOV64_REG pc=26 dst=r2 src=r10 offset=0 imm=0
#line 52 "sample/cgroup_sock_addr.c"
    r2 = r10;
    // EBPF_OP_ADD64_IMM pc=27 dst=r2 src=r0 offset=0 imm=-64
#line 52 "sample/cgroup_sock_addr.c"
    r2 += IMMEDIATE(-64);
    // EBPF_OP_MOV64_REG pc=28 dst=r3 src=r10 offset=0 imm=0
#line 52 "sample/cgroup_sock_addr.c"
    r3 = r10;
    // EBPF_OP_ADD64_IMM pc=29 dst=r3 src=r0 offset=0 imm=-8
#line 52 "sample/cgroup_sock_addr.c"
    r3 += IMMEDIATE(-8);
    // EBPF_OP_LDDW pc=30 dst=r1 src=r1 offset=0 imm=4
#line 53 "sample/cgroup_sock_addr.c"
    r1 = POINTER(runtime_context->map_data[3].address);
    // EBPF_OP_MOV64_IMM pc=32 dst=r4 src=r0 offset=0 imm=0
#line 53 "sample/cgroup_sock_addr.c"
    r4 = IMMEDIATE(0);
    // EBPF_OP_CALL pc=33 dst=r0 src=r0 offset=0 imm=2
#line 53 "sample/cgroup_sock_addr.c"
    r0 = runtime_context->helper_data[2].address(r1, r2, r3, r4, r5, context);
    // EBPF_OP_LDXW pc=34 dst=r0 src=r7 offset=0 imm=0
#line 71 "sample/cgroup_sock_addr.c"
    READ_ONCE_32(r0, r7, OFFSET(0));
label_1:
    // EBPF_OP_EXIT pc=35 dst=r0 src=r0 offset=0 imm=0
#line 125 "sample/cgroup_sock_addr.c"
    return r0;
#line 123 "sample/cgroup_sock_addr.c"
}
#pragma code_seg(pop)
#line __LINE__ __FILE__

static helper_function_entry_t authorize_connect6_helpers[] = {
    {
     {1, 40, 40}, // Version header.
     1,
     "helper_id_1",
    },
    {
     {1, 40, 40}, // Version header.
     26,
     "helper_id_26",
    },
    {
     {1, 40, 40}, // Version header.
     2,
     "helper_id_2",
    },
};

static GUID authorize_connect6_program_type_guid = {
    0x92ec8e39, 0xaeec, 0x11ec, {0x9a, 0x30, 0x18, 0x60, 0x24, 0x89, 0xbe, 0xee}};
static GUID authorize_connect6_attach_type_guid = {
    0xa82e37b2, 0xaee7, 0x11ec, {0x9a, 0x30, 0x18, 0x60, 0x24, 0x89, 0xbe, 0xee}};
static uint16_t authorize_connect6_maps[] = {
    0,
    3,
};

#pragma code_seg(push, "cgroup~7")
static uint64_t
authorize_connect6(void* context, const program_runtime_context_t* runtime_context)
#line 130 "sample/cgroup_sock_addr.c"
{
#line 130 "sample/cgroup_sock_addr.c"
    // Prologue.
#line 130 "sample/cgroup_sock_addr.c"
    uint64_t stack[(UBPF_STACK_SIZE + 7) / 8];
#line 130 "sample/cgroup_sock_addr.c"
    register uint64_t r0 = 0;
#line 130 "sample/cgroup_sock_addr.c"
    register uint64_t r1 = 0;
#line 130 "sample/cgroup_sock_addr.c"
    register uint64_t r2 = 0;
#line 130 "sample/cgroup_sock_addr.c"
    register uint64_t r3 = 0;
#line 130 "sample/cgroup_sock_addr.c"
    register uint64_t r4 = 0;
#line 130 "sample/cgroup_sock_addr.c"
    register uint64_t r5 = 0;
#line 130 "sample/cgroup_sock_addr.c"
    register uint64_t r6 = 0;
#line 130 "sample/cgroup_sock_addr.c"
    register uint64_t r7 = 0;
#line 130 "sample/cgroup_sock_addr.c"
    register uint64_t r10 = 0;

#line 130 "sample/cgroup_sock_addr.c"
    r1 = (uintptr_t)context;
#line 130 "sample/cgroup_sock_addr.c"
    r10 = (uintptr_t)((uint8_t*)stack + sizeof(stack));

    // EBPF_OP_MOV64_REG pc=0 dst=r6 src=r1 offset=0 imm=0
#line 130 "sample/cgroup_sock_addr.c"
    r6 = r1;
    // EBPF_OP_MOV64_IMM pc=1 dst=r1 src=r0 offset=0 imm=0
#line 130 "sample/cgroup_sock_addr.c"
    r1 = IMMEDIATE(0);
    // EBPF_OP_STXDW pc=2 dst=r10 src=r1 offset=-16 imm=0
#line 77 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_64(r10, (uint64_t)r1, OFFSET(-16));
    // EBPF_OP_STXDW pc=3 dst=r10 src=r1 offset=-24 imm=0
#line 77 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_64(r10, (uint64_t)r1, OFFSET(-24));
    // EBPF_OP_STXDW pc=4 dst=r10 src=r1 offset=-32 imm=0
#line 77 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_64(r10, (uint64_t)r1, OFFSET(-32));
    // EBPF_OP_STXDW pc=5 dst=r10 src=r1 offset=-40 imm=0
#line 77 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_64(r10, (uint64_t)r1, OFFSET(-40));
    // EBPF_OP_STXDW pc=6 dst=r10 src=r1 offset=-48 imm=0
#line 77 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_64(r10, (uint64_t)r1, OFFSET(-48));
    // EBPF_OP_STXDW pc=7 dst=r10 src=r1 offset=-56 imm=0
#line 77 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_64(r10, (uint64_t)r1, OFFSET(-56));
    // EBPF_OP_STXDW pc=8 dst=r10 src=r1 offset=-64 imm=0
#line 77 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_64(r10, (uint64_t)r1, OFFSET(-64));
    // EBPF_OP_LDXW pc=9 dst=r1 src=r6 offset=24 imm=0
#line 79 "sample/cgroup_sock_addr.c"
    READ_ONCE_32(r1, r6, OFFSET(24));
    // EBPF_OP_STXW pc=10 dst=r10 src=r1 offset=-44 imm=0
#line 79 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_32(r10, (uint32_t)r1, OFFSET(-44));
    // EBPF_OP_LDXW pc=11 dst=r1 src=r6 offset=28 imm=0
#line 79 "sample/cgroup_sock_addr.c"
    READ_ONCE_32(r1, r6, OFFSET(28));
    // EBPF_OP_STXW pc=12 dst=r10 src=r1 offset=-40 imm=0
#line 79 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_32(r10, (uint32_t)r1, OFFSET(-40));
    // EBPF_OP_LDXW pc=13 dst=r1 src=r6 offset=32 imm=0
#line 79 "sample/cgroup_sock_addr.c"
    READ_ONCE_32(r1, r6, OFFSET(32));
    // EBPF_OP_STXW pc=14 dst=r10 src=r1 offset=-36 imm=0
#line 79 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_32(r10, (uint32_t)r1, OFFSET(-36));
    // EBPF_OP_LDXW pc=15 dst=r1 src=r6 offset=36 imm=0
#line 79 "sample/cgroup_sock_addr.c"
    READ_ONCE_32(r1, r6, OFFSET(36));
    // EBPF_OP_STXW pc=16 dst=r10 src=r1 offset=-32 imm=0
#line 79 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_32(r10, (uint32_t)r1, OFFSET(-32));
    // EBPF_OP_LDXH pc=17 dst=r1 src=r6 offset=40 imm=0
#line 80 "sample/cgroup_sock_addr.c"
    READ_ONCE_16(r1, r6, OFFSET(40));
    // EBPF_OP_STXH pc=18 dst=r10 src=r1 offset=-28 imm=0
#line 80 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_16(r10, (uint16_t)r1, OFFSET(-28));
    // EBPF_OP_LDXW pc=19 dst=r1 src=r6 offset=44 imm=0
#line 81 "sample/cgroup_sock_addr.c"
    READ_ONCE_32(r1, r6, OFFSET(44));
    // EBPF_OP_STXW pc=20 dst=r10 src=r1 offset=-24 imm=0
#line 81 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_32(r10, (uint32_t)r1, OFFSET(-24));
    // EBPF_OP_MOV64_REG pc=21 dst=r2 src=r10 offset=0 imm=0
#line 81 "sample/cgroup_sock_addr.c"
    r2 = r10;
    // EBPF_OP_ADD64_IMM pc=22 dst=r2 src=r0 offset=0 imm=-64
#line 81 "sample/cgroup_sock_addr.c"
    r2 += IMMEDIATE(-64);
    // EBPF_OP_LDDW pc=23 dst=r1 src=r1 offset=0 imm=1
#line 83 "sample/cgroup_sock_addr.c"
    r1 = POINTER(runtime_context->map_data[0].address);
    // EBPF_OP_CALL pc=25 dst=r0 src=r0 offset=0 imm=1
#line 83 "sample/cgroup_sock_addr.c"
    r0 = runtime_context->helper_data[0].address(r1, r2, r3, r4, r5, context);
    // EBPF_OP_MOV64_REG pc=26 dst=r7 src=r0 offset=0 imm=0
#line 83 "sample/cgroup_sock_addr.c"
    r7 = r0;
    // EBPF_OP_MOV64_IMM pc=27 dst=r0 src=r0 offset=0 imm=1
#line 83 "sample/cgroup_sock_addr.c"
    r0 = IMMEDIATE(1);
    // EBPF_OP_JEQ_IMM pc=28 dst=r7 src=r0 offset=12 imm=0
#line 84 "sample/cgroup_sock_addr.c"
    if (r7 == IMMEDIATE(0)) {
#line 84 "sample/cgroup_sock_addr.c"
        goto label_1;
#line 84 "sample/cgroup_sock_addr.c"
    }
    // EBPF_OP_MOV64_REG pc=29 dst=r1 src=r6 offset=0 imm=0
#line 52 "sample/cgroup_sock_addr.c"
    r1 = r6;
    // EBPF_OP_CALL pc=30 dst=r0 src=r0 offset=0 imm=26
#line 52 "sample/cgroup_sock_addr.c"
    r0 = runtime_context->helper_data[1].address(r1, r2, r3, r4, r5, context);
#line 52 "sample/cgroup_sock_addr.c"
    PreFetchCacheLine(PF_TEMPORAL_LEVEL_1, runtime_context->map_data[3].address);
    // EBPF_OP_STXDW pc=31 dst=r10 src=r0 offset=-8 imm=0
#line 52 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_64(r10, (uint64_t)r0, OFFSET(-8));
    // EBPF_OP_MOV64_REG pc=32 dst=r2 src=r10 offset=0 imm=0
#line 52 "sample/cgroup_sock_addr.c"
    r2 = r10;
    // EBPF_OP_ADD64_IMM pc=33 dst=r2 src=r0 offset=0 imm=-64
#line 52 "sample/cgroup_sock_addr.c"
    r2 += IMMEDIATE(-64);
    // EBPF_OP_MOV64_REG pc=34 dst=r3 src=r10 offset=0 imm=0
#line 52 "sample/cgroup_sock_addr.c"
    r3 = r10;
    // EBPF_OP_ADD64_IMM pc=35 dst=r3 src=r0 offset=0 imm=-8
#line 52 "sample/cgroup_sock_addr.c"
    r3 += IMMEDIATE(-8);
    // EBPF_OP_LDDW pc=36 dst=r1 src=r1 offset=0 imm=4
#line 53 "sample/cgroup_sock_addr.c"
    r1 = POINTER(runtime_context->map_data[3].address);
    // EBPF_OP_MOV64_IMM pc=38 dst=r4 src=r0 offset=0 imm=0
#line 53 "sample/cgroup_sock_addr.c"
    r4 = IMMEDIATE(0);
    // EBPF_OP_CALL pc=39 dst=r0 src=r0 offset=0 imm=2
#line 53 "sample/cgroup_sock_addr.c"
    r0 = runtime_context->helper_data[2].address(r1, r2, r3, r4, r5, context);
    // EBPF_OP_LDXW pc=40 dst=r0 src=r7 offset=0 imm=0
#line 88 "sample/cgroup_sock_addr.c"
    READ_ONCE_32(r0, r7, OFFSET(0));
label_1:
    // EBPF_OP_EXIT pc=41 dst=r0 src=r0 offset=0 imm=0
#line 132 "sample/cgroup_sock_addr.c"
    return r0;
#line 130 "sample/cgroup_sock_addr.c"
}
#pragma code_seg(pop)
#line __LINE__ __FILE__

static helper_function_entry_t authorize_listen4_helpers[] = {
    {
     {1, 40, 40}, // Version header.
     1,
     "helper_id_1",
    },
};

static GUID authorize_listen4_program_type_guid = {
    0x92ec8e39, 0xaeec, 0x11ec, {0x9a, 0x30, 0x18, 0x60, 0x24, 0x89, 0xbe, 0xee}};
static GUID authorize_listen4_attach_type_guid = {
    0xe1b0cb3d, 0xd70c, 0x4ee2, {0xb2, 0x3a, 0x07, 0x42, 0xbe, 0xdb, 0x06, 0xd6}};
static uint16_t authorize_listen4_maps[] = {
    2,
};

#pragma code_seg(push, "cgroup~2")
static uint64_t
authorize_listen4(void* context, const program_runtime_context_t* runtime_context)
#line 165 "sample/cgroup_sock_addr.c"
{
#line 165 "sample/cgroup_sock_addr.c"
    // Prologue.
#line 165 "sample/cgroup_sock_addr.c"
    uint64_t stack[(UBPF_STACK_SIZE + 7) / 8];
#line 165 "sample/cgroup_sock_addr.c"
    register uint64_t r0 = 0;
#line 165 "sample/cgroup_sock_addr.c"
    register uint64_t r1 = 0;
#line 165 "sample/cgroup_sock_addr.c"
    register uint64_t r2 = 0;
#line 165 "sample/cgroup_sock_addr.c"
    register uint64_t r3 = 0;
#line 165 "sample/cgroup_sock_addr.c"
    register uint64_t r4 = 0;
#line 165 "sample/cgroup_sock_addr.c"
    register uint64_t r5 = 0;
#line 165 "sample/cgroup_sock_addr.c"
    register uint64_t r10 = 0;

#line 165 "sample/cgroup_sock_addr.c"
    r1 = (uintptr_t)context;
#line 165 "sample/cgroup_sock_addr.c"
    r10 = (uintptr_t)((uint8_t*)stack + sizeof(stack));

    // EBPF_OP_MOV64_IMM pc=0 dst=r2 src=r0 offset=0 imm=0
#line 165 "sample/cgroup_sock_addr.c"
    r2 = IMMEDIATE(0);
    // EBPF_OP_STXDW pc=1 dst=r10 src=r2 offset=-8 imm=0
#line 94 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_64(r10, (uint64_t)r2, OFFSET(-8));
    // EBPF_OP_STXDW pc=2 dst=r10 src=r2 offset=-16 imm=0
#line 94 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_64(r10, (uint64_t)r2, OFFSET(-16));
    // EBPF_OP_STXDW pc=3 dst=r10 src=r2 offset=-24 imm=0
#line 94 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_64(r10, (uint64_t)r2, OFFSET(-24));
    // EBPF_OP_STXDW pc=4 dst=r10 src=r2 offset=-32 imm=0
#line 94 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_64(r10, (uint64_t)r2, OFFSET(-32));
    // EBPF_OP_STXDW pc=5 dst=r10 src=r2 offset=-40 imm=0
#line 94 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_64(r10, (uint64_t)r2, OFFSET(-40));
    // EBPF_OP_STXDW pc=6 dst=r10 src=r2 offset=-48 imm=0
#line 94 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_64(r10, (uint64_t)r2, OFFSET(-48));
    // EBPF_OP_STXDW pc=7 dst=r10 src=r2 offset=-56 imm=0
#line 94 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_64(r10, (uint64_t)r2, OFFSET(-56));
    // EBPF_OP_LDXW pc=8 dst=r2 src=r1 offset=24 imm=0
#line 98 "sample/cgroup_sock_addr.c"
    READ_ONCE_32(r2, r1, OFFSET(24));
    // EBPF_OP_STXW pc=9 dst=r10 src=r2 offset=-56 imm=0
#line 98 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_32(r10, (uint32_t)r2, OFFSET(-56));
    // EBPF_OP_LDXH pc=10 dst=r2 src=r1 offset=40 imm=0
#line 99 "sample/cgroup_sock_addr.c"
    READ_ONCE_16(r2, r1, OFFSET(40));
    // EBPF_OP_STXH pc=11 dst=r10 src=r2 offset=-40 imm=0
#line 99 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_16(r10, (uint16_t)r2, OFFSET(-40));
    // EBPF_OP_LDXW pc=12 dst=r1 src=r1 offset=44 imm=0
#line 100 "sample/cgroup_sock_addr.c"
    READ_ONCE_32(r1, r1, OFFSET(44));
    // EBPF_OP_STXW pc=13 dst=r10 src=r1 offset=-16 imm=0
#line 100 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_32(r10, (uint32_t)r1, OFFSET(-16));
    // EBPF_OP_MOV64_REG pc=14 dst=r2 src=r10 offset=0 imm=0
#line 100 "sample/cgroup_sock_addr.c"
    r2 = r10;
    // EBPF_OP_ADD64_IMM pc=15 dst=r2 src=r0 offset=0 imm=-56
#line 100 "sample/cgroup_sock_addr.c"
    r2 += IMMEDIATE(-56);
    // EBPF_OP_LDDW pc=16 dst=r1 src=r1 offset=0 imm=3
#line 102 "sample/cgroup_sock_addr.c"
    r1 = POINTER(runtime_context->map_data[2].address);
    // EBPF_OP_CALL pc=18 dst=r0 src=r0 offset=0 imm=1
#line 102 "sample/cgroup_sock_addr.c"
    r0 = runtime_context->helper_data[0].address(r1, r2, r3, r4, r5, context);
    // EBPF_OP_MOV64_REG pc=19 dst=r1 src=r0 offset=0 imm=0
#line 102 "sample/cgroup_sock_addr.c"
    r1 = r0;
    // EBPF_OP_MOV64_IMM pc=20 dst=r0 src=r0 offset=0 imm=1
#line 102 "sample/cgroup_sock_addr.c"
    r0 = IMMEDIATE(1);
    // EBPF_OP_JEQ_IMM pc=21 dst=r1 src=r0 offset=1 imm=0
#line 104 "sample/cgroup_sock_addr.c"
    if (r1 == IMMEDIATE(0)) {
#line 104 "sample/cgroup_sock_addr.c"
        goto label_1;
#line 104 "sample/cgroup_sock_addr.c"
    }
    // EBPF_OP_LDXW pc=22 dst=r0 src=r1 offset=0 imm=0
#line 104 "sample/cgroup_sock_addr.c"
    READ_ONCE_32(r0, r1, OFFSET(0));
label_1:
    // EBPF_OP_EXIT pc=23 dst=r0 src=r0 offset=0 imm=0
#line 167 "sample/cgroup_sock_addr.c"
    return r0;
#line 165 "sample/cgroup_sock_addr.c"
}
#pragma code_seg(pop)
#line __LINE__ __FILE__

static helper_function_entry_t authorize_listen6_helpers[] = {
    {
     {1, 40, 40}, // Version header.
     1,
     "helper_id_1",
    },
};

static GUID authorize_listen6_program_type_guid = {
    0x92ec8e39, 0xaeec, 0x11ec, {0x9a, 0x30, 0x18, 0x60, 0x24, 0x89, 0xbe, 0xee}};
static GUID authorize_listen6_attach_type_guid = {
    0x4e72f92e, 0x5ed0, 0x4fe5, {0xb8, 0x51, 0xb1, 0x24, 0xfe, 0x14, 0x07, 0x4d}};
static uint16_t authorize_listen6_maps[] = {
    2,
};

#pragma code_seg(push, "cgroup~1")
static uint64_t
authorize_listen6(void* context, const program_runtime_context_t* runtime_context)
#line 172 "sample/cgroup_sock_addr.c"
{
#line 172 "sample/cgroup_sock_addr.c"
    // Prologue.
#line 172 "sample/cgroup_sock_addr.c"
    uint64_t stack[(UBPF_STACK_SIZE + 7) / 8];
#line 172 "sample/cgroup_sock_addr.c"
    register uint64_t r0 = 0;
#line 172 "sample/cgroup_sock_addr.c"
    register uint64_t r1 = 0;
#line 172 "sample/cgroup_sock_addr.c"
    register uint64_t r2 = 0;
#line 172 "sample/cgroup_sock_addr.c"
    register uint64_t r3 = 0;
#line 172 "sample/cgroup_sock_addr.c"
    register uint64_t r4 = 0;
#line 172 "sample/cgroup_sock_addr.c"
    register uint64_t r5 = 0;
#line 172 "sample/cgroup_sock_addr.c"
    register uint64_t r10 = 0;

#line 172 "sample/cgroup_sock_addr.c"
    r1 = (uintptr_t)context;
#line 172 "sample/cgroup_sock_addr.c"
    r10 = (uintptr_t)((uint8_t*)stack + sizeof(stack));

    // EBPF_OP_MOV64_IMM pc=0 dst=r2 src=r0 offset=0 imm=0
#line 172 "sample/cgroup_sock_addr.c"
    r2 = IMMEDIATE(0);
    // EBPF_OP_STXDW pc=1 dst=r10 src=r2 offset=-8 imm=0
#line 110 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_64(r10, (uint64_t)r2, OFFSET(-8));
    // EBPF_OP_STXDW pc=2 dst=r10 src=r2 offset=-16 imm=0
#line 110 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_64(r10, (uint64_t)r2, OFFSET(-16));
    // EBPF_OP_STXDW pc=3 dst=r10 src=r2 offset=-24 imm=0
#line 110 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_64(r10, (uint64_t)r2, OFFSET(-24));
    // EBPF_OP_STXDW pc=4 dst=r10 src=r2 offset=-32 imm=0
#line 110 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_64(r10, (uint64_t)r2, OFFSET(-32));
    // EBPF_OP_STXDW pc=5 dst=r10 src=r2 offset=-40 imm=0
#line 110 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_64(r10, (uint64_t)r2, OFFSET(-40));
    // EBPF_OP_LDXDW pc=6 dst=r2 src=r1 offset=24 imm=0
#line 112 "sample/cgroup_sock_addr.c"
    READ_ONCE_64(r2, r1, OFFSET(24));
    // EBPF_OP_STXDW pc=7 dst=r10 src=r2 offset=-56 imm=0
#line 112 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_64(r10, (uint64_t)r2, OFFSET(-56));
    // EBPF_OP_LDXDW pc=8 dst=r2 src=r1 offset=32 imm=0
#line 112 "sample/cgroup_sock_addr.c"
    READ_ONCE_64(r2, r1, OFFSET(32));
    // EBPF_OP_STXDW pc=9 dst=r10 src=r2 offset=-48 imm=0
#line 112 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_64(r10, (uint64_t)r2, OFFSET(-48));
    // EBPF_OP_LDXH pc=10 dst=r2 src=r1 offset=40 imm=0
#line 113 "sample/cgroup_sock_addr.c"
    READ_ONCE_16(r2, r1, OFFSET(40));
    // EBPF_OP_STXH pc=11 dst=r10 src=r2 offset=-40 imm=0
#line 113 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_16(r10, (uint16_t)r2, OFFSET(-40));
    // EBPF_OP_LDXW pc=12 dst=r1 src=r1 offset=44 imm=0
#line 114 "sample/cgroup_sock_addr.c"
    READ_ONCE_32(r1, r1, OFFSET(44));
    // EBPF_OP_STXW pc=13 dst=r10 src=r1 offset=-16 imm=0
#line 114 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_32(r10, (uint32_t)r1, OFFSET(-16));
    // EBPF_OP_MOV64_REG pc=14 dst=r2 src=r10 offset=0 imm=0
#line 114 "sample/cgroup_sock_addr.c"
    r2 = r10;
    // EBPF_OP_ADD64_IMM pc=15 dst=r2 src=r0 offset=0 imm=-56
#line 114 "sample/cgroup_sock_addr.c"
    r2 += IMMEDIATE(-56);
    // EBPF_OP_LDDW pc=16 dst=r1 src=r1 offset=0 imm=3
#line 116 "sample/cgroup_sock_addr.c"
    r1 = POINTER(runtime_context->map_data[2].address);
    // EBPF_OP_CALL pc=18 dst=r0 src=r0 offset=0 imm=1
#line 116 "sample/cgroup_sock_addr.c"
    r0 = runtime_context->helper_data[0].address(r1, r2, r3, r4, r5, context);
    // EBPF_OP_MOV64_REG pc=19 dst=r1 src=r0 offset=0 imm=0
#line 116 "sample/cgroup_sock_addr.c"
    r1 = r0;
    // EBPF_OP_MOV64_IMM pc=20 dst=r0 src=r0 offset=0 imm=1
#line 116 "sample/cgroup_sock_addr.c"
    r0 = IMMEDIATE(1);
    // EBPF_OP_JEQ_IMM pc=21 dst=r1 src=r0 offset=1 imm=0
#line 118 "sample/cgroup_sock_addr.c"
    if (r1 == IMMEDIATE(0)) {
#line 118 "sample/cgroup_sock_addr.c"
        goto label_1;
#line 118 "sample/cgroup_sock_addr.c"
    }
    // EBPF_OP_LDXW pc=22 dst=r0 src=r1 offset=0 imm=0
#line 118 "sample/cgroup_sock_addr.c"
    READ_ONCE_32(r0, r1, OFFSET(0));
label_1:
    // EBPF_OP_EXIT pc=23 dst=r0 src=r0 offset=0 imm=0
#line 174 "sample/cgroup_sock_addr.c"
    return r0;
#line 172 "sample/cgroup_sock_addr.c"
}
#pragma code_seg(pop)
#line __LINE__ __FILE__

static helper_function_entry_t authorize_recv_accept4_helpers[] = {
    {
     {1, 40, 40}, // Version header.
     1,
     "helper_id_1",
    },
    {
     {1, 40, 40}, // Version header.
     26,
     "helper_id_26",
    },
    {
     {1, 40, 40}, // Version header.
     2,
     "helper_id_2",
    },
};

static GUID authorize_recv_accept4_program_type_guid = {
    0x92ec8e39, 0xaeec, 0x11ec, {0x9a, 0x30, 0x18, 0x60, 0x24, 0x89, 0xbe, 0xee}};
static GUID authorize_recv_accept4_attach_type_guid = {
    0xa82e37b3, 0xaee7, 0x11ec, {0x9a, 0x30, 0x18, 0x60, 0x24, 0x89, 0xbe, 0xee}};
static uint16_t authorize_recv_accept4_maps[] = {
    1,
    3,
};

#pragma code_seg(push, "cgroup~6")
static uint64_t
authorize_recv_accept4(void* context, const program_runtime_context_t* runtime_context)
#line 137 "sample/cgroup_sock_addr.c"
{
#line 137 "sample/cgroup_sock_addr.c"
    // Prologue.
#line 137 "sample/cgroup_sock_addr.c"
    uint64_t stack[(UBPF_STACK_SIZE + 7) / 8];
#line 137 "sample/cgroup_sock_addr.c"
    register uint64_t r0 = 0;
#line 137 "sample/cgroup_sock_addr.c"
    register uint64_t r1 = 0;
#line 137 "sample/cgroup_sock_addr.c"
    register uint64_t r2 = 0;
#line 137 "sample/cgroup_sock_addr.c"
    register uint64_t r3 = 0;
#line 137 "sample/cgroup_sock_addr.c"
    register uint64_t r4 = 0;
#line 137 "sample/cgroup_sock_addr.c"
    register uint64_t r5 = 0;
#line 137 "sample/cgroup_sock_addr.c"
    register uint64_t r6 = 0;
#line 137 "sample/cgroup_sock_addr.c"
    register uint64_t r7 = 0;
#line 137 "sample/cgroup_sock_addr.c"
    register uint64_t r10 = 0;

#line 137 "sample/cgroup_sock_addr.c"
    r1 = (uintptr_t)context;
#line 137 "sample/cgroup_sock_addr.c"
    r10 = (uintptr_t)((uint8_t*)stack + sizeof(stack));

    // EBPF_OP_MOV64_REG pc=0 dst=r6 src=r1 offset=0 imm=0
#line 137 "sample/cgroup_sock_addr.c"
    r6 = r1;
    // EBPF_OP_MOV64_IMM pc=1 dst=r1 src=r0 offset=0 imm=0
#line 137 "sample/cgroup_sock_addr.c"
    r1 = IMMEDIATE(0);
    // EBPF_OP_STXDW pc=2 dst=r10 src=r1 offset=-16 imm=0
#line 59 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_64(r10, (uint64_t)r1, OFFSET(-16));
    // EBPF_OP_STXDW pc=3 dst=r10 src=r1 offset=-24 imm=0
#line 59 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_64(r10, (uint64_t)r1, OFFSET(-24));
    // EBPF_OP_STXDW pc=4 dst=r10 src=r1 offset=-32 imm=0
#line 59 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_64(r10, (uint64_t)r1, OFFSET(-32));
    // EBPF_OP_STXDW pc=5 dst=r10 src=r1 offset=-40 imm=0
#line 59 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_64(r10, (uint64_t)r1, OFFSET(-40));
    // EBPF_OP_STXDW pc=6 dst=r10 src=r1 offset=-48 imm=0
#line 59 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_64(r10, (uint64_t)r1, OFFSET(-48));
    // EBPF_OP_STXDW pc=7 dst=r10 src=r1 offset=-56 imm=0
#line 59 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_64(r10, (uint64_t)r1, OFFSET(-56));
    // EBPF_OP_STXDW pc=8 dst=r10 src=r1 offset=-64 imm=0
#line 59 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_64(r10, (uint64_t)r1, OFFSET(-64));
    // EBPF_OP_LDXW pc=9 dst=r1 src=r6 offset=24 imm=0
#line 62 "sample/cgroup_sock_addr.c"
    READ_ONCE_32(r1, r6, OFFSET(24));
    // EBPF_OP_STXW pc=10 dst=r10 src=r1 offset=-44 imm=0
#line 62 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_32(r10, (uint32_t)r1, OFFSET(-44));
    // EBPF_OP_LDXH pc=11 dst=r1 src=r6 offset=40 imm=0
#line 63 "sample/cgroup_sock_addr.c"
    READ_ONCE_16(r1, r6, OFFSET(40));
    // EBPF_OP_STXH pc=12 dst=r10 src=r1 offset=-28 imm=0
#line 63 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_16(r10, (uint16_t)r1, OFFSET(-28));
    // EBPF_OP_LDXW pc=13 dst=r1 src=r6 offset=44 imm=0
#line 64 "sample/cgroup_sock_addr.c"
    READ_ONCE_32(r1, r6, OFFSET(44));
    // EBPF_OP_STXW pc=14 dst=r10 src=r1 offset=-24 imm=0
#line 64 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_32(r10, (uint32_t)r1, OFFSET(-24));
    // EBPF_OP_MOV64_REG pc=15 dst=r2 src=r10 offset=0 imm=0
#line 64 "sample/cgroup_sock_addr.c"
    r2 = r10;
    // EBPF_OP_ADD64_IMM pc=16 dst=r2 src=r0 offset=0 imm=-64
#line 64 "sample/cgroup_sock_addr.c"
    r2 += IMMEDIATE(-64);
    // EBPF_OP_LDDW pc=17 dst=r1 src=r1 offset=0 imm=2
#line 66 "sample/cgroup_sock_addr.c"
    r1 = POINTER(runtime_context->map_data[1].address);
    // EBPF_OP_CALL pc=19 dst=r0 src=r0 offset=0 imm=1
#line 66 "sample/cgroup_sock_addr.c"
    r0 = runtime_context->helper_data[0].address(r1, r2, r3, r4, r5, context);
    // EBPF_OP_MOV64_REG pc=20 dst=r7 src=r0 offset=0 imm=0
#line 66 "sample/cgroup_sock_addr.c"
    r7 = r0;
    // EBPF_OP_MOV64_IMM pc=21 dst=r0 src=r0 offset=0 imm=1
#line 66 "sample/cgroup_sock_addr.c"
    r0 = IMMEDIATE(1);
    // EBPF_OP_JEQ_IMM pc=22 dst=r7 src=r0 offset=12 imm=0
#line 67 "sample/cgroup_sock_addr.c"
    if (r7 == IMMEDIATE(0)) {
#line 67 "sample/cgroup_sock_addr.c"
        goto label_1;
#line 67 "sample/cgroup_sock_addr.c"
    }
    // EBPF_OP_MOV64_REG pc=23 dst=r1 src=r6 offset=0 imm=0
#line 52 "sample/cgroup_sock_addr.c"
    r1 = r6;
    // EBPF_OP_CALL pc=24 dst=r0 src=r0 offset=0 imm=26
#line 52 "sample/cgroup_sock_addr.c"
    r0 = runtime_context->helper_data[1].address(r1, r2, r3, r4, r5, context);
#line 52 "sample/cgroup_sock_addr.c"
    PreFetchCacheLine(PF_TEMPORAL_LEVEL_1, runtime_context->map_data[3].address);
    // EBPF_OP_STXDW pc=25 dst=r10 src=r0 offset=-8 imm=0
#line 52 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_64(r10, (uint64_t)r0, OFFSET(-8));
    // EBPF_OP_MOV64_REG pc=26 dst=r2 src=r10 offset=0 imm=0
#line 52 "sample/cgroup_sock_addr.c"
    r2 = r10;
    // EBPF_OP_ADD64_IMM pc=27 dst=r2 src=r0 offset=0 imm=-64
#line 52 "sample/cgroup_sock_addr.c"
    r2 += IMMEDIATE(-64);
    // EBPF_OP_MOV64_REG pc=28 dst=r3 src=r10 offset=0 imm=0
#line 52 "sample/cgroup_sock_addr.c"
    r3 = r10;
    // EBPF_OP_ADD64_IMM pc=29 dst=r3 src=r0 offset=0 imm=-8
#line 52 "sample/cgroup_sock_addr.c"
    r3 += IMMEDIATE(-8);
    // EBPF_OP_LDDW pc=30 dst=r1 src=r1 offset=0 imm=4
#line 53 "sample/cgroup_sock_addr.c"
    r1 = POINTER(runtime_context->map_data[3].address);
    // EBPF_OP_MOV64_IMM pc=32 dst=r4 src=r0 offset=0 imm=0
#line 53 "sample/cgroup_sock_addr.c"
    r4 = IMMEDIATE(0);
    // EBPF_OP_CALL pc=33 dst=r0 src=r0 offset=0 imm=2
#line 53 "sample/cgroup_sock_addr.c"
    r0 = runtime_context->helper_data[2].address(r1, r2, r3, r4, r5, context);
    // EBPF_OP_LDXW pc=34 dst=r0 src=r7 offset=0 imm=0
#line 71 "sample/cgroup_sock_addr.c"
    READ_ONCE_32(r0, r7, OFFSET(0));
label_1:
    // EBPF_OP_EXIT pc=35 dst=r0 src=r0 offset=0 imm=0
#line 139 "sample/cgroup_sock_addr.c"
    return r0;
#line 137 "sample/cgroup_sock_addr.c"
}
#pragma code_seg(pop)
#line __LINE__ __FILE__

static helper_function_entry_t authorize_recv_accept6_helpers[] = {
    {
     {1, 40, 40}, // Version header.
     1,
     "helper_id_1",
    },
    {
     {1, 40, 40}, // Version header.
     26,
     "helper_id_26",
    },
    {
     {1, 40, 40}, // Version header.
     2,
     "helper_id_2",
    },
};

static GUID authorize_recv_accept6_program_type_guid = {
    0x92ec8e39, 0xaeec, 0x11ec, {0x9a, 0x30, 0x18, 0x60, 0x24, 0x89, 0xbe, 0xee}};
static GUID authorize_recv_accept6_attach_type_guid = {
    0xa82e37b4, 0xaee7, 0x11ec, {0x9a, 0x30, 0x18, 0x60, 0x24, 0x89, 0xbe, 0xee}};
static uint16_t authorize_recv_accept6_maps[] = {
    1,
    3,
};

#pragma code_seg(push, "cgroup~5")
static uint64_t
authorize_recv_accept6(void* context, const program_runtime_context_t* runtime_context)
#line 144 "sample/cgroup_sock_addr.c"
{
#line 144 "sample/cgroup_sock_addr.c"
    // Prologue.
#line 144 "sample/cgroup_sock_addr.c"
    uint64_t stack[(UBPF_STACK_SIZE + 7) / 8];
#line 144 "sample/cgroup_sock_addr.c"
    register uint64_t r0 = 0;
#line 144 "sample/cgroup_sock_addr.c"
    register uint64_t r1 = 0;
#line 144 "sample/cgroup_sock_addr.c"
    register uint64_t r2 = 0;
#line 144 "sample/cgroup_sock_addr.c"
    register uint64_t r3 = 0;
#line 144 "sample/cgroup_sock_addr.c"
    register uint64_t r4 = 0;
#line 144 "sample/cgroup_sock_addr.c"
    register uint64_t r5 = 0;
#line 144 "sample/cgroup_sock_addr.c"
    register uint64_t r6 = 0;
#line 144 "sample/cgroup_sock_addr.c"
    register uint64_t r7 = 0;
#line 144 "sample/cgroup_sock_addr.c"
    register uint64_t r10 = 0;

#line 144 "sample/cgroup_sock_addr.c"
    r1 = (uintptr_t)context;
#line 144 "sample/cgroup_sock_addr.c"
    r10 = (uintptr_t)((uint8_t*)stack + sizeof(stack));

    // EBPF_OP_MOV64_REG pc=0 dst=r6 src=r1 offset=0 imm=0
#line 144 "sample/cgroup_sock_addr.c"
    r6 = r1;
    // EBPF_OP_MOV64_IMM pc=1 dst=r1 src=r0 offset=0 imm=0
#line 144 "sample/cgroup_sock_addr.c"
    r1 = IMMEDIATE(0);
    // EBPF_OP_STXDW pc=2 dst=r10 src=r1 offset=-16 imm=0
#line 77 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_64(r10, (uint64_t)r1, OFFSET(-16));
    // EBPF_OP_STXDW pc=3 dst=r10 src=r1 offset=-24 imm=0
#line 77 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_64(r10, (uint64_t)r1, OFFSET(-24));
    // EBPF_OP_STXDW pc=4 dst=r10 src=r1 offset=-32 imm=0
#line 77 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_64(r10, (uint64_t)r1, OFFSET(-32));
    // EBPF_OP_STXDW pc=5 dst=r10 src=r1 offset=-40 imm=0
#line 77 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_64(r10, (uint64_t)r1, OFFSET(-40));
    // EBPF_OP_STXDW pc=6 dst=r10 src=r1 offset=-48 imm=0
#line 77 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_64(r10, (uint64_t)r1, OFFSET(-48));
    // EBPF_OP_STXDW pc=7 dst=r10 src=r1 offset=-56 imm=0
#line 77 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_64(r10, (uint64_t)r1, OFFSET(-56));
    // EBPF_OP_STXDW pc=8 dst=r10 src=r1 offset=-64 imm=0
#line 77 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_64(r10, (uint64_t)r1, OFFSET(-64));
    // EBPF_OP_LDXW pc=9 dst=r1 src=r6 offset=24 imm=0
#line 79 "sample/cgroup_sock_addr.c"
    READ_ONCE_32(r1, r6, OFFSET(24));
    // EBPF_OP_STXW pc=10 dst=r10 src=r1 offset=-44 imm=0
#line 79 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_32(r10, (uint32_t)r1, OFFSET(-44));
    // EBPF_OP_LDXW pc=11 dst=r1 src=r6 offset=28 imm=0
#line 79 "sample/cgroup_sock_addr.c"
    READ_ONCE_32(r1, r6, OFFSET(28));
    // EBPF_OP_STXW pc=12 dst=r10 src=r1 offset=-40 imm=0
#line 79 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_32(r10, (uint32_t)r1, OFFSET(-40));
    // EBPF_OP_LDXW pc=13 dst=r1 src=r6 offset=32 imm=0
#line 79 "sample/cgroup_sock_addr.c"
    READ_ONCE_32(r1, r6, OFFSET(32));
    // EBPF_OP_STXW pc=14 dst=r10 src=r1 offset=-36 imm=0
#line 79 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_32(r10, (uint32_t)r1, OFFSET(-36));
    // EBPF_OP_LDXW pc=15 dst=r1 src=r6 offset=36 imm=0
#line 79 "sample/cgroup_sock_addr.c"
    READ_ONCE_32(r1, r6, OFFSET(36));
    // EBPF_OP_STXW pc=16 dst=r10 src=r1 offset=-32 imm=0
#line 79 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_32(r10, (uint32_t)r1, OFFSET(-32));
    // EBPF_OP_LDXH pc=17 dst=r1 src=r6 offset=40 imm=0
#line 80 "sample/cgroup_sock_addr.c"
    READ_ONCE_16(r1, r6, OFFSET(40));
    // EBPF_OP_STXH pc=18 dst=r10 src=r1 offset=-28 imm=0
#line 80 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_16(r10, (uint16_t)r1, OFFSET(-28));
    // EBPF_OP_LDXW pc=19 dst=r1 src=r6 offset=44 imm=0
#line 81 "sample/cgroup_sock_addr.c"
    READ_ONCE_32(r1, r6, OFFSET(44));
    // EBPF_OP_STXW pc=20 dst=r10 src=r1 offset=-24 imm=0
#line 81 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_32(r10, (uint32_t)r1, OFFSET(-24));
    // EBPF_OP_MOV64_REG pc=21 dst=r2 src=r10 offset=0 imm=0
#line 81 "sample/cgroup_sock_addr.c"
    r2 = r10;
    // EBPF_OP_ADD64_IMM pc=22 dst=r2 src=r0 offset=0 imm=-64
#line 81 "sample/cgroup_sock_addr.c"
    r2 += IMMEDIATE(-64);
    // EBPF_OP_LDDW pc=23 dst=r1 src=r1 offset=0 imm=2
#line 83 "sample/cgroup_sock_addr.c"
    r1 = POINTER(runtime_context->map_data[1].address);
    // EBPF_OP_CALL pc=25 dst=r0 src=r0 offset=0 imm=1
#line 83 "sample/cgroup_sock_addr.c"
    r0 = runtime_context->helper_data[0].address(r1, r2, r3, r4, r5, context);
    // EBPF_OP_MOV64_REG pc=26 dst=r7 src=r0 offset=0 imm=0
#line 83 "sample/cgroup_sock_addr.c"
    r7 = r0;
    // EBPF_OP_MOV64_IMM pc=27 dst=r0 src=r0 offset=0 imm=1
#line 83 "sample/cgroup_sock_addr.c"
    r0 = IMMEDIATE(1);
    // EBPF_OP_JEQ_IMM pc=28 dst=r7 src=r0 offset=12 imm=0
#line 84 "sample/cgroup_sock_addr.c"
    if (r7 == IMMEDIATE(0)) {
#line 84 "sample/cgroup_sock_addr.c"
        goto label_1;
#line 84 "sample/cgroup_sock_addr.c"
    }
    // EBPF_OP_MOV64_REG pc=29 dst=r1 src=r6 offset=0 imm=0
#line 52 "sample/cgroup_sock_addr.c"
    r1 = r6;
    // EBPF_OP_CALL pc=30 dst=r0 src=r0 offset=0 imm=26
#line 52 "sample/cgroup_sock_addr.c"
    r0 = runtime_context->helper_data[1].address(r1, r2, r3, r4, r5, context);
#line 52 "sample/cgroup_sock_addr.c"
    PreFetchCacheLine(PF_TEMPORAL_LEVEL_1, runtime_context->map_data[3].address);
    // EBPF_OP_STXDW pc=31 dst=r10 src=r0 offset=-8 imm=0
#line 52 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_64(r10, (uint64_t)r0, OFFSET(-8));
    // EBPF_OP_MOV64_REG pc=32 dst=r2 src=r10 offset=0 imm=0
#line 52 "sample/cgroup_sock_addr.c"
    r2 = r10;
    // EBPF_OP_ADD64_IMM pc=33 dst=r2 src=r0 offset=0 imm=-64
#line 52 "sample/cgroup_sock_addr.c"
    r2 += IMMEDIATE(-64);
    // EBPF_OP_MOV64_REG pc=34 dst=r3 src=r10 offset=0 imm=0
#line 52 "sample/cgroup_sock_addr.c"
    r3 = r10;
    // EBPF_OP_ADD64_IMM pc=35 dst=r3 src=r0 offset=0 imm=-8
#line 52 "sample/cgroup_sock_addr.c"
    r3 += IMMEDIATE(-8);
    // EBPF_OP_LDDW pc=36 dst=r1 src=r1 offset=0 imm=4
#line 53 "sample/cgroup_sock_addr.c"
    r1 = POINTER(runtime_context->map_data[3].address);
    // EBPF_OP_MOV64_IMM pc=38 dst=r4 src=r0 offset=0 imm=0
#line 53 "sample/cgroup_sock_addr.c"
    r4 = IMMEDIATE(0);
    // EBPF_OP_CALL pc=39 dst=r0 src=r0 offset=0 imm=2
#line 53 "sample/cgroup_sock_addr.c"
    r0 = runtime_context->helper_data[2].address(r1, r2, r3, r4, r5, context);
    // EBPF_OP_LDXW pc=40 dst=r0 src=r7 offset=0 imm=0
#line 88 "sample/cgroup_sock_addr.c"
    READ_ONCE_32(r0, r7, OFFSET(0));
label_1:
    // EBPF_OP_EXIT pc=41 dst=r0 src=r0 offset=0 imm=0
#line 146 "sample/cgroup_sock_addr.c"
    return r0;
#line 144 "sample/cgroup_sock_addr.c"
}
#pragma code_seg(pop)
#line __LINE__ __FILE__

static helper_function_entry_t connect_authorization4_helpers[] = {
    {
     {1, 40, 40}, // Version header.
     1,
     "helper_id_1",
    },
    {
     {1, 40, 40}, // Version header.
     26,
     "helper_id_26",
    },
    {
     {1, 40, 40}, // Version header.
     2,
     "helper_id_2",
    },
};

static GUID connect_authorization4_program_type_guid = {
    0x92ec8e39, 0xaeec, 0x11ec, {0x9a, 0x30, 0x18, 0x60, 0x24, 0x89, 0xbe, 0xee}};
static GUID connect_authorization4_attach_type_guid = {
    0x6076c13a, 0xf04f, 0x4ff8, {0x83, 0x80, 0x90, 0x85, 0x53, 0xf2, 0x22, 0x76}};
static uint16_t connect_authorization4_maps[] = {
    0,
    3,
};

#pragma code_seg(push, "cgroup~4")
static uint64_t
connect_authorization4(void* context, const program_runtime_context_t* runtime_context)
#line 151 "sample/cgroup_sock_addr.c"
{
#line 151 "sample/cgroup_sock_addr.c"
    // Prologue.
#line 151 "sample/cgroup_sock_addr.c"
    uint64_t stack[(UBPF_STACK_SIZE + 7) / 8];
#line 151 "sample/cgroup_sock_addr.c"
    register uint64_t r0 = 0;
#line 151 "sample/cgroup_sock_addr.c"
    register uint64_t r1 = 0;
#line 151 "sample/cgroup_sock_addr.c"
    register uint64_t r2 = 0;
#line 151 "sample/cgroup_sock_addr.c"
    register uint64_t r3 = 0;
#line 151 "sample/cgroup_sock_addr.c"
    register uint64_t r4 = 0;
#line 151 "sample/cgroup_sock_addr.c"
    register uint64_t r5 = 0;
#line 151 "sample/cgroup_sock_addr.c"
    register uint64_t r6 = 0;
#line 151 "sample/cgroup_sock_addr.c"
    register uint64_t r7 = 0;
#line 151 "sample/cgroup_sock_addr.c"
    register uint64_t r10 = 0;

#line 151 "sample/cgroup_sock_addr.c"
    r1 = (uintptr_t)context;
#line 151 "sample/cgroup_sock_addr.c"
    r10 = (uintptr_t)((uint8_t*)stack + sizeof(stack));

    // EBPF_OP_MOV64_REG pc=0 dst=r6 src=r1 offset=0 imm=0
#line 151 "sample/cgroup_sock_addr.c"
    r6 = r1;
    // EBPF_OP_MOV64_IMM pc=1 dst=r1 src=r0 offset=0 imm=0
#line 151 "sample/cgroup_sock_addr.c"
    r1 = IMMEDIATE(0);
    // EBPF_OP_STXDW pc=2 dst=r10 src=r1 offset=-16 imm=0
#line 59 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_64(r10, (uint64_t)r1, OFFSET(-16));
    // EBPF_OP_STXDW pc=3 dst=r10 src=r1 offset=-24 imm=0
#line 59 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_64(r10, (uint64_t)r1, OFFSET(-24));
    // EBPF_OP_STXDW pc=4 dst=r10 src=r1 offset=-32 imm=0
#line 59 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_64(r10, (uint64_t)r1, OFFSET(-32));
    // EBPF_OP_STXDW pc=5 dst=r10 src=r1 offset=-40 imm=0
#line 59 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_64(r10, (uint64_t)r1, OFFSET(-40));
    // EBPF_OP_STXDW pc=6 dst=r10 src=r1 offset=-48 imm=0
#line 59 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_64(r10, (uint64_t)r1, OFFSET(-48));
    // EBPF_OP_STXDW pc=7 dst=r10 src=r1 offset=-56 imm=0
#line 59 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_64(r10, (uint64_t)r1, OFFSET(-56));
    // EBPF_OP_STXDW pc=8 dst=r10 src=r1 offset=-64 imm=0
#line 59 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_64(r10, (uint64_t)r1, OFFSET(-64));
    // EBPF_OP_LDXW pc=9 dst=r1 src=r6 offset=24 imm=0
#line 62 "sample/cgroup_sock_addr.c"
    READ_ONCE_32(r1, r6, OFFSET(24));
    // EBPF_OP_STXW pc=10 dst=r10 src=r1 offset=-44 imm=0
#line 62 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_32(r10, (uint32_t)r1, OFFSET(-44));
    // EBPF_OP_LDXH pc=11 dst=r1 src=r6 offset=40 imm=0
#line 63 "sample/cgroup_sock_addr.c"
    READ_ONCE_16(r1, r6, OFFSET(40));
    // EBPF_OP_STXH pc=12 dst=r10 src=r1 offset=-28 imm=0
#line 63 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_16(r10, (uint16_t)r1, OFFSET(-28));
    // EBPF_OP_LDXW pc=13 dst=r1 src=r6 offset=44 imm=0
#line 64 "sample/cgroup_sock_addr.c"
    READ_ONCE_32(r1, r6, OFFSET(44));
    // EBPF_OP_STXW pc=14 dst=r10 src=r1 offset=-24 imm=0
#line 64 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_32(r10, (uint32_t)r1, OFFSET(-24));
    // EBPF_OP_MOV64_REG pc=15 dst=r2 src=r10 offset=0 imm=0
#line 64 "sample/cgroup_sock_addr.c"
    r2 = r10;
    // EBPF_OP_ADD64_IMM pc=16 dst=r2 src=r0 offset=0 imm=-64
#line 64 "sample/cgroup_sock_addr.c"
    r2 += IMMEDIATE(-64);
    // EBPF_OP_LDDW pc=17 dst=r1 src=r1 offset=0 imm=1
#line 66 "sample/cgroup_sock_addr.c"
    r1 = POINTER(runtime_context->map_data[0].address);
    // EBPF_OP_CALL pc=19 dst=r0 src=r0 offset=0 imm=1
#line 66 "sample/cgroup_sock_addr.c"
    r0 = runtime_context->helper_data[0].address(r1, r2, r3, r4, r5, context);
    // EBPF_OP_MOV64_REG pc=20 dst=r7 src=r0 offset=0 imm=0
#line 66 "sample/cgroup_sock_addr.c"
    r7 = r0;
    // EBPF_OP_MOV64_IMM pc=21 dst=r0 src=r0 offset=0 imm=1
#line 66 "sample/cgroup_sock_addr.c"
    r0 = IMMEDIATE(1);
    // EBPF_OP_JEQ_IMM pc=22 dst=r7 src=r0 offset=12 imm=0
#line 67 "sample/cgroup_sock_addr.c"
    if (r7 == IMMEDIATE(0)) {
#line 67 "sample/cgroup_sock_addr.c"
        goto label_1;
#line 67 "sample/cgroup_sock_addr.c"
    }
    // EBPF_OP_MOV64_REG pc=23 dst=r1 src=r6 offset=0 imm=0
#line 52 "sample/cgroup_sock_addr.c"
    r1 = r6;
    // EBPF_OP_CALL pc=24 dst=r0 src=r0 offset=0 imm=26
#line 52 "sample/cgroup_sock_addr.c"
    r0 = runtime_context->helper_data[1].address(r1, r2, r3, r4, r5, context);
#line 52 "sample/cgroup_sock_addr.c"
    PreFetchCacheLine(PF_TEMPORAL_LEVEL_1, runtime_context->map_data[3].address);
    // EBPF_OP_STXDW pc=25 dst=r10 src=r0 offset=-8 imm=0
#line 52 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_64(r10, (uint64_t)r0, OFFSET(-8));
    // EBPF_OP_MOV64_REG pc=26 dst=r2 src=r10 offset=0 imm=0
#line 52 "sample/cgroup_sock_addr.c"
    r2 = r10;
    // EBPF_OP_ADD64_IMM pc=27 dst=r2 src=r0 offset=0 imm=-64
#line 52 "sample/cgroup_sock_addr.c"
    r2 += IMMEDIATE(-64);
    // EBPF_OP_MOV64_REG pc=28 dst=r3 src=r10 offset=0 imm=0
#line 52 "sample/cgroup_sock_addr.c"
    r3 = r10;
    // EBPF_OP_ADD64_IMM pc=29 dst=r3 src=r0 offset=0 imm=-8
#line 52 "sample/cgroup_sock_addr.c"
    r3 += IMMEDIATE(-8);
    // EBPF_OP_LDDW pc=30 dst=r1 src=r1 offset=0 imm=4
#line 53 "sample/cgroup_sock_addr.c"
    r1 = POINTER(runtime_context->map_data[3].address);
    // EBPF_OP_MOV64_IMM pc=32 dst=r4 src=r0 offset=0 imm=0
#line 53 "sample/cgroup_sock_addr.c"
    r4 = IMMEDIATE(0);
    // EBPF_OP_CALL pc=33 dst=r0 src=r0 offset=0 imm=2
#line 53 "sample/cgroup_sock_addr.c"
    r0 = runtime_context->helper_data[2].address(r1, r2, r3, r4, r5, context);
    // EBPF_OP_LDXW pc=34 dst=r0 src=r7 offset=0 imm=0
#line 71 "sample/cgroup_sock_addr.c"
    READ_ONCE_32(r0, r7, OFFSET(0));
label_1:
    // EBPF_OP_EXIT pc=35 dst=r0 src=r0 offset=0 imm=0
#line 153 "sample/cgroup_sock_addr.c"
    return r0;
#line 151 "sample/cgroup_sock_addr.c"
}
#pragma code_seg(pop)
#line __LINE__ __FILE__

static helper_function_entry_t connect_authorization6_helpers[] = {
    {
     {1, 40, 40}, // Version header.
     1,
     "helper_id_1",
    },
    {
     {1, 40, 40}, // Version header.
     26,
     "helper_id_26",
    },
    {
     {1, 40, 40}, // Version header.
     2,
     "helper_id_2",
    },
};

static GUID connect_authorization6_program_type_guid = {
    0x92ec8e39, 0xaeec, 0x11ec, {0x9a, 0x30, 0x18, 0x60, 0x24, 0x89, 0xbe, 0xee}};
static GUID connect_authorization6_attach_type_guid = {
    0x54b0b6ed, 0x432a, 0x4674, {0x8b, 0x27, 0x8d, 0x9f, 0x5b, 0x40, 0xc6, 0x75}};
static uint16_t connect_authorization6_maps[] = {
    0,
    3,
};

#pragma code_seg(push, "cgroup~3")
static uint64_t
connect_authorization6(void* context, const program_runtime_context_t* runtime_context)
#line 158 "sample/cgroup_sock_addr.c"
{
#line 158 "sample/cgroup_sock_addr.c"
    // Prologue.
#line 158 "sample/cgroup_sock_addr.c"
    uint64_t stack[(UBPF_STACK_SIZE + 7) / 8];
#line 158 "sample/cgroup_sock_addr.c"
    register uint64_t r0 = 0;
#line 158 "sample/cgroup_sock_addr.c"
    register uint64_t r1 = 0;
#line 158 "sample/cgroup_sock_addr.c"
    register uint64_t r2 = 0;
#line 158 "sample/cgroup_sock_addr.c"
    register uint64_t r3 = 0;
#line 158 "sample/cgroup_sock_addr.c"
    register uint64_t r4 = 0;
#line 158 "sample/cgroup_sock_addr.c"
    register uint64_t r5 = 0;
#line 158 "sample/cgroup_sock_addr.c"
    register uint64_t r6 = 0;
#line 158 "sample/cgroup_sock_addr.c"
    register uint64_t r7 = 0;
#line 158 "sample/cgroup_sock_addr.c"
    register uint64_t r10 = 0;

#line 158 "sample/cgroup_sock_addr.c"
    r1 = (uintptr_t)context;
#line 158 "sample/cgroup_sock_addr.c"
    r10 = (uintptr_t)((uint8_t*)stack + sizeof(stack));

    // EBPF_OP_MOV64_REG pc=0 dst=r6 src=r1 offset=0 imm=0
#line 158 "sample/cgroup_sock_addr.c"
    r6 = r1;
    // EBPF_OP_MOV64_IMM pc=1 dst=r1 src=r0 offset=0 imm=0
#line 158 "sample/cgroup_sock_addr.c"
    r1 = IMMEDIATE(0);
    // EBPF_OP_STXDW pc=2 dst=r10 src=r1 offset=-16 imm=0
#line 77 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_64(r10, (uint64_t)r1, OFFSET(-16));
    // EBPF_OP_STXDW pc=3 dst=r10 src=r1 offset=-24 imm=0
#line 77 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_64(r10, (uint64_t)r1, OFFSET(-24));
    // EBPF_OP_STXDW pc=4 dst=r10 src=r1 offset=-32 imm=0
#line 77 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_64(r10, (uint64_t)r1, OFFSET(-32));
    // EBPF_OP_STXDW pc=5 dst=r10 src=r1 offset=-40 imm=0
#line 77 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_64(r10, (uint64_t)r1, OFFSET(-40));
    // EBPF_OP_STXDW pc=6 dst=r10 src=r1 offset=-48 imm=0
#line 77 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_64(r10, (uint64_t)r1, OFFSET(-48));
    // EBPF_OP_STXDW pc=7 dst=r10 src=r1 offset=-56 imm=0
#line 77 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_64(r10, (uint64_t)r1, OFFSET(-56));
    // EBPF_OP_STXDW pc=8 dst=r10 src=r1 offset=-64 imm=0
#line 77 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_64(r10, (uint64_t)r1, OFFSET(-64));
    // EBPF_OP_LDXW pc=9 dst=r1 src=r6 offset=24 imm=0
#line 79 "sample/cgroup_sock_addr.c"
    READ_ONCE_32(r1, r6, OFFSET(24));
    // EBPF_OP_STXW pc=10 dst=r10 src=r1 offset=-44 imm=0
#line 79 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_32(r10, (uint32_t)r1, OFFSET(-44));
    // EBPF_OP_LDXW pc=11 dst=r1 src=r6 offset=28 imm=0
#line 79 "sample/cgroup_sock_addr.c"
    READ_ONCE_32(r1, r6, OFFSET(28));
    // EBPF_OP_STXW pc=12 dst=r10 src=r1 offset=-40 imm=0
#line 79 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_32(r10, (uint32_t)r1, OFFSET(-40));
    // EBPF_OP_LDXW pc=13 dst=r1 src=r6 offset=32 imm=0
#line 79 "sample/cgroup_sock_addr.c"
    READ_ONCE_32(r1, r6, OFFSET(32));
    // EBPF_OP_STXW pc=14 dst=r10 src=r1 offset=-36 imm=0
#line 79 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_32(r10, (uint32_t)r1, OFFSET(-36));
    // EBPF_OP_LDXW pc=15 dst=r1 src=r6 offset=36 imm=0
#line 79 "sample/cgroup_sock_addr.c"
    READ_ONCE_32(r1, r6, OFFSET(36));
    // EBPF_OP_STXW pc=16 dst=r10 src=r1 offset=-32 imm=0
#line 79 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_32(r10, (uint32_t)r1, OFFSET(-32));
    // EBPF_OP_LDXH pc=17 dst=r1 src=r6 offset=40 imm=0
#line 80 "sample/cgroup_sock_addr.c"
    READ_ONCE_16(r1, r6, OFFSET(40));
    // EBPF_OP_STXH pc=18 dst=r10 src=r1 offset=-28 imm=0
#line 80 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_16(r10, (uint16_t)r1, OFFSET(-28));
    // EBPF_OP_LDXW pc=19 dst=r1 src=r6 offset=44 imm=0
#line 81 "sample/cgroup_sock_addr.c"
    READ_ONCE_32(r1, r6, OFFSET(44));
    // EBPF_OP_STXW pc=20 dst=r10 src=r1 offset=-24 imm=0
#line 81 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_32(r10, (uint32_t)r1, OFFSET(-24));
    // EBPF_OP_MOV64_REG pc=21 dst=r2 src=r10 offset=0 imm=0
#line 81 "sample/cgroup_sock_addr.c"
    r2 = r10;
    // EBPF_OP_ADD64_IMM pc=22 dst=r2 src=r0 offset=0 imm=-64
#line 81 "sample/cgroup_sock_addr.c"
    r2 += IMMEDIATE(-64);
    // EBPF_OP_LDDW pc=23 dst=r1 src=r1 offset=0 imm=1
#line 83 "sample/cgroup_sock_addr.c"
    r1 = POINTER(runtime_context->map_data[0].address);
    // EBPF_OP_CALL pc=25 dst=r0 src=r0 offset=0 imm=1
#line 83 "sample/cgroup_sock_addr.c"
    r0 = runtime_context->helper_data[0].address(r1, r2, r3, r4, r5, context);
    // EBPF_OP_MOV64_REG pc=26 dst=r7 src=r0 offset=0 imm=0
#line 83 "sample/cgroup_sock_addr.c"
    r7 = r0;
    // EBPF_OP_MOV64_IMM pc=27 dst=r0 src=r0 offset=0 imm=1
#line 83 "sample/cgroup_sock_addr.c"
    r0 = IMMEDIATE(1);
    // EBPF_OP_JEQ_IMM pc=28 dst=r7 src=r0 offset=12 imm=0
#line 84 "sample/cgroup_sock_addr.c"
    if (r7 == IMMEDIATE(0)) {
#line 84 "sample/cgroup_sock_addr.c"
        goto label_1;
#line 84 "sample/cgroup_sock_addr.c"
    }
    // EBPF_OP_MOV64_REG pc=29 dst=r1 src=r6 offset=0 imm=0
#line 52 "sample/cgroup_sock_addr.c"
    r1 = r6;
    // EBPF_OP_CALL pc=30 dst=r0 src=r0 offset=0 imm=26
#line 52 "sample/cgroup_sock_addr.c"
    r0 = runtime_context->helper_data[1].address(r1, r2, r3, r4, r5, context);
#line 52 "sample/cgroup_sock_addr.c"
    PreFetchCacheLine(PF_TEMPORAL_LEVEL_1, runtime_context->map_data[3].address);
    // EBPF_OP_STXDW pc=31 dst=r10 src=r0 offset=-8 imm=0
#line 52 "sample/cgroup_sock_addr.c"
    WRITE_ONCE_64(r10, (uint64_t)r0, OFFSET(-8));
    // EBPF_OP_MOV64_REG pc=32 dst=r2 src=r10 offset=0 imm=0
#line 52 "sample/cgroup_sock_addr.c"
    r2 = r10;
    // EBPF_OP_ADD64_IMM pc=33 dst=r2 src=r0 offset=0 imm=-64
#line 52 "sample/cgroup_sock_addr.c"
    r2 += IMMEDIATE(-64);
    // EBPF_OP_MOV64_REG pc=34 dst=r3 src=r10 offset=0 imm=0
#line 52 "sample/cgroup_sock_addr.c"
    r3 = r10;
    // EBPF_OP_ADD64_IMM pc=35 dst=r3 src=r0 offset=0 imm=-8
#line 52 "sample/cgroup_sock_addr.c"
    r3 += IMMEDIATE(-8);
    // EBPF_OP_LDDW pc=36 dst=r1 src=r1 offset=0 imm=4
#line 53 "sample/cgroup_sock_addr.c"
    r1 = POINTER(runtime_context->map_data[3].address);
    // EBPF_OP_MOV64_IMM pc=38 dst=r4 src=r0 offset=0 imm=0
#line 53 "sample/cgroup_sock_addr.c"
    r4 = IMMEDIATE(0);
    // EBPF_OP_CALL pc=39 dst=r0 src=r0 offset=0 imm=2
#line 53 "sample/cgroup_sock_addr.c"
    r0 = runtime_context->helper_data[2].address(r1, r2, r3, r4, r5, context);
    // EBPF_OP_LDXW pc=40 dst=r0 src=r7 offset=0 imm=0
#line 88 "sample/cgroup_sock_addr.c"
    READ_ONCE_32(r0, r7, OFFSET(0));
label_1:
    // EBPF_OP_EXIT pc=41 dst=r0 src=r0 offset=0 imm=0
#line 160 "sample/cgroup_sock_addr.c"
    return r0;
#line 158 "sample/cgroup_sock_addr.c"
}
#pragma code_seg(pop)
#line __LINE__ __FILE__

#pragma data_seg(push, "programs")
static program_entry_t _programs[] = {
    {
        0,
        {1, 154, 160}, // Version header.
        authorize_connect4,
        "cgroup~8",
        "cgroup/connect4",
        "authorize_connect4",
        authorize_connect4_maps,
        2,
        authorize_connect4_helpers,
        3,
        36,
        &authorize_connect4_program_type_guid,
        &authorize_connect4_attach_type_guid,
    },
    {
        0,
        {1, 154, 160}, // Version header.
        authorize_connect6,
        "cgroup~7",
        "cgroup/connect6",
        "authorize_connect6",
        authorize_connect6_maps,
        2,
        authorize_connect6_helpers,
        3,
        42,
        &authorize_connect6_program_type_guid,
        &authorize_connect6_attach_type_guid,
    },
    {
        0,
        {1, 154, 160}, // Version header.
        authorize_listen4,
        "cgroup~2",
        "cgroup/listen4",
        "authorize_listen4",
        authorize_listen4_maps,
        1,
        authorize_listen4_helpers,
        1,
        24,
        &authorize_listen4_program_type_guid,
        &authorize_listen4_attach_type_guid,
    },
    {
        0,
        {1, 154, 160}, // Version header.
        authorize_listen6,
        "cgroup~1",
        "cgroup/listen6",
        "authorize_listen6",
        authorize_listen6_maps,
        1,
        authorize_listen6_helpers,
        1,
        24,
        &authorize_listen6_program_type_guid,
        &authorize_listen6_attach_type_guid,
    },
    {
        0,
        {1, 154, 160}, // Version header.
        authorize_recv_accept4,
        "cgroup~6",
        "cgroup/recv_accept4",
        "authorize_recv_accept4",
        authorize_recv_accept4_maps,
        2,
        authorize_recv_accept4_helpers,
        3,
        36,
        &authorize_recv_accept4_program_type_guid,
        &authorize_recv_accept4_attach_type_guid,
    },
    {
        0,
        {1, 154, 160}, // Version header.
        authorize_recv_accept6,
        "cgroup~5",
        "cgroup/recv_accept6",
        "authorize_recv_accept6",
        authorize_recv_accept6_maps,
        2,
        authorize_recv_accept6_helpers,
        3,
        42,
        &authorize_recv_accept6_program_type_guid,
        &authorize_recv_accept6_attach_type_guid,
    },
    {
        0,
        {1, 154, 160}, // Version header.
        connect_authorization4,
        "cgroup~4",
        "cgroup/connect_authorization4",
        "connect_authorization4",
        connect_authorization4_maps,
        2,
        connect_authorization4_helpers,
        3,
        36,
        &connect_authorization4_program_type_guid,
        &connect_authorization4_attach_type_guid,
    },
    {
        0,
        {1, 154, 160}, // Version header.
        connect_authorization6,
        "cgroup~3",
        "cgroup/connect_authorization6",
        "connect_authorization6",
        connect_authorization6_maps,
        2,
        connect_authorization6_helpers,
        3,
        42,
        &connect_authorization6_program_type_guid,
        &connect_authorization6_attach_type_guid,
    },
};
#pragma data_seg(pop)

static void
_get_programs(_Outptr_result_buffer_(*count) program_entry_t** programs, _Out_ size_t* count)
{
    *programs = _programs;
    *count = 8;
}

static void
_get_version(_Out_ bpf2c_version_t* version)
{
    version->major = EBPF_VERSION_MAJOR;
    version->minor = EBPF_VERSION_MINOR;
    version->revision = EBPF_VERSION_REVISION;
}

static void
_get_map_initial_values(_Outptr_result_buffer_(*count) map_initial_values_t** map_initial_values, _Out_ size_t* count)
{
    *map_initial_values = NULL;
    *count = 0;
}

metadata_table_t cgroup_sock_addr_metadata_table = {
    sizeof(metadata_table_t),
    _get_programs,
    _get_maps,
    _get_hash,
    _get_version,
    _get_map_initial_values,
    _get_global_variable_sections,
};
