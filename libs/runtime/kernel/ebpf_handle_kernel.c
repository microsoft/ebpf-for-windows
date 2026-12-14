// Copyright (c) eBPF for Windows contributors
// SPDX-License-Identifier: MIT

#define EBPF_FILE_ID EBPF_FILE_ID_HANDLE

#include "ebpf_handle.h"
#include "ebpf_tracelog.h"
#include "framework.h"

extern _Ret_notnull_ DEVICE_OBJECT*
ebpf_driver_get_device_object();

_Must_inspect_result_ ebpf_result_t
ebpf_handle_table_initiate()
{
    return EBPF_SUCCESS;
}

void
ebpf_handle_table_terminate()
{
}

_Must_inspect_result_ ebpf_result_t
ebpf_handle_create(_Out_ ebpf_handle_t* handle, _Inout_ ebpf_base_object_t* object)
{
    EBPF_LOG_ENTRY();
    ebpf_result_t return_value;
    HANDLE file_handle = 0;
    OBJECT_ATTRIBUTES object_attributes;
    UNICODE_STRING object_name;
    IO_STATUS_BLOCK io_status_block;
    NTSTATUS status;
    FILE_OBJECT* file_object = NULL;

    RtlInitUnicodeString(&object_name, EBPF_SYMBOLIC_DEVICE_NAME);

    InitializeObjectAttributes(&object_attributes, &object_name, 0, NULL, NULL);

    status = ZwCreateFile(
        &file_handle,
        0, // Object handles must not have the data access rights required by the control IOCTL.
        &object_attributes,
        &io_status_block,
        NULL,
        0,
        0,
        FILE_CREATE,
        FILE_NON_DIRECTORY_FILE,
        NULL,
        0);

    if (!NT_SUCCESS(status)) {
        EBPF_LOG_NTSTATUS_API_FAILURE(EBPF_TRACELOG_KEYWORD_BASE, ZwCreateFile, status);
        return_value = EBPF_OPERATION_NOT_SUPPORTED;
        goto Done;
    }

    status = ObReferenceObjectByHandle(file_handle, 0, NULL, UserMode, &file_object, NULL);
    if (!NT_SUCCESS(status)) {
        EBPF_LOG_NTSTATUS_API_FAILURE(EBPF_TRACELOG_KEYWORD_BASE, ObReferenceObjectByHandle, status);
        return_value = EBPF_OPERATION_NOT_SUPPORTED;
        goto Done;
    }

    EBPF_OBJECT_ACQUIRE_REFERENCE_INDIRECT_USER(object);
    file_object->FsContext2 = object;

    *handle = (ebpf_handle_t)file_handle;
    file_handle = 0;
    return_value = EBPF_SUCCESS;

    EBPF_LOG_MESSAGE_UINT64(
        EBPF_TRACELOG_LEVEL_VERBOSE, EBPF_TRACELOG_KEYWORD_CORE, "ebpf_handle_create: returning handle", *handle);

Done:
    if (file_object) {
        ObDereferenceObject(file_object);
    }

    if (file_handle) {
        ObCloseHandle(file_handle, UserMode);
    }

    EBPF_RETURN_RESULT(return_value);
}

_Must_inspect_result_ ebpf_result_t
ebpf_handle_close(ebpf_handle_t handle)
{
    EBPF_LOG_ENTRY();

    EBPF_LOG_MESSAGE_UINT64(
        EBPF_TRACELOG_LEVEL_VERBOSE, EBPF_TRACELOG_KEYWORD_CORE, "ebpf_handle_close: closing handle", (uint64_t)handle);

    NTSTATUS status = ObCloseHandle((HANDLE)handle, UserMode);
    if (!NT_SUCCESS(status)) {
        EBPF_LOG_NTSTATUS_API_FAILURE(EBPF_TRACELOG_KEYWORD_BASE, ObCloseHandle, status);
        EBPF_RETURN_RESULT(EBPF_INVALID_OBJECT);
    } else {
        EBPF_RETURN_RESULT(EBPF_SUCCESS);
    }
}

_IRQL_requires_max_(PASSIVE_LEVEL) ebpf_result_t ebpf_reference_base_object_by_handle(
    ebpf_handle_t handle,
    _In_opt_ ebpf_compare_object_t compare_function,
    _In_opt_ const void* context,
    _Outptr_ struct _ebpf_base_object** object,
    uint32_t file_id,
    uint32_t line)
{
    ebpf_result_t return_value;
    NTSTATUS status;
    FILE_OBJECT* file_object = NULL;
    ebpf_base_object_t* local_object;

    status = ObReferenceObjectByHandle((HANDLE)handle, 0, *IoFileObjectType, UserMode, &file_object, NULL);
    if (!NT_SUCCESS(status)) {
        EBPF_LOG_NTSTATUS_API_FAILURE(EBPF_TRACELOG_KEYWORD_BASE, ObReferenceObjectByHandle, status);
        return_value = EBPF_INVALID_OBJECT;
        goto Done;
    }

    if (file_object->DeviceObject != ebpf_driver_get_device_object()) {
        return_value = EBPF_INVALID_OBJECT;
        goto Done;
    }

    local_object = (ebpf_base_object_t*)file_object->FsContext2;
    if (local_object == NULL) {
        return_value = EBPF_INVALID_OBJECT;
        goto Done;
    }

    if (compare_function) {
        if (!compare_function(local_object, context)) {
            return_value = EBPF_INVALID_OBJECT;
            goto Done;
        }
    }

    local_object->acquire_reference(local_object, false, file_id, line);
    *object = local_object;
    return_value = EBPF_SUCCESS;

Done:
    if (file_object) {
        ObDereferenceObject(file_object);
    }
    return return_value;
}
