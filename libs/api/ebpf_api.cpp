// Copyright (c) eBPF for Windows contributors
// SPDX-License-Identifier: MIT

#define _SILENCE_CXX17_CODECVT_HEADER_DEPRECATION_WARNING

#define EBPF_API_LOCKING _Requires_lock_not_held_(_ebpf_state_mutex)

#include "api_internal.h"
#include "bpf.h"
#include "bpf2c.h"
#include "device_helper.hpp"
#include "ebpf_api.h"
#include "ebpf_native_structs.h"
#include "ebpf_protocol.h"
#include "ebpf_ring_buffer_record.h"
#include "ebpf_serialize.h"
#include "ebpf_shared_framework.h"
#include "ebpf_tracelog.h"
// Undefine Windows min/max macros for ELFIO
#undef max
#undef min
#include "elfio_wrapper.hpp"
#include "hash.h"
#pragma warning(push)
#pragma warning(disable : 4200) // Zero-sized array in struct/union
#include "libbpf.h"
#pragma warning(pop)
#include "map_descriptors.hpp"
#define _PEPARSE_WINDOWS_CONFLICTS
#include "pe-parse/parse.h"
#include "rpc_client.h"
#if !defined(CONFIG_BPF_JIT_DISABLED) || !defined(CONFIG_BPF_INTERPRETER_DISABLED)
extern "C"
{
#include "ubpf.h"
}
#else
typedef unsigned char boolean;
#endif
#include "Verifier.h"

enum : uint32_t
{
    // Must match ebpf_ring_buffer_user_section_t.
    EBPF_RING_BUFFER_USER_SECTION_CONSUMER = 0,
    EBPF_RING_BUFFER_USER_SECTION_PRODUCER = 1,
    EBPF_RING_BUFFER_USER_SECTION_DATA = 2,
};
#include "utilities.hpp"
#include "windows_platform_common.hpp"

#include <algorithm>
#include <array>
#include <codecvt>
#include <cstdint>
#include <fcntl.h>
#include <functional>
#include <io.h>
#include <mutex>
#include <rpc.h>

using namespace peparse;
using namespace Platform;

#ifndef GUID_NULL
const GUID GUID_NULL = {0, 0, 0, {0, 0, 0, 0, 0, 0, 0, 0}};
#endif

#define MAX_CODE_SIZE (32 * 1024) // 32 KB

static std::mutex _ebpf_state_mutex;
_Guarded_by_(_ebpf_state_mutex) static std::map<ebpf_handle_t, ebpf_program_t*> _ebpf_programs;
_Guarded_by_(_ebpf_state_mutex) static std::map<ebpf_handle_t, ebpf_map_t*> _ebpf_maps;
_Guarded_by_(_ebpf_state_mutex) static std::vector<ebpf_object_t*> _ebpf_objects;
static std::mutex _ebpf_ring_mapping_mutex;

ebpf_api_namespace_guard::ebpf_api_namespace_guard() { begin_thread_namespace_operation(); }

ebpf_api_namespace_guard::~ebpf_api_namespace_guard() noexcept { end_thread_namespace_operation(); }

_Must_inspect_result_ ebpf_result_t
ebpf_set_thread_namespace(_In_ const GUID* namespace_guid) noexcept
{
    return set_thread_namespace(namespace_guid);
}

_Must_inspect_result_ ebpf_result_t
ebpf_get_thread_namespace(_Out_ GUID* namespace_guid) noexcept
{
    return get_thread_namespace(namespace_guid);
}

ebpf_result_t
ebpf_get_namespace_for_pin(_Out_ GUID* namespace_id) noexcept
{
    return ebpf_get_thread_namespace(namespace_id);
}

typedef struct _ebpf_ring_buffer_user_mapping
{
    HANDLE consumer_handle;
    HANDLE producer_handle;
    HANDLE data_handle;
    void* consumer_view;
    void* producer_view;
    void* data_view_1;
    void* data_view_2;
} ebpf_ring_buffer_user_mapping_t;

_Guarded_by_(_ebpf_ring_mapping_mutex) static std::map<void*, ebpf_ring_buffer_user_mapping_t> _ebpf_ring_mappings;

#define DEFAULT_PIN_ROOT_PATH "/ebpf/global"

#define SERVICE_PATH_PREFIX L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\"
#define PARAMETERS_PATH_PREFIX L"System\\CurrentControlSet\\Services\\"
#define SERVICE_PARAMETERS L"Parameters"
#define NPI_MODULE_ID L"NpiModuleId"

#define NO_EXCEPT_TRY \
    noexcept          \
    try

#define CATCH_NO_MEMORY_FD \
    catch (const std::bad_alloc&) { EBPF_RETURN_FD(ebpf_fd_invalid); }

#define CATCH_NO_MEMORY_EBPF_RESULT \
    catch (const std::bad_alloc&) { EBPF_RETURN_RESULT(EBPF_NO_MEMORY); }

#define CATCH_NO_MEMORY_PTR(T) \
    catch (const std::bad_alloc&) { EBPF_RETURN_POINTER(T, nullptr); }

#define CATCH_NO_MEMORY_WIN32 \
    catch (const std::bad_alloc&) { EBPF_RETURN_ERROR(ERROR_OUTOFMEMORY); }

#define CATCH_NO_MEMORY_BOOL \
    catch (const std::bad_alloc&) { EBPF_RETURN_BOOL(false); }

#define CATCH_NO_MEMORY_INT(X) \
    catch (const std::bad_alloc&) { EBPF_RETURN_ERROR(X); }

static _Must_inspect_result_ ebpf_result_t
_ebpf_safe_size_t_add3(size_t augend, size_t addend_1, size_t addend_2, _Out_ size_t* result) noexcept
{
    ebpf_result_t status = ebpf_safe_size_t_add(augend, addend_1, result);
    if (status != EBPF_SUCCESS) {
        return status;
    }

    return ebpf_safe_size_t_add(*result, addend_2, result);
}

static _Must_inspect_result_ ebpf_result_t
_ebpf_safe_size_t_multiply_add(size_t multiplicand, size_t multiplier, size_t addend, _Out_ size_t* result) noexcept
{
    ebpf_result_t status = ebpf_safe_size_t_multiply(multiplicand, multiplier, result);
    if (status != EBPF_SUCCESS) {
        return status;
    }

    return ebpf_safe_size_t_add(*result, addend, result);
}

typedef class _ebpf_signal
{
  public:
    _ebpf_signal()
    {
        _event = CreateEvent(nullptr, FALSE, FALSE, nullptr);
        if (_event == INVALID_HANDLE_VALUE) {
            throw std::bad_alloc();
        }
    }

    ~_ebpf_signal() noexcept { CloseHandle(_event); }

    void
    set() noexcept
    {
        SetEvent(_event);
    }

    void
    reset() noexcept
    {
        ResetEvent(_event);
    }

    void
    wait() noexcept
    {
        WaitForSingleObject(_event, INFINITE);
    }

    HANDLE
    get() noexcept { return _event; }

  private:
    HANDLE _event;
} ebpf_signal_t;

_Requires_lock_not_held_(_ebpf_state_mutex) static void _clean_up_ebpf_objects() noexcept;

// Used to serialize access to the pe-parse library.
static std::mutex _pe_parse_mutex;

static ebpf_result_t
_ebpf_program_load_native(
    _In_z_ const char* file_name, ebpf_execution_type_t execution_type, _Inout_ struct bpf_object* object) noexcept;

static _Ret_z_ const char*
_ebpf_get_section_string(
    _In_ const struct _ebpf_pe_context* pe_context,
    uintptr_t address,
    _In_ const image_section_header& section_header,
    _In_ const bounded_buffer* buffer) noexcept;

static _Must_inspect_result_ ebpf_result_t
_ebpf_link_mark_as_legacy_mode(ebpf_handle_t link_handle) noexcept;

static fd_t
_create_file_descriptor_for_handle(ebpf_handle_t handle) NO_EXCEPT_TRY
{
    return Platform::_open_osfhandle(handle, 0);
}
CATCH_NO_MEMORY_FD

inline static ebpf_handle_t
_get_handle_from_file_descriptor(fd_t fd) NO_EXCEPT_TRY
{
    if (fd < 0) {
        return ebpf_handle_invalid;
    }

    return Platform::_get_osfhandle(fd);
}
CATCH_NO_MEMORY_FD

inline static int
_ebpf_create_registry_key(HKEY root_key, _In_z_ const wchar_t* path) NO_EXCEPT_TRY
{
    return Platform::_create_registry_key(root_key, path);
}
CATCH_NO_MEMORY_WIN32

inline static int
_ebpf_update_registry_value(
    HKEY root_key,
    _In_z_ const wchar_t* sub_key,
    unsigned long type,
    _In_z_ const wchar_t* value_name,
    _In_reads_bytes_(value_size) const void* value,
    uint32_t value_size) NO_EXCEPT_TRY
{
    return Platform::_update_registry_value(root_key, sub_key, type, value_name, value, value_size);
}
CATCH_NO_MEMORY_WIN32

static std::wstring
_get_wstring_from_string(std::string& text) noexcept(false)
{
    std::wstring_convert<std::codecvt_utf8_utf16<wchar_t>> converter;
    std::wstring wide = converter.from_bytes(text);

    return wide;
}

_Requires_lock_not_held_(_ebpf_state_mutex) inline static ebpf_map_t* _get_ebpf_map_from_handle(
    ebpf_handle_t map_handle) NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();

    ebpf_assert(map_handle != ebpf_handle_invalid);

    ebpf_map_t* map = nullptr;
    std::unique_lock lock(_ebpf_state_mutex);
    std::map<ebpf_handle_t, ebpf_map_t*>::iterator it = _ebpf_maps.find(map_handle);
    if (it != _ebpf_maps.end()) {
        map = it->second;
    }

    EBPF_RETURN_POINTER(ebpf_map_t*, map);
}
CATCH_NO_MEMORY_PTR(ebpf_map_t*)

_Requires_lock_not_held_(_ebpf_state_mutex) inline static ebpf_program_t* _get_ebpf_program_from_handle(
    ebpf_handle_t program_handle) NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();
    ebpf_assert(program_handle != ebpf_handle_invalid);

    std::unique_lock lock(_ebpf_state_mutex);
    ebpf_program_t* program = nullptr;
    std::map<ebpf_handle_t, ebpf_program_t*>::iterator it = _ebpf_programs.find(program_handle);
    if (it != _ebpf_programs.end()) {
        program = it->second;
    }

    EBPF_RETURN_POINTER(ebpf_program_t*, program);
}
CATCH_NO_MEMORY_PTR(ebpf_program_t*)

uint32_t
ebpf_api_initiate() NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();

    ebpf_result_t result = ebpf_trace_initiate();
    if (result != EBPF_SUCCESS) {
        return ERROR_OUTOFMEMORY;
    }

    // This is best effort. If device handle does not initialize,
    // it will be re-attempted before an IOCTL call is made.
    (void)initialize_async_device_handle();

    EBPF_RETURN_RESULT(EBPF_SUCCESS);
}
CATCH_NO_MEMORY_EBPF_RESULT

void
ebpf_api_terminate() noexcept
{
    clear_ebpf_provider_data();
    _clean_up_ebpf_objects();
    ebpf_api_thread_local_cleanup();
    clean_up_async_device_handle();
#if !defined(CONFIG_BPF_JIT_DISABLED) || !defined(CONFIG_BPF_INTERPRETER_DISABLED)
    clean_up_rpc_binding();
#endif
    ebpf_trace_terminate();
}

static ebpf_result_t
_create_map(
    _In_opt_z_ const char* name,
    _In_ const ebpf_map_definition_in_memory_t* map_definition,
    ebpf_handle_t inner_map_handle,
    _Out_ ebpf_handle_t* map_handle) NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();

    ebpf_result_t result = EBPF_SUCCESS;
    uint32_t return_value = ERROR_SUCCESS;
    ebpf_protocol_buffer_t request_buffer;
    _ebpf_operation_create_map_request* request;
    ebpf_operation_create_map_reply_t reply;
    std::string map_name;
    size_t map_name_size;

    ebpf_assert(map_definition);
    ebpf_assert(map_handle);

    if (name != nullptr) {
        map_name = std::string(name);
    }
    *map_handle = ebpf_handle_invalid;
    map_name_size = map_name.size();

    size_t buffer_size = 0;
    result = ebpf_safe_size_t_add(offsetof(ebpf_operation_create_map_request_t, data), map_name_size, &buffer_size);
    if (result != EBPF_SUCCESS) {
        goto Exit;
    }

    request_buffer.resize(buffer_size);

    request = reinterpret_cast<ebpf_operation_create_map_request_t*>(request_buffer.data());
    request->header.id = ebpf_operation_id_t::EBPF_OPERATION_CREATE_MAP;
    result = ebpf_safe_size_t_to_uint16(request_buffer.size(), &request->header.length);
    if (result != EBPF_SUCCESS) {
        goto Exit;
    }
    request->ebpf_map_definition = *map_definition;
    request->inner_map_handle = (uint64_t)inner_map_handle;
    std::copy(
        map_name.begin(), map_name.end(), request_buffer.begin() + offsetof(ebpf_operation_create_map_request_t, data));

    return_value = invoke_ioctl(request_buffer, reply);
    if (return_value != ERROR_SUCCESS) {
        result = win32_error_code_to_ebpf_result(return_value);
        goto Exit;
    }
    ebpf_assert(reply.header.id == ebpf_operation_id_t::EBPF_OPERATION_CREATE_MAP);
    *map_handle = reply.handle;

Exit:
    EBPF_RETURN_RESULT(result);
}
CATCH_NO_MEMORY_EBPF_RESULT

_Must_inspect_result_ ebpf_result_t
ebpf_map_create(
    enum bpf_map_type map_type,
    _In_opt_z_ const char* map_name,
    uint32_t key_size,
    uint32_t value_size,
    uint32_t max_entries,
    _In_opt_ const struct bpf_map_create_opts* opts,
    _Out_ fd_t* map_fd) NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();
    ebpf_result_t result = EBPF_SUCCESS;
    ebpf_handle_t map_handle = ebpf_handle_invalid;
    ebpf_handle_t inner_map_handle = ebpf_handle_invalid;
    ebpf_map_definition_in_memory_t map_definition = {};

    ebpf_assert(map_fd);

    if (opts &&
        ((opts->map_flags & ~(uint32_t)BPF_F_NO_MAX_ENTRIES) != 0 || opts->numa_node != 0 || opts->map_ifindex != 0)) {
        result = EBPF_INVALID_ARGUMENT;
        goto Exit;
    }
    *map_fd = ebpf_fd_invalid;

    try {
        map_definition.type = map_type;
        map_definition.key_size = key_size;
        map_definition.value_size = value_size;
        map_definition.max_entries = max_entries;
        map_definition.map_flags = opts ? opts->map_flags : 0;

        // bpf_map_create_opts has inner_map_fd defined as __u32, so it cannot be set to
        // ebpf_fd_invalid (-1). Hence treat inner_map_fd = 0 as ebpf_fd_invalid.
        inner_map_handle = (opts && opts->inner_map_fd != 0) ? _get_handle_from_file_descriptor(opts->inner_map_fd)
                                                             : ebpf_handle_invalid;

        result = _create_map(map_name, &map_definition, inner_map_handle, &map_handle);
        if (result != EBPF_SUCCESS) {
            goto Exit;
        }
        *map_fd = _create_file_descriptor_for_handle(map_handle);
        if (*map_fd == ebpf_fd_invalid) {
            result = EBPF_NO_MEMORY;
            goto Exit;
        }
    } catch (const std::bad_alloc&) {
        result = EBPF_NO_MEMORY;
        goto Exit;
    } catch (...) {
        result = EBPF_FAILED;
        goto Exit;
    }

Exit:
    if (result != EBPF_SUCCESS) {
        if (map_handle != ebpf_handle_invalid) {
            Platform::CloseHandle(map_handle);
        }
    }
    EBPF_RETURN_RESULT(result);
}
CATCH_NO_MEMORY_EBPF_RESULT

static ebpf_result_t
_map_lookup_element(
    ebpf_handle_t handle,
    bool find_and_delete,
    uint32_t key_size,
    _In_reads_opt_(key_size) const uint8_t* key,
    uint32_t value_size,
    _Out_ uint8_t* value) NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();
    ebpf_result_t result = EBPF_SUCCESS;
    ebpf_assert(value);
    try {
        size_t request_buffer_size = 0;
        size_t reply_buffer_size = 0;
        result = ebpf_safe_size_t_add(
            EBPF_OFFSET_OF(ebpf_operation_map_find_element_request_t, key), key_size, &request_buffer_size);
        if (result != EBPF_SUCCESS) {
            goto Exit;
        }

        result = ebpf_safe_size_t_add(
            EBPF_OFFSET_OF(ebpf_operation_map_find_element_reply_t, value), value_size, &reply_buffer_size);
        if (result != EBPF_SUCCESS) {
            goto Exit;
        }

        ebpf_protocol_buffer_t request_buffer(request_buffer_size);
        ebpf_protocol_buffer_t reply_buffer(reply_buffer_size);
        auto request = reinterpret_cast<ebpf_operation_map_find_element_request_t*>(request_buffer.data());
        auto reply = reinterpret_cast<ebpf_operation_map_find_element_reply_t*>(reply_buffer.data());

        result = ebpf_safe_size_t_to_uint16(request_buffer.size(), &request->header.length);
        if (result != EBPF_SUCCESS) {
            goto Exit;
        }
        request->header.id = ebpf_operation_id_t::EBPF_OPERATION_MAP_FIND_ELEMENT;
        request->find_and_delete = find_and_delete;
        request->handle = handle;
        if (key_size > 0) {
            std::copy(key, key + key_size, request->key);
        }

        result = win32_error_code_to_ebpf_result(invoke_ioctl(request_buffer, reply_buffer));
        if (result == EBPF_SUCCESS) {
            ebpf_assert(reply->header.id == ebpf_operation_id_t::EBPF_OPERATION_MAP_FIND_ELEMENT);
            std::copy(reply->value, reply->value + value_size, value);
        }
    } catch (const std::bad_alloc&) {
        result = EBPF_NO_MEMORY;
        goto Exit;
    } catch (...) {
        result = EBPF_FAILED;
        goto Exit;
    }

Exit:
    EBPF_RETURN_RESULT(result);
}
CATCH_NO_MEMORY_EBPF_RESULT

static inline ebpf_result_t
_get_map_descriptor_properties(
    ebpf_handle_t handle,
    _Out_ uint32_t* type,
    _Out_ uint32_t* key_size,
    _Out_ uint32_t* value_size,
    _Out_ uint32_t* max_entries) NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();
    ebpf_result_t result = EBPF_SUCCESS;
    ebpf_map_t* map;

    ebpf_assert(type);
    ebpf_assert(key_size);
    ebpf_assert(value_size);
    ebpf_assert(max_entries);

    *type = BPF_MAP_TYPE_UNSPEC;
    *key_size = 0;
    *value_size = 0;
    *max_entries = 0;

    // First check if the map is present in the cache.
    map = _get_ebpf_map_from_handle(handle);
    if (map == nullptr) {
        // Map is not present in the local cache. Query map descriptor from execution context.
        ebpf_id_t id;
        ebpf_id_t inner_map_id;
        result = query_map_definition(handle, &id, type, key_size, value_size, max_entries, &inner_map_id);
        if (result != EBPF_SUCCESS) {
            result = EBPF_INVALID_ARGUMENT;
            goto Exit;
        }
    } else {
        *type = map->map_definition.type;
        *key_size = map->map_definition.key_size;
        *value_size = map->map_definition.value_size;
        *max_entries = map->map_definition.max_entries;
    }

Exit:
    EBPF_RETURN_RESULT(result);
}
CATCH_NO_MEMORY_EBPF_RESULT

static ebpf_result_t
_ebpf_map_lookup_element_helper(fd_t map_fd, bool find_and_delete, _In_opt_ const void* key, _Out_ void* value)
    NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();
    ebpf_result_t result = EBPF_SUCCESS;
    ebpf_handle_t map_handle;
    uint32_t key_size = 0;
    uint32_t value_size = 0;
    uint32_t max_entries = 0;
    uint32_t type;

    map_handle = _get_handle_from_file_descriptor(map_fd);
    if (map_handle == ebpf_handle_invalid) {
        result = EBPF_INVALID_FD;
        goto Exit;
    }

    // Get map properties, either from local cache or from execution context.
    result = _get_map_descriptor_properties(map_handle, &type, &key_size, &value_size, &max_entries);
    if (result != EBPF_SUCCESS) {
        goto Exit;
    }

    if (value == nullptr) {
        result = EBPF_INVALID_POINTER;
        goto Exit;
    }
    *((uint8_t*)value) = 0;

    if ((key == nullptr) && (key_size != 0)) {
        result = EBPF_INVALID_POINTER;
        goto Exit;
    }
    if ((key != nullptr) && (key_size == 0)) {
        result = EBPF_INVALID_ARGUMENT;
        goto Exit;
    }
    assert(value_size != 0);
    if (BPF_MAP_TYPE_PER_CPU(type)) {
        if (ebpf_safe_uint32_t_multiply(EBPF_PAD_8(value_size), libbpf_num_possible_cpus(), &value_size) !=
            EBPF_SUCCESS) {
            result = EBPF_ARITHMETIC_OVERFLOW;
            goto Exit;
        }
    }

    result = _map_lookup_element(map_handle, find_and_delete, key_size, (uint8_t*)key, value_size, (uint8_t*)value);
    if (result != EBPF_SUCCESS) {
        goto Exit;
    }

Exit:
    EBPF_RETURN_RESULT(result);
}
CATCH_NO_MEMORY_EBPF_RESULT

static _Must_inspect_result_ ebpf_result_t
_ebpf_map_lookup_element_batch_helper(
    fd_t map_fd,
    _In_opt_ const void* in_batch,
    _Out_ void* out_batch,
    _Out_ void* keys,
    _Out_ void* values,
    _Inout_ uint32_t* count,
    bool find_and_delete) NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();
    ebpf_result_t result = EBPF_SUCCESS;
    ebpf_handle_t map_handle = ebpf_handle_invalid;
    uint32_t key_size_u32 = 0;
    uint32_t value_size_u32 = 0;
    uint32_t max_entries_u32 = 0;
    uint32_t type = BPF_MAP_TYPE_UNSPEC;

    size_t input_count = *count;
    size_t count_returned = 0;
    size_t max_entries_per_batch = 0;
    size_t key_size = 0;
    size_t value_size = 0;
    size_t entry_size = 0;

    const uint8_t* previous_key = reinterpret_cast<const uint8_t*>(in_batch);

    ebpf_assert(keys);
    ebpf_assert(values);
    ebpf_assert(count);

    if (*count == 0) {
        result = EBPF_INVALID_ARGUMENT;
        goto Exit;
    }

    map_handle = _get_handle_from_file_descriptor(map_fd);
    if (map_handle == ebpf_handle_invalid) {
        result = EBPF_INVALID_FD;
        goto Exit;
    }

    // Get map properties, either from local cache or from execution context.
    result = _get_map_descriptor_properties(map_handle, &type, &key_size_u32, &value_size_u32, &max_entries_u32);
    if (result != EBPF_SUCCESS) {
        goto Exit;
    }

    key_size = key_size_u32;
    value_size = value_size_u32;

    if (key_size == 0 || value_size == 0 || input_count == 0) {
        result = EBPF_INVALID_ARGUMENT;
        goto Exit;
    }

    if (BPF_MAP_TYPE_PER_CPU(type)) {
        result = ebpf_safe_size_t_multiply(EBPF_PAD_8(value_size), libbpf_num_possible_cpus(), &value_size);
        if (result != EBPF_SUCCESS) {
            goto Exit;
        }
    }

    result = ebpf_safe_size_t_add(key_size, value_size, &entry_size);
    if (result != EBPF_SUCCESS) {
        goto Exit;
    }

    // Compute the maximum number of entries that can be updated in a single batch.
    max_entries_per_batch = UINT16_MAX - EBPF_OFFSET_OF(_ebpf_operation_map_get_next_key_value_batch_reply, data);
    max_entries_per_batch /= entry_size;
    if (max_entries_per_batch == 0) {
        result = EBPF_INVALID_ARGUMENT;
        goto Exit;
    }

    while (count_returned < input_count) {
        // Fetch the next batch of entries.
        size_t entries_to_fetch = std::min(input_count - count_returned, max_entries_per_batch);
        size_t request_buffer_size = 0;
        size_t reply_data_length = 0;
        size_t reply_buffer_size = 0;
        size_t entries_byte_count = 0;

        result = ebpf_safe_size_t_add(
            EBPF_OFFSET_OF(_ebpf_operation_map_get_next_key_value_batch_request, previous_key),
            previous_key ? key_size : 0,
            &request_buffer_size);
        if (result != EBPF_SUCCESS) {
            goto Exit;
        }

        result = ebpf_safe_size_t_multiply(entries_to_fetch, entry_size, &entries_byte_count);
        if (result != EBPF_SUCCESS) {
            goto Exit;
        }

        result = ebpf_safe_size_t_add(
            EBPF_OFFSET_OF(_ebpf_operation_map_get_next_key_value_batch_reply, data),
            entries_byte_count,
            &reply_buffer_size);
        if (result != EBPF_SUCCESS) {
            goto Exit;
        }

        ebpf_protocol_buffer_t request_buffer(request_buffer_size);
        auto request = reinterpret_cast<_ebpf_operation_map_get_next_key_value_batch_request*>(request_buffer.data());
        ebpf_protocol_buffer_t reply_buffer(reply_buffer_size);
        auto reply = reinterpret_cast<_ebpf_operation_map_get_next_key_value_batch_reply*>(reply_buffer.data());

        result = ebpf_safe_size_t_to_uint16(request_buffer.size(), &request->header.length);
        if (result != EBPF_SUCCESS) {
            goto Exit;
        }
        request->header.id = ebpf_operation_id_t::EBPF_OPERATION_MAP_GET_NEXT_KEY_VALUE_BATCH;
        request->handle = map_handle;
        request->find_and_delete = find_and_delete;
        if (previous_key) {
            std::copy(previous_key, previous_key + key_size, request->previous_key);
        }

        result = win32_error_code_to_ebpf_result(invoke_ioctl(request_buffer, reply_buffer));
        if (result != EBPF_SUCCESS) {
            goto Exit;
        }

        result = ebpf_safe_size_t_subtract(
            reply->header.length,
            EBPF_OFFSET_OF(_ebpf_operation_map_get_next_key_value_batch_reply, data),
            &reply_data_length);
        if (result != EBPF_SUCCESS) {
            goto Exit;
        }

        size_t entries_returned = reply_data_length / entry_size;

        // Add this check to make the static analyzer happy.
        if (entries_returned == 0) {
            result = EBPF_INVALID_ARGUMENT;
            goto Exit;
        }

        for (size_t index = 0; index < entries_returned; index++) {
            size_t entry_offset = 0;
            size_t value_offset = 0;
            size_t output_index = 0;
            size_t key_output_offset = 0;
            size_t value_output_offset = 0;

            result = ebpf_safe_size_t_multiply(index, entry_size, &entry_offset);
            if (result != EBPF_SUCCESS) {
                goto Exit;
            }

            result = ebpf_safe_size_t_add(entry_offset, key_size, &value_offset);
            if (result != EBPF_SUCCESS) {
                goto Exit;
            }

            result = ebpf_safe_size_t_add(count_returned, index, &output_index);
            if (result != EBPF_SUCCESS) {
                goto Exit;
            }

            result = ebpf_safe_size_t_multiply(output_index, key_size, &key_output_offset);
            if (result != EBPF_SUCCESS) {
                goto Exit;
            }

            result = ebpf_safe_size_t_multiply(output_index, value_size, &value_output_offset);
            if (result != EBPF_SUCCESS) {
                goto Exit;
            }

            uint8_t* key_data = reply->data + entry_offset;
            uint8_t* value_data = reply->data + value_offset;
            std::copy(key_data, key_data + key_size, (uint8_t*)keys + key_output_offset);
            std::copy(value_data, value_data + value_size, (uint8_t*)values + value_output_offset);
        }
        count_returned += entries_returned;

        // Set the previous_key for the next batch.
        if (find_and_delete || count_returned == 0) {
            // If find_and_delete is set to true, the entries are already deleted.
            // If no more entries are returned, there is no need to fetch more.
            // Hence the previous_key is set to null.
            previous_key = nullptr;
        } else {
            // Point previous_key to the last key in the batch.
            size_t previous_key_offset = 0;
            result = ebpf_safe_size_t_multiply(count_returned - 1, key_size, &previous_key_offset);
            if (result != EBPF_SUCCESS) {
                goto Exit;
            }
            previous_key = (uint8_t*)keys + previous_key_offset;
        }

        // Partial return signals last no more entries.
        if (entries_returned != entries_to_fetch) {
            break;
        }
    }

    memset((uint8_t*)out_batch, 0, key_size);
    // Copy previous key into out_batch, if find_and_delete is false.
    if (!find_and_delete && (previous_key != nullptr)) {
        std::copy(previous_key, previous_key + key_size, (uint8_t*)out_batch);
    }

    *count = static_cast<uint32_t>(count_returned);

Exit:
    EBPF_RETURN_RESULT(result);
}
CATCH_NO_MEMORY_EBPF_RESULT

_Must_inspect_result_ ebpf_result_t
ebpf_map_lookup_element(fd_t map_fd, _In_opt_ const void* key, _Out_ void* value) NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();
    auto result = _ebpf_map_lookup_element_helper(map_fd, false, key, value);
    EBPF_RETURN_RESULT(result);
}
CATCH_NO_MEMORY_EBPF_RESULT

_Must_inspect_result_ ebpf_result_t
ebpf_map_lookup_and_delete_element(fd_t map_fd, _In_opt_ const void* key, _Out_ void* value) NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();
    auto result = _ebpf_map_lookup_element_helper(map_fd, true, key, value);
    EBPF_RETURN_RESULT(result);
}
CATCH_NO_MEMORY_EBPF_RESULT

_Must_inspect_result_ ebpf_result_t
ebpf_map_lookup_element_batch(
    fd_t map_fd,
    _In_opt_ const void* in_batch,
    _Out_ void* out_batch,
    _Out_ void* keys,
    _Out_ void* values,
    _Inout_ uint32_t* count,
    uint64_t flags) NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();
    if (flags != 0) {
        EBPF_RETURN_RESULT(EBPF_INVALID_ARGUMENT);
    }
    ebpf_result_t result =
        _ebpf_map_lookup_element_batch_helper(map_fd, in_batch, out_batch, keys, values, count, false);
    EBPF_RETURN_RESULT(result);
}
CATCH_NO_MEMORY_EBPF_RESULT

_Must_inspect_result_ ebpf_result_t
ebpf_map_lookup_and_delete_element_batch(
    fd_t map_fd,
    _In_opt_ const void* in_batch,
    _Out_ void* out_batch,
    _Out_ void* keys,
    _Out_ void* values,
    _Inout_ uint32_t* count,
    uint64_t flags) NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();
    if (flags != 0) {
        EBPF_RETURN_RESULT(EBPF_INVALID_ARGUMENT);
    }
    ebpf_result_t result =
        _ebpf_map_lookup_element_batch_helper(map_fd, in_batch, out_batch, keys, values, count, true);
    EBPF_RETURN_RESULT(result);
}
CATCH_NO_MEMORY_EBPF_RESULT

static ebpf_result_t
_update_map_element(
    ebpf_handle_t map_handle,
    _In_opt_ const void* key,
    uint32_t key_size,
    _In_ const void* value,
    uint32_t value_size,
    uint64_t flags) NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();
    ebpf_result_t result;
    ebpf_protocol_buffer_t request_buffer;
    ebpf_operation_map_update_element_request_t* request;
    ebpf_assert(value);
    ebpf_assert(key || !key_size);

    try {
        size_t request_buffer_size = 0;
        result = _ebpf_safe_size_t_add3(
            EBPF_OFFSET_OF(ebpf_operation_map_update_element_request_t, data),
            key_size,
            value_size,
            &request_buffer_size);
        if (result != EBPF_SUCCESS) {
            goto Exit;
        }

        request_buffer.resize(request_buffer_size);
        request = reinterpret_cast<_ebpf_operation_map_update_element_request*>(request_buffer.data());

        result = ebpf_safe_size_t_to_uint16(request_buffer.size(), &request->header.length);
        if (result != EBPF_SUCCESS) {
            goto Exit;
        }
        request->header.id = ebpf_operation_id_t::EBPF_OPERATION_MAP_UPDATE_ELEMENT;
        request->handle = (uint64_t)map_handle;
        request->option = static_cast<ebpf_map_option_t>(flags);
        if (key_size > 0) {
            std::copy((uint8_t*)key, (uint8_t*)key + key_size, request->data);
        }
        std::copy((uint8_t*)value, (uint8_t*)value + value_size, request->data + key_size);

        result = win32_error_code_to_ebpf_result(invoke_ioctl(request_buffer));
    } catch (const std::bad_alloc&) {
        result = EBPF_NO_MEMORY;
        goto Exit;
    } catch (...) {
        result = EBPF_FAILED;
        goto Exit;
    }

Exit:
    EBPF_RETURN_RESULT(result);
}
CATCH_NO_MEMORY_EBPF_RESULT

static ebpf_result_t
_update_map_element_batch(
    ebpf_handle_t map_handle,
    _In_opt_ const void* key,
    size_t key_size,
    _In_ const void* value,
    size_t value_size,
    _Inout_ uint32_t* count,
    uint64_t flags) NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();
    ebpf_result_t result;
    ebpf_protocol_buffer_t request_buffer;
    ebpf_operation_map_update_element_batch_request_t* request;
    ebpf_operation_map_update_element_batch_reply_t reply;
    size_t input_count = *count;
    size_t max_entries_per_batch = 0;
    size_t entry_size = 0;

    ebpf_assert(value);
    ebpf_assert(key || !key_size);

    if (key_size == 0 || value_size == 0 || input_count == 0) {
        result = EBPF_INVALID_ARGUMENT;
        goto Exit;
    }

    result = ebpf_safe_size_t_add(key_size, value_size, &entry_size);
    if (result != EBPF_SUCCESS) {
        goto Exit;
    }

    // Compute the maximum number of entries that can be updated in a single batch.
    max_entries_per_batch = UINT16_MAX - EBPF_OFFSET_OF(ebpf_operation_map_update_element_batch_request_t, data);
    max_entries_per_batch /= entry_size;
    if (max_entries_per_batch == 0) {
        result = EBPF_INVALID_ARGUMENT;
        goto Exit;
    }

    try {
        for (size_t key_index = 0; key_index < input_count;) {
            // Compute the number of entries to update in this batch.
            size_t entries_to_update = std::min(input_count - key_index, max_entries_per_batch);
            size_t request_buffer_size = 0;

            result = _ebpf_safe_size_t_multiply_add(
                entries_to_update,
                entry_size,
                EBPF_OFFSET_OF(ebpf_operation_map_update_element_batch_request_t, data),
                &request_buffer_size);
            if (result != EBPF_SUCCESS) {
                goto Exit;
            }

            request_buffer.resize(request_buffer_size);
            request = reinterpret_cast<ebpf_operation_map_update_element_batch_request_t*>(request_buffer.data());

            result = ebpf_safe_size_t_to_uint16(request_buffer.size(), &request->header.length);
            if (result != EBPF_SUCCESS) {
                goto Exit;
            }
            request->header.id = ebpf_operation_id_t::EBPF_OPERATION_MAP_UPDATE_ELEMENT_BATCH;
            request->handle = (uint64_t)map_handle;
            request->option = static_cast<ebpf_map_option_t>(flags);

            for (size_t index = 0; index < entries_to_update; index++) {
                size_t source_index = 0;
                size_t source_key_offset = 0;
                size_t source_value_offset = 0;
                size_t destination_key_offset = 0;
                size_t destination_value_offset = 0;

                result = ebpf_safe_size_t_add(key_index, index, &source_index);
                if (result != EBPF_SUCCESS) {
                    goto Exit;
                }

                result = ebpf_safe_size_t_multiply(source_index, key_size, &source_key_offset);
                if (result != EBPF_SUCCESS) {
                    goto Exit;
                }

                result = ebpf_safe_size_t_multiply(source_index, value_size, &source_value_offset);
                if (result != EBPF_SUCCESS) {
                    goto Exit;
                }

                result = ebpf_safe_size_t_multiply(index, entry_size, &destination_key_offset);
                if (result != EBPF_SUCCESS) {
                    goto Exit;
                }

                result = ebpf_safe_size_t_add(destination_key_offset, key_size, &destination_value_offset);
                if (result != EBPF_SUCCESS) {
                    goto Exit;
                }

                uint8_t* source_key = (uint8_t*)key + source_key_offset;
                uint8_t* source_value = (uint8_t*)value + source_value_offset;
                uint8_t* destination_key = request->data + destination_key_offset;
                uint8_t* destination_value = request->data + destination_value_offset;

                std::copy(source_key, source_key + key_size, destination_key);
                std::copy(source_value, source_value + value_size, destination_value);
            }

            result = win32_error_code_to_ebpf_result(invoke_ioctl(request_buffer, reply));
            if (result != EBPF_SUCCESS) {
                goto Exit;
            }

            // Check number of entries updated in this batch.
            if (reply.count_of_elements_processed != entries_to_update) {
                result = EBPF_INVALID_ARGUMENT;
                goto Exit;
            }

            key_index += entries_to_update;
        }
        result = EBPF_SUCCESS;
    } catch (const std::bad_alloc&) {
        result = EBPF_NO_MEMORY;
        goto Exit;
    } catch (...) {
        result = EBPF_FAILED;
        goto Exit;
    }

Exit:
    EBPF_RETURN_RESULT(result);
}
CATCH_NO_MEMORY_EBPF_RESULT

static ebpf_result_t
_update_map_element_with_handle(
    ebpf_handle_t map_handle, uint32_t key_size, _In_ const uint8_t* key, ebpf_handle_t value_handle, uint64_t flags)
    NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();
    ebpf_assert(key);
    ebpf_result_t result = EBPF_SUCCESS;
    ebpf_protocol_buffer_t request_buffer(
        EBPF_OFFSET_OF(ebpf_operation_map_update_element_with_handle_request_t, key) + key_size);
    auto request = reinterpret_cast<ebpf_operation_map_update_element_with_handle_request_t*>(request_buffer.data());

    result = ebpf_safe_size_t_to_uint16(request_buffer.size(), &request->header.length);
    if (result != EBPF_SUCCESS) {
        EBPF_RETURN_RESULT(result);
    }
    request->header.id = ebpf_operation_id_t::EBPF_OPERATION_MAP_UPDATE_ELEMENT_WITH_HANDLE;
    request->map_handle = (uintptr_t)map_handle;
    request->value_handle = (uintptr_t)value_handle;
    request->option = static_cast<ebpf_map_option_t>(flags);
    std::copy(key, key + key_size, request->key);

    EBPF_RETURN_RESULT(win32_error_code_to_ebpf_result(invoke_ioctl(request_buffer)));
}
CATCH_NO_MEMORY_EBPF_RESULT

_Must_inspect_result_ ebpf_result_t
ebpf_map_update_element(fd_t map_fd, _In_opt_ const void* key, _In_ const void* value, uint64_t flags) NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();
    ebpf_result_t result = EBPF_SUCCESS;
    ebpf_handle_t map_handle;
    uint32_t key_size = 0;
    uint32_t value_size = 0;
    uint32_t max_entries = 0;
    uint32_t type;

    switch (flags) {
    case EBPF_ANY:
    case EBPF_NOEXIST:
    case EBPF_EXIST:
        break;
    default:
        EBPF_RETURN_RESULT(EBPF_INVALID_ARGUMENT);
    }

    map_handle = _get_handle_from_file_descriptor(map_fd);
    if (map_handle == ebpf_handle_invalid) {
        EBPF_RETURN_RESULT(EBPF_INVALID_FD);
    }

    // Get map properties, either from local cache or from execution context.
    result = _get_map_descriptor_properties(map_handle, &type, &key_size, &value_size, &max_entries);
    if (result != EBPF_SUCCESS) {
        EBPF_RETURN_RESULT(result);
    }

    if (value == nullptr) {
        EBPF_RETURN_RESULT(EBPF_INVALID_POINTER);
    }

    if ((key == nullptr) && (key_size != 0)) {
        EBPF_RETURN_RESULT(EBPF_INVALID_POINTER);
    }
    if ((key != nullptr) && (key_size == 0)) {
        EBPF_RETURN_RESULT(EBPF_INVALID_ARGUMENT);
    }
    assert(value_size != 0);
    assert(type != 0);

    if (BPF_MAP_TYPE_PER_CPU(type)) {
        value_size = EBPF_PAD_8(value_size) * libbpf_num_possible_cpus();
    }

    if ((type == BPF_MAP_TYPE_PROG_ARRAY) || (type == BPF_MAP_TYPE_HASH_OF_MAPS) ||
        (type == BPF_MAP_TYPE_ARRAY_OF_MAPS)) {
        fd_t fd = *(fd_t*)value;
        ebpf_handle_t handle = ebpf_handle_invalid;
        // If the fd is valid, resolve it to a handle, else pass ebpf_handle_invalid to the IOCTL.
        if (fd != ebpf_fd_invalid) {
            handle = _get_handle_from_file_descriptor(fd);
            if (handle == ebpf_handle_invalid) {
                EBPF_RETURN_RESULT(EBPF_INVALID_FD);
            }
        }

        assert(key_size != 0);
        __analysis_assume(key_size != 0);
        EBPF_RETURN_RESULT(_update_map_element_with_handle(map_handle, key_size, (const uint8_t*)key, handle, flags));
    } else {
        EBPF_RETURN_RESULT(_update_map_element(map_handle, key, key_size, value, value_size, flags));
    }
}
CATCH_NO_MEMORY_EBPF_RESULT

_Must_inspect_result_ ebpf_result_t
ebpf_map_update_element_batch(
    fd_t map_fd, _In_opt_ const void* keys, _In_ const void* values, _Inout_ uint32_t* count, uint64_t flags)
    NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();
    ebpf_result_t result = EBPF_SUCCESS;
    ebpf_handle_t map_handle = ebpf_handle_invalid;
    uint32_t key_size_u32 = 0;
    uint32_t value_size_u32 = 0;
    uint32_t max_entries_u32 = 0;
    size_t key_size = 0;
    size_t value_size = 0;
    size_t input_count = *count;

    uint32_t type = BPF_MAP_TYPE_UNSPEC;

    ebpf_assert(values);

    switch (flags) {
    case EBPF_ANY:
    case EBPF_NOEXIST:
    case EBPF_EXIST:
        break;
    default:
        EBPF_RETURN_RESULT(EBPF_INVALID_ARGUMENT);
    }

    map_handle = _get_handle_from_file_descriptor(map_fd);
    if (map_handle == ebpf_handle_invalid) {
        EBPF_RETURN_RESULT(EBPF_INVALID_FD);
    }

    // Get map properties, either from local cache or from execution context.
    result = _get_map_descriptor_properties(map_handle, &type, &key_size_u32, &value_size_u32, &max_entries_u32);
    if (result != EBPF_SUCCESS) {
        EBPF_RETURN_RESULT(result);
    }

    key_size = key_size_u32;
    value_size = value_size_u32;

    if ((keys == nullptr) != (key_size == 0)) {
        EBPF_RETURN_RESULT(EBPF_INVALID_ARGUMENT);
    }
    assert(value_size != 0);
    assert(type != 0);

    if (BPF_MAP_TYPE_PER_CPU(type)) {
        value_size = EBPF_PAD_8(value_size) * libbpf_num_possible_cpus();
    }

    if ((type == BPF_MAP_TYPE_PROG_ARRAY) || (type == BPF_MAP_TYPE_HASH_OF_MAPS) ||
        (type == BPF_MAP_TYPE_ARRAY_OF_MAPS)) {
        for (size_t index = 0; index < input_count; index++) {
            fd_t fd = reinterpret_cast<const fd_t*>(values)[index];
            const uint8_t* key = reinterpret_cast<const uint8_t*>(keys) + index * key_size;
            ebpf_handle_t handle = ebpf_handle_invalid;
            // If the fd is valid, resolve it to a handle, else pass ebpf_handle_invalid to the IOCTL.
            if (fd != ebpf_fd_invalid) {
                handle = _get_handle_from_file_descriptor(fd);
                if (handle == ebpf_handle_invalid) {
                    EBPF_RETURN_RESULT(EBPF_INVALID_FD);
                }
            }

            assert(key_size != 0);
            __analysis_assume(key_size != 0);
            result = _update_map_element_with_handle(map_handle, static_cast<uint32_t>(key_size), key, handle, flags);
            if (result != EBPF_SUCCESS) {
                EBPF_RETURN_RESULT(result);
            }
        }
        EBPF_RETURN_RESULT(result);
    } else {
        EBPF_RETURN_RESULT(_update_map_element_batch(map_handle, keys, key_size, values, value_size, count, flags));
    }
}
CATCH_NO_MEMORY_EBPF_RESULT

_Must_inspect_result_ ebpf_result_t
ebpf_map_delete_element(fd_t map_fd, _In_ const void* key) NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();
    ebpf_result_t result = EBPF_SUCCESS;
    ebpf_handle_t map_handle;
    uint32_t key_size = 0;
    uint32_t value_size = 0;
    uint32_t max_entries = 0;
    uint32_t type;
    ebpf_protocol_buffer_t request_buffer;
    ebpf_operation_map_delete_element_request_t* request;

    map_handle = _get_handle_from_file_descriptor(map_fd);
    if (map_handle == ebpf_handle_invalid) {
        result = EBPF_INVALID_FD;
        goto Exit;
    }

    // Get map properties, either from local cache or from execution context.
    result = _get_map_descriptor_properties(map_handle, &type, &key_size, &value_size, &max_entries);
    if (result != EBPF_SUCCESS) {
        goto Exit;
    }
    if (key_size == 0) {
        result = EBPF_INVALID_ARGUMENT;
        goto Exit;
    }
    if (key == nullptr) {
        result = EBPF_INVALID_POINTER;
        goto Exit;
    }
    assert(value_size != 0);

    try {
        size_t request_buffer_size = 0;
        result = ebpf_safe_size_t_add(
            EBPF_OFFSET_OF(ebpf_operation_map_delete_element_request_t, key), key_size, &request_buffer_size);
        if (result != EBPF_SUCCESS) {
            goto Exit;
        }

        request_buffer.resize(request_buffer_size);
        request = reinterpret_cast<ebpf_operation_map_delete_element_request_t*>(request_buffer.data());

        result = ebpf_safe_size_t_to_uint16(request_buffer.size(), &request->header.length);
        if (result != EBPF_SUCCESS) {
            goto Exit;
        }
        request->header.id = ebpf_operation_id_t::EBPF_OPERATION_MAP_DELETE_ELEMENT;
        request->handle = (uint64_t)map_handle;
        std::copy((uint8_t*)key, (uint8_t*)key + key_size, request->key);

        result = win32_error_code_to_ebpf_result(invoke_ioctl(request_buffer));
        if (result == EBPF_INVALID_OBJECT) {
            result = EBPF_INVALID_FD;
        }
    } catch (const std::bad_alloc&) {
        result = EBPF_NO_MEMORY;
        goto Exit;
    } catch (...) {
        result = EBPF_FAILED;
        goto Exit;
    }

Exit:
    EBPF_RETURN_RESULT(result);
}
CATCH_NO_MEMORY_EBPF_RESULT

_Must_inspect_result_ ebpf_result_t
ebpf_map_delete_element_batch(fd_t map_fd, _In_ const void* keys, _Inout_ uint32_t* count, uint64_t flags) NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();
    ebpf_result_t result = EBPF_SUCCESS;
    ebpf_handle_t map_handle;
    uint32_t key_size_u32;
    uint32_t value_size_u32;
    uint32_t max_entries_u32;
    uint32_t type;
    ebpf_protocol_buffer_t request_buffer;
    ebpf_operation_map_delete_element_batch_request_t* request;
    ebpf_operation_map_delete_element_batch_reply_t reply;
    size_t key_size;
    size_t value_size;
    size_t input_count = *count;
    size_t max_entries_per_batch;

    if (flags != 0) {
        result = EBPF_INVALID_ARGUMENT;
        goto Exit;
    }

    ebpf_assert(keys);

    map_handle = _get_handle_from_file_descriptor(map_fd);
    if (map_handle == ebpf_handle_invalid) {
        result = EBPF_INVALID_FD;
        goto Exit;
    }

    // Get map properties, either from local cache or from execution context.
    result = _get_map_descriptor_properties(map_handle, &type, &key_size_u32, &value_size_u32, &max_entries_u32);
    if (result != EBPF_SUCCESS) {
        goto Exit;
    }

    key_size = key_size_u32;
    value_size = value_size_u32;

    if (key_size == 0 || value_size == 0 || input_count == 0) {
        result = EBPF_INVALID_ARGUMENT;
        goto Exit;
    }
    assert(value_size != 0);

    // Compute the maximum number of entries that can be updated in a single batch.
    max_entries_per_batch = UINT16_MAX - EBPF_OFFSET_OF(ebpf_operation_map_delete_element_batch_request_t, keys);
    max_entries_per_batch /= key_size;

    if (max_entries_per_batch == 0) {
        result = EBPF_INVALID_ARGUMENT;
        goto Exit;
    }

    try {
        for (size_t key_index = 0; key_index < input_count;) {
            // Compute the number of entries to update in this batch.
            size_t entries_to_delete = std::min(input_count - key_index, max_entries_per_batch);
            size_t request_buffer_size = 0;
            size_t copy_length = 0;
            size_t key_offset = 0;

            result = _ebpf_safe_size_t_multiply_add(
                key_size,
                entries_to_delete,
                EBPF_OFFSET_OF(ebpf_operation_map_delete_element_batch_request_t, keys),
                &request_buffer_size);
            if (result != EBPF_SUCCESS) {
                goto Exit;
            }

            request_buffer.resize(request_buffer_size);
            request = reinterpret_cast<ebpf_operation_map_delete_element_batch_request_t*>(request_buffer.data());

            result = ebpf_safe_size_t_to_uint16(request_buffer.size(), &request->header.length);
            if (result != EBPF_SUCCESS) {
                goto Exit;
            }
            request->header.id = ebpf_operation_id_t::EBPF_OPERATION_MAP_DELETE_ELEMENT_BATCH;
            request->handle = (uint64_t)map_handle;

            // Copy keys into request buffer.
            result = ebpf_safe_size_t_multiply(key_size, key_index, &key_offset);
            if (result != EBPF_SUCCESS) {
                goto Exit;
            }

            result = ebpf_safe_size_t_multiply(key_size, entries_to_delete, &copy_length);
            if (result != EBPF_SUCCESS) {
                goto Exit;
            }

            memcpy(request->keys, (uint8_t*)keys + key_offset, copy_length);

            result = win32_error_code_to_ebpf_result(invoke_ioctl(request_buffer, reply));
            if (result == EBPF_INVALID_OBJECT) {
                result = EBPF_INVALID_FD;
            }
            if (result != EBPF_SUCCESS) {
                goto Exit;
            }
            if (reply.count_of_elements_processed != entries_to_delete) {
                result = EBPF_INVALID_ARGUMENT;
                goto Exit;
            }
            key_index += reply.count_of_elements_processed;
        }
    } catch (const std::bad_alloc&) {
        result = EBPF_NO_MEMORY;
        goto Exit;
    } catch (...) {
        result = EBPF_FAILED;
        goto Exit;
    }

Exit:
    EBPF_RETURN_RESULT(result);
}
CATCH_NO_MEMORY_EBPF_RESULT

_Must_inspect_result_ ebpf_result_t
ebpf_map_get_next_key(fd_t map_fd, _In_opt_ const void* previous_key, _Out_opt_ void* next_key) NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();
    ebpf_result_t result = EBPF_SUCCESS;
    ebpf_protocol_buffer_t request_buffer;
    ebpf_protocol_buffer_t reply_buffer;
    ebpf_operation_map_get_next_key_request_t* request;
    ebpf_operation_map_get_next_key_reply_t* reply;
    uint32_t key_size = 0;
    uint32_t value_size = 0;
    uint32_t max_entries = 0;
    uint32_t type;
    ebpf_handle_t map_handle = ebpf_handle_invalid;

    map_handle = _get_handle_from_file_descriptor(map_fd);
    if (map_handle == ebpf_handle_invalid) {
        result = EBPF_INVALID_FD;
        goto Exit;
    }

    // Get map properties, either from local cache or from execution context.
    result = _get_map_descriptor_properties(map_handle, &type, &key_size, &value_size, &max_entries);
    if (result != EBPF_SUCCESS) {
        goto Exit;
    }
    if (key_size == 0) {
        result = EBPF_OPERATION_NOT_SUPPORTED;
        goto Exit;
    }
    if (next_key == NULL) {
        result = EBPF_INVALID_POINTER;
        goto Exit;
    }
    assert(value_size != 0);

    try {
        size_t request_buffer_size = 0;
        size_t reply_buffer_size = 0;
        result = ebpf_safe_size_t_add(
            offsetof(ebpf_operation_map_get_next_key_request_t, previous_key), key_size, &request_buffer_size);
        if (result != EBPF_SUCCESS) {
            goto Exit;
        }

        result = ebpf_safe_size_t_add(
            offsetof(ebpf_operation_map_get_next_key_reply_t, next_key), key_size, &reply_buffer_size);
        if (result != EBPF_SUCCESS) {
            goto Exit;
        }

        request_buffer.resize(request_buffer_size);
        reply_buffer.resize(reply_buffer_size);
        request = reinterpret_cast<ebpf_operation_map_get_next_key_request_t*>(request_buffer.data());
        reply = reinterpret_cast<ebpf_operation_map_get_next_key_reply_t*>(reply_buffer.data());

        result = ebpf_safe_size_t_to_uint16(request_buffer.size(), &request->header.length);
        if (result != EBPF_SUCCESS) {
            goto Exit;
        }
        request->header.id = ebpf_operation_id_t::EBPF_OPERATION_MAP_GET_NEXT_KEY;
        request->handle = map_handle;
        if (previous_key) {
            uint8_t* end = (uint8_t*)previous_key + key_size;
            std::copy((uint8_t*)previous_key, end, request->previous_key);
        } else {
            request->header.length = offsetof(ebpf_operation_map_get_next_key_request_t, previous_key);
        }

        result = win32_error_code_to_ebpf_result(invoke_ioctl(request_buffer, reply_buffer));

        if (result == EBPF_SUCCESS) {
            ebpf_assert(reply->header.id == ebpf_operation_id_t::EBPF_OPERATION_MAP_GET_NEXT_KEY);
            std::copy(reply->next_key, reply->next_key + key_size, (uint8_t*)next_key);
        }
    } catch (const std::bad_alloc&) {
        result = EBPF_NO_MEMORY;
        goto Exit;
    } catch (...) {
        result = EBPF_FAILED;
        goto Exit;
    }

Exit:
    EBPF_RETURN_ENUMERATION_RESULT(result);
}
CATCH_NO_MEMORY_EBPF_RESULT

/**
 * @brief Emit a WARNING trace if the supplied program type has been deprecated.
 *
 * @param[in] program_type Program type being loaded.
 * @param[in] program_name Optional name of the program being loaded.
 */
static void
_ebpf_log_deprecated_program_type(
    _In_ const ebpf_program_type_t* program_type, _In_opt_z_ const char* program_name) noexcept
{
    if (IsEqualGUID(*program_type, EBPF_PROGRAM_TYPE_BIND)) {
        EBPF_LOG_MESSAGE_STRING(
            EBPF_TRACELOG_LEVEL_WARNING,
            EBPF_TRACELOG_KEYWORD_API,
            "Loading deprecated program type BPF_PROG_TYPE_BIND. "
            "Migrate to BPF_PROG_TYPE_CGROUP_SOCK_ADDR with BPF_CGROUP_INET4_BIND / BPF_CGROUP_INET6_BIND.",
            program_name != nullptr ? program_name : "");
    }
}

#if !defined(CONFIG_BPF_JIT_DISABLED) || !defined(CONFIG_BPF_INTERPRETER_DISABLED)
static ebpf_result_t
_create_program(
    ebpf_program_type_t program_type,
    _In_ const std::string& file_name,
    _In_ const std::string& section_name,
    _In_ const std::string& program_name,
    _Out_ ebpf_handle_t* program_handle) noexcept(false)
{
    EBPF_LOG_ENTRY();
    ebpf_protocol_buffer_t request_buffer;
    ebpf_operation_create_program_request_t* request;
    ebpf_operation_create_program_reply_t reply;
    ebpf_result_t result = EBPF_SUCCESS;
    size_t request_buffer_size = 0;
    size_t section_name_offset = 0;
    size_t program_name_offset = 0;
    ebpf_assert(program_handle);
    *program_handle = ebpf_handle_invalid;

    _ebpf_log_deprecated_program_type(&program_type, program_name.c_str());

    result = _ebpf_safe_size_t_add3(
        offsetof(ebpf_operation_create_program_request_t, data),
        file_name.size(),
        section_name.size(),
        &request_buffer_size);
    if (result != EBPF_SUCCESS) {
        EBPF_RETURN_RESULT(result);
    }

    result = ebpf_safe_size_t_add(request_buffer_size, program_name.size(), &request_buffer_size);
    if (result != EBPF_SUCCESS) {
        EBPF_RETURN_RESULT(result);
    }

    result = ebpf_safe_size_t_add(
        offsetof(ebpf_operation_create_program_request_t, data), file_name.size(), &section_name_offset);
    if (result != EBPF_SUCCESS) {
        EBPF_RETURN_RESULT(result);
    }

    result = ebpf_safe_size_t_add(section_name_offset, section_name.size(), &program_name_offset);
    if (result != EBPF_SUCCESS) {
        EBPF_RETURN_RESULT(result);
    }

    request_buffer.resize(request_buffer_size);

    request = reinterpret_cast<ebpf_operation_create_program_request_t*>(request_buffer.data());
    request->header.id = ebpf_operation_id_t::EBPF_OPERATION_CREATE_PROGRAM;
    result = ebpf_safe_size_t_to_uint16(request_buffer.size(), &request->header.length);
    if (result != EBPF_SUCCESS) {
        EBPF_RETURN_RESULT(result);
    }
    request->program_type = program_type;
    result = ebpf_safe_size_t_to_uint16(section_name_offset, &request->section_name_offset);
    if (result != EBPF_SUCCESS) {
        EBPF_RETURN_RESULT(result);
    }
    result = ebpf_safe_size_t_to_uint16(program_name_offset, &request->program_name_offset);
    if (result != EBPF_SUCCESS) {
        EBPF_RETURN_RESULT(result);
    }
    std::copy(
        file_name.begin(),
        file_name.end(),
        request_buffer.begin() + offsetof(ebpf_operation_create_program_request_t, data));

    std::copy(section_name.begin(), section_name.end(), request_buffer.begin() + request->section_name_offset);
    std::copy(program_name.begin(), program_name.end(), request_buffer.begin() + request->program_name_offset);

    uint32_t error = invoke_ioctl(request_buffer, reply);
    if (error != ERROR_SUCCESS) {
        goto Exit;
    }
    ebpf_assert(reply.header.id == ebpf_operation_id_t::EBPF_OPERATION_CREATE_PROGRAM);
    *program_handle = reply.program_handle;

Exit:
    EBPF_RETURN_RESULT(win32_error_code_to_ebpf_result(error));
}
#endif

void
ebpf_free_string(_In_opt_ _Post_invalid_ const char* error_message) noexcept
{
    EBPF_LOG_ENTRY();
    ebpf_free(const_cast<char*>(error_message));
    EBPF_LOG_EXIT();
}

_Must_inspect_result_ ebpf_result_t
ebpf_object_pin(fd_t fd, _In_z_ const char* path) NO_EXCEPT_TRY
{
    uint64_t cookie;
    return ebpf_object_pin_with_cookie(fd, path, &cookie);
}
CATCH_NO_MEMORY_EBPF_RESULT

ebpf_result_t
ebpf_object_pin_with_cookie(fd_t fd, _In_z_ const char* path, _Out_ uint64_t* cookie) NO_EXCEPT_TRY
{
    ebpf_api_namespace_guard namespace_guard;
    EBPF_LOG_ENTRY();
    ebpf_result_t result = EBPF_SUCCESS;
    ebpf_handle_t handle;

    ebpf_assert(path);
    char canonical_path[MAX_PATH];
    uint32_t return_value = ebpf_canonicalize_path(canonical_path, sizeof(canonical_path), path);
    if (return_value != ERROR_SUCCESS) {
        EBPF_RETURN_RESULT(EBPF_INVALID_ARGUMENT);
    }

    if (fd <= 0) {
        EBPF_RETURN_RESULT(EBPF_INVALID_ARGUMENT);
    }

    handle = _get_handle_from_file_descriptor(fd);
    if (handle == ebpf_handle_invalid) {
        EBPF_RETURN_RESULT(EBPF_INVALID_FD);
    }

    auto path_length = strlen(canonical_path);
    size_t request_buffer_size = 0;
    result = ebpf_safe_size_t_add(
        offsetof(ebpf_operation_update_pinning_request_t, path), path_length, &request_buffer_size);
    if (result != EBPF_SUCCESS) {
        EBPF_RETURN_RESULT(result);
    }

    ebpf_protocol_buffer_t request_buffer(request_buffer_size);
    auto request = reinterpret_cast<ebpf_operation_update_pinning_request_t*>(request_buffer.data());

    request->header.id = ebpf_operation_id_t::EBPF_OPERATION_UPDATE_PINNING_EX;
    result = ebpf_safe_size_t_to_uint16(request_buffer.size(), &request->header.length);
    if (result != EBPF_SUCCESS) {
        EBPF_RETURN_RESULT(result);
    }
    request->handle = handle;
    std::copy(canonical_path, canonical_path + path_length, request->path);
    ebpf_operation_update_pinning_ex_reply_t reply{};
    result = win32_error_code_to_ebpf_result(invoke_ioctl(request_buffer, reply));
    if (result == EBPF_SUCCESS) {
        if (reply.header.length != sizeof(reply) || reply.header.id != EBPF_OPERATION_UPDATE_PINNING_EX ||
            reply.pin_cookie == 0) {
            EBPF_RETURN_RESULT(EBPF_INVALID_ARGUMENT);
        }
        *cookie = reply.pin_cookie;
    }

    EBPF_RETURN_RESULT(result);
}
CATCH_NO_MEMORY_EBPF_RESULT

_Must_inspect_result_ ebpf_result_t
ebpf_object_unpin(_In_z_ const char* path) NO_EXCEPT_TRY
{
    ebpf_api_namespace_guard namespace_guard;
    EBPF_LOG_ENTRY();
    ebpf_assert(path);
    char canonical_path[MAX_PATH];
    uint32_t return_value = ebpf_canonicalize_path(canonical_path, sizeof(canonical_path), path);
    if (return_value != ERROR_SUCCESS) {
        ebpf_result_t result = win32_error_code_to_ebpf_result(return_value);
        EBPF_RETURN_RESULT(result);
    }

    auto path_length = strlen(canonical_path);
    size_t request_buffer_size = 0;
    ebpf_result_t result = ebpf_safe_size_t_add(
        offsetof(ebpf_operation_update_pinning_request_t, path), path_length, &request_buffer_size);
    if (result != EBPF_SUCCESS) {
        EBPF_RETURN_RESULT(result);
    }

    ebpf_protocol_buffer_t request_buffer(request_buffer_size);
    auto request = reinterpret_cast<ebpf_operation_update_pinning_request_t*>(request_buffer.data());

    request->header.id = ebpf_operation_id_t::EBPF_OPERATION_UPDATE_PINNING;
    result = ebpf_safe_size_t_to_uint16(request_buffer.size(), &request->header.length);
    if (result != EBPF_SUCCESS) {
        EBPF_RETURN_RESULT(result);
    }
    request->handle = UINT64_MAX;
    std::copy(canonical_path, canonical_path + path_length, request->path);
    EBPF_RETURN_RESULT(win32_error_code_to_ebpf_result(invoke_ioctl(request_buffer)));
}
CATCH_NO_MEMORY_EBPF_RESULT

static ebpf_result_t
_ebpf_object_unpin_handle_if_matches(ebpf_handle_t handle, _In_z_ const char* path, uint64_t cookie) NO_EXCEPT_TRY
{
    ebpf_api_namespace_guard namespace_guard;
    char canonical_path[MAX_PATH];
    if (path == nullptr || ebpf_canonicalize_path(canonical_path, sizeof(canonical_path), path) != ERROR_SUCCESS) {
        return EBPF_INVALID_ARGUMENT;
    }
    if (handle == ebpf_handle_invalid) {
        return EBPF_INVALID_FD;
    }
    size_t length = strlen(canonical_path);
    alignas(ebpf_operation_delete_pinning_if_matches_request_t)
        std::array<uint8_t, offsetof(ebpf_operation_delete_pinning_if_matches_request_t, path) + MAX_PATH>
            buffer{};
    auto request = reinterpret_cast<ebpf_operation_delete_pinning_if_matches_request_t*>(buffer.data());
    request->header.id = EBPF_OPERATION_DELETE_PINNING_IF_MATCHES;
    ebpf_result_t result = ebpf_safe_size_t_to_uint16(
        offsetof(ebpf_operation_delete_pinning_if_matches_request_t, path) + length, &request->header.length);
    if (result != EBPF_SUCCESS) {
        return result;
    }
    request->handle = handle;
    request->pin_cookie = cookie;
    std::copy(canonical_path, canonical_path + length, request->path);
    ebpf_protocol_buffer_t bytes(buffer.begin(), buffer.begin() + request->header.length);
    return win32_error_code_to_ebpf_result(invoke_ioctl(bytes));
}
CATCH_NO_MEMORY_EBPF_RESULT

ebpf_result_t
ebpf_object_unpin_if_matches(fd_t expected_fd, _In_z_ const char* path, uint64_t cookie) noexcept
{
    return _ebpf_object_unpin_handle_if_matches(_get_handle_from_file_descriptor(expected_fd), path, cookie);
}

struct ebpf_native_pin_rollback
{
    std::array<char, EBPF_MAX_PIN_PATH_LENGTH> path{};
    ebpf_handle_t handle = ebpf_handle_invalid;
    GUID namespace_id{};
    uint8_t ownership = EBPF_NATIVE_MAP_PIN_NONE;
    uint64_t cookie = 0;
};

static ebpf_result_t
_ebpf_prepare_native_pin_rollback(const std::vector<ebpf_map_t*>& maps, std::vector<ebpf_native_pin_rollback>& rollback)
{
    rollback.resize(maps.size());
    for (size_t index = 0; index < maps.size(); ++index) {
        if (maps[index]->map_definition.pinning != LIBBPF_PIN_BY_NAME) {
            continue;
        }
        if (maps[index]->pin_path == nullptr ||
            ebpf_canonicalize_path(rollback[index].path.data(), rollback[index].path.size(), maps[index]->pin_path) !=
                ERROR_SUCCESS) {
            return EBPF_INVALID_OBJECT;
        }
    }
    return EBPF_SUCCESS;
}

static void
_ebpf_rollback_native_pins(const std::vector<ebpf_native_pin_rollback>& rollback) noexcept
{
    for (const auto& pin : rollback) {
        if (pin.ownership != EBPF_NATIVE_MAP_PIN_CREATED || pin.handle == ebpf_handle_invalid || pin.path[0] == 0) {
            continue;
        }
        ebpf_result_t result = _ebpf_object_unpin_handle_if_matches(pin.handle, pin.path.data(), pin.cookie);
        if (result != EBPF_SUCCESS && result != EBPF_KEY_NOT_FOUND) {
            EBPF_LOG_MESSAGE_UINT64(
                EBPF_TRACELOG_LEVEL_ERROR, EBPF_TRACELOG_KEYWORD_API, "Native pin rollback failed", result);
        }
    }
}

void
ebpf_object_unpin_if_matches_cleanup(fd_t expected_fd, _In_z_ const char* path, uint64_t cookie) noexcept
{
    ebpf_result_t result = ebpf_object_unpin_if_matches(expected_fd, path, cookie);
    if (result != EBPF_SUCCESS && result != EBPF_OBJECT_NOT_FOUND && result != EBPF_KEY_NOT_FOUND) {
        EBPF_LOG_MESSAGE_UINT64(
            EBPF_TRACELOG_LEVEL_ERROR, EBPF_TRACELOG_KEYWORD_API, "Conditional pin rollback failed", result);
    }
}

_Must_inspect_result_ ebpf_result_t
ebpf_map_pin(_In_ struct bpf_map* map, _In_opt_z_ const char* path) NO_EXCEPT_TRY
{
    ebpf_api_namespace_guard namespace_guard;
    EBPF_LOG_ENTRY();
    ebpf_assert(map);
    GUID namespace_id;
    ebpf_result_t result = ebpf_get_namespace_for_pin(&namespace_id);
    if (result != EBPF_SUCCESS) {
        EBPF_RETURN_RESULT(result);
    }
    if (map->pin_path == nullptr && path == nullptr) {
        EBPF_RETURN_RESULT(EBPF_INVALID_ARGUMENT);
    }
    if (map->pinned) {
        if (!IsEqualGUID(map->pinned_namespace, namespace_id)) {
            EBPF_RETURN_RESULT(EBPF_INVALID_ARGUMENT);
        }
        EBPF_RETURN_RESULT(
            (map->pin_path != nullptr && path != nullptr && strcmp(path, map->pin_path) == 0)
                ? EBPF_OBJECT_ALREADY_EXISTS
                : EBPF_ALREADY_PINNED);
    }
    if (path != nullptr) {
        // If pin path is already set, the pin path provided now should be same
        // as the one previously set.
        if (map->pin_path != nullptr && strcmp(path, map->pin_path) != 0) {
            EBPF_RETURN_RESULT(EBPF_INVALID_ARGUMENT);
        }
        if (map->pin_path == nullptr) {
            map->pin_path = cxplat_duplicate_string(path);
            if (map->pin_path == nullptr) {
                EBPF_RETURN_RESULT(EBPF_NO_MEMORY);
            }
        }
    }
    assert(map->map_handle != ebpf_handle_invalid);
    assert(map->map_fd > 0);
    result = ebpf_object_pin_with_cookie(map->map_fd, map->pin_path, &map->pin_cookie);
    if (result == EBPF_SUCCESS) {
        map->pinned = true;
        map->pinned_namespace = namespace_id;
    }

    EBPF_RETURN_RESULT(result);
}
CATCH_NO_MEMORY_EBPF_RESULT

static ebpf_result_t
_validate_native_map_pin_path(_In_ const ebpf_map_t& map, _In_opt_z_ const char* path) noexcept;

_Must_inspect_result_ ebpf_result_t
ebpf_map_set_pin_path(_In_ struct bpf_map* map, _In_opt_z_ const char* path) NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();
    ebpf_assert(map);
    if (map->object != nullptr && map->object->execution_type == EBPF_EXECUTION_NATIVE &&
        (!map->object->loaded || map->pinned)) {
        ebpf_result_t result = _validate_native_map_pin_path(*map, path);
        if (result != EBPF_SUCCESS) {
            EBPF_RETURN_RESULT(result);
        }
    }

    char* old_path = map->pin_path;
    if (path != nullptr) {
        path = cxplat_duplicate_string(path);
        if (path == nullptr) {
            EBPF_RETURN_RESULT(EBPF_NO_MEMORY);
        }
    }
    map->pin_path = const_cast<char*>(path);
    ebpf_free(old_path);

    EBPF_RETURN_RESULT(EBPF_SUCCESS);
}
CATCH_NO_MEMORY_EBPF_RESULT

_Must_inspect_result_ ebpf_result_t
ebpf_map_unpin(_In_ struct bpf_map* map, _In_opt_z_ const char* path) NO_EXCEPT_TRY
{
    ebpf_api_namespace_guard namespace_guard;
    EBPF_LOG_ENTRY();
    ebpf_assert(map);
    GUID namespace_id;
    ebpf_result_t result = ebpf_get_namespace_for_pin(&namespace_id);
    if (result != EBPF_SUCCESS) {
        EBPF_RETURN_RESULT(result);
    }
    if (map->pin_path != nullptr) {
        // If pin path is already set, the pin path provided now should be same
        // as the one previously set.
        if (path != nullptr && strcmp(path, map->pin_path) != 0) {
            EBPF_RETURN_RESULT(EBPF_INVALID_ARGUMENT);
        }
        path = map->pin_path;
    } else if (path == nullptr) {
        EBPF_RETURN_RESULT(EBPF_INVALID_ARGUMENT);
    }
    assert(map->map_handle != ebpf_handle_invalid);
    assert(map->map_fd > 0);

    result = ebpf_object_unpin(path);
    if (result == EBPF_SUCCESS && map->pinned && IsEqualGUID(map->pinned_namespace, namespace_id)) {
        map->pinned = false;
    }

    EBPF_RETURN_RESULT(result);
}
CATCH_NO_MEMORY_EBPF_RESULT

ebpf_result_t
ebpf_object_get(_In_z_ const char* path, _Out_ fd_t* fd) NO_EXCEPT_TRY
{
    ebpf_api_namespace_guard namespace_guard;
    EBPF_LOG_ENTRY();
    ebpf_assert(fd);
    ebpf_assert(path);
    ebpf_result_t result = EBPF_SUCCESS;

    char canonical_path[MAX_PATH];
    uint32_t return_value = ebpf_canonicalize_path(canonical_path, sizeof(canonical_path), path);
    if (return_value != ERROR_SUCCESS) {
        EBPF_RETURN_RESULT(EBPF_INVALID_ARGUMENT);
    }

    size_t path_length = strlen(canonical_path);
    size_t request_buffer_size = 0;
    result = ebpf_safe_size_t_add(
        offsetof(ebpf_operation_get_pinned_object_request_t, path), path_length, &request_buffer_size);
    if (result != EBPF_SUCCESS) {
        *fd = (fd_t)ebpf_fd_invalid;
        EBPF_RETURN_RESULT(result);
    }

    ebpf_protocol_buffer_t request_buffer(request_buffer_size);
    auto request = reinterpret_cast<ebpf_operation_get_pinned_object_request_t*>(request_buffer.data());
    ebpf_operation_get_pinned_object_reply_t reply;

    request->header.id = ebpf_operation_id_t::EBPF_OPERATION_GET_PINNED_OBJECT;
    result = ebpf_safe_size_t_to_uint16(request_buffer.size(), &request->header.length);
    if (result != EBPF_SUCCESS) {
        *fd = (fd_t)ebpf_fd_invalid;
        EBPF_RETURN_RESULT(result);
    }
    std::copy(canonical_path, canonical_path + path_length, request->path);
    uint32_t win32_result = invoke_ioctl(request_buffer, reply);
    if (win32_result != ERROR_SUCCESS) {
        *fd = (fd_t)ebpf_fd_invalid;
        EBPF_RETURN_RESULT(win32_error_code_to_ebpf_result(win32_result));
    }

    ebpf_assert(reply.header.id == ebpf_operation_id_t::EBPF_OPERATION_GET_PINNED_OBJECT);

    ebpf_handle_t handle = reply.handle;
    *fd = _create_file_descriptor_for_handle(handle);
    if (*fd == ebpf_fd_invalid) {
        Platform::CloseHandle(handle);
        result = EBPF_NO_MEMORY;
    }

    EBPF_RETURN_RESULT(result);
}
CATCH_NO_MEMORY_EBPF_RESULT

_Must_inspect_result_ ebpf_result_t
ebpf_program_query_info(
    fd_t fd,
    _Out_ ebpf_execution_type_t* execution_type,
    _Outptr_result_z_ const char** file_name,
    _Outptr_result_z_ const char** section_name) NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();
    ebpf_result_t result;
    ebpf_handle_t handle = _get_handle_from_file_descriptor(fd);
    if (handle == ebpf_handle_invalid) {
        EBPF_RETURN_RESULT(EBPF_INVALID_FD);
    }

    ebpf_assert(execution_type);
    ebpf_assert(file_name);
    ebpf_assert(section_name);

    ebpf_protocol_buffer_t reply_buffer(1024);
    ebpf_operation_query_program_info_request_t request{
        sizeof(request), ebpf_operation_id_t::EBPF_OPERATION_QUERY_PROGRAM_INFO, handle};

    auto reply = reinterpret_cast<ebpf_operation_query_program_info_reply_t*>(reply_buffer.data());

    uint32_t retval = invoke_ioctl(request, reply_buffer);
    if (retval != ERROR_SUCCESS) {
        result = win32_error_code_to_ebpf_result(retval);
        __analysis_assume(result != EBPF_SUCCESS);
        EBPF_RETURN_RESULT(result);
    }
    ebpf_assert(reply->header.id == ebpf_operation_id_t::EBPF_OPERATION_QUERY_PROGRAM_INFO);

    size_t file_name_length = 0;
    size_t section_name_length = 0;
    size_t file_name_allocation_length = 0;
    size_t section_name_allocation_length = 0;
    result = ebpf_safe_size_t_subtract(reply->section_name_offset, reply->file_name_offset, &file_name_length);
    if (result != EBPF_SUCCESS) {
        EBPF_RETURN_RESULT(EBPF_INVALID_ARGUMENT);
    }
    result = ebpf_safe_size_t_subtract(reply->header.length, reply->section_name_offset, &section_name_length);
    if (result != EBPF_SUCCESS) {
        EBPF_RETURN_RESULT(EBPF_INVALID_ARGUMENT);
    }
    result = ebpf_safe_size_t_add(file_name_length, 1, &file_name_allocation_length);
    if (result != EBPF_SUCCESS) {
        EBPF_RETURN_RESULT(result);
    }
    result = ebpf_safe_size_t_add(section_name_length, 1, &section_name_allocation_length);
    if (result != EBPF_SUCCESS) {
        EBPF_RETURN_RESULT(result);
    }
    char* local_file_name =
        reinterpret_cast<char*>(ebpf_allocate_with_tag(file_name_allocation_length, EBPF_POOL_TAG_DEFAULT));
    char* local_section_name =
        reinterpret_cast<char*>(ebpf_allocate_with_tag(section_name_allocation_length, EBPF_POOL_TAG_DEFAULT));

    if (!local_file_name || !local_section_name) {
        ebpf_free(local_file_name);
        ebpf_free(local_section_name);
        EBPF_RETURN_RESULT(EBPF_NO_MEMORY);
    }

    memcpy(local_file_name, reply_buffer.data() + reply->file_name_offset, file_name_length);
    memcpy(local_section_name, reply_buffer.data() + reply->section_name_offset, section_name_length);

    local_file_name[file_name_length] = '\0';
    local_section_name[section_name_length] = '\0';

    *execution_type = (ebpf_execution_type_t)reply->code_type;
    *file_name = local_file_name;
    *section_name = local_section_name;

    EBPF_RETURN_RESULT(win32_error_code_to_ebpf_result(retval));
}
CATCH_NO_MEMORY_EBPF_RESULT

static ebpf_result_t
_link_ebpf_program(
    ebpf_handle_t program_handle,
    _In_ const ebpf_attach_type_t* attach_type,
    _Out_ ebpf_handle_t* link_handle,
    _In_reads_bytes_opt_(attach_parameter_size) uint8_t* attach_parameter,
    size_t attach_parameter_size) NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();
    ebpf_protocol_buffer_t request_buffer;
    ebpf_operation_link_program_request_t* request;
    ebpf_operation_link_program_reply_t reply;
    ebpf_result_t result = EBPF_SUCCESS;

    ebpf_assert(attach_type);
    ebpf_assert(attach_parameter || !attach_parameter_size);

    try {
        size_t buffer_size = 0;
        result = ebpf_safe_size_t_add(
            offsetof(ebpf_operation_link_program_request_t, data), attach_parameter_size, &buffer_size);
        if (result != EBPF_SUCCESS) {
            EBPF_RETURN_RESULT(result);
        }

        request_buffer.resize(buffer_size);
        request = reinterpret_cast<ebpf_operation_link_program_request_t*>(request_buffer.data());
        request->header.id = ebpf_operation_id_t::EBPF_OPERATION_LINK_PROGRAM;
        result = ebpf_safe_size_t_to_uint16(request_buffer.size(), &request->header.length);
        if (result != EBPF_SUCCESS) {
            EBPF_RETURN_RESULT(result);
        }
        request->program_handle = program_handle;
        request->attach_type = *attach_type;

        if (attach_parameter_size > 0) {
            memcpy_s(request->data, attach_parameter_size, attach_parameter, attach_parameter_size);
        }

        result = win32_error_code_to_ebpf_result(invoke_ioctl(request_buffer, reply));
        if (result != EBPF_SUCCESS) {
            EBPF_RETURN_RESULT(result);
        }
        ebpf_assert(reply.header.id == ebpf_operation_id_t::EBPF_OPERATION_LINK_PROGRAM);

        *link_handle = reply.link_handle;
        EBPF_RETURN_RESULT(EBPF_SUCCESS);
    } catch (const std::bad_alloc&) {
        EBPF_RETURN_RESULT(EBPF_NO_MEMORY);
    } catch (...) {
        EBPF_RETURN_RESULT(EBPF_FAILED);
    }
}
CATCH_NO_MEMORY_EBPF_RESULT

static void
_clean_up_ebpf_link(_Frees_ptr_opt_ ebpf_link_t* link) noexcept
{
    EBPF_LOG_ENTRY();
    if (link == nullptr) {
        EBPF_RETURN_VOID();
    }

    // Suppress warning 6001: Using uninitialized memory '*link'.
    // This is a false positive.  The memory is initialized in ebpf_link_create
    // and ebpf_link_attach.
#pragma warning(push)
#pragma warning(disable : 6001)
    if (link->fd != ebpf_fd_invalid) {
        Platform::_close(link->fd);
    }
    ebpf_free(link->pin_path);
    ebpf_free(link);
#pragma warning(pop)
    EBPF_RETURN_VOID();
}

static ebpf_result_t
_detach_link_by_handle(ebpf_handle_t link_handle) NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();
    ebpf_operation_unlink_program_request_t request = {0};
    request.header.length = sizeof(request);
    request.header.id = ebpf_operation_id_t::EBPF_OPERATION_UNLINK_PROGRAM;
    request.link_handle = link_handle;

    EBPF_RETURN_RESULT(win32_error_code_to_ebpf_result(invoke_ioctl(request)));
}
CATCH_NO_MEMORY_EBPF_RESULT

_Must_inspect_result_ ebpf_result_t
ebpf_detach_link_by_fd(fd_t fd) NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();
    ebpf_handle_t link_handle = _get_handle_from_file_descriptor(fd);
    if (link_handle == ebpf_handle_invalid) {
        EBPF_RETURN_RESULT(EBPF_INVALID_FD);
    }

    EBPF_RETURN_RESULT(_detach_link_by_handle(link_handle));
}
CATCH_NO_MEMORY_EBPF_RESULT

_Must_inspect_result_ ebpf_result_t
_ebpf_program_attach(
    ebpf_handle_t program_handle,
    _In_opt_ const ebpf_program_t* program,
    _In_opt_ const ebpf_attach_type_t* attach_type,
    _In_reads_bytes_opt_(attach_parameters_size) void* attach_parameters,
    size_t attach_parameters_size,
    _Out_opt_ ebpf_handle_t* link_handle,
    _Out_opt_ fd_t* link_fd) NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();
    ebpf_assert(attach_parameters || !attach_parameters_size);

    ebpf_handle_t local_link_handle = ebpf_handle_invalid;

    if (link_handle != nullptr) {
        *link_handle = ebpf_handle_invalid;
    }

    if (attach_type == nullptr) {
        // Unspecified attach_type is allowed only if we can find an ebpf_program_t.
        if (program == nullptr || IsEqualGUID(program->attach_type, GUID_NULL)) {
            EBPF_RETURN_RESULT(EBPF_INVALID_ARGUMENT);
        }

        attach_type = &program->attach_type;
    }

    ebpf_result_t result = _link_ebpf_program(
        program_handle, attach_type, &local_link_handle, (uint8_t*)attach_parameters, attach_parameters_size);
    if (result != EBPF_SUCCESS) {
        EBPF_RETURN_RESULT(result);
    }

    if (link_handle == nullptr && link_fd == nullptr) {
        result = _ebpf_link_mark_as_legacy_mode(local_link_handle);
        Platform::CloseHandle(local_link_handle);
        local_link_handle = ebpf_handle_invalid;
        if (result != EBPF_SUCCESS) {
            EBPF_RETURN_RESULT(result);
        }

    } else {
        if (link_fd != nullptr) {
            *link_fd = _create_file_descriptor_for_handle(local_link_handle);
            if (*link_fd == ebpf_fd_invalid) {
                Platform::CloseHandle(local_link_handle);
                local_link_handle = ebpf_handle_invalid;
                EBPF_RETURN_RESULT(EBPF_NO_MEMORY);
            }
        }
        if (link_handle != nullptr) {
            *link_handle = local_link_handle;
            local_link_handle = ebpf_handle_invalid;
        }
    }

    EBPF_RETURN_RESULT(EBPF_SUCCESS);
}
CATCH_NO_MEMORY_EBPF_RESULT

_Must_inspect_result_ ebpf_result_t
ebpf_program_attach(
    _In_ const struct bpf_program* program,
    _In_opt_ const ebpf_attach_type_t* attach_type,
    _In_reads_bytes_opt_(attach_params_size) void* attach_parameters,
    size_t attach_params_size,
    _Outptr_opt_ struct bpf_link** link) NO_EXCEPT_TRY
{
    ebpf_api_namespace_guard namespace_guard;
    EBPF_LOG_ENTRY();

    ebpf_assert(program);

    ebpf_link_t* new_link = nullptr;

    if (link != nullptr) {
        new_link = (ebpf_link_t*)ebpf_allocate_with_tag(sizeof(ebpf_link_t), EBPF_POOL_TAG_DEFAULT);
        if (new_link == nullptr) {
            EBPF_RETURN_RESULT(EBPF_NO_MEMORY);
        }
    }

    ebpf_result_t result = _ebpf_program_attach(
        program->handle,
        program,
        attach_type,
        attach_parameters,
        attach_params_size,
        new_link ? &new_link->handle : nullptr,
        new_link ? &new_link->fd : nullptr);

    if (result != EBPF_SUCCESS) {
        ebpf_free(new_link);
        EBPF_RETURN_RESULT(result);
    }

    if (link != nullptr) {
        *link = new_link;
    }

    EBPF_RETURN_RESULT(result);
}
CATCH_NO_MEMORY_EBPF_RESULT

_Must_inspect_result_ ebpf_result_t
ebpf_program_attach_by_fds(
    fd_t program_fd,
    _In_opt_ const ebpf_attach_type_t* attach_type,
    _In_reads_bytes_opt_(attach_parameters_size) void* attach_parameters,
    size_t attach_parameters_size,
    _Out_opt_ fd_t* link) NO_EXCEPT_TRY
{
    ebpf_api_namespace_guard namespace_guard;
    EBPF_LOG_ENTRY();

    ebpf_handle_t program_handle = _get_handle_from_file_descriptor(program_fd);
    if (program_handle == ebpf_handle_invalid) {
        EBPF_RETURN_RESULT(EBPF_INVALID_FD);
    }

    ebpf_program_t* program = nullptr;
    if (attach_type == nullptr) {
        program = _get_ebpf_program_from_handle(program_handle);
    }

    EBPF_RETURN_RESULT(_ebpf_program_attach(
        program_handle, program, attach_type, attach_parameters, attach_parameters_size, nullptr, link));
}
CATCH_NO_MEMORY_EBPF_RESULT

_Must_inspect_result_ ebpf_result_t
ebpf_program_attach_by_fd(
    fd_t program_fd,
    _In_opt_ const ebpf_attach_type_t* attach_type,
    _In_reads_bytes_opt_(attach_parameters_size) void* attach_parameters,
    size_t attach_parameters_size,
    _Outptr_opt_ struct bpf_link** link) NO_EXCEPT_TRY
{
    ebpf_api_namespace_guard namespace_guard;
    EBPF_LOG_ENTRY();

    ebpf_link_t* new_link = nullptr;
    if (link != nullptr) {
        new_link = (ebpf_link_t*)ebpf_allocate_with_tag(sizeof(ebpf_link_t), EBPF_POOL_TAG_DEFAULT);
        if (new_link == nullptr) {
            EBPF_RETURN_RESULT(EBPF_NO_MEMORY);
        }
    }

    ebpf_result_t result = ebpf_program_attach_by_fds(
        program_fd, attach_type, attach_parameters, attach_parameters_size, new_link ? &new_link->fd : nullptr);
    if (result != EBPF_SUCCESS) {
        ebpf_free(new_link);
        EBPF_RETURN_RESULT(result);
    }

    if (new_link != nullptr && link != nullptr) {
        new_link->handle = _get_handle_from_file_descriptor(new_link->fd);
        *link = new_link;
    }
    EBPF_RETURN_RESULT(EBPF_SUCCESS);
}
CATCH_NO_MEMORY_EBPF_RESULT

_Must_inspect_result_ ebpf_result_t
ebpf_api_unlink_program(ebpf_handle_t link_handle) NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();
    ebpf_operation_unlink_program_request_t request = {0};
    request.header.length = sizeof(request);
    request.header.id = ebpf_operation_id_t::EBPF_OPERATION_UNLINK_PROGRAM;
    request.link_handle = link_handle;

    EBPF_RETURN_RESULT(win32_error_code_to_ebpf_result(invoke_ioctl(request)));
}
CATCH_NO_MEMORY_EBPF_RESULT

_Must_inspect_result_ ebpf_result_t
ebpf_link_detach(_Inout_ struct bpf_link* link) NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();
    ebpf_assert(link);
    EBPF_RETURN_RESULT(_detach_link_by_handle(link->handle));
}
CATCH_NO_MEMORY_EBPF_RESULT

_Must_inspect_result_ ebpf_result_t
ebpf_program_detach(
    fd_t program_fd,
    _In_ const ebpf_attach_type_t* attach_type,
    _In_reads_bytes_(attach_parameter_size) void* attach_parameter,
    size_t attach_parameter_size) NO_EXCEPT_TRY
{
    ebpf_result_t result = EBPF_SUCCESS;
    ebpf_protocol_buffer_t request_buffer;
    ebpf_operation_unlink_program_request_t* request;
    size_t buffer_size = 0;

    EBPF_LOG_ENTRY();

    result = ebpf_safe_size_t_add(
        offsetof(ebpf_operation_unlink_program_request_t, data), attach_parameter_size, &buffer_size);
    if (result != EBPF_SUCCESS) {
        goto Exit;
    }

    try {
        request_buffer.resize(buffer_size);
    } catch (const std::bad_alloc&) {
        result = EBPF_NO_MEMORY;
        goto Exit;
    }
    request = reinterpret_cast<ebpf_operation_unlink_program_request_t*>(request_buffer.data());
    request->header.id = ebpf_operation_id_t::EBPF_OPERATION_UNLINK_PROGRAM;
    result = ebpf_safe_size_t_to_uint16(request_buffer.size(), &request->header.length);
    if (result != EBPF_SUCCESS) {
        goto Exit;
    }
    request->link_handle = ebpf_handle_invalid;
    request->program_handle =
        (program_fd != ebpf_fd_invalid) ? _get_handle_from_file_descriptor(program_fd) : ebpf_handle_invalid;
    request->attach_type = *attach_type;

    if (attach_parameter_size > 0) {
        request->attach_data_present = true;
        memcpy_s(request->data, attach_parameter_size, attach_parameter, attach_parameter_size);
    }

    result = win32_error_code_to_ebpf_result(invoke_ioctl(request_buffer));
    if (result != EBPF_SUCCESS) {
        goto Exit;
    }

Exit:
    EBPF_RETURN_RESULT(result);
}
CATCH_NO_MEMORY_EBPF_RESULT

void
ebpf_link_close(_Frees_ptr_ struct bpf_link* link) noexcept
{
    EBPF_LOG_ENTRY();
    ebpf_assert(link);
    _clean_up_ebpf_link(link);
    EBPF_LOG_EXIT();
}

_Must_inspect_result_ ebpf_result_t
ebpf_api_close_handle(ebpf_handle_t handle) NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();
    ebpf_operation_close_handle_request_t request = {
        sizeof(request), ebpf_operation_id_t::EBPF_OPERATION_CLOSE_HANDLE, handle};

    EBPF_RETURN_RESULT(win32_error_code_to_ebpf_result(invoke_ioctl(request)));
}
CATCH_NO_MEMORY_EBPF_RESULT

_Must_inspect_result_ ebpf_result_t
ebpf_close_fd(fd_t fd) noexcept
{
    EBPF_LOG_ENTRY();

    if (Platform::_close(fd) == -1) {
        EBPF_RETURN_RESULT(win32_error_code_to_ebpf_result(errno));
    }

    EBPF_RETURN_RESULT(EBPF_SUCCESS);
}

_Must_inspect_result_ ebpf_result_t
ebpf_duplicate_fd(fd_t fd, _Out_ fd_t* dup) noexcept
{
    EBPF_LOG_ENTRY();

    ebpf_assert(dup);

    int retval = Platform::_dup(fd);
    *dup = retval;

    if (retval == -1) {
        EBPF_RETURN_RESULT(win32_error_code_to_ebpf_result(errno));
    }

    EBPF_RETURN_RESULT(EBPF_SUCCESS);
}

_Must_inspect_result_ ebpf_result_t
ebpf_api_get_pinned_map_info(
    _Out_ uint16_t* map_count, _Outptr_result_buffer_maybenull_(*map_count) ebpf_map_info_t** map_info) NO_EXCEPT_TRY
{
    ebpf_api_namespace_guard namespace_guard;
    EBPF_LOG_ENTRY();
    ebpf_result_t result = EBPF_SUCCESS;
    ebpf_operation_get_pinned_map_info_request_t request = {
        sizeof(request), ebpf_operation_id_t::EBPF_OPERATION_GET_PINNED_MAP_INFO};
    ebpf_protocol_buffer_t reply_buffer;
    ebpf_operation_get_pinned_map_info_reply_t* reply = nullptr;
    size_t min_expected_buffer_length = 0;
    size_t serialized_buffer_length = 0;
    uint16_t local_map_count = 0;
    ebpf_map_info_t* local_map_info = nullptr;
    size_t output_buffer_length = 4 * 1024;
    uint8_t attempt_count = 0;

    if (map_count == nullptr || map_info == nullptr) {
        EBPF_RETURN_RESULT(EBPF_INVALID_ARGUMENT);
    }

    ebpf_assert(map_count);
    ebpf_assert(map_info);

    while (attempt_count < IOCTL_MAX_ATTEMPTS) {
        size_t reply_length;
        result = ebpf_safe_size_t_add(
            EBPF_OFFSET_OF(ebpf_operation_get_pinned_map_info_reply_t, data), output_buffer_length, &reply_length);
        if (result != EBPF_SUCCESS) {
            goto Exit;
        }
        if (reply_length > UINT16_MAX) {
            result = EBPF_ARITHMETIC_OVERFLOW;
            goto Exit;
        }

        try {
            reply_buffer.resize(reply_length);
        } catch (const std::bad_alloc&) {
            result = EBPF_NO_MEMORY;
            goto Exit;
        } catch (...) {
            result = EBPF_FAILED;
            goto Exit;
        }

        // Invoke IOCTL.
        result = win32_error_code_to_ebpf_result(invoke_ioctl(request, reply_buffer));

        if ((result != EBPF_SUCCESS) && (result != EBPF_INSUFFICIENT_BUFFER)) {
            goto Exit;
        }

        reply = reinterpret_cast<ebpf_operation_get_pinned_map_info_reply_t*>(reply_buffer.data());
        ebpf_assert(reply->header.id == ebpf_operation_id_t::EBPF_OPERATION_GET_PINNED_MAP_INFO);

        if (result == EBPF_INSUFFICIENT_BUFFER) {
            output_buffer_length = reply->size;
            attempt_count++;
            continue;
        } else
            // Success.
            break;
    }

    if (attempt_count == IOCTL_MAX_ATTEMPTS) {
        goto Exit;
    }

    local_map_count = reply->map_count;
    serialized_buffer_length = reply->size;

    if (local_map_count == 0) {
        // No pinned maps present.
        goto Exit;
    }

    // Check if the data buffer in IOCTL reply is at least as long as the
    // minimum expected length needed to hold the array of ebpf map info objects.
    result = ebpf_safe_size_t_multiply(
        EBPF_OFFSET_OF(ebpf_serialized_map_info_t, pin_path), (size_t)local_map_count, &min_expected_buffer_length);
    if (result != EBPF_SUCCESS) {
        goto Exit;
    }

    ebpf_assert(serialized_buffer_length >= min_expected_buffer_length);
    if (serialized_buffer_length < min_expected_buffer_length) {
        result = EBPF_INVALID_ARGUMENT;
        goto Exit;
    }

    // Deserialize reply buffer.
    result = ebpf_deserialize_map_info_array(serialized_buffer_length, reply->data, local_map_count, &local_map_info);
    if (result != EBPF_SUCCESS) {
        goto Exit;
    }

Exit:
    if (result != EBPF_SUCCESS) {
        ebpf_api_map_info_free(local_map_count, local_map_info);
        local_map_count = 0;
        local_map_info = nullptr;
    }

    *map_count = local_map_count;
    *map_info = local_map_info;

    EBPF_RETURN_RESULT(result);
}
CATCH_NO_MEMORY_EBPF_RESULT

void
ebpf_api_map_info_free(
    const uint16_t map_count, _In_opt_count_(map_count) _Post_ptr_invalid_ const ebpf_map_info_t* map_info) noexcept
{
    EBPF_LOG_ENTRY();
    ebpf_map_info_array_free(map_count, const_cast<ebpf_map_info_t*>(map_info));
}

void
clean_up_ebpf_program(_In_ _Post_invalid_ ebpf_program_t* program) noexcept
{
    EBPF_LOG_ENTRY();
    ebpf_assert(program);
    ebpf_assert_success(ebpf_program_unload(program));

    ebpf_free(program->instructions);
    ebpf_free(program->program_name);
    ebpf_free(program->section_name);
    ebpf_free((void*)program->log_buffer);

    ebpf_free(program);
}

void
clean_up_ebpf_programs(_Inout_ std::vector<ebpf_program_t*>& programs) noexcept
{
    EBPF_LOG_ENTRY();
    for (auto& program : programs) {
        clean_up_ebpf_program(program);
    }
    programs.resize(0);
}

_Requires_lock_not_held_(_ebpf_state_mutex) void clean_up_ebpf_map(_In_ _Post_invalid_ ebpf_map_t* map) noexcept
{
    EBPF_LOG_ENTRY();
    ebpf_assert(map);
    if (map->map_fd > 0) {
        Platform::_close(map->map_fd);
    }
    if (map->map_handle != ebpf_handle_invalid) {
        std::unique_lock lock(_ebpf_state_mutex);
        _ebpf_maps.erase(map->map_handle);
    }
    ebpf_free(map->name);
    ebpf_free(map->pin_path);

    ebpf_free(map);
}

void
clean_up_ebpf_maps(_Inout_ std::vector<ebpf_map_t*>& maps) noexcept
{
    EBPF_LOG_ENTRY();
    for (auto& map : maps) {
        clean_up_ebpf_map(map);
    }
    maps.resize(0);
}

static void
_clean_up_ebpf_object(_In_opt_ _Post_invalid_ ebpf_object_t* object) noexcept
{
    EBPF_LOG_ENTRY();
    if (object != nullptr) {
        clean_up_ebpf_programs(object->programs);
        clean_up_ebpf_maps(object->maps);

        if (object->native_module_fd != ebpf_fd_invalid) {
            ebpf_assert(object->execution_type == EBPF_EXECUTION_NATIVE);
            Platform::_close(object->native_module_fd);
            object->native_module_fd = ebpf_fd_invalid;
        }

        ebpf_free(object->object_name);
        ebpf_free(object->file_name);
        ebpf_free(object->pin_root_path);
    }
}

static void
_delete_ebpf_object(_In_opt_ _Post_invalid_ ebpf_object_t* object) noexcept
{
    EBPF_LOG_ENTRY();
    if (object != nullptr) {
        _clean_up_ebpf_object(object);

        delete object;
    }
}

_Requires_lock_not_held_(_ebpf_state_mutex) static void _remove_ebpf_object_from_globals(
    _In_ const ebpf_object_t* object) noexcept
{
    EBPF_LOG_ENTRY();
    ebpf_assert(object);
    std::unique_lock lock(_ebpf_state_mutex);
    auto it = std::find(_ebpf_objects.begin(), _ebpf_objects.end(), object);
    if (it == _ebpf_objects.end()) {
        return;
    }
    _ebpf_objects.erase(it);
}

_Requires_lock_not_held_(_ebpf_state_mutex) static void _clean_up_ebpf_objects() noexcept
{
    EBPF_LOG_ENTRY();
    std::vector<ebpf_object_t*> objects;

    // Intentional use of scope to limit lifetime of lock.
    {
        std::unique_lock lock(_ebpf_state_mutex);
        objects = std::move(_ebpf_objects);
    }

    for (auto& object : objects) {
        _delete_ebpf_object(object);
    }

// Intentional use of scope to limit lifetime of lock.
#if defined(_DEBUG)
    {
        std::unique_lock lock(_ebpf_state_mutex);
        ebpf_assert(_ebpf_programs.size() == 0);
        ebpf_assert(_ebpf_maps.size() == 0);
    }
#endif
}

void
initialize_map(_Out_ ebpf_map_t* map, _In_ const map_cache_t& map_cache) noexcept
{
    EBPF_LOG_ENTRY();
    ebpf_assert(map);

    // Initialize handle to ebpf_handle_invalid.
    map->map_handle = ebpf_handle_invalid;
    map->original_fd = map_cache.verifier_map_descriptor.original_fd;
    map->map_definition.type = (ebpf_map_type_t)map_cache.verifier_map_descriptor.type;
    map->map_definition.key_size = map_cache.verifier_map_descriptor.key_size;
    map->map_definition.value_size = map_cache.verifier_map_descriptor.value_size;
    map->map_definition.max_entries = map_cache.verifier_map_descriptor.max_entries;
    map->map_definition.pinning = map_cache.pinning;
    map->map_definition.map_flags = map_cache.map_flags;
    map->map_id = map_cache.id;
    map->map_definition.inner_map_id = map_cache.inner_id;
    map->inner_map_original_fd = map_cache.verifier_map_descriptor.inner_map_fd;

    map->pinned = false;
    map->reused = false;
    map->pin_path = nullptr;
}

static ebpf_result_t
_initialize_ebpf_maps_native(
    size_t count_of_maps,
    _In_reads_(count_of_maps) ebpf_handle_t* map_handles,
    _Inout_ std::vector<ebpf_map_t*>& maps) NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();
    ebpf_assert(count_of_maps == 0 || map_handles);
    ebpf_result_t result = EBPF_SUCCESS;
    ebpf_map_t* map = nullptr;

    if (count_of_maps != maps.size()) {
        return EBPF_INVALID_ARGUMENT;
    }

    for (int i = 0; i < count_of_maps; i++) {
        if (map_handles[i] == ebpf_handle_invalid) {
            result = EBPF_INVALID_ARGUMENT;
            goto Exit;
        }
        struct bpf_map_info info = {0};
        uint32_t info_size = (uint32_t)sizeof(info);
        result = ebpf_object_get_info(map_handles[i], &info, &info_size, NULL);
        if (result != EBPF_SUCCESS) {
            goto Exit;
        }

        map = maps[i];

        // Note that the map name need not match, if the map was reused
        // based on a pin path.  Other fields ought to match however.
        ebpf_assert(map->map_definition.type == info.type);
        ebpf_assert(map->map_definition.key_size == info.key_size);
        ebpf_assert(map->map_definition.value_size == info.value_size);
        ebpf_assert(map->map_definition.max_entries == info.max_entries);
        ebpf_assert(map->map_definition.map_flags == info.map_flags);

        map->map_definition.inner_map_id = info.inner_map_id;
        map->map_fd = _create_file_descriptor_for_handle(map_handles[i]);
        if (map->map_fd == ebpf_fd_invalid) {
            result = EBPF_NO_MEMORY;
            goto Exit;
        }
        map->map_handle = map_handles[i];
        map_handles[i] = ebpf_handle_invalid;
    }

Exit:
    EBPF_RETURN_RESULT(result);
}
CATCH_NO_MEMORY_EBPF_RESULT

static ebpf_result_t
_validate_native_map_pin_path(_In_ const ebpf_map_t& map, _In_opt_z_ const char* path) noexcept
{
    EBPF_LOG_ENTRY();

    if (map.map_definition.pinning != LIBBPF_PIN_BY_NAME) {
        EBPF_RETURN_RESULT(EBPF_SUCCESS);
    }

    if (path == nullptr) {
        EBPF_LOG_MESSAGE_STRING(
            EBPF_TRACELOG_LEVEL_ERROR,
            EBPF_TRACELOG_KEYWORD_API,
            "_validate_native_map_pin_path: clearing an automatic pin path is not supported for native maps",
            map.name);
        EBPF_RETURN_RESULT(EBPF_INVALID_ARGUMENT);
    }

    ebpf_assert_assume(map.object != nullptr);
    char automatic_path[EBPF_MAX_PIN_PATH_LENGTH];
    const char* expected_path = map.pin_path;
    if (!map.object->loaded) {
        ebpf_result_t result = ebpf_build_map_pin_path(
            automatic_path,
            sizeof(automatic_path),
            map.object->pin_root_path ? map.object->pin_root_path : DEFAULT_PIN_ROOT_PATH,
            map.name);
        if (result != EBPF_SUCCESS) {
            EBPF_RETURN_RESULT(result);
        }
        expected_path = automatic_path;
    }
    ebpf_assert_assume(expected_path != nullptr);

    char canonical_expected_path[EBPF_MAX_PIN_PATH_LENGTH];
    char canonical_map_path[EBPF_MAX_PIN_PATH_LENGTH];
    ebpf_result_t result =
        ebpf_canonicalize_path(canonical_expected_path, sizeof(canonical_expected_path), expected_path);
    if (result != EBPF_SUCCESS) {
        EBPF_RETURN_RESULT(result);
    }
    result = ebpf_canonicalize_path(canonical_map_path, sizeof(canonical_map_path), path);
    if (result != EBPF_SUCCESS) {
        EBPF_RETURN_RESULT(result);
    }
    if (strcmp(canonical_expected_path, canonical_map_path) != 0) {
        EBPF_LOG_MESSAGE_STRING(
            EBPF_TRACELOG_LEVEL_ERROR,
            EBPF_TRACELOG_KEYWORD_API,
            "_validate_native_map_pin_path: overriding an automatic pin path is not supported for native maps",
            map.name);
        EBPF_RETURN_RESULT(EBPF_INVALID_ARGUMENT);
    }

    EBPF_RETURN_RESULT(EBPF_SUCCESS);
}

static ebpf_result_t
_validate_native_map_pin_paths(_In_ const ebpf_object_t& object) noexcept
{
    EBPF_LOG_ENTRY();

    for (const auto* map : object.maps) {
        ebpf_result_t result = _validate_native_map_pin_path(*map, map->pin_path);
        if (result != EBPF_SUCCESS) {
            EBPF_RETURN_RESULT(result);
        }
    }

    EBPF_RETURN_RESULT(EBPF_SUCCESS);
}

static ebpf_result_t
_initialize_ebpf_programs_native(
    size_t count_of_programs,
    _Inout_updates_(count_of_programs) ebpf_handle_t* program_handles,
    _Inout_ std::vector<ebpf_program_t*>& programs) NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();
    ebpf_assert(count_of_programs == 0 || program_handles);
    ebpf_result_t result = EBPF_SUCCESS;

    if (count_of_programs != programs.size()) {
        EBPF_LOG_MESSAGE_UINT64_UINT64(
            EBPF_TRACELOG_LEVEL_ERROR,
            EBPF_TRACELOG_KEYWORD_API,
            "_initialize_ebpf_programs_native: program count mismatch (kernel_count, user_count)",
            (uint64_t)count_of_programs,
            (uint64_t)programs.size());
        result = EBPF_INVALID_ARGUMENT;
        goto Exit;
    }

    for (int i = 0; i < count_of_programs; i++) {
        ebpf_program_t* program = programs[i];
        if (!program->autoload) {
#pragma warning(suppress : 6001) // The SAL annotation checks that program_handles[i] is ok.
            if (program_handles[i] != ebpf_handle_invalid) {
                Platform::CloseHandle(program_handles[i]);
                program_handles[i] = ebpf_handle_invalid;
            }
            continue;
        }
        if (program_handles[i] == ebpf_handle_invalid) {
            result = EBPF_INVALID_ARGUMENT;
            goto Exit;
        }
        struct bpf_prog_info info = {};
        uint32_t info_size = (uint32_t)sizeof(info);
        result = ebpf_object_get_info(program_handles[i], &info, &info_size, NULL);
        if (result != EBPF_SUCCESS) {
            goto Exit;
        }

        program->fd = _create_file_descriptor_for_handle(program_handles[i]);
        if (program->fd == ebpf_fd_invalid) {
            result = EBPF_NO_MEMORY;
            goto Exit;
        }
        program->handle = program_handles[i];
        program_handles[i] = ebpf_handle_invalid;
        if (program->flags != 0) {
            result = ebpf_program_set_flags(program->fd, program->flags);
            if (result != EBPF_SUCCESS) {
                goto Exit;
            }
        }
        program->program_type = info.type_uuid;
        program->attach_type = info.attach_type_uuid;

        _ebpf_log_deprecated_program_type(&program->program_type, program->program_name);
    }

Exit:
    EBPF_RETURN_RESULT(result);
}
CATCH_NO_MEMORY_EBPF_RESULT

static ebpf_result_t
_initialize_ebpf_object_native(
    ebpf_handle_t native_module_handle,
    size_t count_of_maps,
    _In_reads_opt_(count_of_maps) ebpf_handle_t* map_handles,
    size_t count_of_programs,
    _In_reads_opt_(count_of_programs) ebpf_handle_t* program_handles,
    const std::vector<ebpf_native_pin_rollback>& rollback,
    const GUID& namespace_id,
    _Inout_ ebpf_object_t& object) NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();
    ebpf_result_t result = EBPF_SUCCESS;

    ebpf_assert(count_of_maps == 0 || map_handles);
    ebpf_assert(count_of_programs == 0 || program_handles);

    ebpf_assert(count_of_maps == object.maps.size());
    for (size_t i = 0; i < count_of_maps; i++) {
        object.maps[i]->pinned = object.maps[i]->map_definition.pinning == LIBBPF_PIN_BY_NAME;
    }

    result = _initialize_ebpf_programs_native(count_of_programs, program_handles, object.programs);
    if (result != EBPF_SUCCESS) {
        goto Exit;
    }

    for (size_t index = 0; index < object.maps.size(); ++index) {
        char configured_path[EBPF_MAX_PIN_PATH_LENGTH];
        object.maps[index]->pinned =
            rollback[index].ownership != EBPF_NATIVE_MAP_PIN_NONE && object.maps[index]->pin_path != nullptr &&
            ebpf_canonicalize_path(configured_path, sizeof(configured_path), object.maps[index]->pin_path) ==
                ERROR_SUCCESS &&
            strcmp(configured_path, rollback[index].path.data()) == 0;
        object.maps[index]->reused = rollback[index].ownership == EBPF_NATIVE_MAP_PIN_REUSED;
        object.maps[index]->pinned_namespace = namespace_id;
        object.maps[index]->pin_cookie = rollback[index].cookie;
    }

    result = _initialize_ebpf_maps_native(count_of_maps, map_handles, object.maps);
    if (result != EBPF_SUCCESS) {
        goto Exit;
    }

    // The kernel pins metadata-declared maps; caller-supplied paths on other maps are pinned here.
    for (auto* map : object.maps) {
        if (map->pin_path != nullptr && !map->pinned) {
            result = ebpf_map_pin(map, nullptr);
            if (result != EBPF_SUCCESS) {
                goto Exit;
            }
        }
    }

    // Populate _ebpf_maps so that native maps are discoverable by handle,
    // consistent with the non-native flow in _ebpf_object_create_maps.
    // On failure, the Exit block calls clean_up_ebpf_maps which erases
    // these entries, so no leaks occur.
    try {
        std::unique_lock lock(_ebpf_state_mutex);
        for (auto& map : object.maps) {
            _ebpf_maps.insert(std::pair<ebpf_handle_t, ebpf_map_t*>(map->map_handle, map));
        }
    } catch (const std::bad_alloc&) {
        result = EBPF_NO_MEMORY;
        goto Exit;
    } catch (...) {
        result = EBPF_FAILED;
        goto Exit;
    }

    // The following should have already been populated by
    // _ebpf_enumerate_native_programs when opening the object.
    ebpf_assert(object.file_name != nullptr);
    ebpf_assert(object.object_name != nullptr);

    // Create a file descriptor for the native module.
    object.native_module_fd = _create_file_descriptor_for_handle(native_module_handle);
    if (object.native_module_fd == ebpf_fd_invalid) {
        result = EBPF_NO_MEMORY;
        goto Exit;
    }

    for (auto& map : object.maps) {
        map->object = &object;
    }
    object.loaded = true;

Exit:
    if (result != EBPF_SUCCESS) {
        for (auto* map : object.maps) {
            // Another load may have reused automatic pins after the kernel published them.
            if (map->pinned && map->map_definition.pinning != LIBBPF_PIN_BY_NAME) {
                // Initialization can fail before this map has a user-mode fd.
                ebpf_object_unpin_if_matches_cleanup(map->map_fd, map->pin_path, map->pin_cookie);
            }
        }
        _ebpf_rollback_native_pins(rollback);
        clean_up_ebpf_programs(object.programs);
        clean_up_ebpf_maps(object.maps);
    }
    EBPF_RETURN_RESULT(result);
}
CATCH_NO_MEMORY_EBPF_RESULT

static ebpf_result_t
_ebpf_enumerate_native_programs(
    _In_z_ const char* file,
    _Inout_opt_ ebpf_object_t* object,
    _In_opt_z_ const char* pin_root_path,
    _Outptr_result_maybenull_ ebpf_api_program_info_t** infos,
    _Outptr_result_maybenull_z_ const char** error_message) noexcept;

static ebpf_result_t
_initialize_ebpf_object_from_native_file(
    _In_z_ const char* file_name,
    _In_opt_z_ const char* pin_root_path,
    _Inout_ ebpf_object_t& object,
    _Outptr_result_maybenull_z_ const char** error_message) NO_EXCEPT_TRY
{
    ebpf_program_t* program = nullptr;
    ebpf_program_type_t empty_program_type{};

    EBPF_LOG_ENTRY();
    ebpf_assert(file_name);
    ebpf_assert(error_message);

    ebpf_api_program_info_t* infos = nullptr;
    ebpf_result_t result = _ebpf_enumerate_native_programs(file_name, &object, pin_root_path, &infos, error_message);
    if (result != EBPF_SUCCESS) {
        goto Exit;
    }

    object.execution_type = EBPF_EXECUTION_NATIVE;

    for (ebpf_api_program_info_t* info = infos; info; info = info->next) {
        program = (ebpf_program_t*)ebpf_allocate_with_tag(sizeof(ebpf_program_t), EBPF_POOL_TAG_DEFAULT);
        if (program == nullptr) {
            result = EBPF_NO_MEMORY;
            goto Exit;
        }

        program->handle = ebpf_handle_invalid;
        program->program_type = info->program_type;
        program->attach_type = info->expected_attach_type;
        program->fd = ebpf_fd_invalid;
        program->autoload = true;

        program->section_name = cxplat_duplicate_string(info->section_name);
        if (program->section_name == nullptr) {
            result = EBPF_NO_MEMORY;
            goto Exit;
        }

        program->program_name = cxplat_duplicate_string(info->program_name);
        if (program->program_name == nullptr) {
            result = EBPF_NO_MEMORY;
            goto Exit;
        }

        // Update attach type for the program.
        if (get_global_program_type() != nullptr) {
            const ebpf_attach_type_t* attach_type = get_global_attach_type();
            if (attach_type != nullptr) {
                program->attach_type = *attach_type;
            }
        }

        object.programs.emplace_back(program);
        program = nullptr;
    }

    // The bpf2c tool orders programs by program name, so we need to sort the programs
    // vector to match.
    std::sort(object.programs.begin(), object.programs.end(), [](const ebpf_program_t* a, const ebpf_program_t* b) {
        return (strcmp(a->program_name, b->program_name) < 0);
    });

Exit:
    if (result != EBPF_SUCCESS) {
        if (program) {
            // Deallocate program, if it was allocated but not added to
            // the object programs vector.
            clean_up_ebpf_program(program);
        }

        clean_up_ebpf_programs(object.programs);
        clean_up_ebpf_maps(object.maps);
    }

    ebpf_free_programs(infos);
    EBPF_RETURN_RESULT(result);
}
CATCH_NO_MEMORY_EBPF_RESULT

static ebpf_result_t
_initialize_ebpf_object_from_elf(
    std::variant<std::string, std::vector<uint8_t>>& file_or_data,
    _In_opt_z_ const char* pin_root_path,
    _Inout_ ebpf_object_t& object,
    _Outptr_result_maybenull_z_ const char** error_message) NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();
    ebpf_assert(error_message);

    ebpf_result_t result = EBPF_SUCCESS;

    prevail::VerifierOptions verifier_options = ebpf_get_default_verifier_options();

    result = load_byte_code(
        file_or_data,
        nullptr,
        verifier_options,
        pin_root_path ? pin_root_path : DEFAULT_PIN_ROOT_PATH,
        object.programs,
        object.maps,
        error_message);
    if (result != EBPF_SUCCESS) {
        goto Exit;
    }

Exit:
    if (result != EBPF_SUCCESS) {
        clean_up_ebpf_programs(object.programs);
        clean_up_ebpf_maps(object.maps);
    }
    EBPF_RETURN_RESULT(result);
}
CATCH_NO_MEMORY_EBPF_RESULT

static ebpf_result_t
_initialize_ebpf_object_from_file(
    std::variant<std::string, std::vector<uint8_t>> file_or_data,
    _In_opt_z_ const char* object_name,
    _In_opt_z_ const char* pin_root_path,
    _Out_ ebpf_object_t* new_object,
    _Outptr_result_maybenull_z_ const char** error_message) NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();
    ebpf_result_t result = EBPF_SUCCESS;

    if (pin_root_path != nullptr && pin_root_path[0] == '\0') {
        pin_root_path = nullptr;
    }

    if (std::holds_alternative<std::string>(file_or_data)) {
        std::string path = std::get<std::string>(file_or_data);
        new_object->file_name = cxplat_duplicate_string(path.c_str());
    } else {
        new_object->file_name = cxplat_duplicate_string(object_name ? object_name : "memory");
    }
    if (new_object->file_name == nullptr) {
        result = EBPF_NO_MEMORY;
        goto Done;
    }

    new_object->object_name = cxplat_duplicate_string(object_name ? object_name : new_object->file_name);
    if (new_object->object_name == nullptr) {
        result = EBPF_NO_MEMORY;
        goto Done;
    }

    // Remember the caller's pin root path. Native objects need it at load time, because pinning of
    // LIBBPF_PIN_BY_NAME maps is performed by ebpfcore rather than here.
    if (pin_root_path != nullptr) {
        new_object->pin_root_path = cxplat_duplicate_string(pin_root_path);
        if (new_object->pin_root_path == nullptr) {
            result = EBPF_NO_MEMORY;
            goto Done;
        }
    }

    // If file_or_data is a string, it is a file path.
    // If it is a vector, it is the ELF data.

    if (std::holds_alternative<std::string>(file_or_data) &&
        Platform::_is_native_program(std::get<std::string>(file_or_data).c_str())) {
        result = _initialize_ebpf_object_from_native_file(
            std::get<std::string>(file_or_data).c_str(), pin_root_path, *new_object, error_message);
    } else {
        result = _initialize_ebpf_object_from_elf(file_or_data, pin_root_path, *new_object, error_message);
    }
    if (result != EBPF_SUCCESS) {
        goto Done;
    }

    for (auto& program : new_object->programs) {
        program->fd = ebpf_fd_invalid;
        program->object = new_object;
    }
    for (auto& map : new_object->maps) {
        map->map_fd = ebpf_fd_invalid;
        map->object = new_object;
    }
Done:
    EBPF_RETURN_RESULT(result);
}
CATCH_NO_MEMORY_EBPF_RESULT

// Find a map that needs to be created and doesn't depend on
// creating another map first.  That is, we want to create an
// inner map template before creating an outer map that depends
// on the inner map template.
static ebpf_map_t*
_get_next_map_to_create(std::vector<ebpf_map_t*>& maps) NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();
    for (auto& map : maps) {
        if (map->map_handle != ebpf_handle_invalid) {
            // Already created.
            continue;
        }
        if (map->map_definition.type != BPF_MAP_TYPE_ARRAY_OF_MAPS &&
            map->map_definition.type != BPF_MAP_TYPE_HASH_OF_MAPS) {
            EBPF_RETURN_POINTER(ebpf_map_t*, map);
        }
        if (map->inner_map == nullptr) {
            // This map requires an inner map template, look up which one.
            for (auto& inner_map : maps) {
                if (!inner_map) {
                    continue;
                }
                if ((map->map_definition.inner_map_id != EBPF_ID_NONE &&
                     inner_map->map_id == map->map_definition.inner_map_id) ||
                    (map->inner_map_original_fd == inner_map->original_fd)) {
                    map->inner_map = inner_map;
                    break;
                }
            }
            if (map->inner_map == nullptr) {
                // We can't create this map because there is no inner template.
                continue;
            }
        }
        if (map->inner_map->map_handle == ebpf_handle_invalid) {
            // We need to create the inner map template first.
            continue;
        }

        // The inner map has been created so we can now
        // go ahead and create this outer map with the real
        // inner_map_id instead of the mock one.
        map->map_definition.inner_map_id = map->inner_map->map_id;
        EBPF_RETURN_POINTER(ebpf_map_t*, map);
    }

    // There are no maps left that we can create.
    EBPF_RETURN_POINTER(ebpf_map_t*, nullptr);
}
CATCH_NO_MEMORY_PTR(ebpf_map_t*)

static void
_ebpf_free_api_program_info(_In_ _Frees_ptr_ ebpf_api_program_info_t* info) noexcept
{
    EBPF_LOG_ENTRY();
    while (info->stats != nullptr) {
        ebpf_stat_t* stat = info->stats;
#pragma warning(push)
#pragma warning(disable : 6001)
        // MSVC incorrectly reports this as using uninitialized memory.
        info->stats = stat->next;
        ebpf_free((void*)stat->key);
#pragma warning(pop)
        ebpf_free(stat);
    }
    ebpf_free((void*)info->program_name);
    ebpf_free((void*)info->section_name);
    ebpf_free(info->raw_data);
    ebpf_free(info);
    EBPF_LOG_EXIT();
}

void
ebpf_free_programs(_In_opt_ _Post_invalid_ ebpf_api_program_info_t* infos) noexcept
{
    EBPF_LOG_ENTRY();
    while (infos != nullptr) {
        ebpf_api_program_info_t* info = infos;
        infos = info->next;
        _ebpf_free_api_program_info(info);
    }
    EBPF_LOG_EXIT();
}

typedef struct _ebpf_pe_context
{
    struct native_program_metadata_t
    {
        std::string elf_section_name;
        std::string program_name;
        GUID program_type;
        GUID attach_type;
    };

    ebpf_result_t result;
    ebpf_object_t* object;
    const char* pin_root_path;
    uintptr_t image_base;
    ebpf_api_program_info_t* infos;
    std::map<std::string, std::vector<native_program_metadata_t>> programs_by_pe_section;
    uintptr_t rdata_base;
    size_t rdata_size;
    const bounded_buffer* rdata_buffer;
    uintptr_t data_base;
    size_t data_size;
    const bounded_buffer* data_buffer;
} ebpf_pe_context_t;

static void
_ebpf_pe_copy_program_entry(
    _Out_ program_entry_t* destination, _In_reads_bytes_(source_size) const void* source, size_t source_size) noexcept
{
    memset(destination, 0, sizeof(*destination));
    size_t program_copy_size = (source_size < sizeof(*destination)) ? source_size : sizeof(*destination);
    memcpy(destination, source, program_copy_size);
}

static int // Returns 0 on success, 1 on error.
_ebpf_pe_get_map_definitions(
    _Inout_ void* context,
    _In_ const VA& va,
    _In_ const std::string& section_name,
    _In_ const image_section_header& section_header,
    _In_ const bounded_buffer* buffer) NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();
    UNREFERENCED_PARAMETER(va);
    UNREFERENCED_PARAMETER(buffer);

    ebpf_map_t* map = nullptr;
    ebpf_pe_context_t* pe_context = (ebpf_pe_context_t*)context;
    if (section_name == "maps") {
        // bpf2c generates a section that has map names shorter than sizeof(map_entry_t)
        // at the start of the section. Sometimes the strings are 8-byte-aligned, and
        // at other times, they are 16-byte-aligned. Skip over them looking for the
        // map_entry_t which starts with an 8-byte-aligned NULL pointer where the previous
        // byte (if any) is also 00, and the following 8 bytes are also NULL. The next 8 bytes
        // are not not NULL though.
        uint32_t map_offset = 0;
        uint64_t zero = 0;
        while (map_offset + 24 < section_header.Misc.VirtualSize &&
               (memcmp(buffer->buf + map_offset, &zero, sizeof(zero)) != 0 ||
                memcmp(buffer->buf + map_offset + 8, &zero, sizeof(zero)) != 0 ||
                (map_offset > 0 && buffer->buf[map_offset - 1] != 0) ||
                memcmp(buffer->buf + map_offset + 16, &zero, sizeof(zero)) == 0)) {
            map_offset += 8;
        }
        if (pe_context->object != nullptr) {
            for (int map_index = 0;
                 map_offset + EBPF_OFFSET_OF(map_entry_t, header) + sizeof(ebpf_native_module_header_t) <=
                 section_header.Misc.VirtualSize;
                 map_index++) {
                const map_entry_t* source_entry = (const map_entry_t*)(buffer->buf + map_offset);
                if (source_entry->zero_marker[0] != 0 || source_entry->zero_marker[1] != 0) {
                    // bpf2c generates a section that has map names longer than sizeof(map_entry_t)
                    // at the end of the section. This entry seems to be a map name string, so we've
                    // reached the end of the maps.
                    break;
                }

                map_entry_t normalized_entry = {};
                if (source_entry->header.total_size > section_header.Misc.VirtualSize - map_offset ||
                    !ebpf_native_map_entry_to_current(&normalized_entry, source_entry)) {
                    pe_context->result = EBPF_INVALID_OBJECT;
                    goto Error;
                }
                map_offset += (uint32_t)source_entry->header.total_size;
                const map_entry_t* entry = &normalized_entry;

                map = (ebpf_map_t*)ebpf_allocate_with_tag(sizeof(ebpf_map_t), EBPF_POOL_TAG_DEFAULT);
                if (map == nullptr) {
                    goto Error;
                }

                map->map_handle = ebpf_handle_invalid;
                map->original_fd = (fd_t)map_index;
                map->map_definition.type = entry->definition.type;
                map->map_definition.key_size = entry->definition.key_size;
                map->map_definition.value_size = entry->definition.value_size;
                map->map_definition.max_entries = entry->definition.max_entries;
                map->map_definition.pinning = entry->definition.pinning;
                map->map_definition.inner_map_id = entry->definition.inner_id;
                map->map_definition.map_flags = entry->map_flags;
                map->inner_map_original_fd = map_idx_to_original_fd(entry->definition.inner_map_idx);
                map->pinned = false;
                map->reused = false;
                map->pin_path = nullptr;

                const char* map_name =
                    _ebpf_get_section_string(pe_context, (uintptr_t)entry->name, section_header, buffer);
                map->name = cxplat_duplicate_string(map_name);
                if (map->name == nullptr) {
                    pe_context->result = EBPF_NO_MEMORY;
                    goto Error;
                }
                if (map->map_definition.pinning == LIBBPF_PIN_BY_NAME) {
                    char pin_path_buffer[EBPF_MAX_PIN_PATH_LENGTH];
                    pe_context->result = ebpf_build_map_pin_path(
                        pin_path_buffer,
                        sizeof(pin_path_buffer),
                        pe_context->pin_root_path ? pe_context->pin_root_path : DEFAULT_PIN_ROOT_PATH,
                        map->name);
                    if (pe_context->result != EBPF_SUCCESS) {
                        goto Error;
                    }
                    map->pin_path = cxplat_duplicate_string(pin_path_buffer);
                    if (map->pin_path == nullptr) {
                        pe_context->result = EBPF_NO_MEMORY;
                        goto Error;
                    }
                }
                pe_context->object->maps.emplace_back(map);
                map = nullptr;
            }
        }
    } else if (section_name == ".rdata") {
        pe_context->rdata_base = pe_context->image_base + section_header.VirtualAddress;
        pe_context->rdata_size = section_header.Misc.VirtualSize;
        pe_context->rdata_buffer = buffer;
    } else if (section_name == ".data") {
        pe_context->data_base = pe_context->image_base + section_header.VirtualAddress;
        pe_context->data_size = section_header.Misc.VirtualSize;
        pe_context->data_buffer = buffer;
    }

    EBPF_LOG_FUNCTION_SUCCESS();
    return 0;

Error:
    if (map) {
        clean_up_ebpf_map(map);
    }
    EBPF_LOG_FUNCTION_ERROR(pe_context->result);
    return 1;
}
CATCH_NO_MEMORY_INT(1)

static _Ret_z_ const char*
_ebpf_get_section_string(
    _In_ const ebpf_pe_context_t* pe_context,
    uintptr_t address,
    _In_ const image_section_header& section_header,
    _In_ const bounded_buffer* buffer) NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();
    if (address >= pe_context->rdata_base && address < pe_context->rdata_base + pe_context->rdata_size) {
        // String is in rdata section (.sys files do this).
        uintptr_t offset = address - pe_context->rdata_base;
        EBPF_RETURN_POINTER(const char*, (const char*)(pe_context->rdata_buffer->buf + offset));
    } else {
        // String is in programs section (.dll files do this).
        uintptr_t base = pe_context->image_base + section_header.VirtualAddress;
        ebpf_assert(address >= base && address < base + section_header.Misc.VirtualSize);
        uintptr_t offset = address - base;
        EBPF_RETURN_POINTER(const char*, (const char*)(buffer->buf + offset));
    }
}
CATCH_NO_MEMORY_PTR(const char*)

static int
_ebpf_pe_get_section_names(
    _Inout_ void* context,
    _In_ const VA& va,
    _In_ const std::string& section_name,
    _In_ const image_section_header& section_header,
    _In_ const bounded_buffer* buffer) NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();
    UNREFERENCED_PARAMETER(va);

    ebpf_pe_context_t* pe_context = (ebpf_pe_context_t*)context;
    if (section_name == "programs") {
        // bpf2c generates a section that has ELF section names as strings at the
        // start of the section.  Skip over them looking for the program_entry_t
        // which starts with a 16-byte-aligned NULL pointer where the previous
        // byte (if any) is also 00.
        uint32_t program_offset = 0;
        uint64_t zero = 0;
        while (program_offset + sizeof(zero) <= section_header.Misc.VirtualSize &&
               (memcmp(buffer->buf + program_offset, &zero, sizeof(zero)) != 0 ||
                (program_offset > 0 && buffer->buf[program_offset - 1] != 0))) {
            program_offset += 16;
        }
        if (program_offset + offsetof(program_entry_t, header) + sizeof(ebpf_extension_header_t) >
            section_header.Misc.VirtualSize) {
            pe_context->result = EBPF_INVALID_ARGUMENT;
            return 1;
        }

        const program_entry_t* first_program = reinterpret_cast<const program_entry_t*>(buffer->buf + program_offset);
        if (!ebpf_validate_object_header_native_program_entry(&first_program->header) ||
            first_program->header.total_size < EBPF_SIZE_INCLUDING_FIELD(program_entry_t, program_info_hash_type)) {
            pe_context->result = EBPF_INVALID_ARGUMENT;
            return 1;
        }

        size_t program_entry_size = first_program->header.total_size;
        size_t program_count = (section_header.Misc.VirtualSize - program_offset) / program_entry_size;
        for (size_t i = 0; i < program_count; i++) {
            program_entry_t local_program = {};
            const program_entry_t* program =
                reinterpret_cast<const program_entry_t*>(buffer->buf + program_offset + i * program_entry_size);
            _ebpf_pe_copy_program_entry(&local_program, program, program_entry_size);
            program = &local_program;
            const char* pe_section_name =
                _ebpf_get_section_string(pe_context, (uintptr_t)program->pe_section_name, section_header, buffer);
            const char* elf_section_name =
                _ebpf_get_section_string(pe_context, (uintptr_t)program->section_name, section_header, buffer);

            const char* program_name =
                _ebpf_get_section_string(pe_context, (uintptr_t)program->program_name, section_header, buffer);

            uintptr_t program_type_guid_address = (uintptr_t)program->program_type;
            ebpf_assert(
                program_type_guid_address >= pe_context->data_base &&
                program_type_guid_address < pe_context->data_base + pe_context->data_size);
            uintptr_t offset = program_type_guid_address - pe_context->data_base;
            GUID program_type = *(GUID*)(pe_context->data_buffer->buf + offset);

            uintptr_t attach_type_guid_address = (uintptr_t)program->expected_attach_type;
            ebpf_assert(
                attach_type_guid_address >= pe_context->data_base &&
                attach_type_guid_address < pe_context->data_base + pe_context->data_size);
            offset = attach_type_guid_address - pe_context->data_base;
            GUID attach_type = *(GUID*)(pe_context->data_buffer->buf + offset);

            pe_context->programs_by_pe_section[pe_section_name].push_back(
                {.elf_section_name = elf_section_name,
                 .program_name = program_name,
                 .program_type = program_type,
                 .attach_type = attach_type});
        }
    }

    EBPF_LOG_EXIT();
    return 0;
}
CATCH_NO_MEMORY_INT(1)

static int
_ebpf_pe_add_section(
    void* context,
    const VA& va,
    const std::string& pe_section_name,
    const image_section_header& section_header,
    const bounded_buffer* buffer) NO_EXCEPT_TRY
{
    int return_value;

    EBPF_LOG_ENTRY();
    UNREFERENCED_PARAMETER(va);
    UNREFERENCED_PARAMETER(buffer);

    if (!(section_header.Characteristics & IMAGE_SCN_CNT_CODE)) {
        // Not a code section.
        return 0;
    }
    ebpf_pe_context_t* pe_context = (ebpf_pe_context_t*)context;

    if (!pe_context->programs_by_pe_section.contains(pe_section_name)) {
        // Not an eBPF program section.
        EBPF_LOG_EXIT();
        return 0;
    }

    const auto& section_programs = pe_context->programs_by_pe_section[pe_section_name];

    for (const auto& metadata : section_programs) {
        std::string elf_section_name = metadata.elf_section_name;
        std::string program_name = metadata.program_name;

        ebpf_api_program_info_t* info =
            (ebpf_api_program_info_t*)ebpf_allocate_with_tag(sizeof(*info), EBPF_POOL_TAG_DEFAULT);
        if (info == nullptr) {
            pe_context->result = EBPF_NO_MEMORY;
            return_value = 1;
            goto Exit;
        }

        memset(info, 0, sizeof(*info));
        info->section_name = cxplat_duplicate_string(elf_section_name.c_str());
        if (info->section_name == nullptr) {
            _ebpf_free_api_program_info(info);
            pe_context->result = EBPF_NO_MEMORY;
            return_value = 1;
            goto Exit;
        }

        info->program_name = cxplat_duplicate_string(program_name.c_str());
        if (info->program_name == nullptr) {
            _ebpf_free_api_program_info(info);
            pe_context->result = EBPF_NO_MEMORY;
            return_value = 1;
            goto Exit;
        }

        info->program_type = metadata.program_type;
        info->expected_attach_type = metadata.attach_type;

        info->raw_data_size = section_header.Misc.VirtualSize;
        info->raw_data = (char*)ebpf_allocate_with_tag(section_header.Misc.VirtualSize, EBPF_POOL_TAG_DEFAULT);
        if (info->raw_data == nullptr) {
            _ebpf_free_api_program_info(info);
            pe_context->result = EBPF_NO_MEMORY;
            return_value = 1;
            goto Exit;
        }
        memcpy(info->raw_data, buffer->buf, section_header.Misc.VirtualSize);

        // Append to existing list.
        ebpf_api_program_info_t** pnext = &pe_context->infos;
        while (*pnext) {
            pnext = &(*pnext)->next;
        }
        *pnext = info;
    }

    return_value = 0;

Exit:
    EBPF_LOG_EXIT();
    return return_value;
}
CATCH_NO_MEMORY_INT(1)

static ebpf_result_t
_ebpf_enumerate_native_programs(
    _In_z_ const char* file,
    _Inout_opt_ ebpf_object_t* object,
    _In_opt_z_ const char* pin_root_path,
    _Outptr_result_maybenull_ ebpf_api_program_info_t** infos,
    _Outptr_result_maybenull_z_ const char** error_message) NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();
    try {
        *infos = nullptr;
        *error_message = nullptr;
        std::scoped_lock pe_parse_lock(_pe_parse_mutex);
        parsed_pe* pe = ParsePEFromFile(file);
        if (pe == nullptr) {
            std::string message_string{GetPEErrLoc()};
            message_string += GetPEErrString();
            *error_message = cxplat_duplicate_string(message_string.c_str());
            EBPF_RETURN_RESULT(EBPF_INVALID_OBJECT);
        }

        ebpf_pe_context_t context = {
            .result = EBPF_SUCCESS,
            .object = object,
            .pin_root_path = pin_root_path,
            .image_base = pe->peHeader.nt.OptionalHeader64.ImageBase};
        IterSec(pe, _ebpf_pe_get_map_definitions, &context);
        IterSec(pe, _ebpf_pe_get_section_names, &context);
        IterSec(pe, _ebpf_pe_add_section, &context);

        DestructParsedPE(pe);

        if (context.result != EBPF_SUCCESS) {
            *error_message = cxplat_duplicate_string("Failed to parse PE file.");
            while (context.infos) {
                ebpf_api_program_info_t* next = context.infos->next;
                _ebpf_free_api_program_info(context.infos);
                context.infos = next;
            }
        } else {
            *infos = context.infos;
        }
        EBPF_RETURN_RESULT(context.result);
    } catch (const std::bad_alloc&) {
        EBPF_RETURN_RESULT(EBPF_NO_MEMORY);
    }
}
CATCH_NO_MEMORY_EBPF_RESULT

_Must_inspect_result_ ebpf_result_t
ebpf_enumerate_programs(
    _In_z_ const char* file,
    bool verbose,
    _Outptr_result_maybenull_ ebpf_api_program_info_t** infos,
    _Outptr_result_maybenull_z_ const char** error_message) NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();
    ebpf_assert(file);
    ebpf_assert(infos);
    ebpf_assert(error_message);
    std::string file_name_string(file);
    std::string file_extension = file_name_string.substr(file_name_string.find_last_of(".") + 1);
    if (file_extension == "dll" || file_extension == "sys") {
        // Verbose is currently unused.
        EBPF_RETURN_RESULT(_ebpf_enumerate_native_programs(file, nullptr, nullptr, infos, error_message));
    } else {
        EBPF_RETURN_RESULT(
            ebpf_api_elf_enumerate_programs(file, nullptr, verbose, infos, error_message) ? EBPF_FAILED : EBPF_SUCCESS);
    }
}
CATCH_NO_MEMORY_EBPF_RESULT

_Requires_lock_not_held_(_ebpf_state_mutex) _Must_inspect_result_ ebpf_result_t ebpf_object_open(
    _In_z_ const char* path,
    _In_opt_z_ const char* object_name,
    _In_opt_z_ const char* pin_root_path,
    _In_opt_ const ebpf_program_type_t* program_type,
    _In_opt_ const ebpf_attach_type_t* attach_type,
    _Outptr_ struct bpf_object** object,
    _Outptr_result_maybenull_z_ const char** error_message) NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();
    ebpf_assert(path);
    ebpf_assert(object);
    ebpf_assert(error_message);
    *error_message = nullptr;

    EBPF_LOG_MESSAGE_STRING(
        EBPF_TRACELOG_LEVEL_INFO, EBPF_TRACELOG_KEYWORD_API, "ebpf_object_open: loading (file)", path);

    ebpf_object_t* new_object = new (std::nothrow) ebpf_object_t();
    if (new_object == nullptr) {
        EBPF_RETURN_RESULT(EBPF_NO_MEMORY);
    }

    set_global_program_and_attach_type(program_type, attach_type);

    ebpf_result_t result =
        _initialize_ebpf_object_from_file(path, object_name, pin_root_path, new_object, error_message);
    if (result != EBPF_SUCCESS) {
        std::string log_message = "ebpf_object_open: error loading file:";
        log_message += path;
        log_message += ", error message:";
        log_message += *error_message != NULL ? *error_message : "none";
        EBPF_LOG_MESSAGE_STRING(
            EBPF_TRACELOG_LEVEL_ERROR, EBPF_TRACELOG_KEYWORD_API, "*** ERROR *** ", log_message.c_str());
        goto Done;
    }

    *object = new_object;
    {
        std::unique_lock lock(_ebpf_state_mutex);
        _ebpf_objects.emplace_back(*object);
    }

Done:
    clear_map_descriptors();
    if (result != EBPF_SUCCESS) {
        _clean_up_ebpf_object(new_object);

        // Libbpf API absorbs the error message string.
        // Print it here for debugging purposes.
        if (*error_message) {
            EBPF_LOG_MESSAGE_STRING(
                EBPF_TRACELOG_LEVEL_ERROR,
                EBPF_TRACELOG_KEYWORD_API,
                "ebpf_object_open failed (error_message)",
                *error_message);
        }
    }
    EBPF_RETURN_RESULT(result);
}
CATCH_NO_MEMORY_EBPF_RESULT

EBPF_API_LOCKING
_Must_inspect_result_ ebpf_result_t
ebpf_object_open_memory(
    _In_reads_(buffer_size) const uint8_t* buffer,
    size_t buffer_size,
    _In_opt_z_ const char* object_name,
    _In_opt_z_ const char* pin_root_path,
    _In_opt_ const ebpf_program_type_t* program_type,
    _In_opt_ const ebpf_attach_type_t* attach_type,
    _Outptr_ struct bpf_object** object,
    _Outptr_result_maybenull_z_ const char** error_message) NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();
    ebpf_assert(buffer);
    ebpf_assert(object);
    ebpf_assert(error_message);
    *error_message = nullptr;

    EBPF_LOG_MESSAGE(
        EBPF_TRACELOG_LEVEL_INFO, EBPF_TRACELOG_KEYWORD_API, "ebpf_object_open_memory: loading from memory");

    ebpf_object_t* new_object = new (std::nothrow) ebpf_object_t();
    if (new_object == nullptr) {
        EBPF_RETURN_RESULT(EBPF_NO_MEMORY);
    }

    set_global_program_and_attach_type(program_type, attach_type);

    std::vector<uint8_t> data(buffer, buffer + buffer_size);

    ebpf_result_t result =
        _initialize_ebpf_object_from_file(data, object_name, pin_root_path, new_object, error_message);
    if (result != EBPF_SUCCESS) {
        std::string log_message = "ebpf_object_open_memory: error loading memory:";
        log_message += ", error message:";
        log_message += *error_message != NULL ? *error_message : "none";
        EBPF_LOG_MESSAGE_STRING(
            EBPF_TRACELOG_LEVEL_ERROR, EBPF_TRACELOG_KEYWORD_API, "*** ERROR *** ", log_message.c_str());
        goto Done;
    }

    *object = new_object;
    {
        std::unique_lock lock(_ebpf_state_mutex);
        _ebpf_objects.emplace_back(*object);
    }

Done:
    clear_map_descriptors();
    if (result != EBPF_SUCCESS) {
        _clean_up_ebpf_object(new_object);

        // Libbpf API absorbs the error message string.
        // Print it here for debugging purposes.
        if (*error_message) {
            EBPF_LOG_MESSAGE_STRING(
                EBPF_TRACELOG_LEVEL_ERROR,
                EBPF_TRACELOG_KEYWORD_API,
                "ebpf_object_open_memory failed (error_message)",
                *error_message);
        }
    }
    EBPF_RETURN_RESULT(result);
}
CATCH_NO_MEMORY_EBPF_RESULT

static inline bool
_ebpf_is_map_in_map(_In_ const ebpf_map_t* map) noexcept
{
    EBPF_LOG_ENTRY();
    ebpf_assert(map);
    if (map->map_definition.type == BPF_MAP_TYPE_HASH_OF_MAPS ||
        map->map_definition.type == BPF_MAP_TYPE_ARRAY_OF_MAPS) {
        EBPF_RETURN_BOOL(true);
    }

    EBPF_RETURN_BOOL(false);
}

_Must_inspect_result_ ebpf_result_t
ebpf_object_set_execution_type(_Inout_ struct bpf_object* object, ebpf_execution_type_t execution_type) NO_EXCEPT_TRY
{
    if (execution_type != EBPF_EXECUTION_ANY && execution_type != EBPF_EXECUTION_JIT &&
        execution_type != EBPF_EXECUTION_INTERPRET && execution_type != EBPF_EXECUTION_NATIVE) {
        return EBPF_INVALID_ARGUMENT;
    }

    if (Platform::_is_native_program(object->file_name)) {
        if (execution_type == EBPF_EXECUTION_INTERPRET || execution_type == EBPF_EXECUTION_JIT) {
            return EBPF_INVALID_ARGUMENT;
        }

        object->execution_type = EBPF_EXECUTION_NATIVE;
    } else {
        if (execution_type == EBPF_EXECUTION_NATIVE) {
            return EBPF_INVALID_ARGUMENT;
        }

        // Set the default execution type to JIT if execution_type is EBPF_EXECUTION_ANY.
        // This will eventually be decided by a system-wide policy.
        // TODO(Issue #288): Configure system-wide execution type.
        object->execution_type = (execution_type == EBPF_EXECUTION_ANY) ? EBPF_EXECUTION_JIT : execution_type;
    }
    return EBPF_SUCCESS;
}
CATCH_NO_MEMORY_EBPF_RESULT

ebpf_execution_type_t
ebpf_object_get_execution_type(_In_ const struct bpf_object* object) noexcept
{
    return object->execution_type;
}

static ebpf_result_t
_ebpf_validate_map(_In_ const ebpf_map_t* map, fd_t original_map_fd) NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();
    ebpf_assert(map);
    // Validate that the existing map definition matches with this new map.
    struct bpf_map_info info = {0};
    fd_t inner_map_info_fd = ebpf_fd_invalid;
    uint32_t info_size = (uint32_t)sizeof(info);
    ebpf_result_t result = ebpf_object_get_info_by_fd(original_map_fd, &info, &info_size, NULL);
    if (result != EBPF_SUCCESS) {
        result = EBPF_INVALID_ARGUMENT;
        goto Exit;
    }

    if (info.type != map->map_definition.type || info.key_size != map->map_definition.key_size ||
        info.value_size != map->map_definition.value_size || info.max_entries != map->map_definition.max_entries ||
        info.map_flags != map->map_definition.map_flags) {
        result = EBPF_INVALID_ARGUMENT;
        goto Exit;
    }

    // Extra checks for map-in-map.
    if (_ebpf_is_map_in_map(map)) {
        ebpf_map_t* inner_map = map->inner_map;
        ebpf_assert(inner_map);

        if (info.inner_map_id == EBPF_ID_NONE) {
            // The original map is pinned but its template is not initialized yet.
            result = EBPF_INVALID_ARGUMENT;
            goto Exit;
        }

        // For map-in-map, validate the inner map template also.
        result = ebpf_get_map_fd_by_id(info.inner_map_id, &inner_map_info_fd);
        if (result != EBPF_SUCCESS) {
            result = EBPF_INVALID_ARGUMENT;
            goto Exit;
        }

        result = _ebpf_validate_map(inner_map, inner_map_info_fd);
    }

Exit:
    Platform::_close(inner_map_info_fd);
    EBPF_RETURN_RESULT(result);
}
CATCH_NO_MEMORY_EBPF_RESULT

static ebpf_result_t
_ebpf_object_reuse_map(_Inout_ ebpf_map_t* map) NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();
    ebpf_result_t result = EBPF_SUCCESS;

    ebpf_assert(map);

    // If there is no map at this pin path, then we can (re)use the map.
    fd_t map_fd = ebpf_fd_invalid;
    result = ebpf_object_get(map->pin_path, &map_fd);
    if (result != EBPF_SUCCESS) {
        EBPF_RETURN_RESULT((result == EBPF_OBJECT_NOT_FOUND || result == EBPF_KEY_NOT_FOUND) ? EBPF_SUCCESS : result);
    }

    // Recursively validate that the map definition matches with the existing
    // map.
    result = _ebpf_validate_map(map, map_fd);
    if (result != EBPF_SUCCESS) {
        goto Exit;
    }

    result = ebpf_get_namespace_for_pin(&map->pinned_namespace);
    if (result != EBPF_SUCCESS) {
        goto Exit;
    }

    // The map can be reused. Populate map handle and fd.
    map->map_fd = map_fd;
    map->map_handle = _get_handle_from_file_descriptor(map_fd);
    map->reused = true;
    map->pinned = true;

Exit:
    if (result != EBPF_SUCCESS) {
        Platform::_close(map_fd);
    }
    EBPF_RETURN_RESULT(result);
}
CATCH_NO_MEMORY_EBPF_RESULT

_Requires_lock_not_held_(_ebpf_state_mutex) static ebpf_result_t
    _ebpf_object_create_maps(_Inout_ ebpf_object_t* object) noexcept(false)
{
    EBPF_LOG_ENTRY();
    ebpf_assert(object);

    ebpf_result_t result = EBPF_SUCCESS;

    clear_map_descriptors();

    for (int count = 0; count < object->maps.size(); count++) {
        ebpf_map_t* map = _get_next_map_to_create(object->maps);
        if (map == nullptr) {
            // Any remaining maps cannot be created.
            result = EBPF_INVALID_OBJECT;
            break;
        }

        if (map->map_definition.pinning == LIBBPF_PIN_BY_NAME) {
            result = _ebpf_object_reuse_map(map);
            if (result != EBPF_SUCCESS) {
                break;
            }
            if (map->reused) {
                continue;
            }
        }

        ebpf_handle_t inner_map_handle = (map->inner_map) ? map->inner_map->map_handle : ebpf_handle_invalid;
        result = _create_map(map->name, &map->map_definition, inner_map_handle, &map->map_handle);
        if (result != EBPF_SUCCESS) {
            break;
        }
        map->map_fd = _create_file_descriptor_for_handle(map->map_handle);
        if (map->map_fd == ebpf_fd_invalid) {
            Platform::CloseHandle(map->map_handle);
            map->map_handle = ebpf_handle_invalid;
            result = EBPF_NO_MEMORY;
            break;
        }

        // If pin_path is set and the map is not yet pinned, pin it now.
        if (map->pin_path && !map->pinned) {
            result = ebpf_map_pin(map, nullptr);
            if (result != EBPF_SUCCESS) {
                break;
            }
        }
    }

    try {
        if (result == EBPF_SUCCESS) {
            std::unique_lock lock(_ebpf_state_mutex);
            for (auto& map : object->maps) {
                _ebpf_maps.insert(std::pair<ebpf_handle_t, ebpf_map_t*>(map->map_handle, map));
            }
        }
    } catch (const std::bad_alloc&) {
        result = EBPF_NO_MEMORY;
    } catch (...) {
        result = EBPF_FAILED;
    }

    if (result != EBPF_SUCCESS) {
        // Unpin all the maps which have been auto-pinned above.
        for (auto& map : object->maps) {
            if (map->pin_path && map->pinned && !map->reused) {
                ebpf_object_unpin_if_matches_cleanup(map->map_fd, map->pin_path, map->pin_cookie);
                map->pinned = false;
            }
        }
        clean_up_ebpf_maps(object->maps);
    }

    clear_map_descriptors();
    EBPF_RETURN_RESULT(result);
}

#if !defined(CONFIG_BPF_JIT_DISABLED) || !defined(CONFIG_BPF_INTERPRETER_DISABLED)
_Must_inspect_result_ ebpf_result_t
ebpf_program_load_bytes(
    _In_ const ebpf_program_type_t* program_type,
    _In_opt_z_ const char* program_name,
    ebpf_execution_type_t execution_type,
    _In_reads_(instruction_count) const ebpf_inst* instructions,
    uint32_t instruction_count,
    _Out_writes_opt_(log_buffer_size) char* log_buffer,
    size_t log_buffer_size,
    _Out_ fd_t* program_fd,
    _Out_opt_ uint32_t* log_buffer_true_size) NO_EXCEPT_TRY
{
    ebpf_api_namespace_guard namespace_guard;
    EBPF_LOG_ENTRY();
    ebpf_assert(program_type);
    ebpf_assert(instructions);
    ebpf_assert(program_fd);
    ebpf_assert(log_buffer || !log_buffer_size);

    if ((log_buffer != nullptr) != (log_buffer_size > 0)) {
        EBPF_RETURN_RESULT(EBPF_INVALID_ARGUMENT);
    }

    if ((instruction_count == 0) || (instruction_count > UINT32_MAX / sizeof(ebpf_inst))) {
        EBPF_RETURN_RESULT(EBPF_INVALID_ARGUMENT);
    }

    std::string program_hash_string;
    if (program_name == nullptr) {
        // If the program name isn't set, use the SHA256 hash of the instructions.
        // This is also used as the object and section name.
        // NOTE: we only keep the first 63 bytes of the hash to stay under BPF_OBJ_NAME_LEN
        hash_t hash("SHA256");
        auto sha256_hash = hash.hash_byte_ranges({{(uint8_t*)instructions, instruction_count * sizeof(ebpf_inst)}});

        // Convert the hash to a string.
        std::stringstream program_hash;
        program_hash << std::hex << std::setfill('0');
        for (auto byte : sha256_hash) {
            program_hash << std::setw(2) << (int)byte;
        }
        program_hash_string = program_hash.str().substr(0, 63);
        program_name = program_hash_string.c_str();
    }

    ebpf_handle_t program_handle;
    ebpf_result_t result = _create_program(*program_type, program_name, program_name, program_name, &program_handle);
    if (result != EBPF_SUCCESS) {
        EBPF_RETURN_RESULT(result);
    }

    // Populate load_info.
    ebpf_program_load_info load_info = {0};
    load_info.object_name = const_cast<char*>(program_name);
    load_info.section_name = const_cast<char*>(program_name);
    load_info.program_name = const_cast<char*>(program_name);
    load_info.program_type = *program_type;
    load_info.program_handle = reinterpret_cast<file_handle_t>(program_handle);
    load_info.execution_type = execution_type;
    load_info.instructions = (ebpf_instruction_t*)instructions;
    load_info.instruction_count = instruction_count;
    load_info.execution_context = execution_context_kernel_mode;

    // Resolve map handles in byte code.
    std::vector<original_fd_handle_map_t> handle_map;
    for (size_t index = 0; index < instruction_count; index++) {
        const ebpf_inst& first_instruction = instructions[index];
        if (first_instruction.opcode != prevail::INST_OP_LDDW_IMM) {
            continue;
        }
        if (index + 1 >= instruction_count) {
            result = EBPF_INVALID_ARGUMENT;
            break;
        }
        index++;

        // Check for LD_MAP flag.
        if (first_instruction.src != 1) {
            continue;
        }

        // Get the real map_fd value and handle.
        int map_fd = static_cast<int>(first_instruction.imm);
        ebpf_handle_t handle = Platform::_get_osfhandle(map_fd);

        // Look up inner map id.
        uint32_t id;
        uint32_t type;
        uint32_t key_size;
        uint32_t value_size;
        uint32_t max_entries;
        ebpf_id_t inner_map_id;
        result = query_map_definition(handle, &id, &type, &key_size, &value_size, &max_entries, &inner_map_id);
        if (result != EBPF_SUCCESS) {
            break;
        }

        handle_map.emplace_back(original_fd_handle_map_t{
            .original_fd = (uint32_t)map_fd,
            .id = id,
            .inner_map_original_fd = 0,
            .inner_id = inner_map_id,
            .handle = (file_handle_t)handle});
    }

    const char* log_buffer_output = nullptr;
    uint32_t log_buffer_output_size = 0;
    if (result == EBPF_SUCCESS) {
        load_info.map_count = (uint32_t)handle_map.size();
        load_info.handle_map = handle_map.data();

#pragma warning(push)
#pragma warning(disable : 28193) // allow overriding result = EBPF_OUT_OF_SPACE below.
        result = ebpf_rpc_load_program(&load_info, &log_buffer_output, &log_buffer_output_size);
#pragma warning(pop)
    }

    if (log_buffer != nullptr) {
        log_buffer[0] = 0;
        if (log_buffer_output) {
            strncpy_s(log_buffer, log_buffer_size, log_buffer_output, _TRUNCATE);
        }
        if (log_buffer_output_size > log_buffer_size) {
            // Whatever the result is, an undersized log buffer takes precedence.
            (void)result;
            result = EBPF_OUT_OF_SPACE;
        }
    }
    ebpf_free_string(log_buffer_output);

    if (log_buffer_true_size != nullptr) {
        *log_buffer_true_size = log_buffer_output_size;
    }

    *program_fd = (result == EBPF_SUCCESS) ? _create_file_descriptor_for_handle(program_handle) : ebpf_fd_invalid;
    if (*program_fd == ebpf_fd_invalid) {
        Platform::CloseHandle(program_handle);
        if (result == EBPF_SUCCESS) {
            result = EBPF_NO_MEMORY;
        }
    }

    EBPF_RETURN_RESULT(result);
}
catch (const std::runtime_error& ex)
{
    EBPF_LOG_MESSAGE_STRING(EBPF_TRACELOG_LEVEL_ERROR, EBPF_TRACELOG_KEYWORD_ERROR, "*** ERROR *** ", ex.what());
    EBPF_RETURN_RESULT(EBPF_INVALID_ARGUMENT);
}
CATCH_NO_MEMORY_EBPF_RESULT

_Requires_lock_not_held_(_ebpf_state_mutex) static ebpf_result_t
    _ebpf_object_load_programs(_Inout_ struct bpf_object* object) noexcept(false)
{
    EBPF_LOG_ENTRY();
    ebpf_assert(object);
    ebpf_result_t result = EBPF_SUCCESS;
    std::vector<original_fd_handle_map_t> handle_map;

    for (ebpf_program_t* program : object->programs) {
        if (!program->autoload) {
            continue;
        }
        if (prog_is_subprog(object, program)) {
            continue;
        }
        result = _create_program(
            program->program_type, object->object_name, program->section_name, program->program_name, &program->handle);
        if (result != EBPF_SUCCESS) {
            break;
        }

        program->fd = _create_file_descriptor_for_handle(program->handle);
        if (program->fd == ebpf_fd_invalid) {
            Platform::CloseHandle(program->handle);
            program->handle = ebpf_handle_invalid;
            result = EBPF_NO_MEMORY;
            break;
        }

        if (program->flags != 0) {
            result = ebpf_program_set_flags(program->fd, program->flags);
            if (result != EBPF_SUCCESS) {
                break;
            }
        }

        // Populate load_info.
        ebpf_program_load_info load_info = {0};
        load_info.object_name = const_cast<char*>(object->object_name);
        load_info.section_name = const_cast<char*>(program->section_name);
        load_info.program_name = const_cast<char*>(program->program_name);
        load_info.program_type = program->program_type;
        load_info.program_handle = reinterpret_cast<file_handle_t>(program->handle);
        load_info.execution_type = object->execution_type;
        load_info.instructions = reinterpret_cast<ebpf_instruction_t*>(program->instructions);
        load_info.instruction_count = program->instruction_count;
        load_info.execution_context = execution_context_kernel_mode;
        load_info.map_count = (uint32_t)object->maps.size();

        if (load_info.map_count > 0) {
            for (auto& map : object->maps) {
                ebpf_id_t inner_map_id = (map->inner_map) ? map->inner_map->map_id : EBPF_ID_NONE;
                handle_map.emplace_back(
                    map->original_fd,
                    map->map_id,
                    map->inner_map_original_fd,
                    inner_map_id,
                    reinterpret_cast<file_handle_t>(map->map_handle));
            }

            load_info.handle_map = handle_map.data();
        }

        result = ebpf_rpc_load_program(&load_info, &program->log_buffer, &program->log_buffer_size);
        if (result != EBPF_SUCCESS) {
            break;
        }
    }

    if (result == EBPF_SUCCESS) {
        std::unique_lock lock(_ebpf_state_mutex);
        for (auto& program : object->programs) {
            if (program->handle != ebpf_handle_invalid) {
                _ebpf_programs.insert(std::pair<ebpf_handle_t, ebpf_program_t*>(program->handle, program));
            }
        }
    }
    EBPF_RETURN_RESULT(result);
}
#endif

// This logic is intended to be similar to libbpf's bpf_object__load_xattr().
_Must_inspect_result_ ebpf_result_t
ebpf_object_load(_Inout_ struct bpf_object* object) NO_EXCEPT_TRY
{
    ebpf_api_namespace_guard namespace_guard;
    ebpf_result_t result;
    EBPF_LOG_ENTRY();
    ebpf_assert(object);
    if (object->loaded) {
        EBPF_RETURN_RESULT(EBPF_INVALID_ARGUMENT);
    }

    if (Platform::_is_native_program(object->file_name)) {
        result = _ebpf_program_load_native(object->file_name, object->execution_type, object);
        EBPF_RETURN_RESULT(result);
    }

    try {
        result = _ebpf_object_create_maps(object);
        if (result != EBPF_SUCCESS) {
            goto Done;
        }

#if !defined(CONFIG_BPF_JIT_DISABLED) || !defined(CONFIG_BPF_INTERPRETER_DISABLED)
        result = _ebpf_object_load_programs(object);
#else
        result = EBPF_OPERATION_NOT_SUPPORTED;
#endif
    } catch (const std::bad_alloc&) {
        result = EBPF_NO_MEMORY;
        goto Done;
    } catch (...) {
        result = EBPF_FAILED;
        goto Done;
    }

    object->loaded = true; /* doesn't matter if successfully loaded or not */

Done:
    if (result != EBPF_SUCCESS) {
        for (auto map : object->maps) {
            if (map->pinned && !map->reused && map->pin_path) {
                ebpf_object_unpin_if_matches_cleanup(map->map_fd, map->pin_path, map->pin_cookie);
                map->pinned = false;
            }
        }
        ebpf_assert_success(ebpf_object_unload(object));
    }
    EBPF_RETURN_RESULT(result);
}
CATCH_NO_MEMORY_EBPF_RESULT

// This function is intended to work like libbpf's bpf_object__unload().
_Requires_lock_not_held_(_ebpf_state_mutex) _Must_inspect_result_ ebpf_result_t
    ebpf_object_unload(_Inout_ struct bpf_object* object) NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();
    ebpf_assert(object);

    for (auto& map : object->maps) {
        if (map->map_fd > 0) {
            Platform::_close(map->map_fd);
            map->map_fd = ebpf_fd_invalid;
        }
        if (map->map_handle != ebpf_handle_invalid) {
            std::unique_lock lock(_ebpf_state_mutex);
            _ebpf_maps.erase(map->map_handle);
            map->map_handle = ebpf_handle_invalid;
        }
    }

    for (auto& program : object->programs) {
        ebpf_assert_success(ebpf_program_unload(program));
    }

    EBPF_RETURN_RESULT(EBPF_SUCCESS);
}
CATCH_NO_MEMORY_EBPF_RESULT

// This function is intended to work like libbpf's bpf_program__unload().
_Requires_lock_not_held_(_ebpf_state_mutex) _Must_inspect_result_ ebpf_result_t
    ebpf_program_unload(_Inout_ struct bpf_program* program) NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();
    ebpf_assert(program);

    if (program->fd != ebpf_fd_invalid) {
        Platform::_close(program->fd);
        program->fd = ebpf_fd_invalid;
    }
    if (program->handle != ebpf_handle_invalid) {
        std::unique_lock lock(_ebpf_state_mutex);
        _ebpf_programs.erase(program->handle);
        program->handle = ebpf_handle_invalid;
    }
    EBPF_RETURN_RESULT(EBPF_SUCCESS);
}
CATCH_NO_MEMORY_EBPF_RESULT

/**
 * @brief Load native module for the specified driver service.
 *
 * @param[in] service_path Path to the driver service.
 * @param[in] module_id Module ID corresponding to the native module.
 * @param[out] count_of_maps Count of maps present in the native module.
 * @param[out] count_of_programs Count of programs present in the native module.
 *
 * @retval EBPF_SUCCESS The operation was successful.
 * @retval EBPF_NO_MEMORY Unable to allocate resources for this
 *  operation.
 * @retval EBPF_OBJECT_NOT_FOUND Native module for that module ID not found.
 * @retval EBPF_OBJECT_ALREADY_EXISTS Native module for this module ID is already
 *  initialized.
 */
static ebpf_result_t
_load_native_module(
    _In_ const std::wstring& service_path,
    _In_ const GUID* module_id,
    _Out_ ebpf_handle_t* module_handle,
    _Out_ size_t* count_of_maps,
    _Out_ size_t* count_of_programs) noexcept(false)
{
    EBPF_LOG_ENTRY();
    ebpf_assert(module_id);
    ebpf_assert(count_of_maps);
    ebpf_assert(count_of_programs);

    ebpf_result_t result = EBPF_SUCCESS;
    uint32_t error = ERROR_SUCCESS;
    ebpf_protocol_buffer_t request_buffer;
    ebpf_operation_load_native_module_request_t* request;
    ebpf_operation_load_native_module_reply_t reply;
    size_t service_path_size = 0;
    size_t buffer_size = 0;

    *count_of_maps = 0;
    *count_of_programs = 0;
    *module_handle = ebpf_handle_invalid;

    result = ebpf_safe_size_t_multiply(service_path.size(), sizeof(wchar_t), &service_path_size);
    if (result != EBPF_SUCCESS) {
        goto Done;
    }

    result = ebpf_safe_size_t_add(
        offsetof(ebpf_operation_load_native_module_request_t, data), service_path_size, &buffer_size);
    if (result != EBPF_SUCCESS) {
        goto Done;
    }

    request_buffer.resize(buffer_size);

    request = reinterpret_cast<ebpf_operation_load_native_module_request_t*>(request_buffer.data());
    request->header.id = ebpf_operation_id_t::EBPF_OPERATION_LOAD_NATIVE_MODULE;
    result = ebpf_safe_size_t_to_uint16(request_buffer.size(), &request->header.length);
    if (result != EBPF_SUCCESS) {
        goto Done;
    }
    request->module_id = *module_id;
    memcpy(
        request_buffer.data() + offsetof(ebpf_operation_load_native_module_request_t, data),
        (char*)service_path.c_str(),
        service_path_size);

    error = invoke_ioctl(request_buffer, reply);
    if (error != ERROR_SUCCESS) {
        result = win32_error_code_to_ebpf_result(error);
        EBPF_LOG_WIN32_WSTRING_API_FAILURE(EBPF_TRACELOG_KEYWORD_API, service_path.c_str(), invoke_ioctl);
        goto Done;
    }

    ebpf_assert(reply.header.id == ebpf_operation_id_t::EBPF_OPERATION_LOAD_NATIVE_MODULE);
    *count_of_maps = reply.count_of_maps;
    *count_of_programs = reply.count_of_programs;
    *module_handle = reply.native_module_handle;

Done:
    EBPF_RETURN_RESULT(result);
}

/**
 * @brief Create maps and load programs from a loaded native module.
 *
 * @param[in] module_id Module ID corresponding to the native module.
 * @param[in] pin_root_path Optional root path used as the prefix when pinning maps declared with
 *  LIBBPF_PIN_BY_NAME. If null, the default pin root path is used.
 * @param[in] count_of_maps Count of maps present in the native module.
 * @param[out] map_handles Array of size count_of_maps which contains the map handles.
 * @param[in] count_of_programs Count of programs present in the native module.
 * @param[out] program_handles Array of size count_of_programs which contains the program handles.
 *
 * @retval EBPF_SUCCESS The operation was successful.
 * @retval EBPF_NO_MEMORY Unable to allocate resources for this
 *  operation.
 * @retval EBPF_OBJECT_NOT_FOUND No native module exists with that module ID.
 * @retval EBPF_OBJECT_ALREADY_EXISTS Native module for this module ID is already
 *  loaded.
 * @retval EBPF_ARITHMETIC_OVERFLOW A size calculation overflowed or the reply exceeds the protocol's 16-bit limit.
 * @retval EBPF_INVALID_ARGUMENT The pin root path is invalid or too long.
 * @retval EBPF_FAILED The returned map or program count does not match the expected count.
 */
static ebpf_result_t
_load_native_programs(
    _In_ const GUID* module_id,
    _In_opt_z_ const char* pin_root_path,
    size_t count_of_maps,
    _Outptr_result_buffer_maybenull_(count_of_maps) ebpf_handle_t** map_handles,
    size_t count_of_programs,
    _Outptr_result_buffer_maybenull_(count_of_programs) ebpf_handle_t** program_handles,
    std::vector<ebpf_native_pin_rollback>& rollback,
    _Out_ GUID* namespace_id) noexcept(false)
{
    EBPF_LOG_ENTRY();
    ebpf_assert(module_id);

    *map_handles = nullptr;
    *program_handles = nullptr;
    *namespace_id = GUID_NULL;

    ebpf_result_t result = EBPF_SUCCESS;
    uint32_t error = ERROR_SUCCESS;
    ebpf_protocol_buffer_t request_buffer;
    ebpf_protocol_buffer_t reply_buffer;
    ebpf_operation_load_native_programs_request_t* request;
    ebpf_operation_load_native_programs_reply_t* reply;
    size_t map_handles_size = 0;
    size_t program_handles_size = 0;
    size_t handles_size = 0;
    size_t buffer_size = 0;
    size_t pin_root_path_size = pin_root_path ? strlen(pin_root_path) : 0;
    size_t request_size = 0;
    uint16_t reply_size = 0;
    size_t legacy_buffer_size = 0;
    size_t receipt_bytes = 0;
    uint32_t actual_reply_size = 0;
    auto invoke_native = [&]() -> uint32_t {
        ebpf_handle_t device = get_sync_device_handle();
        if (device == ebpf_handle_invalid) {
            uint32_t status = GetLastError();
            return status != ERROR_SUCCESS ? status : ERROR_INVALID_HANDLE;
        }
        actual_reply_size = 0;
        return Platform::DeviceIoControl(
                   device,
                   IOCTL_EBPF_CTL_METHOD_BUFFERED,
                   request_buffer.data(),
                   static_cast<uint32_t>(request_buffer.size()),
                   reply_buffer.data(),
                   static_cast<uint32_t>(reply_buffer.size()),
                   &actual_reply_size,
                   nullptr)
                   ? ERROR_SUCCESS
                   : GetLastError();
    };

    if (rollback.size() != count_of_maps) {
        return EBPF_INVALID_ARGUMENT;
    }
    if (pin_root_path_size >= EBPF_MAX_PIN_PATH_LENGTH) {
        return EBPF_INVALID_ARGUMENT;
    }
    result = ebpf_safe_size_t_add(
        offsetof(ebpf_operation_load_native_programs_request_t, pin_root_path), pin_root_path_size, &request_size);
    if (result != EBPF_SUCCESS) {
        goto Done;
    }

    result = ebpf_safe_size_t_multiply(count_of_maps, sizeof(ebpf_handle_t), &map_handles_size);
    if (result != EBPF_SUCCESS) {
        goto Done;
    }
    result = ebpf_safe_size_t_multiply(count_of_programs, sizeof(ebpf_handle_t), &program_handles_size);
    if (result != EBPF_SUCCESS) {
        goto Done;
    }

    result = ebpf_safe_size_t_add(map_handles_size, program_handles_size, &handles_size);
    if (result != EBPF_SUCCESS) {
        goto Done;
    }

    result =
        ebpf_safe_size_t_add(offsetof(ebpf_operation_load_native_programs_reply_t, data), handles_size, &buffer_size);
    if (result != EBPF_SUCCESS) {
        goto Done;
    }
    legacy_buffer_size = buffer_size;
    result = ebpf_safe_size_t_multiply(count_of_maps, 1 + sizeof(uint64_t), &receipt_bytes);
    if (result == EBPF_SUCCESS) {
        result = ebpf_safe_size_t_add(buffer_size, receipt_bytes, &buffer_size);
    }
    if (result == EBPF_SUCCESS) {
        result = ebpf_safe_size_t_add(buffer_size, sizeof(GUID), &buffer_size);
    }
    if (result != EBPF_SUCCESS || buffer_size > UINT16_MAX) {
        result = EBPF_ARITHMETIC_OVERFLOW;
        goto Done;
    }
    reply_size = static_cast<uint16_t>(buffer_size);

    if (count_of_maps > 0) {
        *map_handles = (ebpf_handle_t*)ebpf_allocate_with_tag(map_handles_size, EBPF_POOL_TAG_DEFAULT);
        if (*map_handles == nullptr) {
            EBPF_LOG_MESSAGE(
                EBPF_TRACELOG_LEVEL_ERROR,
                EBPF_TRACELOG_KEYWORD_API,
                "_load_native_programs: Failed to allocate map handles");
            result = EBPF_NO_MEMORY;
            goto Done;
        }
        std::fill_n(*map_handles, count_of_maps, ebpf_handle_invalid);
    }

    if (count_of_programs > 0) {
        *program_handles = (ebpf_handle_t*)ebpf_allocate_with_tag(program_handles_size, EBPF_POOL_TAG_DEFAULT);
        if (*program_handles == nullptr) {
            EBPF_LOG_MESSAGE(
                EBPF_TRACELOG_LEVEL_ERROR,
                EBPF_TRACELOG_KEYWORD_API,
                "_load_native_programs: Failed to allocate program handles");
            result = EBPF_NO_MEMORY;
            goto Done;
        }
        std::fill_n(*program_handles, count_of_programs, ebpf_handle_invalid);
    }

    request_buffer.resize(request_size);
    reply_buffer.resize(reply_size);

    request = reinterpret_cast<ebpf_operation_load_native_programs_request_t*>(request_buffer.data());
    reply = reinterpret_cast<ebpf_operation_load_native_programs_reply_t*>(reply_buffer.data());
    request->header.id = ebpf_operation_id_t::EBPF_OPERATION_LOAD_NATIVE_PROGRAMS_EX;
    result = ebpf_safe_size_t_to_uint16(request_size, &request->header.length);
    if (result != EBPF_SUCCESS) {
        goto Done;
    }
    request->module_id = *module_id;
    if (pin_root_path_size > 0) {
        memcpy(
            request_buffer.data() + offsetof(ebpf_operation_load_native_programs_request_t, pin_root_path),
            pin_root_path,
            pin_root_path_size);
    }

    error = invoke_native();
    if (error != ERROR_SUCCESS) {
        result = win32_error_code_to_ebpf_result(error);
        EBPF_LOG_WIN32_GUID_API_FAILURE(EBPF_TRACELOG_KEYWORD_API, module_id, invoke_native);
        goto Done;
    }

    if (actual_reply_size < legacy_buffer_size || reply->map_handle_count != count_of_maps ||
        reply->program_handle_count != count_of_programs) {
        result = EBPF_FAILED;
        EBPF_LOG_MESSAGE(
            EBPF_TRACELOG_LEVEL_ERROR,
            EBPF_TRACELOG_KEYWORD_API,
            "_load_native_programs: Program or map count does not match the expected count");
        goto Done;
    }

    if (*map_handles != nullptr) {
        memcpy(*map_handles, reply->data, map_handles_size);
    }
    if (*program_handles != nullptr) {
        memcpy(*program_handles, reply->data + map_handles_size, program_handles_size);
    }
    if (actual_reply_size != buffer_size) {
        result = EBPF_INVALID_ARGUMENT;
        goto Done;
    }
    memcpy(namespace_id, reply->data + handles_size + receipt_bytes, sizeof(*namespace_id));
    for (size_t index = 0; index < count_of_maps; ++index) {
        rollback[index].handle = (*map_handles)[index];
        rollback[index].namespace_id = *namespace_id;
        uint8_t ownership = reply->data[handles_size + index];
        uint64_t cookie;
        memcpy(&cookie, reply->data + handles_size + count_of_maps + index * sizeof(cookie), sizeof(cookie));
        if ((ownership != EBPF_NATIVE_MAP_PIN_NONE && ownership != EBPF_NATIVE_MAP_PIN_CREATED &&
             ownership != EBPF_NATIVE_MAP_PIN_REUSED) ||
            ((ownership == EBPF_NATIVE_MAP_PIN_CREATED) != (cookie != 0))) {
            result = EBPF_INVALID_ARGUMENT;
            continue;
        }
        rollback[index].ownership = ownership;
        rollback[index].cookie = cookie;
    }
    if (result != EBPF_SUCCESS) {
        goto Done;
    }
    if (reply->header.id != request->header.id || reply->header.length != buffer_size) {
        result = EBPF_INVALID_ARGUMENT;
        goto Done;
    }
    EBPF_RETURN_RESULT(EBPF_SUCCESS);

Done:
    _ebpf_rollback_native_pins(rollback);
    for (auto& pin : rollback) {
        pin.handle = ebpf_handle_invalid;
        pin.ownership = EBPF_NATIVE_MAP_PIN_NONE;
    }
    if (*map_handles) {
        for (size_t index = 0; index < count_of_maps; ++index) {
            if ((*map_handles)[index] != 0 && (*map_handles)[index] != ebpf_handle_invalid) {
                Platform::CloseHandle((*map_handles)[index]);
            }
        }
    }
    if (*program_handles) {
        for (size_t index = 0; index < count_of_programs; ++index) {
            if ((*program_handles)[index] != 0 && (*program_handles)[index] != ebpf_handle_invalid) {
                Platform::CloseHandle((*program_handles)[index]);
            }
        }
    }
    ebpf_free(*map_handles);
    *map_handles = nullptr;
    ebpf_free(*program_handles);
    *program_handles = nullptr;
    EBPF_RETURN_RESULT(result);
}

static void
_ebpf_free_handles(size_t count, _In_reads_opt_(count) _Post_ptr_invalid_ ebpf_handle_t* handles) noexcept
{
    if (handles != nullptr) {
        for (size_t i = 0; i < count; i++) {
#pragma warning(push)
#pragma warning(disable : 6001)
            if (handles[i] != ebpf_handle_invalid && handles[i] != 0) {
#pragma warning(pop)
                Platform::CloseHandle(handles[i]);
            }
        }
    }

    ebpf_free(handles);
}

_Must_inspect_result_ ebpf_result_t
_ebpf_object_load_native(
    _In_z_ const char* file_name,
    _In_opt_z_ const char* pin_root_path,
    _Out_ ebpf_handle_t* native_module_handle,
    _Inout_ size_t* count_of_maps,
    _Outptr_result_buffer_all_maybenull_(*count_of_maps) ebpf_handle_t** map_handles,
    _Inout_ size_t* count_of_programs,
    _Outptr_result_buffer_all_maybenull_(*count_of_programs) ebpf_handle_t** program_handles,
    std::vector<ebpf_native_pin_rollback>& rollback,
    size_t expected_program_count,
    _Out_ GUID* namespace_id) NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();

    ebpf_assert(file_name);
    ebpf_assert(count_of_maps);
    ebpf_assert(map_handles);
    ebpf_assert(count_of_programs);
    ebpf_assert(program_handles);

    ebpf_result_t result = EBPF_SUCCESS;
    uint32_t error;
    GUID service_name_guid;
    GUID provider_module_id;
    std::wstring service_name;
    std::string file_name_string(file_name);
    SC_HANDLE service_handle = nullptr;
    SERVICE_STATUS status = {0};
    std::wstring service_path(SERVICE_PATH_PREFIX);
    std::wstring parameters_path(PARAMETERS_PATH_PREFIX);
    ebpf_protocol_buffer_t request_buffer;
    size_t real_count_of_maps = 0;
    size_t real_count_of_programs = 0;

    *native_module_handle = ebpf_handle_invalid;
    *map_handles = nullptr;
    *program_handles = nullptr;
    *namespace_id = GUID_NULL;

    if (UuidCreate(&service_name_guid) != RPC_S_OK) {
        EBPF_LOG_MESSAGE_STRING(
            EBPF_TRACELOG_LEVEL_ERROR,
            EBPF_TRACELOG_KEYWORD_API,
            "_ebpf_object_load_native: Create UUID (service name) failed.",
            file_name);
        EBPF_RETURN_RESULT(EBPF_OPERATION_NOT_SUPPORTED);
    }

    if (UuidCreate(&provider_module_id) != RPC_S_OK) {
        EBPF_LOG_MESSAGE_STRING(
            EBPF_TRACELOG_LEVEL_ERROR,
            EBPF_TRACELOG_KEYWORD_API,
            "_ebpf_object_load_native: Create UUID (provider module) failed.",
            file_name);
        EBPF_RETURN_RESULT(EBPF_OPERATION_NOT_SUPPORTED);
    }

    EBPF_LOG_MESSAGE_GUID_GUID_STRING(
        EBPF_TRACELOG_LEVEL_INFO,
        EBPF_TRACELOG_KEYWORD_API,
        "_ebpf_object_load_native",
        file_name,
        &service_name_guid,
        &provider_module_id);

    try {
        // Create a driver service with a random name.
        service_name = guid_to_wide_string(&service_name_guid);

        result = ebpf_rpc_authorize_native_module(&provider_module_id, file_name_string.c_str());
        if (result != EBPF_SUCCESS) {
            EBPF_LOG_MESSAGE_STRING(
                EBPF_TRACELOG_LEVEL_ERROR,
                EBPF_TRACELOG_KEYWORD_API,
                "_ebpf_object_load_native: Authorization failed",
                file_name);
            goto Done;
        }

        error = Platform::_create_service(
            service_name.c_str(), _get_wstring_from_string(file_name_string).c_str(), &service_handle);
        if (error != ERROR_SUCCESS) {
            result = win32_error_code_to_ebpf_result(error);
            EBPF_LOG_WIN32_STRING_API_FAILURE(EBPF_TRACELOG_KEYWORD_API, file_name, _create_service);
            goto Done;
        }

        // Create registry path and update module ID in the service path.
        parameters_path = parameters_path + service_name.c_str() + L"\\" + SERVICE_PARAMETERS;
        error = _ebpf_create_registry_key(HKEY_LOCAL_MACHINE, parameters_path.c_str());
        if (error != ERROR_SUCCESS) {
            result = win32_error_code_to_ebpf_result(error);
            EBPF_LOG_WIN32_STRING_API_FAILURE(EBPF_TRACELOG_KEYWORD_API, file_name, _ebpf_create_registry_key);
            goto Done;
        }
        error = _ebpf_update_registry_value(
            HKEY_LOCAL_MACHINE, parameters_path.c_str(), REG_BINARY, NPI_MODULE_ID, &provider_module_id, sizeof(GUID));
        if (error != ERROR_SUCCESS) {
            result = win32_error_code_to_ebpf_result(error);
            EBPF_LOG_WIN32_STRING_API_FAILURE(EBPF_TRACELOG_KEYWORD_API, file_name, _ebpf_update_registry_value);
            goto Done;
        }

        service_path = service_path + service_name.c_str();
        result = _load_native_module(
            service_path, &provider_module_id, native_module_handle, &real_count_of_maps, &real_count_of_programs);
        if (result != EBPF_SUCCESS) {
            EBPF_LOG_MESSAGE_WSTRING(
                EBPF_TRACELOG_LEVEL_ERROR,
                EBPF_TRACELOG_KEYWORD_API,
                "_ebpf_object_load_native: load native module failed",
                service_path.c_str());
            goto Done;
        }

        if (*count_of_maps < real_count_of_maps || *count_of_programs < real_count_of_programs) {
            result = EBPF_NO_MEMORY;
        }
        if (real_count_of_maps != rollback.size() || real_count_of_programs != expected_program_count) {
            result = EBPF_INVALID_ARGUMENT;
        }

        *count_of_maps = real_count_of_maps;
        *count_of_programs = real_count_of_programs;

        if (result != EBPF_SUCCESS) {
            goto Done;
        }

        result = _load_native_programs(
            &provider_module_id,
            pin_root_path,
            real_count_of_maps,
            map_handles,
            real_count_of_programs,
            program_handles,
            rollback,
            namespace_id);
        if (result != EBPF_SUCCESS) {
            EBPF_LOG_MESSAGE_STRING(
                EBPF_TRACELOG_LEVEL_ERROR,
                EBPF_TRACELOG_KEYWORD_API,
                "_ebpf_object_load_native: load native programs failed",
                file_name);
            goto Done;
        }
    } catch (const std::bad_alloc&) {
        result = EBPF_NO_MEMORY;
        goto Done;
    } catch (...) {
        result = EBPF_FAILED;
        goto Done;
    }

Done:
    if (result != EBPF_SUCCESS) {
        _ebpf_free_handles(real_count_of_maps, *map_handles);
        _ebpf_free_handles(real_count_of_programs, *program_handles);

        if (*native_module_handle != ebpf_handle_invalid) {
            Platform::CloseHandle(*native_module_handle);
        }

        Platform::_stop_and_delete_service(service_handle, service_name.c_str());
        EBPF_RETURN_RESULT(result);
    }

    // Workaround: Querying service status hydrates service reference count in SCM.
    // This ensures that when _delete_service() is called, the service is marked
    // pending for delete, and a later call to ZwUnloadDriver() by ebpfcore does not
    // fail. One side effect of this approach still is that the stale service entries
    // in the registry will not be cleaned up till the next reboot.
    Platform::_query_service_status(service_handle, &status);
    EBPF_LOG_MESSAGE_WSTRING(
        EBPF_TRACELOG_LEVEL_INFO,
        EBPF_TRACELOG_KEYWORD_API,
        "_ebpf_object_load_native: Deleting service",
        service_name.c_str());
    Platform::_delete_service(service_handle);
    EBPF_RETURN_RESULT(result);
}
CATCH_NO_MEMORY_EBPF_RESULT

_Must_inspect_result_ ebpf_result_t
ebpf_object_load_native_by_fds(
    _In_z_ const char* file_name,
    _Inout_ size_t* count_of_maps,
    _Out_writes_opt_(*count_of_maps) fd_t* map_fds,
    _Inout_ size_t* count_of_programs,
    _Out_writes_opt_(*count_of_programs) fd_t* program_fds) NO_EXCEPT_TRY
{
    ebpf_api_namespace_guard namespace_guard;
    EBPF_LOG_ENTRY();

    ebpf_assert(count_of_maps);
    ebpf_assert(*count_of_maps == 0 || map_fds);
    ebpf_assert(count_of_programs);
    ebpf_assert(*count_of_programs == 0 || program_fds);

    ebpf_handle_t native_module_handle;
    ebpf_handle_t* map_handles = nullptr;
    ebpf_handle_t* program_handles = nullptr;
    std::unique_ptr<ebpf_object_t, decltype(&_delete_ebpf_object)> metadata(new ebpf_object_t, _delete_ebpf_object);
    const char* error_message = nullptr;
    ebpf_result_t result = _initialize_ebpf_object_from_native_file(file_name, nullptr, *metadata, &error_message);
    ebpf_free_string(error_message);
    if (result != EBPF_SUCCESS) {
        EBPF_RETURN_RESULT(result);
    }
    std::vector<ebpf_native_pin_rollback> rollback;
    GUID namespace_id{};
    result = _ebpf_prepare_native_pin_rollback(metadata->maps, rollback);
    if (result != EBPF_SUCCESS) {
        EBPF_RETURN_RESULT(result);
    }

    result = _ebpf_object_load_native(
        file_name,
        nullptr,
        &native_module_handle,
        count_of_maps,
        &map_handles,
        count_of_programs,
        &program_handles,
        rollback,
        metadata->programs.size(),
        &namespace_id);
    if (result != EBPF_SUCCESS) {
        EBPF_RETURN_RESULT(result);
    }

    __analysis_assume(*count_of_maps == 0 || map_handles != nullptr);
    for (int i = 0; i < *count_of_maps; i++) {
        map_fds[i] = _create_file_descriptor_for_handle(map_handles[i]);
        if (map_fds[i] == ebpf_fd_invalid) {
            result = EBPF_NO_MEMORY;
        } else {
            map_handles[i] = ebpf_handle_invalid;
        }
    }

    __analysis_assume(*count_of_programs == 0 || program_handles != nullptr);
    for (int i = 0; i < *count_of_programs; i++) {
        program_fds[i] = _create_file_descriptor_for_handle(program_handles[i]);
        if (program_fds[i] == ebpf_fd_invalid) {
            result = EBPF_NO_MEMORY;
        } else {
            program_handles[i] = ebpf_handle_invalid;
        }
    }

    if (result != EBPF_SUCCESS) {
        _ebpf_rollback_native_pins(rollback);
        if (map_fds != nullptr) {
            for (int i = 0; i < *count_of_maps; i++) {
                if (map_fds[i] != ebpf_fd_invalid) {
                    Platform::_close(map_fds[i]);
                    map_fds[i] = ebpf_fd_invalid;
                }
            }
        }

        if (program_fds != nullptr) {
            for (int i = 0; i < *count_of_programs; i++) {
                if (program_fds[i] != ebpf_fd_invalid) {
                    Platform::_close(program_fds[i]);
                    program_fds[i] = ebpf_fd_invalid;
                }
            }
        }
    }

    _ebpf_free_handles(*count_of_maps, map_handles);
    _ebpf_free_handles(*count_of_programs, program_handles);
    Platform::CloseHandle(native_module_handle);

    EBPF_RETURN_RESULT(result);
}
CATCH_NO_MEMORY_EBPF_RESULT

static ebpf_result_t
_ebpf_program_load_native(
    _In_z_ const char* file_name, ebpf_execution_type_t execution_type, _Inout_ struct bpf_object* object) NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();
    UNREFERENCED_PARAMETER(execution_type);

    ebpf_assert(object);

    ebpf_result_t result = EBPF_SUCCESS;
    ebpf_handle_t native_module_handle = ebpf_handle_invalid;
    ebpf_handle_t* map_handles = nullptr;
    ebpf_handle_t* program_handles = nullptr;
    size_t count_of_maps = object->maps.size();
    size_t count_of_programs = object->programs.size();
    std::vector<ebpf_native_pin_rollback> rollback;
    GUID namespace_id{};

    result = _ebpf_prepare_native_pin_rollback(object->maps, rollback);
    if (result != EBPF_SUCCESS) {
        EBPF_RETURN_RESULT(result);
    }
    try {
        result = _validate_native_map_pin_paths(*object);
        if (result != EBPF_SUCCESS) {
            EBPF_RETURN_RESULT(result);
        }

        result = _ebpf_object_load_native(
            file_name,
            object->pin_root_path,
            &native_module_handle,
            &count_of_maps,
            &map_handles,
            &count_of_programs,
            &program_handles,
            rollback,
            object->programs.size(),
            &namespace_id);
        if (result != EBPF_SUCCESS) {
            EBPF_RETURN_RESULT(result);
        }

        result = _initialize_ebpf_object_native(
            native_module_handle,
            count_of_maps,
            map_handles,
            count_of_programs,
            program_handles,
            rollback,
            namespace_id,
            *object);
        if (result != EBPF_SUCCESS) {
            EBPF_LOG_MESSAGE_STRING(
                EBPF_TRACELOG_LEVEL_ERROR,
                EBPF_TRACELOG_KEYWORD_API,
                "_ebpf_program_load_native: inititialize native ebpf object failed",
                file_name);
            goto Done;
        }

        // _initialize_ebpf_object_native takes ownership of native_module_handle.
        native_module_handle = ebpf_handle_invalid;
    } catch (const std::bad_alloc&) {
        result = EBPF_NO_MEMORY;
        goto Done;
    } catch (...) {
        result = EBPF_FAILED;
        goto Done;
    }

Done:
    _ebpf_free_handles(count_of_maps, map_handles);
    _ebpf_free_handles(count_of_programs, program_handles);

    if (native_module_handle != ebpf_handle_invalid) {
        Platform::CloseHandle(native_module_handle);
    }

    EBPF_RETURN_RESULT(result);
}
CATCH_NO_MEMORY_EBPF_RESULT

_Requires_lock_not_held_(_ebpf_state_mutex) _Ret_maybenull_
    struct bpf_object* ebpf_object_next(_In_opt_ const struct bpf_object* previous) NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();
    std::unique_lock lock(_ebpf_state_mutex);
    if (previous == nullptr) {
        // Return first object.
        EBPF_RETURN_POINTER(struct bpf_object*, (!_ebpf_objects.empty()) ? _ebpf_objects[0] : nullptr);
    }
    auto it = std::find(_ebpf_objects.begin(), _ebpf_objects.end(), previous);
    if (it == _ebpf_objects.end()) {
        // Previous object not found.
        EBPF_RETURN_POINTER(struct bpf_object*, nullptr);
    }
    it++;
    if (it == _ebpf_objects.end()) {
        // No more objects.
        EBPF_RETURN_POINTER(struct bpf_object*, nullptr);
    }
    EBPF_RETURN_POINTER(struct bpf_object*, *it);
}
CATCH_NO_MEMORY_PTR(struct bpf_object*)

// This function is derived from libbpf's function of the same name.
static _Ret_maybenull_ struct bpf_program*
__bpf_program__iter(_In_opt_ const struct bpf_program* program, _In_ const struct bpf_object* object, bool forward)
{
    ebpf_assert(object);
    size_t nr_programs = object->programs.size();

    if (nr_programs == 0) {
        return nullptr;
    }
    if (program == nullptr) {
        // Iterate from the beginning.
        return forward ? object->programs[0] : object->programs[nr_programs - 1];
    }
    if (program->object != object) {
        errno = EINVAL;
        return nullptr;
    }
    auto iterator = std::find(object->programs.begin(), object->programs.end(), program);
    ptrdiff_t idx = std::distance(object->programs.begin(), iterator) + (forward ? 1 : -1);
    if ((size_t)idx >= nr_programs || idx < 0) {
        return nullptr;
    }
    return object->programs[idx];
}

_Ret_maybenull_ struct bpf_program*
ebpf_program_next(_In_opt_ const struct bpf_program* previous, _In_ const struct bpf_object* object) NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();
    const ebpf_program_t* program = previous;

    do {
        program = __bpf_program__iter(program, object, true);
    } while (program && prog_is_subprog(object, program));

    EBPF_RETURN_POINTER(bpf_program*, program);
}
CATCH_NO_MEMORY_PTR(bpf_program*)

_Ret_maybenull_ struct bpf_program*
ebpf_program_previous(_In_opt_ const struct bpf_program* next, _In_ const struct bpf_object* object) NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();
    const ebpf_program_t* program = next;

    do {
        program = __bpf_program__iter(program, object, false);
    } while (program && prog_is_subprog(object, program));

    EBPF_RETURN_POINTER(bpf_program*, program);
}
CATCH_NO_MEMORY_PTR(struct bpf_program*)

_Ret_maybenull_ struct bpf_map*
ebpf_map_next(_In_opt_ const struct bpf_map* previous, _In_ const struct bpf_object* object) NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();
    ebpf_map_t* map = nullptr;
    ebpf_assert(object);
    if (previous != nullptr && previous->object != object) {
        goto Exit;
    }
    if (previous == nullptr) {
        map = (object->maps.size() > 0) ? object->maps[0] : nullptr;
    } else {
        size_t maps_count = object->maps.size();
        for (size_t i = 0; i < maps_count; i++) {
            if (object->maps[i] == previous && i < maps_count - 1) {
                map = object->maps[i + 1];
                break;
            }
        }
    }

Exit:
    EBPF_RETURN_POINTER(bpf_map*, map);
}
CATCH_NO_MEMORY_PTR(struct bpf_map*)

_Ret_maybenull_ struct bpf_map*
ebpf_map_previous(_In_opt_ const struct bpf_map* next, _In_ const struct bpf_object* object) NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();
    ebpf_map_t* map = nullptr;
    ebpf_assert(object);
    if (next != nullptr && next->object != object) {
        goto Exit;
    }
    if (next == nullptr) {
        map = object->maps[object->maps.size() - 1];
    } else {
        size_t maps_count = object->maps.size();
        for (auto i = maps_count - 1; i > 0; i--) {
            if (object->maps[i] == next) {
                map = object->maps[i - 1];
                break;
            }
        }
    }

Exit:
    EBPF_RETURN_POINTER(bpf_map*, map);
}
CATCH_NO_MEMORY_PTR(bpf_map*)

fd_t
ebpf_program_get_fd(_In_ const struct bpf_program* program) noexcept
{
    EBPF_LOG_ENTRY();
    ebpf_assert(program);
    EBPF_RETURN_FD(program->fd);
}

void
ebpf_object_close(_In_opt_ _Post_invalid_ struct bpf_object* object) noexcept
{
    EBPF_LOG_ENTRY();
    if (object == nullptr) {
        EBPF_RETURN_VOID();
    }

    _remove_ebpf_object_from_globals(object);
    _delete_ebpf_object(object);
    EBPF_RETURN_VOID();
}

static ebpf_result_t
_get_fd_by_id(ebpf_operation_id_t operation, ebpf_id_t id, _Out_ int* fd) NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();
    ebpf_assert(fd);
    _ebpf_operation_get_handle_by_id_request request{sizeof(request), operation, id};
    _ebpf_operation_get_handle_by_id_reply reply;

    uint32_t error = invoke_ioctl(request, reply);
    ebpf_result_t result = win32_error_code_to_ebpf_result(error);
    if (result != EBPF_SUCCESS) {
        EBPF_RETURN_RESULT(result);
    }
    ebpf_assert(reply.header.id == operation);

    *fd = _create_file_descriptor_for_handle((ebpf_handle_t)reply.handle);
    EBPF_RETURN_RESULT((*fd == ebpf_fd_invalid) ? EBPF_NO_MEMORY : EBPF_SUCCESS);
}
CATCH_NO_MEMORY_EBPF_RESULT

_Must_inspect_result_ ebpf_result_t
ebpf_get_map_fd_by_id(ebpf_id_t id, _Out_ int* fd) NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();
    ebpf_assert(fd);
    EBPF_RETURN_RESULT(_get_fd_by_id(ebpf_operation_id_t::EBPF_OPERATION_GET_MAP_HANDLE_BY_ID, id, fd));
}
CATCH_NO_MEMORY_EBPF_RESULT

_Must_inspect_result_ ebpf_result_t
ebpf_get_program_fd_by_id(ebpf_id_t id, _Out_ int* fd) NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();
    ebpf_assert(fd);
    EBPF_RETURN_RESULT(_get_fd_by_id(ebpf_operation_id_t::EBPF_OPERATION_GET_PROGRAM_HANDLE_BY_ID, id, fd));
}
CATCH_NO_MEMORY_EBPF_RESULT

_Must_inspect_result_ ebpf_result_t
ebpf_get_link_fd_by_id(ebpf_id_t id, _Out_ int* fd) NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();
    ebpf_assert(fd);
    EBPF_RETURN_RESULT(_get_fd_by_id(ebpf_operation_id_t::EBPF_OPERATION_GET_LINK_HANDLE_BY_ID, id, fd));
}
CATCH_NO_MEMORY_EBPF_RESULT

_Must_inspect_result_ ebpf_result_t
ebpf_get_next_pinned_object_path(
    _In_z_ const char* start_path,
    _Out_writes_z_(next_path_len) char* next_path,
    size_t next_path_len,
    _Inout_ ebpf_object_type_t* type) NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();
    ebpf_assert(start_path);
    ebpf_assert(next_path);

    char canonical_start_path[MAX_PATH];
    ebpf_result_t result = ebpf_canonicalize_path(canonical_start_path, sizeof(canonical_start_path), start_path);
    if (result != ERROR_SUCCESS) {
        EBPF_RETURN_RESULT(EBPF_INVALID_ARGUMENT);
    }

    if (next_path_len == 0) {
        EBPF_RETURN_RESULT(EBPF_INVALID_ARGUMENT);
    }

    size_t canonical_start_path_length = strlen(canonical_start_path);
    size_t request_buffer_size = 0;
    size_t reply_buffer_size = 0;

    result = ebpf_safe_size_t_add(
        EBPF_OFFSET_OF(ebpf_operation_get_next_pinned_object_path_request_t, start_path),
        canonical_start_path_length,
        &request_buffer_size);
    if (result != EBPF_SUCCESS) {
        EBPF_RETURN_RESULT(result);
    }

    result = ebpf_safe_size_t_add(
        EBPF_OFFSET_OF(ebpf_operation_get_next_pinned_object_path_reply_t, next_path),
        next_path_len - 1,
        &reply_buffer_size);
    if (result != EBPF_SUCCESS) {
        EBPF_RETURN_RESULT(result);
    }

    ebpf_protocol_buffer_t request_buffer(request_buffer_size);
    ebpf_protocol_buffer_t reply_buffer(reply_buffer_size);
    ebpf_operation_get_next_pinned_object_path_request_t* request =
        reinterpret_cast<ebpf_operation_get_next_pinned_object_path_request_t*>(request_buffer.data());
    ebpf_operation_get_next_pinned_object_path_reply_t* reply =
        reinterpret_cast<ebpf_operation_get_next_pinned_object_path_reply_t*>(reply_buffer.data());

    request->header.id = ebpf_operation_id_t::EBPF_OPERATION_GET_NEXT_PINNED_OBJECT_PATH;
    result = ebpf_safe_size_t_to_uint16(request_buffer.size(), &request->header.length);
    if (result != EBPF_SUCCESS) {
        EBPF_RETURN_RESULT(result);
    }
    result = ebpf_safe_size_t_to_uint16(reply_buffer.size(), &reply->header.length);
    if (result != EBPF_SUCCESS) {
        EBPF_RETURN_RESULT(result);
    }

    request->type = *type;
    memcpy(request->start_path, canonical_start_path, canonical_start_path_length);

    uint32_t error = invoke_ioctl(request_buffer, reply_buffer);
    result = win32_error_code_to_ebpf_result(error);
    if (result != EBPF_SUCCESS) {
        EBPF_RETURN_RESULT(result);
    }
    ebpf_assert(reply->header.id == ebpf_operation_id_t::EBPF_OPERATION_GET_NEXT_PINNED_OBJECT_PATH);
    size_t reply_next_path_len = 0;
    result = ebpf_safe_size_t_subtract(
        reply->header.length,
        EBPF_OFFSET_OF(ebpf_operation_get_next_pinned_object_path_reply_t, next_path),
        &reply_next_path_len);
    if (result != EBPF_SUCCESS) {
        EBPF_RETURN_RESULT(EBPF_INVALID_ARGUMENT);
    }
    strncpy_s(next_path, next_path_len, (char*)reply->next_path, reply_next_path_len);
    *type = reply->type;
    EBPF_RETURN_RESULT(EBPF_SUCCESS);
}
CATCH_NO_MEMORY_EBPF_RESULT

_Must_inspect_result_ ebpf_result_t
ebpf_canonicalize_pin_path(_Out_writes_(output_size) char* output, size_t output_size, _In_z_ const char* input)
    NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();
    ebpf_result_t result = ebpf_canonicalize_path(output, output_size, input);
    EBPF_RETURN_RESULT(result);
}
CATCH_NO_MEMORY_EBPF_RESULT

static ebpf_result_t
_get_next_id(ebpf_operation_id_t operation, ebpf_id_t start_id, _Out_ ebpf_id_t* next_id) NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();
    _ebpf_operation_get_next_id_request request{sizeof(request), operation, start_id};
    _ebpf_operation_get_next_id_reply reply;

    ebpf_assert(next_id);

    uint32_t error = invoke_ioctl(request, reply);
    ebpf_result_t result = win32_error_code_to_ebpf_result(error);
    if (result != EBPF_SUCCESS) {
        EBPF_RETURN_ENUMERATION_RESULT(result);
    }
    ebpf_assert(reply.header.id == operation);
    *next_id = reply.next_id;
    EBPF_RETURN_RESULT(EBPF_SUCCESS);
}
CATCH_NO_MEMORY_EBPF_RESULT

_Must_inspect_result_ ebpf_result_t
ebpf_get_next_link_id(ebpf_id_t start_id, _Out_ ebpf_id_t* next_id) NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();
    ebpf_assert(next_id);
    EBPF_RETURN_ENUMERATION_RESULT(
        _get_next_id(ebpf_operation_id_t::EBPF_OPERATION_GET_NEXT_LINK_ID, start_id, next_id));
}
CATCH_NO_MEMORY_EBPF_RESULT

_Must_inspect_result_ ebpf_result_t
ebpf_get_next_map_id(ebpf_id_t start_id, _Out_ ebpf_id_t* next_id) NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();
    ebpf_assert(next_id);
    EBPF_RETURN_ENUMERATION_RESULT(
        _get_next_id(ebpf_operation_id_t::EBPF_OPERATION_GET_NEXT_MAP_ID, start_id, next_id));
}
CATCH_NO_MEMORY_EBPF_RESULT

_Must_inspect_result_ ebpf_result_t
ebpf_get_next_program_id(ebpf_id_t start_id, _Out_ ebpf_id_t* next_id) NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();
    ebpf_assert(next_id);
    EBPF_RETURN_ENUMERATION_RESULT(
        _get_next_id(ebpf_operation_id_t::EBPF_OPERATION_GET_NEXT_PROGRAM_ID, start_id, next_id));
}
CATCH_NO_MEMORY_EBPF_RESULT

_Must_inspect_result_ ebpf_result_t
ebpf_object_get_info_by_fd(
    fd_t bpf_fd,
    _Inout_updates_bytes_to_opt_(*info_size, *info_size) void* info,
    _Inout_opt_ uint32_t* info_size,
    _Out_opt_ ebpf_object_type_t* type) NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();

    ebpf_handle_t handle = _get_handle_from_file_descriptor(bpf_fd);
    if (handle == ebpf_handle_invalid) {
        EBPF_RETURN_RESULT(EBPF_INVALID_FD);
    }

    EBPF_RETURN_RESULT(ebpf_object_get_info(handle, info, info_size, type));
}
CATCH_NO_MEMORY_EBPF_RESULT

_Must_inspect_result_ ebpf_result_t
ebpf_get_program_type_by_name(
    _In_z_ const char* name,
    _Out_ ebpf_program_type_t* program_type,
    _Out_ ebpf_attach_type_t* expected_attach_type) NO_EXCEPT_TRY
{
    ebpf_result_t result = EBPF_SUCCESS;
    EBPF_LOG_ENTRY();
    ebpf_assert(name);
    ebpf_assert(program_type);
    ebpf_assert(expected_attach_type);

    result = get_program_and_attach_type(name, program_type, expected_attach_type);

    EBPF_RETURN_RESULT(result);
}
CATCH_NO_MEMORY_EBPF_RESULT

_Must_inspect_result_ ebpf_result_t
ebpf_get_program_info_from_verifier(_Outptr_ const ebpf_program_info_t** program_info) NO_EXCEPT_TRY
{
    ebpf_result_t result = EBPF_SUCCESS;
    EBPF_LOG_ENTRY();

    result = get_program_type_info_from_tls(program_info);

    EBPF_RETURN_RESULT(result);
}
CATCH_NO_MEMORY_EBPF_RESULT

_Must_inspect_result_ ebpf_result_t
ebpf_get_btf_resolved_function_info_from_verifier(
    int32_t btf_id, _Outptr_ const ebpf_btf_resolved_function_info_t** function_info) NO_EXCEPT_TRY
{
    ebpf_result_t result = EBPF_SUCCESS;
    EBPF_LOG_ENTRY();

    result = get_btf_resolved_function_info_from_tls(btf_id, function_info);

    EBPF_RETURN_RESULT(result);
}
CATCH_NO_MEMORY_EBPF_RESULT

_Ret_maybenull_ const ebpf_program_type_t*
ebpf_get_ebpf_program_type(bpf_prog_type_t bpf_program_type) NO_EXCEPT_TRY
{
    if (bpf_program_type == BPF_PROG_TYPE_UNSPEC) {
        return &EBPF_PROGRAM_TYPE_UNSPECIFIED;
    }

    return get_ebpf_program_type(bpf_program_type);
}
CATCH_NO_MEMORY_PTR(const ebpf_program_type_t*)

_Ret_maybenull_z_ const char*
ebpf_get_program_type_name(_In_ const ebpf_program_type_t* program_type) NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();
    ebpf_assert(program_type);

    try {
        const prevail::EbpfProgramType* type = get_program_type_windows(*program_type);
        if (type == nullptr) {
            EBPF_RETURN_POINTER(const char*, nullptr);
        }
        EBPF_RETURN_POINTER(const char*, type->name.c_str());
    } catch (...) {
        return nullptr;
    }
}
CATCH_NO_MEMORY_PTR(const char*)

_Ret_maybenull_z_ const char*
ebpf_get_attach_type_name(_In_ const ebpf_attach_type_t* attach_type) NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();
    ebpf_assert(attach_type);
    EBPF_RETURN_POINTER(const char*, get_attach_type_name(attach_type));
}
CATCH_NO_MEMORY_PTR(const char*)

_Must_inspect_result_ ebpf_result_t
ebpf_program_bind_map(fd_t program_fd, fd_t map_fd) NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();
    ebpf_handle_t program_handle = _get_handle_from_file_descriptor(program_fd);
    if (program_handle == ebpf_handle_invalid) {
        EBPF_RETURN_RESULT(EBPF_INVALID_FD);
    }

    ebpf_handle_t map_handle = _get_handle_from_file_descriptor(map_fd);
    if (map_handle == ebpf_handle_invalid) {
        EBPF_RETURN_RESULT(EBPF_INVALID_FD);
    }

    ebpf_operation_bind_map_request_t request;
    request.header.id = ebpf_operation_id_t::EBPF_OPERATION_BIND_MAP;
    request.header.length = sizeof(request);
    request.program_handle = program_handle;
    request.map_handle = map_handle;

    EBPF_RETURN_RESULT(win32_error_code_to_ebpf_result(invoke_ioctl(request)));
}
CATCH_NO_MEMORY_EBPF_RESULT

typedef struct _ebpf_map_async_query_context
{
    _ebpf_map_async_query_context()
        : async_ioctl_failed(false), async_ioctl_completion(nullptr), map_fd(ebpf_fd_invalid), consumer_page(nullptr),
          producer_page(nullptr), buffer(nullptr), reply({}), cpu_id(0), subscription(nullptr), lost_count_total(0),
          consumer_advance_posted(false)
    {
    }

    ~_ebpf_map_async_query_context()
    {
        EBPF_LOG_ENTRY();

        if (consumer_page != nullptr) {
            (void)ebpf_ring_buffer_map_unmap_buffer_with_index(map_fd, cpu_id, consumer_page, producer_page, buffer);
        }

        if (async_ioctl_completion != nullptr) {
            clean_up_async_ioctl_completion(async_ioctl_completion);
        }

        EBPF_LOG_EXIT();
    }

    std::mutex lock;
    fd_t map_fd;
    ebpf_ring_buffer_consumer_page_t* consumer_page;
    const ebpf_ring_buffer_producer_page_t* producer_page;
    const uint8_t* buffer;
    uint32_t cpu_id;
    size_t lost_count_total;
    async_ioctl_completion_t* async_ioctl_completion;
    bool async_ioctl_failed;
    // Set to true when we have posted a final consumer-advance IOCTL after unsubscribe to ensure
    // the kernel's consumer offset is updated before the subscription is torn down.
    bool consumer_advance_posted;
    ebpf_operation_map_async_query_reply_t reply;
    ebpf_map_subscription_t* subscription;

} ebpf_map_async_query_context_t;

typedef struct _ebpf_map_subscription
{
    _ebpf_map_subscription()
        : unsubscribed(false), map_handle(ebpf_handle_invalid), callback_context(nullptr),
          ring_buffer_sample_callback(nullptr), perf_buffer_sample_callback(nullptr), lost_callback(nullptr),
          key_size(0), value_size(0), max_entries(0), type(BPF_MAP_TYPE_UNSPEC)
    {
    }

    ~_ebpf_map_subscription()
    {
        EBPF_LOG_ENTRY();

        if (map_handle != ebpf_handle_invalid) {
            Platform::CloseHandle(map_handle);
        }

        EBPF_LOG_EXIT();
    }

    std::mutex lock;
    _Write_guarded_by_(lock) boolean unsubscribed;
    ebpf_handle_t map_handle;
    void* callback_context;
    ring_buffer_sample_fn ring_buffer_sample_callback;
    perf_buffer_lost_fn lost_callback;
    perf_buffer_sample_fn perf_buffer_sample_callback;
    uint32_t key_size;
    uint32_t value_size;
    uint32_t max_entries;
    uint32_t type;
    std::map<uint32_t, std::unique_ptr<ebpf_map_async_query_context_t>> async_query_contexts;
    std::condition_variable cleanup_complete_event;
} ebpf_map_subscription_t;

typedef std::unique_ptr<ebpf_map_subscription_t> ebpf_map_subscription_ptr;
typedef std::unique_ptr<ebpf_map_async_query_context_t> ebpf_map_async_query_context_ptr;

static ebpf_result_t
_ebpf_map_async_query_completion(_Inout_ void* completion_context) NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();
    ebpf_assert(completion_context);

    ebpf_map_async_query_context_t* async_query_context =
        reinterpret_cast<ebpf_map_async_query_context_t*>(completion_context);
    ebpf_map_subscription_t* subscription = async_query_context->subscription;

    const uint32_t cpu_id = async_query_context->cpu_id;

    size_t consumer = 0;
    size_t producer = 0;
    size_t lost_count_delta = 0;

    ebpf_result_t result = EBPF_SUCCESS;
    // Check the result of the completed async IOCTL call.
    result = get_async_ioctl_result(async_query_context->async_ioctl_completion);

    if (result != EBPF_SUCCESS) {
        if (result != EBPF_CANCELED) {
            // The async IOCTL was not canceled, but completed with a failure status. Mark the subscription object as
            // such, so that it gets freed when the user eventually unsubscribes.
            std::scoped_lock lock{async_query_context->lock};
            async_query_context->async_ioctl_failed = true;

            // Notify unsubscribe that this context has failed and won't post new IOCTLs.
            // Do NOT erase the context from the map here — this callback holds a raw pointer
            // to the context owned by the map's unique_ptr, so erasing would be use-after-free.
            {
                std::scoped_lock subscription_lock{subscription->lock};
                subscription->cleanup_complete_event.notify_all();
            }
            EBPF_RETURN_RESULT(result);
        } else {
            TraceLoggingWrite(
                ebpf_tracelog_provider,
                EBPF_TRACELOG_EVENT_GENERIC_MESSAGE,
                TraceLoggingLevel(WINEVENT_LEVEL_INFO),
                TraceLoggingKeyword(EBPF_TRACELOG_KEYWORD_API),
                TraceLoggingString(__FUNCTION__, "The async Query completed with EBPF_CANCELED"));
        }
    } else {
        // Async IOCTL operation returned with success status. Read the records and indicate it to the
        // subscriber.

        ebpf_operation_map_async_query_reply_t* reply = &async_query_context->reply;
        ebpf_map_async_query_result_t* async_query_result = &reply->async_query_result;
        consumer = async_query_result->consumer;
        producer = async_query_result->producer;
        // The ebpf kernel maintains a monotonically increasing lost counter.
        // The lost_callback gets notified about the delta in this counter.
        ebpf_assert(async_query_result->lost_count >= async_query_context->lost_count_total);
        lost_count_delta = async_query_result->lost_count - async_query_context->lost_count_total;
        async_query_context->lost_count_total = async_query_result->lost_count;

        if ((lost_count_delta > 0) && (subscription->lost_callback != nullptr)) {
            subscription->lost_callback(subscription->callback_context, cpu_id, lost_count_delta);
        }

        for (;;) {

            auto record = ebpf_ring_buffer_next_record(
                async_query_context->buffer, subscription->max_entries, consumer, producer);

            if (record == nullptr) {
                // No more records.
                break;
            }

            if (subscription->type == BPF_MAP_TYPE_RINGBUF) {

                if (ebpf_ring_buffer_record_is_locked(record)) {
                    // Record is locked. Wait for the record to be unlocked.
                    break;
                }

                if (!ebpf_ring_buffer_record_is_discarded(record)) {
                    int callback_result = subscription->ring_buffer_sample_callback(
                        subscription->callback_context,
                        const_cast<void*>(reinterpret_cast<const void*>(record->data)),
                        ebpf_ring_buffer_record_length(record));

                    if (callback_result != 0) {
                        break;
                    }
                }
            } else {

                while (ebpf_ring_buffer_record_is_locked(record)) {
                    // Writes happen at dispatch level, so we shouldn't wait long.
                    // The lock bit check read-acquires the header, so spinning will get a fresh value.
                }

                subscription->perf_buffer_sample_callback(
                    subscription->callback_context,
                    cpu_id,
                    const_cast<void*>(reinterpret_cast<const void*>(record->data)),
                    ebpf_ring_buffer_record_length(record));
            }

            consumer += ebpf_ring_buffer_record_total_size(record);
        }
    }

    {
        std::scoped_lock lock{subscription->lock};

        if (subscription->unsubscribed) {
            // If this was a successful (non-canceled) completion and we haven't yet advanced the
            // kernel's consumer offset, do so now by posting one final IOCTL with the updated
            // consumer value, then immediately cancel it.  The kernel calls ebpf_map_return_buffer
            // on IOCTL receipt (before waiting for new data), so this advances the kernel's consumer
            // even though the IOCTL will complete with EBPF_CANCELED.  Without this, a new
            // subscriber on the same map would replay already-delivered records.
            if (!async_query_context->consumer_advance_posted && result == EBPF_SUCCESS) {
                async_query_context->consumer_advance_posted = true;

                ebpf_result_t advance_result =
                    register_wait_async_ioctl_operation(async_query_context->async_ioctl_completion);
                if (advance_result == EBPF_SUCCESS) {
                    ebpf_operation_map_async_query_request_t advance_request{
                        sizeof(advance_request),
                        ebpf_operation_id_t::EBPF_OPERATION_MAP_ASYNC_QUERY,
                        subscription->map_handle,
                        cpu_id,
                        consumer};
                    memset(&async_query_context->reply, 0, sizeof(ebpf_operation_map_async_query_reply_t));
                    advance_result = win32_error_code_to_ebpf_result(invoke_ioctl(
                        advance_request,
                        async_query_context->reply,
                        get_async_ioctl_operation_overlapped(async_query_context->async_ioctl_completion)));
                    if (advance_result == EBPF_PENDING || advance_result == EBPF_SUCCESS) {
                        // Immediately cancel: we only need the kernel to process the consumer_offset
                        // in the request (via ebpf_map_return_buffer); we don't want to wait for data.
                        cancel_async_ioctl(
                            get_async_ioctl_operation_overlapped(async_query_context->async_ioctl_completion));
                        // The next callback (EBPF_CANCELED) will erase the context via the else
                        // branch of consumer_advance_posted below.
                        EBPF_RETURN_RESULT(EBPF_SUCCESS);
                    }
                }
                // Failed to post the advance IOCTL - fall through to erase immediately.
                async_query_context->consumer_advance_posted = false;
            }

            result = EBPF_CANCELED;

            // If the user has unsubscribed, remove the async query context.
            subscription->async_query_contexts.erase(async_query_context->cpu_id);

            if (subscription->async_query_contexts.size() == 0) {
                subscription->cleanup_complete_event.notify_all();
            }
        } else {
            // If still subscribed, post the next async IOCTL call while holding the lock. It is safe to do so as the
            // async call is not blocking.

            // First, register wait for the new async IOCTL operation completion.
            result = register_wait_async_ioctl_operation(async_query_context->async_ioctl_completion);
            if (result != EBPF_SUCCESS) {
                // Failed to register wait. Mark as failed and notify unsubscribe.
                async_query_context->async_ioctl_failed = true;
                subscription->cleanup_complete_event.notify_all();
                EBPF_RETURN_RESULT(result);
            }

            // Then, post the async IOCTL.
            ebpf_operation_map_async_query_request_t async_query_request{
                sizeof(async_query_request),
                ebpf_operation_id_t::EBPF_OPERATION_MAP_ASYNC_QUERY,
                subscription->map_handle,
                cpu_id,
                consumer};
            memset(&async_query_context->reply, 0, sizeof(ebpf_operation_map_async_query_reply_t));
            result = win32_error_code_to_ebpf_result(invoke_ioctl(
                async_query_request,
                async_query_context->reply,
                get_async_ioctl_operation_overlapped(async_query_context->async_ioctl_completion)));
            if (result != EBPF_SUCCESS) {
                if (result == EBPF_PENDING) {
                    result = EBPF_SUCCESS;
                } else {
                    async_query_context->async_ioctl_failed = true;
                    // Failed to post IOCTL. Notify unsubscribe.
                    subscription->cleanup_complete_event.notify_all();
                }
            }
        }
    }

    EBPF_RETURN_RESULT(result);
}
CATCH_NO_MEMORY_EBPF_RESULT

_Must_inspect_result_ ebpf_result_t
ebpf_map_subscribe(
    fd_t map_fd,
    _In_reads_(cpu_id_count) uint32_t* cpu_ids,
    _In_ size_t cpu_id_count,
    _Inout_opt_ void* callback_context,
    _In_ const void* sample_callback,
    _In_opt_ const void* lost_callback,
    _Outptr_ ebpf_map_subscription_t** subscription) NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();

    try {

        ebpf_assert(sample_callback);
        ebpf_assert(subscription);
        ebpf_result_t result = EBPF_SUCCESS;

        uint32_t key_size = 0;
        uint32_t value_size = 0;
        uint32_t max_entries = 0;
        uint32_t type = BPF_MAP_TYPE_UNSPEC;

        if ((cpu_ids == nullptr) || (cpu_id_count == 0)) {
            result = EBPF_INVALID_FD;
            EBPF_RETURN_RESULT(result);
        }

        ebpf_handle_t map_handle = _get_handle_from_file_descriptor(map_fd);

        if (map_handle == ebpf_handle_invalid) {
            result = EBPF_INVALID_FD;
            EBPF_RETURN_RESULT(result);
        }

        result = _get_map_descriptor_properties(map_handle, &type, &key_size, &value_size, &max_entries);

        if (result != EBPF_SUCCESS) {
            EBPF_RETURN_RESULT(result);
        }

        if ((type != BPF_MAP_TYPE_PERF_EVENT_ARRAY) && (type != BPF_MAP_TYPE_RINGBUF)) {
            result = EBPF_INVALID_ARGUMENT;
            EBPF_LOG_MESSAGE_ERROR(
                EBPF_TRACELOG_LEVEL_ERROR,
                EBPF_TRACELOG_KEYWORD_API,
                "ebpf_map_subscribe API is called on a map that is not of the ring buffer or  perf event array type.",
                result);
            EBPF_RETURN_RESULT(result);
        }

        if ((type == BPF_MAP_TYPE_RINGBUF) && (cpu_id_count > 1)) {
            result = EBPF_INVALID_ARGUMENT;
            EBPF_LOG_MESSAGE_ERROR(
                EBPF_TRACELOG_LEVEL_ERROR,
                EBPF_TRACELOG_KEYWORD_API,
                "ebpf_map_subscribe API is called on a ring buffer map with multiple CPU ids.",
                result);
            EBPF_RETURN_RESULT(result);
        }

        *subscription = nullptr;
        ebpf_map_subscription_ptr local_subscription = std::make_unique<ebpf_map_subscription_t>();
        local_subscription->map_handle = ebpf_handle_invalid;
        local_subscription->key_size = key_size;
        local_subscription->value_size = value_size;
        local_subscription->type = type;
        local_subscription->max_entries = max_entries;
        local_subscription->callback_context = callback_context;

        if (local_subscription->type == BPF_MAP_TYPE_PERF_EVENT_ARRAY) {
            local_subscription->perf_buffer_sample_callback = reinterpret_cast<perf_buffer_sample_fn>(sample_callback);
            local_subscription->lost_callback = reinterpret_cast<perf_buffer_lost_fn>(lost_callback);
        } else {
            local_subscription->ring_buffer_sample_callback = reinterpret_cast<ring_buffer_sample_fn>(sample_callback);
            local_subscription->lost_callback = nullptr;
        }

        if (!Platform::DuplicateHandle(
                reinterpret_cast<ebpf_handle_t>(GetCurrentProcess()),
                map_handle,
                reinterpret_cast<ebpf_handle_t>(GetCurrentProcess()),
                &local_subscription->map_handle,
                0,
                FALSE,
                DUPLICATE_SAME_ACCESS)) {
            result = win32_error_code_to_ebpf_result(GetLastError());
            _Analysis_assume_(result != EBPF_SUCCESS);
            EBPF_LOG_WIN32_API_FAILURE(EBPF_TRACELOG_KEYWORD_API, DuplicateHandle);
            EBPF_RETURN_RESULT(result);
        }

        for (size_t cpu_index = 0; cpu_index < cpu_id_count; cpu_index++) {
            ebpf_map_async_query_context_ptr local_async_query_context =
                std::make_unique<ebpf_map_async_query_context_t>();
            size_t data_size = 0;
            uint64_t consumer_offset = 0;

            result = ebpf_ring_buffer_map_map_buffer_with_index(
                map_fd,
                cpu_ids[cpu_index],
                reinterpret_cast<void**>(&local_async_query_context->consumer_page),
                reinterpret_cast<const void**>(&local_async_query_context->producer_page),
                &local_async_query_context->buffer,
                &data_size);
            if (result != EBPF_SUCCESS) {
                EBPF_RETURN_RESULT(result);
            }
            UNREFERENCED_PARAMETER(data_size);

            consumer_offset = ReadULong64Acquire(&local_async_query_context->consumer_page->consumer_offset);
            local_async_query_context->map_fd = map_fd;
            local_async_query_context->cpu_id = cpu_ids[cpu_index];
            local_async_query_context->subscription = local_subscription.get();
            memset(&local_async_query_context->reply, 0, sizeof(ebpf_operation_map_async_query_reply_t));
            result = initialize_async_ioctl_operation(
                local_async_query_context.get(),
                _ebpf_map_async_query_completion,
                &local_async_query_context->async_ioctl_completion);

            if (result != EBPF_SUCCESS) {
                EBPF_RETURN_RESULT(result);
            }

            // Issue the async query IOCTL.
            ebpf_operation_map_async_query_request_t async_query_request{
                sizeof(async_query_request),
                ebpf_operation_id_t::EBPF_OPERATION_MAP_ASYNC_QUERY,
                local_subscription->map_handle,
                cpu_ids[cpu_index],
                consumer_offset};
            result = win32_error_code_to_ebpf_result(invoke_ioctl(
                async_query_request,
                local_async_query_context->reply,
                get_async_ioctl_operation_overlapped(local_async_query_context->async_ioctl_completion)));
            if (result != EBPF_SUCCESS) {
                if (result == EBPF_PENDING) {
                    result = EBPF_SUCCESS;
                } else {
                    local_async_query_context->async_ioctl_failed = true;
                    break;
                }
            }

            local_subscription->async_query_contexts.insert({cpu_ids[cpu_index], std::move(local_async_query_context)});
        }

        *subscription = local_subscription.release();
        if (result != EBPF_SUCCESS) {
            ebpf_map_unsubscribe(*subscription);
            *subscription = nullptr;
        }

        EBPF_RETURN_RESULT(result);
    } catch (const std::bad_alloc&) {
        return EBPF_NO_MEMORY;
    }
}
CATCH_NO_MEMORY_EBPF_RESULT

static _Must_inspect_result_ ebpf_result_t
_map_write(ebpf_handle_t map_handle, _In_reads_bytes_(data_length) const void* data, size_t data_length) NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();
    ebpf_result_t result = EBPF_SUCCESS;
    ebpf_protocol_buffer_t request_buffer;
    ebpf_operation_map_write_data_request_t* request;

    ebpf_assert(map_handle != ebpf_handle_invalid);
    ebpf_assert(data != nullptr);
    ebpf_assert(data_length != 0);

    try {
        size_t request_buffer_size = 0;
        result = ebpf_safe_size_t_add(
            EBPF_OFFSET_OF(ebpf_operation_map_write_data_request_t, data), data_length, &request_buffer_size);
        if (result != EBPF_SUCCESS) {
            EBPF_RETURN_RESULT(result);
        }

        request_buffer.resize(request_buffer_size);
        request = reinterpret_cast<ebpf_operation_map_write_data_request_t*>(request_buffer.data());
        result = ebpf_safe_size_t_to_uint16(request_buffer.size(), &request->header.length);
        if (result != EBPF_SUCCESS) {
            EBPF_RETURN_RESULT(result);
        }
        request->header.id = ebpf_operation_id_t::EBPF_OPERATION_MAP_WRITE_DATA;
        request->map_handle = (uint64_t)map_handle;
        std::copy((uint8_t*)data, (uint8_t*)data + data_length, request->data);

        result = win32_error_code_to_ebpf_result(invoke_ioctl(request_buffer));
    } catch (const std::bad_alloc&) {
        EBPF_RETURN_RESULT(EBPF_NO_MEMORY);
    }
    EBPF_RETURN_RESULT(result);
}
CATCH_NO_MEMORY_EBPF_RESULT

bool
ebpf_map_unsubscribe(_In_ _Post_invalid_ ebpf_map_subscription_t* subscription) NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();
    ebpf_assert(subscription);
    boolean cancel_result = true;

    {
        std::scoped_lock lock{subscription->lock};

        // Set the unsubscribed flag, so that if a completion callback is ongoing, it does not issue another async
        // IOCTL.
        subscription->unsubscribed = true;

        for (auto it = subscription->async_query_contexts.begin(); it != subscription->async_query_contexts.end();) {
            // Check if an earlier async operation has failed. In that case a new async operation will not be queued.
            // This is the only case in which the subscription object can be freed in this function.
            if (it->second->async_ioctl_failed) {
                it = subscription->async_query_contexts.erase(it);
            } else {
                // Attempt to cancel an ongoing async IOCTL.

                TraceLoggingWrite(
                    ebpf_tracelog_provider,
                    EBPF_TRACELOG_EVENT_GENERIC_MESSAGE,
                    TraceLoggingLevel(WINEVENT_LEVEL_INFO),
                    TraceLoggingKeyword(EBPF_TRACELOG_KEYWORD_API),
                    TraceLoggingString(__FUNCTION__, "Attempt to cancel async query on map."));

                cancel_result =
                    cancel_async_ioctl(get_async_ioctl_operation_overlapped(it->second->async_ioctl_completion));
                // If the async operation could be canceled, a final completion callback would be invoked with
                // EBPF_CANCELED status. If the async operation could not be canceled, that would mean a callback is
                // ongoing which would eventually find out the subscription is canceled and will not post another async
                // operation. In either case the final callback would free the subscription object.
                ++it;
            }
        }
    }

    {
        std::unique_lock<std::mutex> lock_wait(subscription->lock);
        // Wait for all remaining contexts to either complete cleanup or fail.
        // A context is "done" when it has been erased (normal/canceled path) or marked as failed.
        // We wait indefinitely here — if a completion never arrives, a deadlock is preferable to
        // use-after-free from freeing OVERLAPPED structures while IOCTLs are still pending.
        auto all_done_or_failed = [subscription] {
            for (const auto& [cpu_id, ctx] : subscription->async_query_contexts) {
                if (!ctx->async_ioctl_failed) {
                    return false;
                }
            }
            return true;
        };
        subscription->cleanup_complete_event.wait(lock_wait, all_done_or_failed);
        // Clean up remaining (failed) contexts.
        subscription->async_query_contexts.clear();
    }

    delete subscription;

    EBPF_RETURN_BOOL(cancel_result);
}
CATCH_NO_MEMORY_BOOL

_Must_inspect_result_ ebpf_result_t
ebpf_perf_event_array_map_write(fd_t map_fd, _In_reads_bytes_(data_length) const void* data, size_t data_length)
    NO_EXCEPT_TRY
{

    ebpf_handle_t map_handle = ebpf_handle_invalid;
    ebpf_result_t result;
    uint32_t key_size = 0;
    uint32_t value_size = 0;
    uint32_t max_entries = 0;
    uint32_t type;

    if (!data || !data_length) {
        return EBPF_INVALID_ARGUMENT;
    }

    map_handle = _get_handle_from_file_descriptor(map_fd);

    if (map_handle == ebpf_handle_invalid) {
        result = EBPF_INVALID_FD;
        EBPF_RETURN_RESULT(result);
    }

    result = _get_map_descriptor_properties(map_handle, &type, &key_size, &value_size, &max_entries);

    if (result != EBPF_SUCCESS) {
        EBPF_RETURN_RESULT(result);
    }

    if (type != BPF_MAP_TYPE_PERF_EVENT_ARRAY) {
        result = EBPF_INVALID_ARGUMENT;
        EBPF_LOG_MESSAGE_ERROR(
            EBPF_TRACELOG_LEVEL_ERROR,
            EBPF_TRACELOG_KEYWORD_API,
            "ebpf_perf_event_array_map_write API is called on a map that is not of the Perf Event Array type.",
            result);
        EBPF_RETURN_RESULT(result);
    }

    return _map_write(map_handle, data, data_length);
}
CATCH_NO_MEMORY_EBPF_RESULT

_Must_inspect_result_ ebpf_result_t
ebpf_ring_buffer_map_write(fd_t map_fd, _In_reads_bytes_(data_length) const void* data, size_t data_length)
    NO_EXCEPT_TRY
{
    ebpf_handle_t map_handle = ebpf_handle_invalid;
    ebpf_result_t result;
    uint32_t key_size = 0;
    uint32_t value_size = 0;
    uint32_t max_entries = 0;
    uint32_t type;

    if (!data || !data_length) {
        return EBPF_INVALID_ARGUMENT;
    }
    map_handle = _get_handle_from_file_descriptor(map_fd);
    if (map_handle == ebpf_handle_invalid) {
        result = EBPF_INVALID_FD;
        EBPF_RETURN_RESULT(result);
    }
    result = _get_map_descriptor_properties(map_handle, &type, &key_size, &value_size, &max_entries);
    if (result != EBPF_SUCCESS) {
        EBPF_RETURN_RESULT(result);
    }
    if (type != BPF_MAP_TYPE_RINGBUF) {
        result = EBPF_INVALID_ARGUMENT;
        EBPF_LOG_MESSAGE_ERROR(
            EBPF_TRACELOG_LEVEL_ERROR,
            EBPF_TRACELOG_KEYWORD_API,
            "ebpf_ring_buffer_map_write API is called on a map that is not of the ring buffer type.",
            result);
        EBPF_RETURN_RESULT(result);
    }
    return _map_write(map_handle, data, data_length);
}
CATCH_NO_MEMORY_EBPF_RESULT

_Must_inspect_result_ ebpf_result_t
ebpf_program_test_run(fd_t program_fd, _Inout_ ebpf_test_run_options_t* options) NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();

    ebpf_result_t result;

    size_t input_buffer_size = EBPF_OFFSET_OF(ebpf_operation_program_test_run_request_t, data);
    size_t output_buffer_size = EBPF_OFFSET_OF(ebpf_operation_program_test_run_reply_t, data);
    ebpf_signal_t completion_event;
    OVERLAPPED overlapped;
    memset(&overlapped, 0, sizeof(overlapped));
    overlapped.hEvent = completion_event.get();

    if ((options->context_size_in + options->data_size_in) >
        MAXUINT16 - EBPF_OFFSET_OF(ebpf_operation_program_test_run_request_t, data)) {
        return EBPF_INVALID_ARGUMENT;
    }

    if ((options->context_size_out + options->data_size_out) >
        MAXUINT16 - EBPF_OFFSET_OF(ebpf_operation_program_test_run_reply_t, data)) {
        return EBPF_INVALID_ARGUMENT;
    }

    result = ebpf_safe_size_t_add(input_buffer_size, options->data_size_in, &input_buffer_size);
    if (result != EBPF_SUCCESS) {
        EBPF_RETURN_RESULT(result);
    }

    result = ebpf_safe_size_t_add(output_buffer_size, options->data_size_out, &output_buffer_size);
    if (result != EBPF_SUCCESS) {
        EBPF_RETURN_RESULT(result);
    }

    result = ebpf_safe_size_t_add(input_buffer_size, options->context_size_in, &input_buffer_size);
    if (result != EBPF_SUCCESS) {
        EBPF_RETURN_RESULT(result);
    }

    result = ebpf_safe_size_t_add(output_buffer_size, options->context_size_out, &output_buffer_size);
    if (result != EBPF_SUCCESS) {
        EBPF_RETURN_RESULT(result);
    }

    ebpf_protocol_buffer_t request_buffer(input_buffer_size);
    ebpf_protocol_buffer_t reply_buffer(output_buffer_size);

    ebpf_operation_program_test_run_request_t* request =
        reinterpret_cast<ebpf_operation_program_test_run_request_t*>(request_buffer.data());
    ebpf_operation_program_test_run_reply_t* reply =
        reinterpret_cast<ebpf_operation_program_test_run_reply_t*>(reply_buffer.data());

    request->header.id = EBPF_OPERATION_PROGRAM_TEST_RUN;
    result = ebpf_safe_size_t_to_uint16(request_buffer.size(), &request->header.length);
    if (result != EBPF_SUCCESS) {
        EBPF_RETURN_RESULT(result);
    }
    request->program_handle = _get_handle_from_file_descriptor(program_fd);
    request->repeat_count = options->repeat_count;
    request->flags = options->flags;
    request->cpu = options->cpu;
    request->batch_size = options->batch_size;
    request->context_offset = static_cast<uint16_t>(options->data_size_in);

    std::copy(options->data_in, options->data_in + options->data_size_in, request->data);
    std::copy(
        options->context_in, options->context_in + options->context_size_in, request->data + options->data_size_in);

    result = win32_error_code_to_ebpf_result(invoke_ioctl(request_buffer, reply_buffer, &overlapped));
    if (result == EBPF_PENDING) {
        unsigned long bytes_returned;
        completion_event.wait();
        if (GetOverlappedResult(
                reinterpret_cast<HANDLE>(get_async_device_handle()), &overlapped, &bytes_returned, FALSE)) {
            result = EBPF_SUCCESS;
        } else {
            result = win32_error_code_to_ebpf_result(GetLastError());
        }
    }
    // Note: Result can change from EBPF_PENDING to EBPF_SUCCESS or EBPF_ERROR_* based on the result of the
    // GetOverlappedResult call above.

    if (result == EBPF_SUCCESS) {
        if (options->data_out) {
            if (reply->context_offset > options->data_size_out) {
                return EBPF_INSUFFICIENT_BUFFER;
            } else {
                std::copy(reply->data, reply->data + reply->context_offset, options->data_out);
                options->data_size_out = reply->context_offset;
            }
        }
        if (options->context_out) {
            size_t context_size_out = 0;
            result = ebpf_safe_size_t_subtract(
                reply->header.length, EBPF_OFFSET_OF(ebpf_operation_program_test_run_reply_t, data), &context_size_out);
            if (result != EBPF_SUCCESS) {
                return EBPF_INVALID_ARGUMENT;
            }
            result = ebpf_safe_size_t_subtract(context_size_out, reply->context_offset, &context_size_out);
            if (result != EBPF_SUCCESS) {
                return EBPF_INVALID_ARGUMENT;
            }
            if (context_size_out > options->context_size_out) {
                options->context_size_out = context_size_out;
                return EBPF_INSUFFICIENT_BUFFER;
            } else {
                options->context_size_out = context_size_out;
                std::copy(
                    reply->data + reply->context_offset,
                    reply->data + reply->context_offset + options->context_size_out,
                    options->context_out);
            }
        }
        options->duration = reply->duration;
        options->return_value = reply->return_value;
    }

    EBPF_RETURN_RESULT(result);
}
CATCH_NO_MEMORY_EBPF_RESULT

_Must_inspect_result_ ebpf_result_t
ebpf_program_synchronize() NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();
    ebpf_operation_epoch_synchronize_request_t request;
    ebpf_signal_t completion_event;
    OVERLAPPED overlapped;
    memset(&overlapped, 0, sizeof(overlapped));
    overlapped.hEvent = completion_event.get();

    request.header.id = ebpf_operation_id_t::EBPF_OPERATION_EPOCH_SYNCHRONIZE;
    request.header.length = sizeof(request);
    ebpf_result_t result = win32_error_code_to_ebpf_result(invoke_ioctl(request, _empty_reply, &overlapped));

    if (result == EBPF_PENDING) {
        unsigned long bytes_returned;
        completion_event.wait();
        if (GetOverlappedResult(
                reinterpret_cast<HANDLE>(get_async_device_handle()), &overlapped, &bytes_returned, FALSE)) {
            result = EBPF_SUCCESS;
        } else {
            result = win32_error_code_to_ebpf_result(GetLastError());
        }
    }
    EBPF_RETURN_RESULT(result);
}
CATCH_NO_MEMORY_EBPF_RESULT

void
ebpf_api_thread_local_cleanup() noexcept
{
    clean_up_sync_device_handle();
}

void
ebpf_api_thread_local_initialize() noexcept
{
    // Nothing to do.
    // Added for symmetry with ebpf_api_thread_local_cleanup.
}

_Must_inspect_result_ ebpf_result_t
ebpf_program_set_flags(fd_t program_fd, uint64_t flags) noexcept
{
    ebpf_handle_t program_handle = _get_handle_from_file_descriptor(program_fd);
    if (program_handle == ebpf_handle_invalid) {
        return EBPF_INVALID_FD;
    }

    ebpf_operation_program_set_flags_request_t request;
    request.header.id = ebpf_operation_id_t::EBPF_OPERATION_PROGRAM_SET_FLAGS;
    request.header.length = sizeof(request);
    request.program_handle = program_handle;
    request.flags = flags;

    return win32_error_code_to_ebpf_result(invoke_ioctl(request));
}

static _Must_inspect_result_ ebpf_result_t
_ebpf_ring_buffer_request_section_handle(
    ebpf_handle_t map_handle, uint64_t index, uint32_t section, _Out_ HANDLE* handle, _Out_ size_t* view_size)
    NO_EXCEPT_TRY
{
    ebpf_operation_ring_buffer_map_map_buffer_request_t request{
        sizeof(request), ebpf_operation_id_t::EBPF_OPERATION_RING_BUFFER_MAP_MAP_BUFFER, map_handle, index, section};
    ebpf_operation_ring_buffer_map_map_buffer_reply_t reply{};
    ebpf_result_t result = win32_error_code_to_ebpf_result(invoke_ioctl(request, reply));
    if (result != EBPF_SUCCESS) {
        return result;
    }

    *handle = reinterpret_cast<HANDLE>(static_cast<uintptr_t>(reply.section_handle));
    *view_size = reply.view_size;
    return EBPF_SUCCESS;
}
CATCH_NO_MEMORY_EBPF_RESULT

static _Must_inspect_result_ ebpf_result_t
_ebpf_ring_buffer_map_double_view(
    HANDLE section_handle, size_t view_size, _Outptr_ void** first_view, _Outptr_ void** second_view) NO_EXCEPT_TRY
{
    uint8_t* placeholder1 = nullptr;
    uint8_t* placeholder2 = nullptr;
    void* view1 = nullptr;
    void* view2 = nullptr;
    ebpf_result_t result = EBPF_SUCCESS;

    placeholder1 = reinterpret_cast<uint8_t*>(VirtualAlloc2(
        nullptr, nullptr, view_size * 2, MEM_RESERVE | MEM_RESERVE_PLACEHOLDER, PAGE_NOACCESS, nullptr, 0));
    if (placeholder1 == nullptr) {
        EBPF_LOG_WIN32_API_FAILURE(EBPF_TRACELOG_KEYWORD_API, VirtualAlloc2);
        return win32_error_code_to_ebpf_result(GetLastError());
    }

#pragma warning(push)
#pragma warning(disable : 6333)
#pragma warning(disable : 28160)
    if (!VirtualFree(placeholder1, view_size, MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER)) {
        EBPF_LOG_WIN32_API_FAILURE(EBPF_TRACELOG_KEYWORD_API, VirtualFree);
        result = win32_error_code_to_ebpf_result(GetLastError());
        goto Exit;
    }
#pragma warning(pop)
    placeholder2 = placeholder1 + view_size;

    view1 = MapViewOfFile3(
        section_handle, nullptr, placeholder1, 0, view_size, MEM_REPLACE_PLACEHOLDER, PAGE_READONLY, nullptr, 0);
    if (view1 == nullptr) {
        EBPF_LOG_WIN32_API_FAILURE(EBPF_TRACELOG_KEYWORD_API, MapViewOfFile3);
        result = win32_error_code_to_ebpf_result(GetLastError());
        goto Exit;
    }

    placeholder1 = nullptr;
    view2 = MapViewOfFile3(
        section_handle, nullptr, placeholder2, 0, view_size, MEM_REPLACE_PLACEHOLDER, PAGE_READONLY, nullptr, 0);
    if (view2 == nullptr) {
        EBPF_LOG_WIN32_API_FAILURE(EBPF_TRACELOG_KEYWORD_API, MapViewOfFile3);
        result = win32_error_code_to_ebpf_result(GetLastError());
        goto Exit;
    }

    *first_view = view1;
    *second_view = view2;
    view1 = nullptr;
    view2 = nullptr;
    placeholder2 = nullptr;
    return EBPF_SUCCESS;

Exit:
    if (placeholder1 != nullptr) {
        VirtualFree(placeholder1, 0, MEM_RELEASE);
    }
    if (placeholder2 != nullptr) {
        VirtualFree(placeholder2, 0, MEM_RELEASE);
    }
    if (view1 != nullptr) {
        UnmapViewOfFileEx(view1, 0);
    }
    if (view2 != nullptr) {
        UnmapViewOfFileEx(view2, 0);
    }
    return result;
}
CATCH_NO_MEMORY_EBPF_RESULT

_Must_inspect_result_ ebpf_result_t
ebpf_ring_buffer_map_map_buffer_with_index(
    fd_t map_fd,
    uint64_t index,
    _Outptr_result_maybenull_ void** consumer,
    _Outptr_result_maybenull_ const void** producer,
    _Outptr_result_buffer_maybenull_(*data_size) const uint8_t** data,
    _Out_ size_t* data_size) NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();
    ebpf_result_t result = EBPF_SUCCESS;
    ebpf_handle_t map_handle = ebpf_handle_invalid;
    HANDLE consumer_handle = nullptr;
    HANDLE producer_handle = nullptr;
    HANDLE data_handle = nullptr;
    void* consumer_view = nullptr;
    void* producer_view = nullptr;
    void* data_view_1 = nullptr;
    void* data_view_2 = nullptr;
    size_t consumer_view_size = 0;
    size_t producer_view_size = 0;
    size_t local_data_size = 0;

    if (!consumer || !producer || !data || !data_size) {
        EBPF_RETURN_RESULT(EBPF_INVALID_ARGUMENT);
    }

    map_handle = _get_handle_from_file_descriptor(map_fd);
    if (map_handle == ebpf_handle_invalid) {
        EBPF_RETURN_RESULT(EBPF_INVALID_FD);
    }

    result = _ebpf_ring_buffer_request_section_handle(
        map_handle, index, EBPF_RING_BUFFER_USER_SECTION_CONSUMER, &consumer_handle, &consumer_view_size);
    if (result != EBPF_SUCCESS) {
        goto Done;
    }

    result = _ebpf_ring_buffer_request_section_handle(
        map_handle, index, EBPF_RING_BUFFER_USER_SECTION_PRODUCER, &producer_handle, &producer_view_size);
    if (result != EBPF_SUCCESS) {
        goto Done;
    }

    result = _ebpf_ring_buffer_request_section_handle(
        map_handle, index, EBPF_RING_BUFFER_USER_SECTION_DATA, &data_handle, &local_data_size);
    if (result != EBPF_SUCCESS) {
        goto Done;
    }

    consumer_view = MapViewOfFile(consumer_handle, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, consumer_view_size);
    if (consumer_view == nullptr) {
        EBPF_LOG_WIN32_API_FAILURE(EBPF_TRACELOG_KEYWORD_API, MapViewOfFile);
        result = win32_error_code_to_ebpf_result(GetLastError());
        goto Done;
    }

    producer_view = MapViewOfFile(producer_handle, FILE_MAP_READ, 0, 0, producer_view_size);
    if (producer_view == nullptr) {
        EBPF_LOG_WIN32_API_FAILURE(EBPF_TRACELOG_KEYWORD_API, MapViewOfFile);
        result = win32_error_code_to_ebpf_result(GetLastError());
        goto Done;
    }

    result = _ebpf_ring_buffer_map_double_view(data_handle, local_data_size, &data_view_1, &data_view_2);
    if (result != EBPF_SUCCESS) {
        goto Done;
    }

    try {
        std::scoped_lock lock(_ebpf_ring_mapping_mutex);
        _ebpf_ring_mappings.emplace(
            consumer_view,
            ebpf_ring_buffer_user_mapping_t{
                consumer_handle, producer_handle, data_handle, consumer_view, producer_view, data_view_1, data_view_2});
    } catch (const std::bad_alloc&) {
        result = EBPF_NO_MEMORY;
        goto Done;
    }

    *consumer = consumer_view;
    *producer = producer_view;
    *data = reinterpret_cast<const uint8_t*>(data_view_1);
    *data_size = local_data_size;

    EBPF_RETURN_RESULT(EBPF_SUCCESS);

Done:
    if (data_view_2 != nullptr) {
        UnmapViewOfFileEx(data_view_2, 0);
    }
    if (data_view_1 != nullptr) {
        UnmapViewOfFileEx(data_view_1, 0);
    }
    if (producer_view != nullptr) {
        UnmapViewOfFile(producer_view);
    }
    if (consumer_view != nullptr) {
        UnmapViewOfFile(consumer_view);
    }
    if (data_handle != nullptr) {
        CloseHandle(data_handle);
    }
    if (producer_handle != nullptr) {
        CloseHandle(producer_handle);
    }
    if (consumer_handle != nullptr) {
        CloseHandle(consumer_handle);
    }
    EBPF_RETURN_RESULT(result);
}
CATCH_NO_MEMORY_EBPF_RESULT

_Must_inspect_result_ ebpf_result_t
ebpf_ring_buffer_map_map_buffer(
    fd_t map_fd,
    _Outptr_result_maybenull_ void** consumer,
    _Outptr_result_maybenull_ const void** producer,
    _Outptr_result_buffer_maybenull_(*data_size) const uint8_t** data,
    _Out_ size_t* data_size) NO_EXCEPT_TRY
{
    return ebpf_ring_buffer_map_map_buffer_with_index(map_fd, 0, consumer, producer, data, data_size);
}
CATCH_NO_MEMORY_EBPF_RESULT

_Must_inspect_result_ ebpf_result_t
ebpf_ring_buffer_map_unmap_buffer_with_index(
    fd_t map_fd, uint64_t index, _In_opt_ void* consumer, _In_opt_ const void* producer, _In_opt_ const void* data)
    NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();
    UNREFERENCED_PARAMETER(map_fd);
    UNREFERENCED_PARAMETER(index);
    UNREFERENCED_PARAMETER(producer);
    UNREFERENCED_PARAMETER(data);

    ebpf_ring_buffer_user_mapping_t mapping{};
    {
        std::scoped_lock lock(_ebpf_ring_mapping_mutex);
        auto it = _ebpf_ring_mappings.find(consumer);
        if (it == _ebpf_ring_mappings.end()) {
            EBPF_RETURN_RESULT(EBPF_INVALID_ARGUMENT);
        }
        mapping = it->second;
        _ebpf_ring_mappings.erase(it);
    }

    if (mapping.consumer_view != nullptr) {
        UnmapViewOfFile(mapping.consumer_view);
    }
    if (mapping.producer_view != nullptr) {
        UnmapViewOfFile(mapping.producer_view);
    }
    if (mapping.data_view_2 != nullptr) {
        UnmapViewOfFileEx(mapping.data_view_2, 0);
    }
    if (mapping.data_view_1 != nullptr) {
        UnmapViewOfFileEx(mapping.data_view_1, 0);
    }
    if (mapping.consumer_handle != nullptr) {
        CloseHandle(mapping.consumer_handle);
    }
    if (mapping.producer_handle != nullptr) {
        CloseHandle(mapping.producer_handle);
    }
    if (mapping.data_handle != nullptr) {
        CloseHandle(mapping.data_handle);
    }
    EBPF_RETURN_RESULT(EBPF_SUCCESS);
}
CATCH_NO_MEMORY_EBPF_RESULT

_Must_inspect_result_ ebpf_result_t
ebpf_ring_buffer_map_unmap_buffer(
    fd_t map_fd, _In_opt_ void* consumer, _In_opt_ const void* producer, _In_opt_ const void* data) NO_EXCEPT_TRY
{
    return ebpf_ring_buffer_map_unmap_buffer_with_index(map_fd, 0, consumer, producer, data);
}
CATCH_NO_MEMORY_EBPF_RESULT

_Must_inspect_result_ ebpf_result_t
ebpf_map_set_wait_handle(fd_t map_fd, uint64_t index, ebpf_handle_t handle) NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();
    ebpf_result_t result = EBPF_SUCCESS;
    ebpf_handle_t map_handle = ebpf_handle_invalid;

    map_handle = _get_handle_from_file_descriptor(map_fd);
    if (map_handle == ebpf_handle_invalid) {
        result = EBPF_INVALID_FD;
        EBPF_RETURN_RESULT(result);
    }

    ebpf_operation_map_set_wait_handle_request_t request{
        sizeof(request), ebpf_operation_id_t::EBPF_OPERATION_MAP_SET_WAIT_HANDLE, map_handle, handle, index, 0};

    result = win32_error_code_to_ebpf_result(invoke_ioctl(request));
    EBPF_RETURN_RESULT(result);
}
CATCH_NO_MEMORY_EBPF_RESULT

// Context structure for section data extraction.
typedef struct _ebpf_section_data_context
{
    const char* section_name;
    bool section_found;
    size_t section_size;
    const uint8_t* section_data;
} ebpf_section_data_context_t;

// Callback function for PE section iteration.
static int
_ebpf_pe_find_section(
    _Inout_ void* context,
    _In_ const VA& va,
    _In_ const std::string& section_name,
    _In_ const image_section_header& section_header,
    _In_ const bounded_buffer* buffer) NO_EXCEPT_TRY
{
    UNREFERENCED_PARAMETER(va);

    ebpf_section_data_context_t* ctx = static_cast<ebpf_section_data_context_t*>(context);

    if (section_name == ctx->section_name && buffer != nullptr) {
        ctx->section_found = true;
        // Use VirtualSize (actual data size) rather than bufLen (SizeOfRawData, padded to file alignment).
        ctx->section_size = (section_header.Misc.VirtualSize > 0 && section_header.Misc.VirtualSize <= buffer->bufLen)
                                ? section_header.Misc.VirtualSize
                                : buffer->bufLen;
        ctx->section_data = buffer->buf;
        return 1; // Stop iteration.
    }
    return 0; // Continue iteration.
}
CATCH_NO_MEMORY_INT(1)

_Must_inspect_result_ ebpf_result_t
ebpf_api_get_data_section(
    _In_z_ const char* file_path,
    _In_z_ const char* section_name,
    _Out_writes_bytes_opt_(*data_size) uint8_t* data,
    _Inout_ size_t* data_size) NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();

    if (file_path == nullptr || section_name == nullptr || data_size == nullptr) {
        EBPF_RETURN_RESULT(EBPF_INVALID_ARGUMENT);
    }

    // Determine file type by extension.
    // Note: file_path is guaranteed to be null-terminated by the _In_z_ SAL annotation.
    std::string path(file_path);
    bool is_pe_file = false;
    if (path.size() > 4) {
        std::string extension = path.substr(path.size() - 4);
        std::transform(extension.begin(), extension.end(), extension.begin(), [](char c) {
            return static_cast<char>(::tolower(static_cast<unsigned char>(c)));
        });
        is_pe_file = (extension == ".dll" || extension == ".sys" || extension == ".exe");
    }

    ebpf_result_t result = EBPF_SUCCESS;

    if (is_pe_file) {
        // Parse PE file using pe-parse library.
        std::scoped_lock pe_parse_lock(_pe_parse_mutex);
        std::unique_ptr<parsed_pe, decltype(&DestructParsedPE)> pe(ParsePEFromFile(file_path), DestructParsedPE);
        if (pe == nullptr) {
            EBPF_RETURN_RESULT(EBPF_INVALID_OBJECT);
        }

        // Set up context for section search.
        ebpf_section_data_context_t section_context = {
            .section_name = section_name, .section_found = false, .section_size = 0, .section_data = nullptr};

        IterSec(pe.get(), _ebpf_pe_find_section, &section_context);

        if (!section_context.section_found) {
            EBPF_RETURN_RESULT(EBPF_OBJECT_NOT_FOUND);
        }

        // Check buffer size.
        if (data == nullptr) {
            // Just return the size.
            *data_size = section_context.section_size;
        } else if (*data_size < section_context.section_size) {
            // Buffer too small.
            *data_size = section_context.section_size;
            EBPF_RETURN_RESULT(EBPF_INSUFFICIENT_BUFFER);
        } else {
            // Copy data to buffer.
            memcpy(data, section_context.section_data, section_context.section_size);
            *data_size = section_context.section_size;
        }
    } else {
        // Parse ELF file using ELFIO library.
        ELFIO::elfio reader;
        if (!reader.load(file_path)) {
            EBPF_RETURN_RESULT(EBPF_INVALID_OBJECT);
        }

        // Find the section by name.
        ELFIO::section* section = reader.sections[section_name];
        if (section == nullptr || section->get_data() == nullptr) {
            EBPF_RETURN_RESULT(EBPF_OBJECT_NOT_FOUND);
        }

        size_t section_size = section->get_size();

        // Check buffer size.
        if (data == nullptr) {
            // Just return the size.
            *data_size = section_size;
        } else if (*data_size < section_size) {
            // Buffer too small.
            *data_size = section_size;
            EBPF_RETURN_RESULT(EBPF_INSUFFICIENT_BUFFER);
        } else {
            // Copy data to buffer.
            memcpy(data, section->get_data(), section_size);
            *data_size = section_size;
        }
    }

    EBPF_RETURN_RESULT(result);
}
CATCH_NO_MEMORY_EBPF_RESULT

static _Must_inspect_result_ ebpf_result_t
_ebpf_link_mark_as_legacy_mode(ebpf_handle_t link_handle) NO_EXCEPT_TRY
{
    EBPF_LOG_ENTRY();
    ebpf_result_t result = EBPF_SUCCESS;
    ebpf_operation_link_set_legacy_mode_request_t request{
        sizeof(request), ebpf_operation_id_t::EBPF_OPERATION_LINK_SET_LEGACY_MODE, link_handle};
    result = win32_error_code_to_ebpf_result(invoke_ioctl(request));
    EBPF_RETURN_RESULT(result);
}
CATCH_NO_MEMORY_EBPF_RESULT

//
// Windows-specific ring buffer and perf buffer APIs.
//

_Ret_maybenull_ struct ring_buffer*
ebpf_ring_buffer_new_internal(
    int map_fd, ring_buffer_sample_fn sample_cb, _In_opt_ void* ctx, _In_opt_ const struct ebpf_ring_buffer_opts* opts)
    EBPF_NO_EXCEPT
{
    ebpf_result_t result = EBPF_SUCCESS;
    ring_buffer_t* local_ring_buffer = nullptr;

    if (sample_cb == nullptr) {
        result = EBPF_INVALID_ARGUMENT;
        goto Exit;
    }

    try {
        std::unique_ptr<ring_buffer_t> ring_buffer = std::make_unique<ring_buffer_t>();

        bool use_async_callbacks = opts != nullptr && (opts->flags & EBPF_RINGBUF_FLAG_AUTO_CALLBACK) != 0;
        ring_buffer->is_async_mode = use_async_callbacks;

        if (use_async_callbacks) {
            ebpf_map_subscription_t* subscription = nullptr;
            uint32_t cpu_id = 0;

            result = ebpf_map_subscribe(map_fd, &cpu_id, 1, ctx, (void*)sample_cb, nullptr, &subscription);
            if (result != EBPF_SUCCESS) {
                goto Exit;
            }

            try {
                ring_buffer->subscriptions.push_back(subscription);
            } catch (const std::bad_alloc&) {
                ebpf_map_unsubscribe(subscription);
                result = EBPF_NO_MEMORY;
                goto Exit;
            }
        } else {
            HANDLE wait_handle = CreateEvent(nullptr, TRUE, FALSE, nullptr);
            if (wait_handle == nullptr) {
                result = EBPF_NO_MEMORY;
                goto Exit;
            }
            ring_buffer->wait_handle = reinterpret_cast<ebpf_handle_t>(wait_handle);

            ebpf_ring_mapping_t map_info{};
            map_info.map_fd = map_fd;
            map_info.sample_fn = (void*)sample_cb;
            map_info.lost_fn = nullptr;
            map_info.ctx = ctx;
            map_info.is_perf_buffer = false;
            map_info.cpu_id = 0;

            auto cleanup = std::unique_ptr<void, std::function<void(void*)>>(reinterpret_cast<void*>(1), [&](void*) {
                (void)ebpf_map_set_wait_handle(map_fd, 0, ebpf_handle_invalid);
                if (map_info.consumer_page) {
                    (void)ebpf_ring_buffer_map_unmap_buffer(
                        map_info.map_fd, map_info.consumer_page, map_info.producer_page, map_info.data);
                }
                CloseHandle(reinterpret_cast<HANDLE>(ring_buffer->wait_handle));
                ring_buffer->wait_handle = ebpf_handle_invalid;
            });

            result = ebpf_map_set_wait_handle(map_fd, 0, ring_buffer->wait_handle);
            if (result != EBPF_SUCCESS) {
                goto Exit;
            }

            result = ebpf_ring_buffer_map_map_buffer(
                map_fd,
                reinterpret_cast<void**>(&map_info.consumer_page),
                reinterpret_cast<const void**>(&map_info.producer_page),
                &map_info.data,
                &map_info.data_size);
            if (result != EBPF_SUCCESS) {
                goto Exit;
            }

            try {
                ring_buffer->sync_maps.push_back(map_info);
                cleanup.release();
            } catch (const std::bad_alloc&) {
                result = EBPF_NO_MEMORY;
                goto Exit;
            }
        }

        local_ring_buffer = ring_buffer.release();
    } catch (const std::bad_alloc&) {
        result = EBPF_NO_MEMORY;
        goto Exit;
    }
Exit:
    if (result != EBPF_SUCCESS) {
        errno = ebpf_result_to_errno(result);
        EBPF_LOG_FUNCTION_ERROR(result);
    }
    EBPF_RETURN_POINTER(ring_buffer_t*, local_ring_buffer);
}

_Ret_maybenull_ struct ring_buffer*
ebpf_ring_buffer__new(
    int map_fd, ring_buffer_sample_fn sample_cb, _In_opt_ void* ctx, _In_opt_ const struct ebpf_ring_buffer_opts* opts)
    EBPF_NO_EXCEPT
{
    return ebpf_ring_buffer_new_internal(map_fd, sample_cb, ctx, opts);
}

ebpf_handle_t
ebpf_ring_buffer_get_wait_handle(_In_ struct ring_buffer* rb) EBPF_NO_EXCEPT
{
    if (!rb) {
        return ebpf_handle_invalid;
    }

    if (rb->is_async_mode) {
        return ebpf_handle_invalid;
    }

    return rb->wait_handle;
}

_Must_inspect_result_ _Success_(return == EBPF_SUCCESS) ebpf_result_t ebpf_ring_buffer_get_buffer(
    _In_ struct ring_buffer* rb,
    uint32_t index,
    _Outptr_result_maybenull_ ebpf_ring_buffer_consumer_page_t** consumer_page,
    _Outptr_result_maybenull_ const ebpf_ring_buffer_producer_page_t** producer_page,
    _Outptr_result_buffer_maybenull_(*data_size) const uint8_t** data,
    _Out_ uint64_t* data_size) EBPF_NO_EXCEPT
{
    ebpf_assert(rb && consumer_page && producer_page && data && data_size);

    if (rb->is_async_mode) {
        return EBPF_INVALID_ARGUMENT;
    }

    if (index >= rb->sync_maps.size()) {
        return EBPF_OBJECT_NOT_FOUND;
    }

    const auto& map_info = rb->sync_maps[index];
    *consumer_page = static_cast<ebpf_ring_buffer_consumer_page_t*>(map_info.consumer_page);
    *producer_page = static_cast<const ebpf_ring_buffer_producer_page_t*>(map_info.producer_page);
    *data = map_info.data;
    *data_size = map_info.data_size;

    return EBPF_SUCCESS;
}

_Ret_maybenull_ struct perf_buffer*
ebpf_perf_buffer_new_internal(
    int map_fd,
    size_t page_cnt,
    perf_buffer_sample_fn sample_cb,
    perf_buffer_lost_fn lost_cb,
    _In_opt_ void* ctx,
    _In_opt_ const struct ebpf_perf_buffer_opts* opts) EBPF_NO_EXCEPT
{
    EBPF_LOG_ENTRY();

    ebpf_result_t result = EBPF_SUCCESS;
    uint32_t win32_error = ERROR_SUCCESS;
    struct perf_buffer* local_perf_buffer = nullptr;

    if ((sample_cb == nullptr) || (lost_cb == nullptr)) {
        EBPF_LOG_MESSAGE(
            EBPF_TRACELOG_LEVEL_ERROR,
            EBPF_TRACELOG_KEYWORD_API,
            "perf_buffer__new requires both sample and lost callbacks");
        result = EBPF_INVALID_ARGUMENT;
        goto Exit;
    }

    if (page_cnt != 0) {
        EBPF_LOG_MESSAGE_UINT64(
            EBPF_TRACELOG_LEVEL_ERROR, EBPF_TRACELOG_KEYWORD_API, "perf_buffer__new page count must be zero", page_cnt);
        result = EBPF_INVALID_ARGUMENT;
        goto Exit;
    }

    try {
        bool use_async_callbacks = opts != nullptr && (opts->flags & EBPF_PERFBUF_FLAG_AUTO_CALLBACK) != 0;

        std::unique_ptr<struct perf_buffer> perf_buffer = std::make_unique<struct perf_buffer>();
        perf_buffer->is_async_mode = use_async_callbacks;

        if (perf_buffer->is_async_mode) {
            std::vector<uint32_t> cpu_ids;
            uint32_t ring_count = libbpf_num_possible_cpus();

            for (uint32_t cpu_id = 0; cpu_id < ring_count; cpu_id++) {
                cpu_ids.push_back(cpu_id);
            }

            ebpf_map_subscription_t* subscription = nullptr;
            result = ebpf_map_subscribe(
                map_fd, cpu_ids.data(), cpu_ids.size(), ctx, (void*)sample_cb, (void*)lost_cb, &subscription);

            if (result != EBPF_SUCCESS) {
                goto Exit;
            }

            try {
                perf_buffer->subscriptions.push_back(subscription);
            } catch (const std::bad_alloc&) {
                ebpf_map_unsubscribe(subscription);
                result = EBPF_NO_MEMORY;
                goto Exit;
            }
        } else {
            uint32_t cpu_count = libbpf_num_possible_cpus();
            ebpf_ring_mapping_t current_map_info{};

            HANDLE wait_handle = CreateEvent(nullptr, TRUE, FALSE, nullptr);
            if (wait_handle == nullptr) {
                win32_error = GetLastError();
                result = win32_error_code_to_ebpf_result(win32_error);
                EBPF_BAIL_ON_WIN32_API_FAILURE(EBPF_TRACELOG_KEYWORD_API, CreateEvent, win32_error, Exit);
            }
            perf_buffer->wait_handle = reinterpret_cast<ebpf_handle_t>(wait_handle);

            auto cleanup = std::unique_ptr<void, std::function<void(void*)>>(reinterpret_cast<void*>(1), [&](void*) {
                for (auto& map_info : perf_buffer->sync_maps) {
                    (void)ebpf_map_set_wait_handle(map_info.map_fd, map_info.cpu_id, ebpf_handle_invalid);
                    (void)ebpf_ring_buffer_map_unmap_buffer_with_index(
                        map_info.map_fd,
                        map_info.cpu_id,
                        map_info.consumer_page,
                        map_info.producer_page,
                        map_info.data);
                }
                perf_buffer->sync_maps.clear();

                if (current_map_info.consumer_page) {
                    (void)ebpf_map_set_wait_handle(
                        current_map_info.map_fd, current_map_info.cpu_id, ebpf_handle_invalid);
                    (void)ebpf_ring_buffer_map_unmap_buffer_with_index(
                        current_map_info.map_fd,
                        current_map_info.cpu_id,
                        current_map_info.consumer_page,
                        current_map_info.producer_page,
                        current_map_info.data);
                }

                CloseHandle(reinterpret_cast<HANDLE>(perf_buffer->wait_handle));
                perf_buffer->wait_handle = ebpf_handle_invalid;
            });

            for (uint32_t cpu_id = 0; cpu_id < cpu_count; cpu_id++) {
                current_map_info = {};
                current_map_info.map_fd = map_fd;
                current_map_info.sample_fn = (void*)sample_cb;
                current_map_info.lost_fn = (void*)lost_cb;
                current_map_info.ctx = ctx;
                current_map_info.is_perf_buffer = true;
                current_map_info.cpu_id = cpu_id;

                result = ebpf_map_set_wait_handle(map_fd, cpu_id, perf_buffer->wait_handle);
                if (result != EBPF_SUCCESS) {
                    goto Exit;
                }

                result = ebpf_ring_buffer_map_map_buffer_with_index(
                    map_fd,
                    cpu_id,
                    reinterpret_cast<void**>(&current_map_info.consumer_page),
                    reinterpret_cast<const void**>(&current_map_info.producer_page),
                    &current_map_info.data,
                    &current_map_info.data_size);
                if (result != EBPF_SUCCESS) {
                    goto Exit;
                }

                auto perf_producer_page =
                    reinterpret_cast<const ebpf_perf_event_array_producer_page_t*>(current_map_info.producer_page);
                _Analysis_assume_(perf_producer_page != nullptr);
                current_map_info.lost_count = ReadULong64Acquire(&perf_producer_page->lost_records);

                try {
                    perf_buffer->sync_maps.push_back(current_map_info);
                    current_map_info = {};
                } catch (const std::bad_alloc&) {
                    result = EBPF_NO_MEMORY;
                    goto Exit;
                }
            }

            cleanup.release();
        }

        local_perf_buffer = perf_buffer.release();

    } catch (const std::bad_alloc&) {
        result = EBPF_NO_MEMORY;
        goto Exit;
    }
Exit:
    if (result != EBPF_SUCCESS) {
        errno = ebpf_result_to_errno(result);
        EBPF_LOG_FUNCTION_ERROR(result);
    }
    EBPF_RETURN_POINTER(struct perf_buffer*, local_perf_buffer);
}

_Ret_maybenull_ struct perf_buffer*
ebpf_perf_buffer__new(
    int map_fd,
    size_t page_cnt,
    perf_buffer_sample_fn sample_cb,
    perf_buffer_lost_fn lost_cb,
    _In_opt_ void* ctx,
    _In_opt_ const struct ebpf_perf_buffer_opts* opts) EBPF_NO_EXCEPT
{
    return ebpf_perf_buffer_new_internal(map_fd, page_cnt, sample_cb, lost_cb, ctx, opts);
}

ebpf_handle_t
ebpf_perf_buffer_get_wait_handle(_In_ const struct perf_buffer* pb) EBPF_NO_EXCEPT
{
    if (!pb) {
        return ebpf_handle_invalid;
    }

    if (pb->is_async_mode) {
        return ebpf_handle_invalid;
    }

    return pb->wait_handle;
}
