// Copyright (c) eBPF for Windows contributors
// SPDX-License-Identifier: MIT

#pragma once

#include "bpf2c.h"
#include "ebpf_core_structs.h"
#include "ebpf_maps.h"

#ifdef __cplusplus
extern "C"
{
#endif
    typedef struct _ebpf_native_program ebpf_native_module_binding_context_t;

    /**
     * @brief Initialize the eBPF native code module.
     *
     * @retval EBPF_SUCCESS The operation was successful.
     * @retval EBPF_NO_MEMORY Unable to allocate resources for this
     *  operation.
     */
    _Must_inspect_result_ ebpf_result_t
    ebpf_native_initiate();

    /**
     * @brief Uninitialize the eBPF native code module.
     *
     */
    void
    ebpf_native_terminate();

    /**
     * @brief Load native module driver and bind to the native module.
     *
     * @param[in] service_name Name of the service for the native module.
     * @param[in] service_name_length Length of service_name in bytes.
     * @param[in] module_id Identifier of the native eBPF module to load.
     * @param[out] module_handle Handle to the loaded native module.
     * @param[out] count_of_maps Count of maps in the native module.
     * @param[out] count_of_programs Count of programs in the native module.
     *
     * @retval EBPF_SUCCESS The operation was successful.
     * @retval EBPF_NO_MEMORY Unable to allocate resources for this
     *  operation.
     * @retval EBPF_OBJECT_NOT_FOUND Native module for that module ID not found.
     * @retval EBPF_OBJECT_ALREADY_EXISTS Native module for this module ID is already
     *  initialized.
     */
    _Must_inspect_result_ ebpf_result_t
    ebpf_native_load(
        _In_reads_bytes_(service_name_length) const wchar_t* service_name,
        uint16_t service_name_length,
        _In_ const GUID* module_id,
        _Out_ ebpf_handle_t* module_handle,
        _Out_ size_t* count_of_maps,
        _Out_ size_t* count_of_programs);

    /**
     * @brief Load programs, create maps and resolve map and helper addresses for
     *  already loaded native module.
     *
     * @param[in] namespace_id Namespace captured for the object-creation request.
     * @param[in] module_id Identifier of the native eBPF module to load programs
     *  and maps from.
     * @param[in] pin_root_path Optional root path (UTF-8, null terminated) used as the prefix when
     *  pinning maps declared with LIBBPF_PIN_BY_NAME. If NULL, the default pin root path is used.
     * @param[in] count_of_map_handles Count of maps in the native module.
     * @param[out] map_handles Array of handles of the maps created.
     * @param[out] map_reused One reuse-status byte per map (0 = created, 1 = reused).
     * @param[in] count_of_program_handles Count of programs in the native module.
     * @param[out] program_handles Array of handles for the programs created.
     * @param[out] map_pin_ownership Optional byte per map indicating no pin, newly created pin, or reused pin.
     *
     * @retval EBPF_SUCCESS The operation was successful.
     * @retval EBPF_NO_MEMORY Unable to allocate resources for this
     *  operation.
     * @retval EBPF_OBJECT_NOT_FOUND No native module exists with that module ID.
     * @retval EBPF_OBJECT_ALREADY_EXISTS Native module for this module ID is already
     *  loaded.
     * @retval EBPF_INVALID_ARGUMENT The pin root path is invalid or too long.
     */
    _Must_inspect_result_ ebpf_result_t
    ebpf_native_load_programs(
        _In_ const GUID* namespace_id,
        _In_ const GUID* module_id,
        _In_opt_z_ const char* pin_root_path,
        size_t count_of_map_handles,
        _Out_writes_opt_(count_of_map_handles) ebpf_handle_t* map_handles,
        _Out_writes_opt_(count_of_map_handles) uint8_t* map_reused,
        size_t count_of_program_handles,
        _Out_writes_(count_of_program_handles) ebpf_handle_t* program_handles,
        _Out_writes_opt_(count_of_map_handles) uint8_t* map_pin_ownership,
        _Out_writes_opt_(count_of_map_handles) uint64_t* map_pin_cookies);

    /**
     * @brief Get count of programs in the native module.
     *
     * @param[in] module_id Pointer to module id.
     * @param[out] count_of_maps Count of programs.
     *
     * @retval EBPF_SUCCESS The operation was successful.
     * @retval EBPF_OBJECT_NOT_FOUND Specified module was not found.
     */
    _Must_inspect_result_ ebpf_result_t
    ebpf_native_get_count_of_programs(_In_ const GUID* module_id, _Out_ size_t* count_of_programs);

    /**
     * @brief Get count of maps in the native module.
     *
     * @param[in] module_id Pointer to module id.
     * @param[out] count_of_maps Count of maps.
     *
     * @retval EBPF_SUCCESS The operation was successful.
     * @retval EBPF_OBJECT_NOT_FOUND Specified module was not found.
     */
    _Must_inspect_result_ ebpf_result_t
    ebpf_native_get_count_of_maps(_In_ const GUID* module_id, _Out_ size_t* count_of_maps);

    /**
     * @brief Acquire reference on the native module.
     *
     * @param[inout] module Pointer to native module.
     */
    void
    ebpf_native_acquire_reference(_Inout_ ebpf_native_module_binding_context_t* module);

    /**
     * @brief Release reference to the native module.
     *
     * @param[in] module Optionally, pointer to native module.
     */
    void
    ebpf_native_release_reference(_In_opt_ _Post_invalid_ ebpf_native_module_binding_context_t* module);

    /**
     * @brief Add the native module to the authorization list.
     *
     * @param[in] module_hash Hash of the native module to authorize.
     * @retval EBPF_SUCCESS The operation was successful.
     * @retval EBPF_NO_MEMORY Unable to allocate resources for this operation.
     */
    _Must_inspect_result_ ebpf_result_t
    ebpf_native_authorize_module(_In_ const GUID* module_id, _In_ const uint8_t* module_hash);

    /**
     * @brief Check whether an authorization entry exists for a native module.
     * Used by tests to verify that entries are consumed on load and expire.
     *
     * @param[in] module_id Module ID to look up.
     * @retval true An authorization entry exists for the module.
     * @retval false No authorization entry exists for the module.
     */
    bool
    ebpf_native_authorization_entry_exists(_In_ const GUID* module_id);

#ifdef __cplusplus
}
#endif
