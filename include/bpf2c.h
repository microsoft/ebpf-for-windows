// Copyright (c) eBPF for Windows contributors
// SPDX-License-Identifier: MIT
#pragma once

#include "ebpf_structs.h"

#if defined(NO_CRT)
typedef signed char int8_t;
typedef short int16_t;
typedef int int32_t;
typedef long long int64_t;
typedef unsigned char uint8_t;
typedef unsigned short uint16_t;
typedef unsigned int uint32_t;
typedef unsigned long long uint64_t;
#define bool _Bool
#define false 0
#define true 1
#define UINT32_MAX ((uint32_t)0xFFFFFFFF)

#else
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#endif

#ifdef __cplusplus
extern "C"
{
#endif

#define UBPF_STACK_SIZE 512

#define IMMEDIATE(X) (int32_t)(X)
#define OFFSET(X) (int16_t)(X)
#define POINTER(X) (uint64_t)(X)

#if defined(_MSC_VER) && !defined(__GNUC__) && !defined(__clang__)
#define _BPF2C_MACRO_END \
    __pragma(warning(push)) __pragma(warning(disable : 4127)) while (0) __pragma(warning(pop))
#else
#define _BPF2C_MACRO_END while (0)
#endif

static inline uint16_t
_bpf2c_read_unaligned_16(const void* source)
{
    uint16_t value = 0;
#if defined(__GNUC__) || defined(__clang__)
    __builtin_memcpy(&value, source, sizeof(value));
#else
    const volatile uint8_t* bytes = (const volatile uint8_t*)source;
    uint8_t* out = (uint8_t*)&value;
    size_t i;
    for (i = 0; i < sizeof(value); i++) {
        out[i] = bytes[i];
    }
#endif
    return value;
}

static inline uint32_t
_bpf2c_read_unaligned_32(const void* source)
{
    uint32_t value = 0;
#if defined(__GNUC__) || defined(__clang__)
    __builtin_memcpy(&value, source, sizeof(value));
#else
    const volatile uint8_t* bytes = (const volatile uint8_t*)source;
    uint8_t* out = (uint8_t*)&value;
    size_t i;
    for (i = 0; i < sizeof(value); i++) {
        out[i] = bytes[i];
    }
#endif
    return value;
}

static inline uint64_t
_bpf2c_read_unaligned_64(const void* source)
{
    uint64_t value = 0;
#if defined(__GNUC__) || defined(__clang__)
    __builtin_memcpy(&value, source, sizeof(value));
#else
    const volatile uint8_t* bytes = (const volatile uint8_t*)source;
    uint8_t* out = (uint8_t*)&value;
    size_t i;
    for (i = 0; i < sizeof(value); i++) {
        out[i] = bytes[i];
    }
#endif
    return value;
}

static inline void
_bpf2c_write_unaligned_16(void* destination, uint16_t value)
{
#if defined(__GNUC__) || defined(__clang__)
    __builtin_memcpy(destination, &value, sizeof(value));
#else
    volatile uint8_t* out = (volatile uint8_t*)destination;
    const uint8_t* bytes = (const uint8_t*)&value;
    size_t i;
    for (i = 0; i < sizeof(value); i++) {
        out[i] = bytes[i];
    }
#endif
}

static inline void
_bpf2c_write_unaligned_32(void* destination, uint32_t value)
{
#if defined(__GNUC__) || defined(__clang__)
    __builtin_memcpy(destination, &value, sizeof(value));
#else
    volatile uint8_t* out = (volatile uint8_t*)destination;
    const uint8_t* bytes = (const uint8_t*)&value;
    size_t i;
    for (i = 0; i < sizeof(value); i++) {
        out[i] = bytes[i];
    }
#endif
}

static inline void
_bpf2c_write_unaligned_64(void* destination, uint64_t value)
{
#if defined(__GNUC__) || defined(__clang__)
    __builtin_memcpy(destination, &value, sizeof(value));
#else
    volatile uint8_t* out = (volatile uint8_t*)destination;
    const uint8_t* bytes = (const uint8_t*)&value;
    size_t i;
    for (i = 0; i < sizeof(value); i++) {
        out[i] = bytes[i];
    }
#endif
}

#define READ_ONCE_64(destination, source, offset)                                                  \
    do {                                                                                           \
        uintptr_t _bpf2c_addr = (uintptr_t)((source) + (offset));                                  \
        (destination) = ((_bpf2c_addr & (sizeof(uint64_t) - 1U)) == 0U)                            \
                            ? (uint64_t)ReadNoFence64((volatile const long long*)_bpf2c_addr)      \
                            : _bpf2c_read_unaligned_64((const void*)_bpf2c_addr);                  \
    } _BPF2C_MACRO_END
#define READ_ONCE_32(destination, source, offset)                                                  \
    do {                                                                                           \
        uintptr_t _bpf2c_addr = (uintptr_t)((source) + (offset));                                  \
        (destination) = ((_bpf2c_addr & (sizeof(uint32_t) - 1U)) == 0U)                            \
                            ? (uint32_t)ReadNoFence((volatile const long*)_bpf2c_addr)             \
                            : _bpf2c_read_unaligned_32((const void*)_bpf2c_addr);                  \
    } _BPF2C_MACRO_END
#define READ_ONCE_16(destination, source, offset)                                                  \
    do {                                                                                           \
        uintptr_t _bpf2c_addr = (uintptr_t)((source) + (offset));                                  \
        (destination) = ((_bpf2c_addr & (sizeof(uint16_t) - 1U)) == 0U)                            \
                            ? (uint16_t)ReadNoFence16((volatile const short*)_bpf2c_addr)          \
                            : _bpf2c_read_unaligned_16((const void*)_bpf2c_addr);                  \
    } _BPF2C_MACRO_END
#define READ_ONCE_8(destination, source, offset) \
    (destination) = (uint8_t)ReadNoFence8((volatile const char*)(uintptr_t)((source) + (offset)))

// Sign-extending load macros for RFC 9669 LDXSB/LDXSH/LDXSW instructions.
#define READ_ONCE_S32(destination, source, offset)                                                 \
    do {                                                                                           \
        uintptr_t _bpf2c_addr = (uintptr_t)((source) + (offset));                                  \
        uint32_t _bpf2c_val = ((_bpf2c_addr & (sizeof(uint32_t) - 1U)) == 0U)                      \
                                  ? (uint32_t)ReadNoFence((volatile const long*)_bpf2c_addr)       \
                                  : _bpf2c_read_unaligned_32((const void*)_bpf2c_addr);            \
        (destination) = (uint64_t)(int64_t)(int32_t)_bpf2c_val;                                    \
    } _BPF2C_MACRO_END
#define READ_ONCE_S16(destination, source, offset)                                                 \
    do {                                                                                           \
        uintptr_t _bpf2c_addr = (uintptr_t)((source) + (offset));                                  \
        uint16_t _bpf2c_val = ((_bpf2c_addr & (sizeof(uint16_t) - 1U)) == 0U)                      \
                                  ? (uint16_t)ReadNoFence16((volatile const short*)_bpf2c_addr)    \
                                  : _bpf2c_read_unaligned_16((const void*)_bpf2c_addr);            \
        (destination) = (uint64_t)(int64_t)(int16_t)_bpf2c_val;                                    \
    } _BPF2C_MACRO_END
#define READ_ONCE_S8(destination, source, offset) \
    (destination) = (uint64_t)(int64_t)(int8_t)ReadNoFence8((volatile const char*)(uintptr_t)((source) + (offset)))

#define WRITE_ONCE_64(destination, source, offset)                                                 \
    do {                                                                                           \
        uintptr_t _bpf2c_addr = (uintptr_t)((destination) + (offset));                             \
        uint64_t _bpf2c_val = (uint64_t)(source);                                                  \
        if ((_bpf2c_addr & (sizeof(uint64_t) - 1U)) == 0U) {                                       \
            WriteNoFence64((volatile long long*)_bpf2c_addr, (long long)_bpf2c_val);               \
        } else {                                                                                   \
            _bpf2c_write_unaligned_64((void*)_bpf2c_addr, _bpf2c_val);                             \
        }                                                                                          \
    } _BPF2C_MACRO_END
#define WRITE_ONCE_32(destination, source, offset)                                                 \
    do {                                                                                           \
        uintptr_t _bpf2c_addr = (uintptr_t)((destination) + (offset));                             \
        uint32_t _bpf2c_val = (uint32_t)(source);                                                  \
        if ((_bpf2c_addr & (sizeof(uint32_t) - 1U)) == 0U) {                                       \
            WriteNoFence((volatile long*)_bpf2c_addr, (long)(int32_t)_bpf2c_val);                  \
        } else {                                                                                   \
            _bpf2c_write_unaligned_32((void*)_bpf2c_addr, _bpf2c_val);                             \
        }                                                                                          \
    } _BPF2C_MACRO_END
#define WRITE_ONCE_16(destination, source, offset)                                                 \
    do {                                                                                           \
        uintptr_t _bpf2c_addr = (uintptr_t)((destination) + (offset));                             \
        uint16_t _bpf2c_val = (uint16_t)(source);                                                  \
        if ((_bpf2c_addr & (sizeof(uint16_t) - 1U)) == 0U) {                                       \
            WriteNoFence16((volatile short*)_bpf2c_addr, (short)_bpf2c_val);                       \
        } else {                                                                                   \
            _bpf2c_write_unaligned_16((void*)_bpf2c_addr, _bpf2c_val);                             \
        }                                                                                          \
    } _BPF2C_MACRO_END
#define WRITE_ONCE_8(destination, source, offset) \
    WriteNoFence8((volatile char*)(uintptr_t)((destination) + (offset)), (char)(source))

#if !defined(htobe16)
#define htobe16(X) swap16(X)
#define htobe32(X) swap32(X)
#define htobe64(X) swap64(X)

#define htole16(X) (X)
#define htole32(X) (X)
#define htole64(X) (X)
#endif

#if !defined(UNREFERENCED_PARAMETER)
#define UNREFERENCED_PARAMETER(P) (P)
#endif

    typedef uint64_t (*helper_function_t)(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, void*);

    /**
     * @brief Helper function entry.
     * This structure defines a helper function entry in the metadata table. The address of the helper function is
     * written into the entry during load time. The helper_id and name are used to identify the helper function
     * to bind to when the program is loaded.
     */
    typedef struct _helper_function_entry
    {
        ebpf_native_module_header_t header;
        uint32_t helper_id;
        const char* name;
    } helper_function_entry_t;

    typedef struct _helper_function_data
    {
        ebpf_native_module_header_t header;
        helper_function_t address;
        bool tail_call;
    } helper_function_data_t;

    typedef struct _btf_resolved_function_entry
    {
        ebpf_native_module_header_t header;
        _Field_z_ const char* name;
        GUID module_guid;
    } btf_resolved_function_entry_t;

    typedef struct _btf_resolved_function_data
    {
        ebpf_native_module_header_t header;
        helper_function_t address;
    } btf_resolved_function_data_t;

    /**
     * @brief Stable map definition embedded in native module metadata.
     *
     * New native map properties must be added to map_entry_t instead of this structure.
     */
    typedef struct _ebpf_native_map_definition
    {
        ebpf_map_type_t type;
        uint32_t key_size;
        uint32_t value_size;
        uint32_t max_entries;
        uint32_t inner_map_idx;
        ebpf_pin_type_t pinning;
        uint32_t id;
        uint32_t inner_id;
    } ebpf_native_map_definition_t;

    /**
     * @brief Map entry.
     * This structure contains the address of the map and the map definition. The address is written into the entry
     * during load time. The map definition is used to initialize the map when the program is loaded.
     */
    typedef struct _map_entry
    {
        // DLLs put the strings into the same section with 4, 8 or 16
        // byte alignment, so add a 16-byte marker at the start of a map
        // entry to make it easy to find entries in the maps section.
        uint64_t zero_marker[2];

        ebpf_native_module_header_t header;
        ebpf_native_map_definition_t definition;
        const char* name;
        uint32_t map_flags;
    } map_entry_t;

    typedef struct _map_data
    {
        ebpf_native_module_header_t header;
        uintptr_t address;
        uint8_t* array_data; ///< Direct pointer to array map data (NULL for non-array maps).
    } map_data_t;

    /**
     * @brief Map initial values.
     * This structure contains the initial values for a map. The values are used to initialize the map when the
     * program is loaded. Values are specified as strings and are converted to the appropriate type based on the
     * map definition. Only BPF_MAP_TYPE_ARRAY_OF_MAPS and BPF_MAP_TYPE_PROG_ARRAY map types are supported.
     */
    typedef struct _map_initial_values
    {
        ebpf_native_module_header_t header;
        const char* name;    // Name of the map.
        size_t count;        // Number of values in the map.
        const char** values; // Array of strings containing the initial values.
    } map_initial_values_t;

    typedef struct _global_variable_section_info
    {
        ebpf_native_module_header_t header;
        const char* name;
        size_t size;
        const void* initial_data;
    } global_variable_section_info_t;

    typedef struct _global_variable_section_data
    {
        ebpf_native_module_header_t header;
        unsigned char* address_of_map_value;
    } global_variable_section_data_t;

    typedef struct _program_runtime_context
    {
        ebpf_native_module_header_t header;
        helper_function_data_t* helper_data;
        map_data_t* map_data;
        global_variable_section_data_t* global_variable_section_data;
        btf_resolved_function_data_t* btf_resolved_function_data;
    } program_runtime_context_t;

    /**
     * @brief Program entry.
     * This structure contains the address of the program and additional information about the program.
     */
    typedef struct _program_entry
    {
        // DLLs put the strings into the same section, so add a marker
        // at the start of a program entry to make it easy to find
        // entries in the programs section.
        uint64_t zero;

        ebpf_native_module_header_t header;
        uint64_t (*function)(void*, const program_runtime_context_t*); ///< Address of the program.
        const char* pe_section_name;              ///< Name of the PE section containing the program.
        const char* section_name;                 ///< Name of the section containing the program.
        const char* program_name;                 ///< Name of the program.
        uint16_t* referenced_map_indices;         ///< List of map indices referenced by the program.
        uint16_t referenced_map_count;            ///< Number of maps referenced by the program.
        helper_function_entry_t* helpers;         ///< List of helper functions used by the program.
        uint16_t helper_count;                    ///< Number of helper functions used by the program.
        size_t bpf_instruction_count;             ///< Number of BPF instructions in the program.
        ebpf_program_type_t* program_type;        ///< Type of the program.
        ebpf_attach_type_t* expected_attach_type; ///< Expected attach type of the program.
        const uint8_t* program_info_hash;         ///< Hash of the program info.
        size_t program_info_hash_length;          ///< Length of the program info hash.
        const char* program_info_hash_type;       ///< Type of the program info hash
        _Field_size_(btf_resolved_function_count)
            btf_resolved_function_entry_t* btf_resolved_functions; ///< List of BTF-resolved functions used by the
                                                                   ///< program.
        uint16_t btf_resolved_function_count; ///< Number of BTF-resolved functions used by the program.
    } program_entry_t;

    /**
     * @brief Version information for the SDK used to compile the native module.
     * This structure contains the version information from ebpf_version.h when the generated C code is compiled.
     * It can be used to determine if the module is compatible with the current version of the eBPF for Windows runtime.
     */
    typedef struct _bpf2c_version
    {
        uint32_t major;
        uint32_t minor;
        uint32_t revision;
    } bpf2c_version_t;

    /**
     * @brief Metadata table for a module.
     * This structure is returned by the module's metadata function, get_metadata_table and contains
     * information about the module including the list of programs and maps.
     */
    typedef struct _metadata_table
    {
        size_t size; ///< Size of this structure. Used for versioning.
        void (*programs)(
            _Outptr_result_buffer_maybenull_(*count) program_entry_t** programs,
            _Out_ size_t* count); ///< Returns the list of programs in this module.
        void (*maps)(
            _Outptr_result_buffer_maybenull_(*count) map_entry_t** maps,
            _Out_ size_t* count); ///< Returns the list of maps in this module.
        void (*hash)(
            _Outptr_result_buffer_maybenull_(*size) const uint8_t** hash,
            _Out_ size_t* size); ///< Returns the hash of the ELF file used to generate this module.
        void (*version)(_Out_ bpf2c_version_t* version);
        void (*map_initial_values)(
            _Outptr_result_buffer_maybenull_(*count) map_initial_values_t** map_initial_values,
            _Out_ size_t* count); ///< Returns the list of initial values for maps in this module.
        void (*global_variable_sections)(
            _Outptr_result_buffer_maybenull_(*count) global_variable_section_info_t** global_variable_sections,
            _Out_ size_t* count); ///< Returns the list of global variables in this module.
    } metadata_table_t;

    /**
     * @brief Inline function used to implement the 16 bit EBPF_OP_LE/EBPF_OP_BE instruction.
     *
     * @param[in] value The value to swap.
     * @return The swapped value.
     */
    inline uint16_t
    swap16(uint16_t value)
    {
        return value << 8 | value >> 8;
    }

    /**
     * @brief Inline function used to implement the 32 bit EBPF_OP_LE/EBPF_OP_BE instruction.
     *
     * @param[in] value The value to swap.
     * @return The swapped value.
     */
    inline uint32_t
    swap32(uint32_t value)
    {
        return swap16(value >> 16) | ((uint32_t)swap16(value & ((1 << 16) - 1))) << 16;
    }

    /**
     * @brief Inline function used to implement the 64 bit EBPF_OP_LE/EBPF_OP_BE instruction.
     *
     * @param[in] value The value to swap.
     * @return The swapped value.
     */
    inline uint64_t
    swap64(uint64_t value)
    {
        return swap32(value >> 32) | ((uint64_t)swap32(value & ((1ull << 32ull) - 1))) << 32;
    }

#define EBPF_NATIVE_HELPER_FUNCTION_ENTRY_CURRENT_VERSION 1
#define EBPF_NATIVE_HELPER_FUNCTION_ENTRY_CURRENT_VERSION_SIZE EBPF_SIZE_INCLUDING_FIELD(helper_function_entry_t, name)
#define EBPF_NATIVE_HELPER_FUNCTION_ENTRY_CURRENT_VERSION_TOTAL_SIZE sizeof(helper_function_entry_t)
#define EBPF_NATIVE_HELPER_FUNCTION_ENTRY_HEADER             \
    {EBPF_NATIVE_HELPER_FUNCTION_ENTRY_CURRENT_VERSION,      \
     EBPF_NATIVE_HELPER_FUNCTION_ENTRY_CURRENT_VERSION_SIZE, \
     EBPF_NATIVE_HELPER_FUNCTION_ENTRY_CURRENT_VERSION_TOTAL_SIZE}

#define EBPF_NATIVE_HELPER_FUNCTION_DATA_CURRENT_VERSION 1
#define EBPF_NATIVE_HELPER_FUNCTION_DATA_CURRENT_VERSION_SIZE \
    EBPF_SIZE_INCLUDING_FIELD(helper_function_data_t, tail_call)
#define EBPF_NATIVE_HELPER_FUNCTION_DATA_CURRENT_VERSION_TOTAL_SIZE sizeof(helper_function_data_t)
#define EBPF_NATIVE_HELPER_FUNCTION_DATA_HEADER             \
    {EBPF_NATIVE_HELPER_FUNCTION_DATA_CURRENT_VERSION,      \
     EBPF_NATIVE_HELPER_FUNCTION_DATA_CURRENT_VERSION_SIZE, \
     EBPF_NATIVE_HELPER_FUNCTION_DATA_CURRENT_VERSION_TOTAL_SIZE}

#define EBPF_NATIVE_BTF_RESOLVED_FUNCTION_ENTRY_CURRENT_VERSION 1
#define EBPF_NATIVE_BTF_RESOLVED_FUNCTION_ENTRY_CURRENT_VERSION_SIZE \
    EBPF_SIZE_INCLUDING_FIELD(btf_resolved_function_entry_t, module_guid)
#define EBPF_NATIVE_BTF_RESOLVED_FUNCTION_ENTRY_CURRENT_VERSION_TOTAL_SIZE sizeof(btf_resolved_function_entry_t)
#define EBPF_NATIVE_BTF_RESOLVED_FUNCTION_ENTRY_HEADER             \
    {EBPF_NATIVE_BTF_RESOLVED_FUNCTION_ENTRY_CURRENT_VERSION,      \
     EBPF_NATIVE_BTF_RESOLVED_FUNCTION_ENTRY_CURRENT_VERSION_SIZE, \
     EBPF_NATIVE_BTF_RESOLVED_FUNCTION_ENTRY_CURRENT_VERSION_TOTAL_SIZE}

#define EBPF_NATIVE_BTF_RESOLVED_FUNCTION_DATA_CURRENT_VERSION 1
#define EBPF_NATIVE_BTF_RESOLVED_FUNCTION_DATA_CURRENT_VERSION_SIZE \
    EBPF_SIZE_INCLUDING_FIELD(btf_resolved_function_data_t, address)
#define EBPF_NATIVE_BTF_RESOLVED_FUNCTION_DATA_CURRENT_VERSION_TOTAL_SIZE sizeof(btf_resolved_function_data_t)
#define EBPF_NATIVE_BTF_RESOLVED_FUNCTION_DATA_HEADER             \
    {EBPF_NATIVE_BTF_RESOLVED_FUNCTION_DATA_CURRENT_VERSION,      \
     EBPF_NATIVE_BTF_RESOLVED_FUNCTION_DATA_CURRENT_VERSION_SIZE, \
     EBPF_NATIVE_BTF_RESOLVED_FUNCTION_DATA_CURRENT_VERSION_TOTAL_SIZE}

#define EBPF_NATIVE_MAP_ENTRY_CURRENT_VERSION 1
#define EBPF_NATIVE_MAP_ENTRY_CURRENT_VERSION_SIZE EBPF_SIZE_INCLUDING_FIELD(map_entry_t, map_flags)
#define EBPF_NATIVE_MAP_ENTRY_CURRENT_VERSION_TOTAL_SIZE sizeof(map_entry_t)
#define EBPF_NATIVE_MAP_ENTRY_HEADER             \
    {EBPF_NATIVE_MAP_ENTRY_CURRENT_VERSION,      \
     EBPF_NATIVE_MAP_ENTRY_CURRENT_VERSION_SIZE, \
     EBPF_NATIVE_MAP_ENTRY_CURRENT_VERSION_TOTAL_SIZE}

#define EBPF_NATIVE_MAP_DATA_CURRENT_VERSION 1
#define EBPF_NATIVE_MAP_DATA_CURRENT_VERSION_SIZE EBPF_SIZE_INCLUDING_FIELD(map_data_t, array_data)
#define EBPF_NATIVE_MAP_DATA_CURRENT_VERSION_TOTAL_SIZE sizeof(map_data_t)
#define EBPF_NATIVE_MAP_DATA_HEADER             \
    {EBPF_NATIVE_MAP_DATA_CURRENT_VERSION,      \
     EBPF_NATIVE_MAP_DATA_CURRENT_VERSION_SIZE, \
     EBPF_NATIVE_MAP_DATA_CURRENT_VERSION_TOTAL_SIZE}

#define EBPF_NATIVE_PROGRAM_ENTRY_CURRENT_VERSION 1
#define EBPF_NATIVE_PROGRAM_ENTRY_CURRENT_VERSION_SIZE \
    EBPF_SIZE_INCLUDING_FIELD(program_entry_t, btf_resolved_function_count)
#define EBPF_NATIVE_PROGRAM_ENTRY_CURRENT_VERSION_TOTAL_SIZE sizeof(program_entry_t)
#define EBPF_NATIVE_PROGRAM_ENTRY_HEADER             \
    {EBPF_NATIVE_PROGRAM_ENTRY_CURRENT_VERSION,      \
     EBPF_NATIVE_PROGRAM_ENTRY_CURRENT_VERSION_SIZE, \
     EBPF_NATIVE_PROGRAM_ENTRY_CURRENT_VERSION_TOTAL_SIZE}

#define EBPF_NATIVE_PROGRAM_RUNTIME_CONTEXT_CURRENT_VERSION 1
#define EBPF_NATIVE_PROGRAM_RUNTIME_CONTEXT_CURRENT_VERSION_SIZE \
    EBPF_SIZE_INCLUDING_FIELD(program_runtime_context_t, btf_resolved_function_data)
#define EBPF_NATIVE_PROGRAM_RUNTIME_CONTEXT_CURRENT_VERSION_TOTAL_SIZE sizeof(program_runtime_context_t)
#define EBPF_NATIVE_PROGRAM_RUNTIME_CONTEXT_HEADER             \
    {EBPF_NATIVE_PROGRAM_RUNTIME_CONTEXT_CURRENT_VERSION,      \
     EBPF_NATIVE_PROGRAM_RUNTIME_CONTEXT_CURRENT_VERSION_SIZE, \
     EBPF_NATIVE_PROGRAM_RUNTIME_CONTEXT_CURRENT_VERSION_TOTAL_SIZE}

#define EBPF_NATIVE_MAP_INITIAL_VALUES_CURRENT_VERSION 1
#define EBPF_NATIVE_MAP_INITIAL_VALUES_CURRENT_VERSION_SIZE EBPF_SIZE_INCLUDING_FIELD(map_initial_values_t, values)
#define EBPF_NATIVE_MAP_INITIAL_VALUES_CURRENT_VERSION_TOTAL_SIZE sizeof(map_initial_values_t)
#define EBPF_NATIVE_MAP_INITIAL_VALUES_HEADER             \
    {EBPF_NATIVE_MAP_INITIAL_VALUES_CURRENT_VERSION,      \
     EBPF_NATIVE_MAP_INITIAL_VALUES_CURRENT_VERSION_SIZE, \
     EBPF_NATIVE_MAP_INITIAL_VALUES_CURRENT_VERSION_TOTAL_SIZE}

#define EBPF_NATIVE_GLOBAL_VARIABLE_SECTION_INFO_CURRENT_VERSION 1
#define EBPF_NATIVE_GLOBAL_VARIABLE_SECTION_INFO_CURRENT_VERSION_SIZE \
    EBPF_SIZE_INCLUDING_FIELD(global_variable_section_info_t, initial_data)
#define EBPF_NATIVE_GLOBAL_VARIABLE_SECTION_INFO_CURRENT_VERSION_TOTAL_SIZE sizeof(global_variable_section_info_t)
#define EBPF_NATIVE_GLOBAL_VARIABLE_SECTION_INFO_HEADER             \
    {EBPF_NATIVE_GLOBAL_VARIABLE_SECTION_INFO_CURRENT_VERSION,      \
     EBPF_NATIVE_GLOBAL_VARIABLE_SECTION_INFO_CURRENT_VERSION_SIZE, \
     EBPF_NATIVE_GLOBAL_VARIABLE_SECTION_INFO_CURRENT_VERSION_TOTAL_SIZE}

#define EBPF_NATIVE_GLOBAL_VARIABLE_SECTION_DATA_CURRENT_VERSION 1
#define EBPF_NATIVE_GLOBAL_VARIABLE_SECTION_DATA_CURRENT_VERSION_SIZE \
    EBPF_SIZE_INCLUDING_FIELD(global_variable_section_data_t, address_of_map_value)
#define EBPF_NATIVE_GLOBAL_VARIABLE_SECTION_DATA_CURRENT_VERSION_TOTAL_SIZE sizeof(global_variable_section_data_t)
#define EBPF_NATIVE_GLOBAL_VARIABLE_SECTION_DATA_HEADER             \
    {EBPF_NATIVE_GLOBAL_VARIABLE_SECTION_DATA_CURRENT_VERSION,      \
     EBPF_NATIVE_GLOBAL_VARIABLE_SECTION_DATA_CURRENT_VERSION_SIZE, \
     EBPF_NATIVE_GLOBAL_VARIABLE_SECTION_DATA_CURRENT_VERSION_TOTAL_SIZE}

#define EBPF_NATIVE_METADATA_TABLE_CURRENT_VERSION 1
#define EBPF_NATIVE_METADATA_TABLE_CURRENT_VERSION_SIZE EBPF_SIZE_INCLUDING_FIELD(metadata_table_t, map_initial_values)
#define EBPF_NATIVE_METADATA_TABLE_CURRENT_VERSION_TOTAL_SIZE sizeof(metadata_table_t)
#define EBPF_NATIVE_METADATA_TABLE_HEADER             \
    {EBPF_NATIVE_METADATA_TABLE_CURRENT_VERSION,      \
     EBPF_NATIVE_METADATA_TABLE_CURRENT_VERSION_SIZE, \
     EBPF_NATIVE_METADATA_TABLE_CURRENT_VERSION_TOTAL_SIZE}

#ifdef __cplusplus
}
#endif
