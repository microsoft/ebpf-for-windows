// Copyright (c) eBPF for Windows contributors
// SPDX-License-Identifier: MIT

#pragma once

#include <Windows.h>
#include <cstdint>
#include <string>
#include <time.h>

#pragma comment(lib, "rpcrt4")

#define EBPF_PROGRAM_FILE_EXTENSION_JIT ".o"
#define EBPF_PROGRAM_FILE_EXTENSION_NATIVE ".sys"
#if defined(CONFIG_BPF_JIT_DISABLED)
#define EBPF_PROGRAM_FILE_EXTENSION EBPF_PROGRAM_FILE_EXTENSION_NATIVE
#else
#define EBPF_PROGRAM_FILE_EXTENSION EBPF_PROGRAM_FILE_EXTENSION_JIT
#endif

typedef class _native_module_helper
{
  public:
    _native_module_helper() = default;

    // Non-copyable: the destructor deletes the underlying .sys file, so two
    // instances with the same _file_name and _delete_file_on_destruction = true
    // would race / double-delete.
    _native_module_helper(const _native_module_helper&) = delete;
    _native_module_helper&
    operator=(const _native_module_helper&) = delete;

    // Movable: transfer the file ownership flag and clear it on the source so
    // only the destination's destructor deletes the file.
    _native_module_helper(_native_module_helper&& other) noexcept;
    _native_module_helper&
    operator=(_native_module_helper&& other) noexcept;

    void
    initialize(_In_z_ const char* file_name_prefix)
    {
        initialize(file_name_prefix, ebpf_execution_type_t::EBPF_EXECUTION_ANY, true);
    }
    void
    initialize(_In_z_ const char* file_name_prefix, bool is_main_thread)
    {
        initialize(file_name_prefix, ebpf_execution_type_t::EBPF_EXECUTION_ANY, is_main_thread);
    }
    void
    initialize(_In_z_ const char* file_name_prefix, ebpf_execution_type_t execution_type)
    {
        initialize(file_name_prefix, execution_type, true);
    }
    void
    initialize(
        _In_z_ const char* file_name_prefix,
        ebpf_execution_type_t execution_type,
        bool is_main_thread,
        bool detach_existing_links = true);
    std::string
    get_file_name() const
    {
        printf("_native_module_helper::get_file_name: %s\n", _file_name.c_str());
        return _file_name;
    }
    ~_native_module_helper();

  private:
    std::string _file_name;
    bool _delete_file_on_destruction = false;
    bool _is_main_thread = true;
} native_module_helper_t;
