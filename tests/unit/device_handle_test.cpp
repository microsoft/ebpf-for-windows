// Copyright (c) eBPF for Windows contributors
// SPDX-License-Identifier: MIT

#include "api_common.hpp"
#include "api_internal.h"
#include "api_service.h"
#include "catch_wrapper.hpp"
#include "device_helper.hpp"
#include "ebpf_api.h"
#include "helpers.h"
#include "mock.h"
#include "test_helper.hpp"

namespace {
class device_handle_tracker
{
  public:
    device_handle_tracker() : create_file(create_file_handler), close_handle(close_handle_handler)
    {
        create_file_handler = [this](auto... args) {
            ++created;
            return create_file(args...);
        };
        close_handle_handler = [this](HANDLE handle) {
            ++closed;
            return close_handle(handle);
        };
    }

    ~device_handle_tracker()
    {
        create_file_handler.swap(create_file);
        close_handle_handler.swap(close_handle);
    }

    uint32_t created = 0;
    uint32_t closed = 0;

  private:
    decltype(create_file_handler) create_file;
    decltype(close_handle_handler) close_handle;
};
} // namespace

TEST_CASE("verifier cache cleanup preserves sync device lifetime", "[device_handle]")
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();
    ebpf_api_thread_local_cleanup();
    device_handle_tracker handles;

    ebpf_clear_thread_local_storage();
    REQUIRE(handles.created == 0);
    REQUIRE(handles.closed == 0);

    auto handle = get_sync_device_handle();
    REQUIRE(handle != ebpf_handle_invalid);
    REQUIRE(handles.created == 1);
    ebpf_clear_thread_local_storage();
    REQUIRE(get_sync_device_handle() == handle);
    REQUIRE(handles.created == 1);
    REQUIRE(handles.closed == 0);

    ebpf_api_thread_local_cleanup();
    REQUIRE(handles.closed == 1);
    ebpf_api_thread_local_cleanup();
    REQUIRE(handles.closed == 1);
    REQUIRE(get_sync_device_handle() != ebpf_handle_invalid);
    REQUIRE(handles.created == 2);
}

TEST_CASE("ELF operations retain sync device handle", "[device_handle]")
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();
    program_info_provider_t sample_test_program_info;
    REQUIRE(sample_test_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);

    enum class operation
    {
        enumerate,
        disassemble,
        verify
    };
    auto action = GENERATE(operation::enumerate, operation::disassemble, operation::verify);
    bool fail = GENERATE(false, true);
    const char* file = fail && action != operation::verify ? "no_such_program.o" : "test_sample_ebpf.o";
    auto handle = get_sync_device_handle();
    REQUIRE(handle != ebpf_handle_invalid);
    device_handle_tracker handles;
    const char* error_message = nullptr;
    uint32_t result = 0;
    switch (action) {
    case operation::enumerate: {
        ebpf_api_program_info_t* programs = nullptr;
        result = ebpf_api_elf_enumerate_programs(file, nullptr, false, &programs, &error_message);
        ebpf_free_programs(programs);
        break;
    }
    case operation::disassemble: {
        const char* disassembly = nullptr;
        result = ebpf_api_elf_disassemble_program(file, nullptr, nullptr, &disassembly, &error_message);
        ebpf_free_string(disassembly);
        break;
    }
    case operation::verify: {
        const char* report = nullptr;
        result = ebpf_api_elf_verify_program_from_file(
            file,
            "sample_ext",
            "test_program_entry",
            fail ? &EBPF_PROGRAM_TYPE_UNSPECIFIED : nullptr,
            EBPF_VERIFICATION_VERBOSITY_NORMAL,
            &report,
            &error_message,
            nullptr);
        ebpf_free_string(report);
        break;
    }
    }
    ebpf_free_string(error_message);
    REQUIRE((result != 0) == fail);
    REQUIRE(get_sync_device_handle() == handle);
    REQUIRE(handles.created == 0);
    REQUIRE(handles.closed == 0);
}

TEST_CASE("API termination closes retained sync device handle", "[device_handle]")
{
    uint32_t closed = 0;
    {
        _test_helper_end_to_end test_helper;
        test_helper.initialize();
        REQUIRE(get_sync_device_handle() != ebpf_handle_invalid);
        auto original_close = close_handle_handler;
        close_handle_handler = [&, original_close](HANDLE handle) {
            ++closed;
            return original_close(handle);
        };
    }
    // Termination closes both the current thread's sync handle and the shared async handle.
    REQUIRE(closed == 2);
}

TEST_CASE("RPC request cleanup releases sync device handle", "[device_handle]")
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();
    REQUIRE(get_sync_device_handle() != ebpf_handle_invalid);
    device_handle_tracker handles;

    ebpf_service_thread_local_cleanup();
    REQUIRE(handles.closed == 1);
    REQUIRE(handles.created == 0);
    ebpf_service_thread_local_cleanup();
    REQUIRE(handles.closed == 1);
    REQUIRE(get_sync_device_handle() != ebpf_handle_invalid);
    REQUIRE(handles.created == 1);
}
