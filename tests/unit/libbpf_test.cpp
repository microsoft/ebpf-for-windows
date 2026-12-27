// Copyright (c) eBPF for Windows contributors
// SPDX-License-Identifier: MIT

#include "api_internal.h"
#include "bpf/bpf.h"
#pragma warning(push)
#pragma warning(disable : 4200)
#include "bpf/libbpf.h"
#pragma warning(pop)
#include "capture_helper.hpp"
#include "catch_wrapper.hpp"
#include "common_tests.h"
#include "ebpf_platform.h"
#include "ebpf_protocol.h"
#include "ebpf_tracelog.h"
#include "helpers.h"
#include "libbpf_test_jit.h"
#include "mock.h"
#include "platform.h"
#include "program_helper.h"
#include "spec/vm_isa.hpp"
#include "test_helper.hpp"

#include <chrono>
#include <crtdbg.h>
#include <cstdlib>
#include <fstream>
#include <functional>
#include <memory>
#include <mutex>
#include <stop_token>
#include <thread>
#include <vector>

// Pulling in the prevail namespace to get the definitions in spec/vm_isa.hpp.
// See: https://github.com/vbpf/prevail/issues/876
using namespace prevail;

// libbpf.h uses enum types and generates the
// following warning whenever an enum type is used below:
// "The enum type 'bpf_attach_type' is unscoped.
// Prefer 'enum class' over 'enum'"
#pragma warning(disable : 26812)

// Set of all attach_types defined in ebpfcore. This must be updated any time a new bpf_attach_type is added.
static const std::set<bpf_attach_type> ebpf_core_attach_types = {
    BPF_ATTACH_TYPE_UNSPEC,
    BPF_ATTACH_TYPE_BIND,
    BPF_CGROUP_INET4_CONNECT,
    BPF_CGROUP_INET6_CONNECT,
    BPF_CGROUP_INET4_RECV_ACCEPT,
    BPF_CGROUP_INET6_RECV_ACCEPT,
    BPF_CGROUP_SOCK_OPS,
    BPF_ATTACH_TYPE_SAMPLE,
};

std::vector<uint8_t>
prepare_udp_packet(uint16_t udp_length, uint16_t ethernet_type);

void
test_libbpf_load_program(ebpf_execution_type_t execution_type)
{
    _test_helper_libbpf test_helper;
    test_helper.initialize();
    struct bpf_object* object;
    int program_fd;
    const char* file_name = execution_type == EBPF_EXECUTION_NATIVE ? "test_sample_ebpf_um.dll" : "test_sample_ebpf.o";
#pragma warning(suppress : 4996) // deprecated
    int result = bpf_prog_load_deprecated(file_name, BPF_PROG_TYPE_SAMPLE, &object, &program_fd);
    REQUIRE(result == 0);
    REQUIRE(object != nullptr);
    REQUIRE(program_fd != ebpf_fd_invalid);

    bpf_object__close(object);
}

DECLARE_JIT_TEST_CASES("libbpf load program", "[libbpf][deprecated]", test_libbpf_load_program);

void
test_libbpf_load_program_no_programs(ebpf_execution_type_t execution_type)
{
    _test_helper_libbpf test_helper;
    test_helper.initialize();
    struct bpf_object* object;
    int program_fd;
    const char* file_name = execution_type == EBPF_EXECUTION_NATIVE ? "empty_um.dll" : "empty.o";
#pragma warning(suppress : 4996) // deprecated
    int result = bpf_prog_load_deprecated(file_name, BPF_PROG_TYPE_SAMPLE, &object, &program_fd);
    REQUIRE(result == -ENOENT);
    REQUIRE(errno == ENOENT);
    REQUIRE(object == nullptr);
}

DECLARE_ALL_TEST_CASES(
    "libbpf load program with no programs", "[libbpf][deprecated]", test_libbpf_load_program_no_programs);

void
test_libbpf_prog_test_run(ebpf_execution_type_t execution_type)
{
    _test_helper_libbpf test_helper;
    test_helper.initialize();
    struct bpf_object* object;
    int program_fd;
    const char* file_name = execution_type == EBPF_EXECUTION_NATIVE ? "test_sample_ebpf_um.dll" : "test_sample_ebpf.o";
#pragma warning(suppress : 4996) // deprecated
    int result = bpf_prog_load_deprecated(file_name, BPF_PROG_TYPE_SAMPLE, &object, &program_fd);
    REQUIRE(result == 0);
    REQUIRE(object != nullptr);
    REQUIRE(program_fd != ebpf_fd_invalid);

    bpf_test_run_opts opts = {};
    sample_program_context_t in_ctx{0};
    sample_program_context_t out_ctx{0};
    opts.repeat = 10;
    opts.ctx_in = reinterpret_cast<uint8_t*>(&in_ctx);
    opts.ctx_size_in = sizeof(in_ctx);
    opts.ctx_out = reinterpret_cast<uint8_t*>(&out_ctx);
    opts.ctx_size_out = sizeof(out_ctx);

    REQUIRE(bpf_prog_test_run_opts(program_fd, &opts) == 0);

    REQUIRE(opts.duration > 0);

    // Negative tests.

    // Bad fd.
    REQUIRE(bpf_prog_test_run_opts(nonexistent_fd, &opts) == -EINVAL);

    // NULL context.
    opts.ctx_in = nullptr;
    opts.ctx_size_in = 0;
    REQUIRE(bpf_prog_test_run_opts(program_fd, &opts) == -EINVAL);

    // Zero length context.
    opts.ctx_in = reinterpret_cast<uint8_t*>(&in_ctx);
    opts.ctx_size_in = 0;
    REQUIRE(bpf_prog_test_run_opts(program_fd, &opts) == -EINVAL);

    // Context out is too small.
    std::vector<uint8_t> small_context(1);
    opts.ctx_in = reinterpret_cast<uint8_t*>(&in_ctx);
    opts.ctx_size_in = sizeof(in_ctx);
    opts.ctx_out = small_context.data();
    opts.ctx_size_out = static_cast<uint32_t>(small_context.size());
    REQUIRE(bpf_prog_test_run_opts(program_fd, &opts) == -EOTHER);

    // Context in, null context out.
    opts.ctx_in = reinterpret_cast<uint8_t*>(&in_ctx);
    opts.ctx_size_in = sizeof(in_ctx);
    opts.ctx_out = nullptr;
    opts.ctx_size_out = 0;
    REQUIRE(bpf_prog_test_run_opts(program_fd, &opts) == -EOTHER);

    // No context in, Context out.
    std::vector<uint8_t> context_out(1024);
    opts.ctx_in = nullptr;
    opts.ctx_size_in = 0;
    opts.ctx_out = reinterpret_cast<uint8_t*>(&out_ctx);
    opts.ctx_size_out = sizeof(out_ctx);
    REQUIRE(bpf_prog_test_run_opts(program_fd, &opts) == -EINVAL);
    REQUIRE(opts.ctx_size_out == sizeof(sample_program_context_t));

    // With bpf syscall.
    bpf_attr attr = {};
    attr.test.prog_fd = program_fd;
    attr.test.repeat = 1000;
    attr.test.data_in = reinterpret_cast<uint64_t>(nullptr);
    attr.test.data_out = reinterpret_cast<uint64_t>(nullptr);
    attr.test.data_size_in = 0;
    attr.test.data_size_out = 0;
    attr.test.ctx_in = reinterpret_cast<uint64_t>(&in_ctx);
    attr.test.ctx_size_in = sizeof(in_ctx);
    attr.test.ctx_out = reinterpret_cast<uint64_t>(&out_ctx);
    attr.test.ctx_size_out = sizeof(out_ctx);
    REQUIRE(bpf(BPF_PROG_TEST_RUN, &attr, sizeof(attr)) == 0);
    REQUIRE(attr.test.ctx_size_out == sizeof(sample_program_context_t));
    REQUIRE(attr.test.duration > 0);

    bpf_object__close(object);
}

DECLARE_JIT_TEST_CASES("libbpf prog test run", "[libbpf][deprecated]", test_libbpf_prog_test_run);

TEST_CASE("empty bpf_load_program", "[libbpf][deprecated]")
{
    _test_helper_libbpf test_helper;
    test_helper.initialize();

    // An empty set of instructions is invalid.
#pragma warning(suppress : 4996) // deprecated
    int program_fd = bpf_load_program(BPF_PROG_TYPE_SAMPLE, nullptr, 0, nullptr, 0, nullptr, 0);
    REQUIRE(program_fd < 0);
    REQUIRE(errno == EINVAL);
}

TEST_CASE("empty bpf_prog_load", "[libbpf]")
{
    _test_helper_libbpf test_helper;
    test_helper.initialize();

    // An empty set of instructions is invalid.
    int program_fd = bpf_prog_load(BPF_PROG_TYPE_SAMPLE, "name", "license", nullptr, 0, nullptr);
    REQUIRE(program_fd < 0);
    REQUIRE(errno == EINVAL);
}

TEST_CASE("too big bpf_prog_load", "[libbpf]")
{
    _test_helper_libbpf test_helper;
    test_helper.initialize();

    // An empty set of instructions is invalid.
    int program_fd = bpf_prog_load(BPF_PROG_TYPE_SAMPLE, "name", "license", nullptr, UINT32_MAX, nullptr);
    REQUIRE(program_fd < 0);
    REQUIRE(errno == EINVAL);
}

TEST_CASE("invalid bpf_load_program", "[libbpf][deprecated]")
{
    _test_helper_libbpf test_helper;
    test_helper.initialize();

    // Try with an invalid set of instructions.
    prevail::EbpfInst instructions[] = {
        {INST_OP_EXIT}, // return r0
    };

    // Try to load and verify the eBPF program.
    char log_buffer[1024];
#pragma warning(suppress : 4996) // deprecated
    int program_fd = bpf_load_program(
        BPF_PROG_TYPE_SAMPLE,
        (struct bpf_insn*)instructions,
        _countof(instructions),
        nullptr,
        0,
        log_buffer,
        sizeof(log_buffer));
    REQUIRE(program_fd < 0);
    test_invalid_bpf_action(log_buffer);
}

TEST_CASE("invalid bpf_prog_load", "[libbpf]")
{
    _test_helper_libbpf test_helper;
    test_helper.initialize();

    // Try with an invalid set of instructions.
    prevail::EbpfInst instructions[] = {
        {INST_OP_EXIT}, // return r0
    };

    // Try to load and verify the eBPF program.
    char log_buffer[1024] = "";
    struct bpf_prog_load_opts opts = {.sz = sizeof(opts), .log_size = sizeof(log_buffer), .log_buf = log_buffer};
    int program_fd = bpf_prog_load(
        BPF_PROG_TYPE_SAMPLE, "name", "license", (struct bpf_insn*)instructions, _countof(instructions), &opts);
    REQUIRE(program_fd < 0);
    test_invalid_bpf_action(log_buffer);
}

TEST_CASE("invalid bpf_load_program - wrong type", "[libbpf][deprecated]")
{
    _test_helper_libbpf test_helper;
    test_helper.initialize();

    // Try with a valid set of instructions.
    prevail::EbpfInst instructions[] = {
        {0xb7, R0_RETURN_VALUE, 0}, // r0 = 0
        {INST_OP_EXIT},             // return r0
    };

    // Load and verify the eBPF program.
#pragma warning(suppress : 4996) // deprecated
    int program_fd = bpf_load_program(
        (bpf_prog_type)-1, (struct bpf_insn*)instructions, _countof(instructions), nullptr, 0, nullptr, 0);
    REQUIRE(program_fd < 0);
    REQUIRE(errno == EINVAL);
}

TEST_CASE("invalid bpf_prog_load - wrong type", "[libbpf]")
{
    _test_helper_libbpf test_helper;
    test_helper.initialize();

    // Try with a valid set of instructions.
    prevail::EbpfInst instructions[] = {
        {0xb7, R0_RETURN_VALUE, 0}, // r0 = 0
        {INST_OP_EXIT},             // return r0
    };

    // Load and verify the eBPF program.
    int program_fd = bpf_prog_load(
        (bpf_prog_type)-1, "name", "license", (struct bpf_insn*)instructions, _countof(instructions), nullptr);
    REQUIRE(program_fd < 0);
    REQUIRE(errno == EINVAL);
}

static void
_test_libbpf_program(ebpf_execution_type_t execution_type)
{
    _test_helper_libbpf test_helper;
    test_helper.initialize();

    const char* file_name =
        (execution_type == EBPF_EXECUTION_NATIVE ? "test_sample_ebpf_um.dll" : "test_sample_ebpf.o");
    struct bpf_object* object = bpf_object__open(file_name);
    REQUIRE(object != nullptr);
    // Load the program(s).
    REQUIRE(bpf_object__load(object) == 0);

    const char* name = bpf_object__name(object);
    REQUIRE(strcmp(name, file_name) == 0);

    struct bpf_program* program = bpf_object__find_program_by_name(object, "test_program_entry");
    REQUIRE(program != nullptr);

    errno = 0;
    REQUIRE(bpf_object__find_program_by_name(object, "not_a_valid_name") == NULL);
    REQUIRE(errno == ENOENT);

    // Testing invalid map name.
    errno = 0;
    REQUIRE(bpf_object__find_map_by_name(object, "not_a_valid_map") == NULL);
    REQUIRE(errno == ENOENT);

    name = bpf_program__section_name(program);
    REQUIRE(strcmp(name, "sample_ext") == 0);

    name = bpf_program__name(program);
    REQUIRE(strcmp(name, "test_program_entry") == 0);

    int fd2 = bpf_program__fd(program);
    REQUIRE(fd2 != ebpf_fd_invalid);

    size_t size = bpf_program__insn_cnt(program);
    if (execution_type == EBPF_EXECUTION_NATIVE) {
        // Native modules don't contain eBPF bytecode.
        REQUIRE(size == 0);
    } else {
        REQUIRE(size == 40);
    }

#pragma warning(suppress : 4996) // deprecated
    size = bpf_program__size(program);
    if (execution_type == EBPF_EXECUTION_NATIVE) {
        // Native modules don't contain eBPF bytecode.
        REQUIRE(size == 0);
    } else {
        REQUIRE(size == 320);
    }

    REQUIRE(bpf_object__next_program(object, program) == nullptr);
    REQUIRE(bpf_object__prev_program(object, program) == nullptr);
    REQUIRE(bpf_object__next_program(object, nullptr) == program);
    REQUIRE(bpf_object__prev_program(object, nullptr) == program);

    bpf_object__close(object);
}

DECLARE_ALL_TEST_CASES("libbpf program", "[libbpf]", _test_libbpf_program);

static void
_test_libbpf_subprogram(ebpf_execution_type_t execution_type)
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();
    program_info_provider_t sample_program_info;
    REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);

    const char* file_name =
        (execution_type == EBPF_EXECUTION_NATIVE ? "bpf2bpf_loop_um.dll" : "bpf2bpf_loop.o");
    struct bpf_object* object = bpf_object__open(file_name);
    REQUIRE(object != nullptr);

    // Test bpf_object__find_program_by_name().
    REQUIRE(bpf_object__find_program_by_name(object, "increment") == nullptr);
    REQUIRE(bpf_object__find_program_by_name(object, "stack_frame_test") == nullptr);
    struct bpf_program* loop_program = bpf_object__find_program_by_name(object, "caller_with_loop");
    REQUIRE(loop_program != nullptr);
    struct bpf_program* stack_program = bpf_object__find_program_by_name(object, "stack_frame_test_entry");
    REQUIRE(stack_program != nullptr);

    // Test bpf_object__next_program().
    REQUIRE(bpf_object__next_program(object, nullptr) == loop_program);
    REQUIRE(bpf_object__next_program(object, loop_program) == stack_program);
    REQUIRE(bpf_object__next_program(object, stack_program) == nullptr);

    // Test bpf_object__prev_program().
    REQUIRE(bpf_object__prev_program(object, nullptr) == stack_program);
    REQUIRE(bpf_object__prev_program(object, stack_program) == loop_program);
    REQUIRE(bpf_object__prev_program(object, loop_program) == nullptr);

    // Load the program.
    REQUIRE(bpf_object__load(object) == 0);

    bpf_object__close(object);
}

DECLARE_ALL_TEST_CASES("libbpf subprogram", "[libbpf]", _test_libbpf_subprogram);

static void
_test_program_autoload(ebpf_execution_type_t execution_type)
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();
    program_info_provider_t sample_program_info;
    REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);

    const char* file_name =
        (execution_type == EBPF_EXECUTION_NATIVE ? "tail_call_same_section_um.dll" : "tail_call_same_section.o");
    struct bpf_object* object = bpf_object__open(file_name);
    REQUIRE(object != nullptr);
    struct bpf_program* caller = bpf_object__find_program_by_name(object, "caller");
    REQUIRE(caller != nullptr);
    int caller_fd = bpf_program__fd(const_cast<const bpf_program*>(caller));
    REQUIRE(caller_fd == ebpf_fd_invalid);
    struct bpf_program* callee = bpf_object__find_program_by_name(object, "callee");
    REQUIRE(callee != nullptr);
    int callee_fd = bpf_program__fd(const_cast<const bpf_program*>(callee));
    REQUIRE(callee_fd == ebpf_fd_invalid);

    // Check initial autoload values.
    REQUIRE(bpf_program__autoload(caller) == true);
    REQUIRE(bpf_program__autoload(callee) == true);

    // Update an autoload value.
    REQUIRE(bpf_program__set_autoload(caller, false) == 0);
    REQUIRE(bpf_program__autoload(caller) == false);
    REQUIRE(bpf_program__autoload(callee) == true);

    // Load the program(s).
    REQUIRE(bpf_object__load(object) == 0);

    // Verify what programs were loaded.
    caller_fd = bpf_program__fd(const_cast<const bpf_program*>(caller));
    REQUIRE(caller_fd == ebpf_fd_invalid);
    callee_fd = bpf_program__fd(const_cast<const bpf_program*>(callee));
    REQUIRE(callee_fd > 0);

    // Verify we cannot change autoload values after loading.
    int error = bpf_program__set_autoload(caller, false);
    REQUIRE(error < 0);
    REQUIRE(errno == EINVAL);
    error = bpf_program__set_autoload(caller, true);
    REQUIRE(error < 0);
    REQUIRE(errno == EINVAL);
    error = bpf_program__set_autoload(callee, false);
    REQUIRE(error < 0);
    REQUIRE(errno == EINVAL);
    error = bpf_program__set_autoload(callee, true);
    REQUIRE(error < 0);
    REQUIRE(errno == EINVAL);

    bpf_object__close(object);
}

DECLARE_ALL_TEST_CASES("libbpf program autoload", "[libbpf]", _test_program_autoload);

static void
_test_libbpf_program_pinning(ebpf_execution_type_t execution_type)
{
    _test_helper_libbpf test_helper;
    test_helper.initialize();
    const char* pin_path = "\\temp\\test";
    const char* bad_pin_path = "\\bad\\path";

    const char* file_name =
        (execution_type == EBPF_EXECUTION_NATIVE ? "test_sample_ebpf_um.dll" : "test_sample_ebpf.o");
    struct bpf_object* object = bpf_object__open(file_name);
    REQUIRE(object != nullptr);

    // Load the program(s).
    REQUIRE(bpf_object__load(object) == 0);

    struct bpf_program* program = bpf_object__find_program_by_name(object, "test_program_entry");
    REQUIRE(program != nullptr);

    // Try to pin the program.
    int result = bpf_program__pin(program, pin_path);
    REQUIRE(result == 0);

    // Make sure a duplicate pin fails.
    result = bpf_program__pin(program, pin_path);
    REQUIRE(result < 0);
    REQUIRE(errno == EEXIST);

    // Test bpf_obj_get() to return the fd and correctly set 'errno'.
    fd_t obj_fd = bpf_obj_get(pin_path);
    REQUIRE(obj_fd != ebpf_fd_invalid);
    REQUIRE(errno == EEXIST);
    obj_fd = bpf_obj_get(bad_pin_path);
    REQUIRE(obj_fd == -ENOENT);
    REQUIRE(errno == ENOENT);

    result = bpf_program__unpin(program, pin_path);
    REQUIRE(result == 0);

    // Make sure a duplicate unpin fails.
    result = bpf_program__unpin(program, pin_path);
    REQUIRE(result < 0);
    REQUIRE(errno == ENOENT);

    // Try to pin all (1) programs in the object.
    result = bpf_object__pin_programs(object, pin_path);
    REQUIRE(result == 0);

    // Make sure a duplicate pin fails.
    REQUIRE(bpf_object__pin_programs(object, pin_path) < 0);
    REQUIRE(errno == EEXIST);

    result = bpf_object__unpin_programs(object, pin_path);
    REQUIRE(result == 0);

    // Try to pin all programs and maps in the object.
    result = bpf_object__pin(object, pin_path);
    REQUIRE(result == 0);

    // Make sure a duplicate pin fails.
    REQUIRE(bpf_object__pin_programs(object, pin_path) < 0);
    REQUIRE(errno == EEXIST);

    // There is no bpf_object__unpin API, so
    // we have to unpin programs and maps separately.
    result = bpf_object__unpin_programs(object, pin_path);
    REQUIRE(result == 0);

    result = bpf_object__unpin_maps(object, pin_path);
    REQUIRE(result == 0);

    bpf_object__close(object);
}

DECLARE_ALL_TEST_CASES("libbpf program pinning", "[libbpf]", _test_libbpf_program_pinning);

static void
_test_libbpf_program_attach(ebpf_execution_type_t execution_type)
{
    _test_helper_libbpf test_helper;
    test_helper.initialize();

    const char* file_name =
        (execution_type == EBPF_EXECUTION_NATIVE ? "test_sample_ebpf_um.dll" : "test_sample_ebpf.o");
    struct bpf_object* object = bpf_object__open(file_name);
    REQUIRE(object != nullptr);

    struct bpf_program* program = bpf_object__find_program_by_name(object, "test_program_entry");
    REQUIRE(program != nullptr);

    // Based on the program type, verify that the/ default attach type is set correctly.
    enum bpf_attach_type type = bpf_program__get_expected_attach_type(program);
    REQUIRE(type == BPF_ATTACH_TYPE_SAMPLE);

    REQUIRE(bpf_program__set_expected_attach_type(program, BPF_ATTACH_TYPE_SAMPLE) == 0);

    type = bpf_program__get_expected_attach_type(program);
    REQUIRE(type == BPF_ATTACH_TYPE_SAMPLE);

    int result = bpf_object__load(object);
    REQUIRE(result == 0);

    bpf_link_ptr link(bpf_program__attach(program));
    REQUIRE(link != nullptr);

    int link_fd = bpf_link__fd(link.get());
    REQUIRE(link_fd >= 0);

    result = bpf_link_detach(link_fd);
    REQUIRE(result == 0);

    // Second detach is idempotent.
    result = bpf_link_detach(link_fd);
    REQUIRE(result == 0);

    result = bpf_link_detach(ebpf_handle_invalid);
    REQUIRE(result < 0);
    REQUIRE(errno == EBADF);

    result = bpf_link__destroy(link.release());
    REQUIRE(result == 0);

    bpf_object__close(object);
}

DECLARE_ALL_TEST_CASES("libbpf program attach", "[libbpf]", _test_libbpf_program_attach);

#define TEST_IFINDEX 17
// This is a set of tests which utilize the libbpf XDP APIs.
// The XDP extension is built outside of the ebpf-for-windows repo
// and therefore these APIs are expected to gracefully fail.
TEST_CASE("libbpf xdp negative", "[libbpf]")
{
    _test_helper_libbpf test_helper;
    test_helper.initialize();

    uint32_t program_id;
    REQUIRE(bpf_xdp_query_id(TEST_IFINDEX, 0, &program_id) < 0);

    REQUIRE(bpf_xdp_attach(TEST_IFINDEX, 0, 0, nullptr) < 0);

    REQUIRE(bpf_xdp_detach(TEST_IFINDEX, 0, nullptr) == 0);

#pragma warning(suppress : 4996) // deprecated
    REQUIRE(bpf_set_link_xdp_fd(TEST_IFINDEX, 0, 0) < 0);

#pragma warning(suppress : 4996) // deprecated
    REQUIRE(bpf_program__attach_xdp(nullptr, TEST_IFINDEX) == nullptr);
}

void
test_xdp_ifindex(uint32_t ifindex, int program_fd[2], bpf_prog_info program_info[2])
{
    // Verify there's no program attached to the specified ifindex.
    uint32_t program_id;
    REQUIRE(bpf_xdp_query_id(ifindex, 0, &program_id) < 0);
    REQUIRE(errno == ENOENT);

    // Attach the first program to the specified ifindex.
    REQUIRE(bpf_xdp_attach(ifindex, program_fd[0], 0, nullptr) == 0);
    REQUIRE(bpf_xdp_query_id(ifindex, 0, &program_id) == 0);
    REQUIRE(program_id == program_info[0].id);

    // Replace it with the second program.
    REQUIRE(bpf_xdp_attach(ifindex, program_fd[1], XDP_FLAGS_REPLACE, nullptr) == 0);
    REQUIRE(bpf_xdp_query_id(ifindex, 0, &program_id) == 0);
    REQUIRE(program_id == program_info[1].id);

    // Detach the second program.
    REQUIRE(bpf_xdp_detach(ifindex, XDP_FLAGS_REPLACE, nullptr) == 0);

    // Verify there's no program attached to this ifindex.
    REQUIRE(bpf_xdp_query_id(ifindex, 0, &program_id) < 0);
    REQUIRE(errno == ENOENT);
}

static void
_test_bpf_set_link_xdp_fd(ebpf_execution_type_t execution_type)
{
    _test_helper_libbpf test_helper;
    test_helper.initialize();

    struct bpf_object* object[2];
    struct bpf_program* program[2];
    int program_fd[2];
    bpf_prog_info program_info[2] = {};

    const char* file_name = (execution_type == EBPF_EXECUTION_NATIVE ? "droppacket_um.dll" : "droppacket.o");
    for (int i = 0; i < 2; i++) {
        object[i] = bpf_object__open(file_name);
        REQUIRE(object[i] != nullptr);
        // Load the program(s).
        REQUIRE(bpf_object__load(object[i]) == 0);

        program[i] = bpf_object__find_program_by_name(object[i], "DropPacket");
        REQUIRE(program[i] != nullptr);
        program_fd[i] = bpf_program__fd(const_cast<const bpf_program*>(program[i]));

        uint32_t program_info_size = sizeof(program_info[i]);
        REQUIRE(bpf_obj_get_info_by_fd(program_fd[i], &program_info[i], &program_info_size) == 0);
    }

    test_xdp_ifindex(TEST_IFINDEX, program_fd, program_info);
    test_xdp_ifindex(0, program_fd, program_info);

    bpf_object__close(object[0]);
    bpf_object__close(object[1]);
}

DECLARE_ALL_TEST_CASES("bpf_set_link_xdp_fd", "[libbpf]", _test_bpf_set_link_xdp_fd);

static void
_test_libbpf_map(ebpf_execution_type_t execution_type)
{
    _test_helper_libbpf test_helper;
    test_helper.initialize();
    std::vector<std::string> expected_map_names = {
        "HASH_map",
        "PERCPU_HASH_map",
        "ARRAY_map",
        "PERCPU_ARRAY_map",
        "LRU_HASH_map",
        "LRU_PERCPU_HASH_map",
        "QUEUE_map",
        "STACK_map"};
    std::vector<bpf_map_type> expected_map_types = {
        BPF_MAP_TYPE_HASH,
        BPF_MAP_TYPE_PERCPU_HASH,
        BPF_MAP_TYPE_ARRAY,
        BPF_MAP_TYPE_PERCPU_ARRAY,
        BPF_MAP_TYPE_LRU_HASH,
        BPF_MAP_TYPE_LRU_PERCPU_HASH,
        BPF_MAP_TYPE_QUEUE,
        BPF_MAP_TYPE_STACK};
    std::vector<struct bpf_map*> maps;

    const char* file_name = (execution_type == EBPF_EXECUTION_NATIVE ? "map_um.dll" : "map.o");
    struct bpf_object* object = bpf_object__open(file_name);
    REQUIRE(object != nullptr);

    struct bpf_program* program = bpf_object__find_program_by_name(object, "test_maps");
    REQUIRE(program != nullptr);

    // Load the program(s).
    REQUIRE(bpf_object__load(object) == 0);

    // Find all maps.
    struct bpf_map* map = nullptr;
    bpf_object__for_each_map(map, object) { maps.push_back(map); };

    REQUIRE(maps.size() == expected_map_names.size());

    // Get the first map.
    map = bpf_object__next_map(object, nullptr);
    REQUIRE(map != nullptr);

    // Verify that there are no maps before this.
    REQUIRE(bpf_object__prev_map(object, map) == nullptr);

    // Get the next map.
    struct bpf_map* map2 = bpf_object__next_map(object, map);
    REQUIRE(map2 != nullptr);
    REQUIRE(bpf_object__prev_map(object, map2) == map);

    // Verify that there are no other maps after the last map.
    REQUIRE(bpf_object__next_map(object, maps.back()) == nullptr);

    // Verify the map names, types, key size, value size, max entries, and flags.
    for (size_t i = 0; i < maps.size(); i++) {
        REQUIRE(bpf_map__name(maps[i]) == expected_map_names[i]);
        REQUIRE(bpf_map__type(maps[i]) == expected_map_types[i]);

        if (expected_map_types[i] == BPF_MAP_TYPE_QUEUE || expected_map_types[i] == BPF_MAP_TYPE_STACK) {
            REQUIRE(bpf_map__key_size(maps[i]) == 0);
        } else {
            REQUIRE(bpf_map__key_size(maps[i]) == 4);
        }

        REQUIRE(bpf_map__value_size(maps[i]) == 4);
        REQUIRE(bpf_map__max_entries(maps[i]) == 10);
    }

    int map_fd = bpf_map__fd(maps[2]);
    REQUIRE(map_fd > 0);

    uint64_t value = 0;
    uint32_t index = bpf_map__max_entries(maps[2]) + 10; // Past end of array.

    int result = bpf_map_lookup_elem(map_fd, &index, &value);
    REQUIRE(result < 0);
    REQUIRE(errno == ENOENT);

    // Wrong fd type.
    int program_fd = bpf_program__fd(const_cast<const bpf_program*>(program));
    result = bpf_map_lookup_elem(program_fd, &index, &value);
    REQUIRE(result < 0);
    REQUIRE(errno == EINVAL);

    // Invalid fd.
    result = bpf_map_lookup_elem(nonexistent_fd, &index, &value);
    REQUIRE(result < 0);
    REQUIRE(errno == EBADF);

    result = bpf_map_lookup_elem(-1, &index, &value);
    REQUIRE(result < 0);
    REQUIRE(errno == EBADF);

    // NULL key.
    result = bpf_map_lookup_elem(map_fd, NULL, &value);
    REQUIRE(result < 0);
    REQUIRE(errno == EFAULT);

    // Invalid key.
    result = bpf_map_delete_elem(map_fd, &index);
    REQUIRE(result < 0);
    REQUIRE(errno == EINVAL);

    // Wrong fd type.
    result = bpf_map_delete_elem(program_fd, &index);
    REQUIRE(result < 0);
    REQUIRE(errno == EINVAL);

    // Invalid fd.
    result = bpf_map_delete_elem(nonexistent_fd, &index);
    REQUIRE(result < 0);
    REQUIRE(errno == EBADF);

    // NULL key.
    result = bpf_map_update_elem(map_fd, NULL, &value, 0);
    REQUIRE(result < 0);
    REQUIRE(errno == EFAULT);

    // Invalid key.
    result = bpf_map_update_elem(map_fd, &index, &value, 0);
    REQUIRE(result < 0);
    REQUIRE(errno == EINVAL);

    index = 0;
    // Invalid fd.
    result = bpf_map_update_elem(nonexistent_fd, &index, &value, 0);
    REQUIRE(result < 0);
    REQUIRE(errno == EBADF);

    result = bpf_map_update_elem(-1, &index, &value, 0);
    REQUIRE(result < 0);
    REQUIRE(errno == EBADF);

    // Wrong fd type.
    result = bpf_map_update_elem(program_fd, &index, &value, 0);
    REQUIRE(result < 0);
    REQUIRE(errno == EINVAL);

    REQUIRE(bpf_map_lookup_elem(map_fd, &index, &value) == 0);
    REQUIRE(value == 0);

    REQUIRE(bpf_map_delete_elem(map_fd, &index) == 0);

    value = 12345;
    REQUIRE(bpf_map_update_elem(map_fd, &index, &value, 0) == 0);

    // Wrong flags.
    result = bpf_map_update_elem(map_fd, &index, &value, UINT64_MAX);
    REQUIRE(result < 0);
    REQUIRE(errno == EINVAL);

    value = 0;
    REQUIRE(bpf_map_lookup_elem(map_fd, &index, &value) == 0);
    REQUIRE(value == 12345);

    REQUIRE(bpf_map_delete_elem(map_fd, &index) == 0);

    REQUIRE(bpf_map_lookup_elem(map_fd, &index, &value) == 0);
    REQUIRE(value == 0);

    // Query value from per-CPUs maps.
    for (size_t i = 0; i < expected_map_names.size(); i++) {
        if (expected_map_names[i].find("PERCPU") == std::string::npos) {
            continue;
        };
        std::vector<uint8_t> per_cpu_value(
            EBPF_PAD_8(bpf_map__value_size(maps[i])) * static_cast<size_t>(libbpf_num_possible_cpus()));
        REQUIRE(bpf_map_update_elem(bpf_map__fd(maps[i]), &index, per_cpu_value.data(), 0) == 0);
        REQUIRE(bpf_map_lookup_elem(bpf_map__fd(maps[i]), &index, per_cpu_value.data()) == 0);
    }

    // Invalid map type.
    result = bpf_map_create(BPF_MAP_TYPE_UNSPEC, "BPF_MAP_TYPE_UNSPEC", 1, 1, 1, NULL);
    REQUIRE(result < 0);
    REQUIRE(errno == ENOTSUP);

    // Invalid key size.
    result = bpf_map_create(BPF_MAP_TYPE_HASH, "no_key", 0, 1, 1, NULL);
    REQUIRE(result < 0);
    REQUIRE(errno == EINVAL);

    // Invalid value size.
    result = bpf_map_create(BPF_MAP_TYPE_HASH, "no_value", 1, 0, 1, NULL);
    REQUIRE(result < 0);
    REQUIRE(errno == EINVAL);

    // Invalid entry count.
    result = bpf_map_create(BPF_MAP_TYPE_HASH, "no_entries", 1, 1, 0, NULL);
    REQUIRE(result < 0);
    REQUIRE(errno == EINVAL);

    // Invalid options - bad inner_map_fd.
    bpf_map_create_opts opts{
        sizeof(opts),         // sz
        0,                    // btf_fd
        0,                    // btf_key_type_id
        0,                    // btf_value_type_id
        0,                    // btf_vmlinux_value_type_id
        (uint32_t)program_fd, // inner_map_fd
        0,                    // map_flags
        0,                    // map_extra
        0,                    // numa_node
        0,                    // map_ifindex
    };
    result = bpf_map_create(BPF_MAP_TYPE_HASH_OF_MAPS, "bad_opts", 1, 1, 1, &opts);
    REQUIRE(result < 0);
    REQUIRE(errno == EINVAL);

    // Invalid options - bad flags.
    opts = {
        sizeof(opts), // sz
        0,            // btf_fd
        0,            // btf_key_type_id
        0,            // btf_value_type_id
        0,            // btf_vmlinux_value_type_id
        0,            // inner_map_fd
        UINT32_MAX,   // map_flags
        0,            // map_extra
        0,            // numa_node
        0,            // map_ifindex
    };
    result = bpf_map_create(BPF_MAP_TYPE_HASH_OF_MAPS, "bad_opts", 1, 1, 1, &opts);
    REQUIRE(result < 0);
    REQUIRE(errno == EINVAL);

    // Invalid fd.
    result = bpf_map_get_next_key(nonexistent_fd, NULL, &value);
    REQUIRE(result < 0);
    REQUIRE(errno == EBADF);

    // FD not a map.
    result = bpf_map_get_next_key(program_fd, NULL, &value);
    REQUIRE(result < 0);
    REQUIRE(errno == EINVAL);

    // next_key is NULL.
    result = bpf_map_get_next_key(map_fd, NULL, NULL);
    REQUIRE(result < 0);
    REQUIRE(errno == EFAULT);

    bpf_object__close(object);
}

DECLARE_ALL_TEST_CASES("libbpf map", "[libbpf]", _test_libbpf_map);

static void
_test_map_max_entries_program(
    ebpf_execution_type_t execution_type,
    bool no_max_entries,
    const char* object_name_override = nullptr,
    const char* program_name_override = nullptr,
    const char* map_name_override = nullptr)
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();

    single_instance_hook_t hook(EBPF_PROGRAM_TYPE_SAMPLE, EBPF_ATTACH_TYPE_SAMPLE);
    REQUIRE(hook.initialize() == EBPF_SUCCESS);
    program_info_provider_t sample_program_info;
    REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);

    const char* object_name =
        object_name_override ? object_name_override : (no_max_entries ? "map_no_max_entries" : "map_max_entries");
    std::string file_name = std::string(object_name) + (execution_type == EBPF_EXECUTION_NATIVE ? "_um.dll" : ".o");
    bpf_object_ptr object(bpf_object__open(file_name.c_str()));
    REQUIRE(object != nullptr);
    REQUIRE(ebpf_object_set_execution_type(object.get(), execution_type) == EBPF_SUCCESS);
    REQUIRE(bpf_object__load(object.get()) == 0);

    const char* program_name =
        program_name_override ? program_name_override : (no_max_entries ? "map_no_max_entries" : "map_max_entries");
    const char* map_name =
        map_name_override ? map_name_override : (no_max_entries ? "no_max_entries_map" : "max_entries_map");
    bpf_program* program = bpf_object__find_program_by_name(object.get(), program_name);
    REQUIRE(program != nullptr);
    bpf_map* map = bpf_object__find_map_by_name(object.get(), map_name);
    REQUIRE(map != nullptr);
    REQUIRE(bpf_map__max_entries(map) == 2);

    int map_fd = bpf_map__fd(map);
    REQUIRE(map_fd >= 0);
    bpf_map_info map_info{};
    uint32_t map_info_size = sizeof(map_info);
    REQUIRE(bpf_obj_get_info_by_fd(map_fd, &map_info, &map_info_size) == 0);
    REQUIRE(map_info.map_flags == (no_max_entries ? BPF_F_NO_MAX_ENTRIES : 0U));

    // Fill the map from user mode.
    for (uint32_t key = 0; key < bpf_map__max_entries(map); key++) {
        uint64_t value = (uint64_t)key * key;
        REQUIRE(bpf_map_update_elem(map_fd, &key, &value, BPF_ANY) == 0);
    }

    // A new key beyond max_entries succeeds only for the opted-in map.
    uint32_t user_key = bpf_map__max_entries(map);
    uint64_t user_value = (uint64_t)user_key * user_key;
    int update_result = bpf_map_update_elem(map_fd, &user_key, &user_value, BPF_ANY);
    REQUIRE((update_result == 0) == no_max_entries);
    uint64_t found_value = 0;
    int lookup_result = bpf_map_lookup_elem(map_fd, &user_key, &found_value);
    REQUIRE((lookup_result == 0) == no_max_entries);
    if (no_max_entries) {
        REQUIRE(found_value == user_value);
    }

    bpf_link_ptr link(bpf_program__attach(program));
    REQUIRE(link != nullptr);

    // The BPF program attempts to insert another distinct key beyond max_entries.
    INITIALIZE_SAMPLE_CONTEXT
    uint32_t program_key = bpf_map__max_entries(map) + 1;
    ctx->data_start = reinterpret_cast<uint8_t*>(&program_key);
    ctx->data_end = ctx->data_start + sizeof(program_key);
    uint32_t program_result = 0;
    REQUIRE(hook.fire(ctx, &program_result) == EBPF_SUCCESS);
    REQUIRE((program_result == 0) == no_max_entries);

    found_value = 0;
    lookup_result = bpf_map_lookup_elem(map_fd, &program_key, &found_value);
    REQUIRE((lookup_result == 0) == no_max_entries);
    if (no_max_entries) {
        REQUIRE(found_value == (uint64_t)program_key * program_key);
    }
}

static void
_test_map_no_max_entries_program(ebpf_execution_type_t execution_type)
{
    _test_map_max_entries_program(execution_type, true);
}

static void
_test_map_bounded_entries_program(ebpf_execution_type_t execution_type)
{
    _test_map_max_entries_program(execution_type, false);
}

static void
_test_legacy_map_no_max_entries_program(ebpf_execution_type_t execution_type)
{
    _test_map_max_entries_program(execution_type, true, "map_no_max_entries_legacy");
}

static void
_test_legacy_map_bounded_entries_program(ebpf_execution_type_t execution_type)
{
    _test_map_max_entries_program(execution_type, false, "map_max_entries_legacy");
}

static void
_test_legacy_map_compat_program(ebpf_execution_type_t execution_type)
{
    _test_map_max_entries_program(execution_type, false, "map_legacy_compat", "map_legacy_compat", "legacy_map");
}

DECLARE_JIT_TEST_CASES(
    "libbpf map no max entries program", "[libbpf][map_no_max_entries]", _test_map_no_max_entries_program);
DECLARE_JIT_TEST_CASES(
    "libbpf map bounded entries program", "[libbpf][map_no_max_entries]", _test_map_bounded_entries_program);
DECLARE_JIT_TEST_CASES(
    "libbpf legacy map no max entries program",
    "[libbpf][map_no_max_entries][legacy_map]",
    _test_legacy_map_no_max_entries_program);
DECLARE_JIT_TEST_CASES(
    "libbpf legacy map bounded entries program",
    "[libbpf][map_no_max_entries][legacy_map]",
    _test_legacy_map_bounded_entries_program);
DECLARE_JIT_TEST_CASES(
    "libbpf legacy 32-byte map definition",
    "[libbpf][map_no_max_entries][legacy_map]",
    _test_legacy_map_compat_program);

TEST_CASE("libbpf map_no_max_entries_flag", "[libbpf]")
{
    _test_helper_libbpf test_helper;
    test_helper.initialize();

    // Create hash map with BPF_F_NO_MAX_ENTRIES - should allow inserts beyond max_entries.
    uint32_t max_entries = 4;
    bpf_map_create_opts opts = {sizeof(opts)};
    opts.map_flags = BPF_F_NO_MAX_ENTRIES;
    int map_fd = bpf_map_create(BPF_MAP_TYPE_HASH, "unbounded", sizeof(uint32_t), sizeof(uint64_t), max_entries, &opts);
    REQUIRE(map_fd >= 0);

    // Fill the map to max_entries.
    for (uint32_t key = 0; key < max_entries; key++) {
        uint64_t value = static_cast<uint64_t>(key) * key;
        REQUIRE(bpf_map_update_elem(map_fd, &key, &value, 0) == 0);
    }

    // Insert beyond max_entries should succeed.
    uint32_t extra_key = max_entries;
    uint64_t extra_value = 0xdeadbeef;
    REQUIRE(bpf_map_update_elem(map_fd, &extra_key, &extra_value, 0) == 0);

    // Verify the extra entry.
    uint64_t lookup_value = 0;
    REQUIRE(bpf_map_lookup_elem(map_fd, &extra_key, &lookup_value) == 0);
    REQUIRE(lookup_value == 0xdeadbeef);

    Platform::_close(map_fd);

    // Create hash map WITHOUT the flag - should enforce max_entries.
    int bounded_fd =
        bpf_map_create(BPF_MAP_TYPE_HASH, "bounded", sizeof(uint32_t), sizeof(uint64_t), max_entries, NULL);
    REQUIRE(bounded_fd >= 0);

    // Fill the map.
    for (uint32_t key = 0; key < max_entries; key++) {
        uint64_t value = static_cast<uint64_t>(key) * key;
        REQUIRE(bpf_map_update_elem(bounded_fd, &key, &value, 0) == 0);
    }

    // Insert beyond max_entries should fail.
    extra_key = max_entries;
    REQUIRE(bpf_map_update_elem(bounded_fd, &extra_key, &extra_value, 0) < 0);

    Platform::_close(bounded_fd);

    // BPF_F_NO_MAX_ENTRIES on array maps should fail.
    opts.map_flags = BPF_F_NO_MAX_ENTRIES;
    int array_fd = bpf_map_create(BPF_MAP_TYPE_ARRAY, "bad_array", sizeof(uint32_t), sizeof(uint64_t), 10, &opts);
    REQUIRE(array_fd < 0);
}

TEST_CASE("libbpf inner map flag compatibility", "[libbpf][map_no_max_entries]")
{
    const auto outer_type = GENERATE(BPF_MAP_TYPE_ARRAY_OF_MAPS, BPF_MAP_TYPE_HASH_OF_MAPS);
    const uint32_t template_flags = GENERATE(0U, BPF_F_NO_MAX_ENTRIES);
    CAPTURE(outer_type, template_flags);

    _test_helper_libbpf test_helper;
    test_helper.initialize();

    bpf_map_create_opts inner_opts = {sizeof(inner_opts)};
    inner_opts.map_flags = template_flags;
    int template_fd = bpf_map_create(BPF_MAP_TYPE_HASH, "template", sizeof(uint32_t), sizeof(uint64_t), 2, &inner_opts);
    REQUIRE(template_fd >= 0);

    inner_opts.map_flags = template_flags ^ BPF_F_NO_MAX_ENTRIES;
    int mismatched_fd =
        bpf_map_create(BPF_MAP_TYPE_HASH, "mismatched", sizeof(uint32_t), sizeof(uint64_t), 2, &inner_opts);
    REQUIRE(mismatched_fd >= 0);

    bpf_map_create_opts outer_opts = {sizeof(outer_opts)};
    outer_opts.inner_map_fd = template_fd;
    int outer_fd = bpf_map_create(outer_type, "outer", sizeof(uint32_t), sizeof(uint32_t), 2, &outer_opts);
    REQUIRE(outer_fd >= 0);

    uint32_t key = 0;
    REQUIRE(bpf_map_update_elem(outer_fd, &key, &mismatched_fd, BPF_ANY) < 0);
    REQUIRE(bpf_map_update_elem(outer_fd, &key, &template_fd, BPF_ANY) == 0);

    bpf_map_info template_info = {};
    uint32_t info_size = sizeof(template_info);
    REQUIRE(bpf_obj_get_info_by_fd(template_fd, &template_info, &info_size) == 0);
    uint32_t inner_id = 0;
    REQUIRE(bpf_map_lookup_elem(outer_fd, &key, &inner_id) == 0);
    REQUIRE(inner_id == template_info.id);

    // A rejected replacement must leave the previously inserted map unchanged.
    REQUIRE(bpf_map_update_elem(outer_fd, &key, &mismatched_fd, BPF_EXIST) < 0);
    REQUIRE(bpf_map_lookup_elem(outer_fd, &key, &inner_id) == 0);
    REQUIRE(inner_id == template_info.id);
    REQUIRE(bpf_map_update_elem(outer_fd, &key, &template_fd, BPF_EXIST) == 0);

    Platform::_close(outer_fd);
    Platform::_close(mismatched_fd);
    Platform::_close(template_fd);
}

TEST_CASE("libbpf create queue", "[libbpf]")
{
    _test_helper_libbpf test_helper;
    test_helper.initialize();

    bpf_map_create_opts opts = {0};
    const uint32_t max_entries = 2;
    const uint32_t value_size = sizeof(uint32_t);
    int map_fd = bpf_map_create(BPF_MAP_TYPE_QUEUE, "MapName", sizeof(uint32_t), value_size, max_entries, &opts);
    REQUIRE(map_fd < 0);

    map_fd = bpf_map_create(BPF_MAP_TYPE_QUEUE, "MapName", 0, value_size, max_entries, &opts);
    REQUIRE(map_fd > 0);

    bpf_map_info info;
    uint32_t info_size = sizeof(info);
    REQUIRE(bpf_obj_get_info_by_fd(map_fd, &info, &info_size) == 0);

    REQUIRE(info.type == BPF_MAP_TYPE_QUEUE);
    REQUIRE(info.key_size == 0);
    REQUIRE(info.value_size == value_size);
    REQUIRE(info.max_entries == max_entries);
    REQUIRE(info.map_flags == 0);
    REQUIRE(info.inner_map_id == EBPF_ID_NONE);
    REQUIRE(info.pinned_path_count == 0);
    REQUIRE(info.id > 0);
    REQUIRE(strcmp(info.name, "MapName") == 0);

    uint32_t next_key;
    int err = bpf_map_get_next_key(map_fd, NULL, &next_key);
    REQUIRE(err == -ENOTSUP);

    // Push 2 elements.
    uint32_t value = 1;
    REQUIRE(bpf_map_update_elem(map_fd, nullptr, &value, 0) == 0);
    value = 2;
    REQUIRE(bpf_map_update_elem(map_fd, nullptr, &value, 0) == 0);

    // Pop elements.
    REQUIRE(bpf_map_lookup_elem(map_fd, nullptr, &value) == 0);
    REQUIRE(value == 1);
    REQUIRE(bpf_map_lookup_and_delete_elem(map_fd, nullptr, &value) == 0);
    REQUIRE(value == 1);
    REQUIRE(bpf_map_lookup_elem(map_fd, nullptr, &value) == 0);
    REQUIRE(value == 2);
    REQUIRE(bpf_map_lookup_and_delete_elem(map_fd, nullptr, &value) == 0);
    REQUIRE(value == 2);
    REQUIRE(bpf_map_lookup_elem(map_fd, nullptr, &value) == -ENOENT);
    REQUIRE(bpf_map_lookup_and_delete_elem(map_fd, nullptr, &value) == -ENOENT);

    Platform::_close(map_fd);
}

TEST_CASE("libbpf create ringbuf", "[libbpf]")
{
    _test_helper_libbpf test_helper;
    test_helper.initialize();

    bpf_map_create_opts opts = {0};
    const uint32_t max_entries = 128 * 1024;
    const uint32_t value_size = sizeof(uint32_t);

    // Wrong key and value size.
    int map_fd = bpf_map_create(BPF_MAP_TYPE_RINGBUF, "MapName", sizeof(uint32_t), value_size, max_entries, &opts);
    REQUIRE(map_fd < 0);

    // Max_entries too small.
    map_fd = bpf_map_create(BPF_MAP_TYPE_RINGBUF, "MapName", 0, 0, 1024, &opts);
    REQUIRE(map_fd < 0);

    map_fd = bpf_map_create(BPF_MAP_TYPE_RINGBUF, "MapName", 0, 0, max_entries, &opts);
    REQUIRE(map_fd > 0);

    bpf_map_info info;
    uint32_t info_size = sizeof(info);
    REQUIRE(bpf_obj_get_info_by_fd(map_fd, &info, &info_size) == 0);

    REQUIRE(info.type == BPF_MAP_TYPE_RINGBUF);
    REQUIRE(info.key_size == 0);
    REQUIRE(info.value_size == 0);
    REQUIRE(info.max_entries == max_entries);
    REQUIRE(info.map_flags == 0);
    REQUIRE(info.inner_map_id == EBPF_ID_NONE);
    REQUIRE(info.pinned_path_count == 0);
    REQUIRE(info.id > 0);
    REQUIRE(strcmp(info.name, "MapName") == 0);

    int key;
    int value;
    int result = bpf_map_lookup_elem(map_fd, &key, &value);
    REQUIRE(result < 0);
    REQUIRE(errno == EINVAL);
    result = bpf_map_update_elem(map_fd, &key, &value, 0);
    REQUIRE(result < 0);
    REQUIRE(errno == EINVAL);
    result = bpf_map_delete_elem(map_fd, &key);
    REQUIRE(result < 0);
    REQUIRE(errno == EINVAL);

    result = bpf_map_get_next_key(map_fd, &key, &value);
    REQUIRE(result < 0);
    REQUIRE(errno == ENOTSUP);

    Platform::_close(map_fd);
}

// Test helper for ring buffer callback.
struct ring_buffer_test_callback_context
{
    std::vector<std::vector<uint8_t>> received_records;
    int error_return = 0;
    bool should_stop = false;
    std::mutex mutex;

    void
    add_record(_In_ const void* data, size_t size)
    {
        std::lock_guard<std::mutex> lock(mutex);
        const uint8_t* bytes = static_cast<const uint8_t*>(data);
        received_records.emplace_back(bytes, bytes + size);
    }

    size_t
    get_record_count()
    {
        std::lock_guard<std::mutex> lock(mutex);
        return received_records.size();
    }

    void
    clear()
    {
        std::lock_guard<std::mutex> lock(mutex);
        received_records.clear();
    }
};

static int
ring_buffer_test_callback(_In_ void* ctx, _In_ void* data, size_t size)
{
    auto* context = static_cast<ring_buffer_test_callback_context*>(ctx);
    if (context->should_stop) {
        return -1; // Stop processing.
    }

    context->add_record(data, size);
    return context->error_return;
}

TEST_CASE("ring buffer Linux-compatible APIs", "[libbpf][ring_buffer]")
{
    _test_helper_libbpf test_helper;
    test_helper.initialize();

    // Create a ring buffer map.
    const uint32_t max_entries = 128 * 1024;
    int map_fd = bpf_map_create(BPF_MAP_TYPE_RINGBUF, "TestRingBuf", 0, 0, max_entries, nullptr);
    REQUIRE(map_fd > 0);

    ring_buffer_test_callback_context callback_context;

    SECTION("ring_buffer__new with null callback should fail")
    {
        struct ring_buffer* rb = ring_buffer__new(map_fd, nullptr, &callback_context, nullptr);
        REQUIRE(rb == nullptr);
        REQUIRE(errno == EINVAL);
    }

    SECTION("ring_buffer__new with invalid map_fd should fail")
    {
        struct ring_buffer* rb = ring_buffer__new(-1, ring_buffer_test_callback, &callback_context, nullptr);
        REQUIRE(rb == nullptr);
        REQUIRE(errno == EBADF);
    }

    SECTION("ring_buffer__new should create ring buffer manager")
    {
        struct ring_buffer* rb = ring_buffer__new(map_fd, ring_buffer_test_callback, &callback_context, nullptr);
        REQUIRE(rb != nullptr);

        // Test ring_buffer__poll with timeout 0 (non-blocking).
        int result = ring_buffer__poll(rb, 0);
        REQUIRE(result >= 0); // Should not error, but may be 0 records.

        // Test ring_buffer__consume.
        result = ring_buffer__consume(rb);
        REQUIRE(result >= 0); // Should not error, but may be 0 records.

        ring_buffer__free(rb);
    }

    SECTION("ring_buffer__add should add additional maps")
    {
        struct ring_buffer* rb = ring_buffer__new(map_fd, ring_buffer_test_callback, &callback_context, nullptr);
        REQUIRE(rb != nullptr);

        // Create another ring buffer map.
        int map_fd2 = bpf_map_create(BPF_MAP_TYPE_RINGBUF, "TestRingBuf2", 0, 0, max_entries, nullptr);
        REQUIRE(map_fd2 > 0);

        // Add the second map to the ring buffer manager.
        int result = ring_buffer__add(rb, map_fd2, ring_buffer_test_callback, &callback_context);
        REQUIRE(result == 0);

        // Test that polling works with multiple maps.
        result = ring_buffer__poll(rb, 0);
        REQUIRE(result >= 0);

        ring_buffer__free(rb);
        Platform::_close(map_fd2);
    }

    Platform::_close(map_fd);
}

TEST_CASE("ring buffer Windows-specific APIs", "[libbpf][ring_buffer]")
{
#pragma warning(push)
#pragma warning(disable : 4996) // deprecated
    _test_helper_libbpf test_helper;
    test_helper.initialize();

    // Create a ring buffer map.
    const uint32_t max_entries = 128 * 1024;
    int map_fd = bpf_map_create(BPF_MAP_TYPE_RINGBUF, "TestRingBuf", 0, 0, max_entries, nullptr);
    REQUIRE(map_fd > 0);

    ring_buffer_test_callback_context callback_context;

    SECTION("ebpf_ring_buffer__new with AUTO_CALLBACK flag")
    {
        ebpf_ring_buffer_opts ring_opts{.sz = sizeof(ring_opts), .flags = EBPF_RINGBUF_FLAG_AUTO_CALLBACK};

        struct ring_buffer* rb =
            ebpf_ring_buffer__new(map_fd, ring_buffer_test_callback, &callback_context, &ring_opts);
        REQUIRE(rb != nullptr);

        ring_buffer__free(rb);
    }

    SECTION("ring_buffer__poll on async mode should return ENOTSUP")
    {
        ebpf_ring_buffer_opts ring_opts{.sz = sizeof(ring_opts), .flags = EBPF_RINGBUF_FLAG_AUTO_CALLBACK};

        struct ring_buffer* rb =
            ebpf_ring_buffer__new(map_fd, ring_buffer_test_callback, &callback_context, &ring_opts);
        REQUIRE(rb != nullptr);

        int result = ring_buffer__poll(rb, 0);
        REQUIRE(result == -ENOTSUP);

        ring_buffer__free(rb);
    }

    SECTION("ring_buffer__consume on async mode should return ENOTSUP")
    {
        ebpf_ring_buffer_opts ring_opts{.sz = sizeof(ring_opts), .flags = EBPF_RINGBUF_FLAG_AUTO_CALLBACK};

        struct ring_buffer* rb =
            ebpf_ring_buffer__new(map_fd, ring_buffer_test_callback, &callback_context, &ring_opts);
        REQUIRE(rb != nullptr);

        int result = ring_buffer__consume(rb);
        REQUIRE(result == -ENOTSUP);

        ring_buffer__free(rb);
    }

    SECTION("ebpf_ring_buffer__new with default flags")
    {
        ebpf_ring_buffer_opts ring_opts = {.sz = sizeof(ring_opts), .flags = 0};

        struct ring_buffer* rb =
            ebpf_ring_buffer__new(map_fd, ring_buffer_test_callback, &callback_context, &ring_opts);
        REQUIRE(rb != nullptr);

        // Test Windows-specific poll function.
        int result = ring_buffer__poll(rb, 0);
        REQUIRE(result >= 0);

        // Test Windows-specific consume function.
        result = ring_buffer__consume(rb);
        REQUIRE(result >= 0);

        ring_buffer__free(rb);
    }

    SECTION("ebpf_ring_buffer__add should add additional maps")
    {
        ebpf_ring_buffer_opts ring_opts = {.sz = sizeof(ring_opts), .flags = 0};

        struct ring_buffer* rb =
            ebpf_ring_buffer__new(map_fd, ring_buffer_test_callback, &callback_context, &ring_opts);
        REQUIRE(rb != nullptr);

        // Create another ring buffer map.
        int map_fd2 = bpf_map_create(BPF_MAP_TYPE_RINGBUF, "TestRingBuf2", 0, 0, max_entries, nullptr);
        REQUIRE(map_fd2 > 0);

        // Add the second map to the ring buffer manager.
        int result = ring_buffer__add(rb, map_fd2, ring_buffer_test_callback, &callback_context);
        REQUIRE(result == 0);

        // Test that polling works with multiple maps.
        result = ring_buffer__poll(rb, 0);
        REQUIRE(result >= 0);

        ring_buffer__free(rb);
        Platform::_close(map_fd2);
    }

    Platform::_close(map_fd);
#pragma warning(pop)
}

TEST_CASE("ring buffer memory mapping APIs", "[libbpf][ring_buffer]")
{
    _test_helper_libbpf test_helper;
    test_helper.initialize();

    // Create a ring buffer map.
    const uint32_t max_entries = 128 * 1024;
    int map_fd = bpf_map_create(BPF_MAP_TYPE_RINGBUF, "TestRingBuf", 0, 0, max_entries, nullptr);
    REQUIRE(map_fd > 0);

    SECTION("ebpf_ring_buffer_map_map_buffer should map ring buffer memory")
    {
        void* consumer = nullptr;
        const void* producer = nullptr;
        const uint8_t* data = nullptr;
        size_t data_size = 0;

        ebpf_result_t result = ebpf_ring_buffer_map_map_buffer(map_fd, &consumer, &producer, &data, &data_size);
        REQUIRE(result == EBPF_SUCCESS);
        REQUIRE(consumer != nullptr);
        REQUIRE(producer != nullptr);
        REQUIRE(data != nullptr);
        REQUIRE(data_size > 0);

        // Test that we can read the producer/consumer offsets.
        auto* consumer_page = static_cast<volatile uint64_t*>(consumer);
        auto* producer_page = static_cast<const volatile uint64_t*>(producer);

        uint64_t consumer_offset = ReadULong64Acquire(consumer_page);
        uint64_t producer_offset = ReadULong64Acquire(producer_page);

        // Initial offsets should be 0.
        REQUIRE(consumer_offset == 0);
        REQUIRE(producer_offset == 0);

        // Clean up.
        result = ebpf_ring_buffer_map_unmap_buffer(map_fd, consumer, producer, data);
        REQUIRE(result == EBPF_SUCCESS);
    }

    SECTION("ebpf_ring_buffer_map_map_buffer should preserve region protections across repeated mappings")
    {
        void* consumer1 = nullptr;
        const void* producer1 = nullptr;
        const uint8_t* data1 = nullptr;
        size_t data_size1 = 0;
        void* consumer2 = nullptr;
        const void* producer2 = nullptr;
        const uint8_t* data2 = nullptr;
        size_t data_size2 = 0;
        MEMORY_BASIC_INFORMATION producer_info = {};
        MEMORY_BASIC_INFORMATION data_info = {};
        MEMORY_BASIC_INFORMATION producer_info2 = {};
        MEMORY_BASIC_INFORMATION data_info2 = {};

        REQUIRE(ebpf_ring_buffer_map_map_buffer(map_fd, &consumer1, &producer1, &data1, &data_size1) == EBPF_SUCCESS);
        REQUIRE(ebpf_ring_buffer_map_map_buffer(map_fd, &consumer2, &producer2, &data2, &data_size2) == EBPF_SUCCESS);

        REQUIRE(consumer1 != consumer2);
        REQUIRE(producer1 != producer2);
        REQUIRE(data1 != data2);
        REQUIRE(data_size1 == data_size2);

        REQUIRE(VirtualQuery(producer1, &producer_info, sizeof(producer_info)) == sizeof(producer_info));
        REQUIRE(VirtualQuery(data1, &data_info, sizeof(data_info)) == sizeof(data_info));
        REQUIRE(VirtualQuery(producer2, &producer_info2, sizeof(producer_info2)) == sizeof(producer_info2));
        REQUIRE(VirtualQuery(data2, &data_info2, sizeof(data_info2)) == sizeof(data_info2));
        REQUIRE((producer_info.Protect & PAGE_READONLY) == PAGE_READONLY);
        REQUIRE((data_info.Protect & PAGE_READONLY) == PAGE_READONLY);
        REQUIRE((producer_info2.Protect & PAGE_READONLY) == PAGE_READONLY);
        REQUIRE((data_info2.Protect & PAGE_READONLY) == PAGE_READONLY);

        REQUIRE(ebpf_ring_buffer_map_unmap_buffer(map_fd, consumer1, producer1, data1) == EBPF_SUCCESS);
        REQUIRE(ebpf_ring_buffer_map_unmap_buffer(map_fd, consumer2, producer2, data2) == EBPF_SUCCESS);
    }

    SECTION("ebpf_ring_buffer_map_map_buffer with invalid fd should fail")
    {
        void* consumer = nullptr;
        const void* producer = nullptr;
        const uint8_t* data = nullptr;
        size_t data_size = 0;

        ebpf_result_t result = ebpf_ring_buffer_map_map_buffer(-1, &consumer, &producer, &data, &data_size);
        REQUIRE(result != EBPF_SUCCESS);
    }

    SECTION("ebpf_map_set_wait_handle should set wait handle")
    {
        // Create a dummy event handle for testing.
        HANDLE event_handle = CreateEvent(nullptr, FALSE, FALSE, nullptr);
        REQUIRE(event_handle != nullptr);

        ebpf_result_t result = ebpf_map_set_wait_handle(map_fd, 0, reinterpret_cast<ebpf_handle_t>(event_handle));
        REQUIRE(result == EBPF_SUCCESS);

        CloseHandle(event_handle);
    }

    SECTION("ebpf_map_set_wait_handle with invalid fd should fail")
    {
        HANDLE event_handle = CreateEvent(nullptr, FALSE, FALSE, nullptr);
        REQUIRE(event_handle != nullptr);

        ebpf_result_t result = ebpf_map_set_wait_handle(-1, 0, reinterpret_cast<ebpf_handle_t>(event_handle));
        REQUIRE(result != EBPF_SUCCESS);

        CloseHandle(event_handle);
    }

    Platform::_close(map_fd);
}

TEST_CASE("ring buffer manager APIs", "[libbpf][ring_buffer]")
{
#pragma warning(push)
#pragma warning(disable : 4996) // deprecated
    _test_helper_libbpf test_helper;
    test_helper.initialize();

    // Create a ring buffer map.
    const uint32_t max_entries = 128 * 1024;
    int map_fd = bpf_map_create(BPF_MAP_TYPE_RINGBUF, "TestRingBuf", 0, 0, max_entries, nullptr);
    REQUIRE(map_fd > 0);

    ring_buffer_test_callback_context callback_context;

    SECTION("ebpf_ring_buffer_get_wait_handle should return valid handle for sync mode")
    {
        ebpf_ring_buffer_opts ring_opts = {.sz = sizeof(ring_opts), .flags = 0};

        struct ring_buffer* rb =
            ebpf_ring_buffer__new(map_fd, ring_buffer_test_callback, &callback_context, &ring_opts);
        REQUIRE(rb != nullptr);

        // Get the wait handle.
        ebpf_handle_t wait_handle = ebpf_ring_buffer_get_wait_handle(rb);
        REQUIRE(wait_handle != ebpf_handle_invalid);

        // The handle should be a valid Windows event handle.
        REQUIRE(WaitForSingleObject(reinterpret_cast<HANDLE>(wait_handle), 0) == WAIT_TIMEOUT);

        ring_buffer__free(rb);
    }

    SECTION("ebpf_ring_buffer_get_wait_handle should return invalid handle for async mode")
    {
        ebpf_ring_buffer_opts ring_opts{.sz = sizeof(ring_opts), .flags = EBPF_RINGBUF_FLAG_AUTO_CALLBACK};

        struct ring_buffer* rb =
            ebpf_ring_buffer__new(map_fd, ring_buffer_test_callback, &callback_context, &ring_opts);
        REQUIRE(rb != nullptr);

        // Get the wait handle - should be invalid for async mode.
        ebpf_handle_t wait_handle = ebpf_ring_buffer_get_wait_handle(rb);
        REQUIRE(wait_handle == ebpf_handle_invalid);

        ring_buffer__free(rb);
    }

    SECTION("ebpf_ring_buffer_get_wait_handle with null ring buffer should return invalid handle")
    {
        ebpf_handle_t wait_handle = ebpf_ring_buffer_get_wait_handle(nullptr);
        REQUIRE(wait_handle == ebpf_handle_invalid);
    }

    SECTION("ebpf_ring_buffer_get_buffer should return buffer info for single map")
    {
        ebpf_ring_buffer_opts ring_opts = {.sz = sizeof(ring_opts), .flags = 0};

        struct ring_buffer* rb =
            ebpf_ring_buffer__new(map_fd, ring_buffer_test_callback, &callback_context, &ring_opts);
        REQUIRE(rb != nullptr);

        ebpf_ring_buffer_consumer_page_t* consumer_page = nullptr;
        const ebpf_ring_buffer_producer_page_t* producer_page = nullptr;
        const uint8_t* data = nullptr;
        uint64_t data_size = 0;

        // Get buffer info for index 0 (first map).
        ebpf_result_t result = ebpf_ring_buffer_get_buffer(rb, 0, &consumer_page, &producer_page, &data, &data_size);
        REQUIRE(result == EBPF_SUCCESS);
        REQUIRE(consumer_page != nullptr);
        REQUIRE(producer_page != nullptr);
        REQUIRE(data != nullptr);
        REQUIRE(data_size > 0);

        // Test that we can read the offsets.
        uint64_t consumer_offset = consumer_page->consumer_offset;
        uint64_t producer_offset = producer_page->producer_offset;

        // Initial offsets should be 0.
        REQUIRE(consumer_offset == 0);
        REQUIRE(producer_offset == 0);

        ring_buffer__free(rb);
    }

    SECTION("ebpf_ring_buffer_get_buffer should handle multiple maps")
    {
        ebpf_ring_buffer_opts ring_opts = {.sz = sizeof(ring_opts), .flags = 0};

        struct ring_buffer* rb =
            ebpf_ring_buffer__new(map_fd, ring_buffer_test_callback, &callback_context, &ring_opts);
        REQUIRE(rb != nullptr);

        // Create another ring buffer map.
        int map_fd2 = bpf_map_create(BPF_MAP_TYPE_RINGBUF, "TestRingBuf2", 0, 0, max_entries, nullptr);
        REQUIRE(map_fd2 > 0);

        // Add the second map to the ring buffer manager.
        int add_result = ring_buffer__add(rb, map_fd2, ring_buffer_test_callback, &callback_context);
        REQUIRE(add_result == 0);

        // Test getting buffer info for both maps.
        ebpf_ring_buffer_consumer_page_t* consumer_page1 = nullptr;
        const ebpf_ring_buffer_producer_page_t* producer_page1 = nullptr;
        const uint8_t* data1 = nullptr;
        uint64_t data_size1 = 0;

        ebpf_ring_buffer_consumer_page_t* consumer_page2 = nullptr;
        const ebpf_ring_buffer_producer_page_t* producer_page2 = nullptr;
        const uint8_t* data2 = nullptr;
        uint64_t data_size2 = 0;

        // Get buffer info for index 0 (first map).
        ebpf_result_t result1 =
            ebpf_ring_buffer_get_buffer(rb, 0, &consumer_page1, &producer_page1, &data1, &data_size1);
        REQUIRE(result1 == EBPF_SUCCESS);
        REQUIRE(consumer_page1 != nullptr);
        REQUIRE(producer_page1 != nullptr);
        REQUIRE(data1 != nullptr);
        REQUIRE(data_size1 > 0);

        // Get buffer info for index 1 (second map).
        ebpf_result_t result2 =
            ebpf_ring_buffer_get_buffer(rb, 1, &consumer_page2, &producer_page2, &data2, &data_size2);
        REQUIRE(result2 == EBPF_SUCCESS);
        REQUIRE(consumer_page2 != nullptr);
        REQUIRE(producer_page2 != nullptr);
        REQUIRE(data2 != nullptr);
        REQUIRE(data_size2 > 0);

        // The two maps should have different buffer addresses.
        REQUIRE(consumer_page1 != consumer_page2);
        REQUIRE(producer_page1 != producer_page2);
        REQUIRE(data1 != data2);

        ring_buffer__free(rb);
        Platform::_close(map_fd2);
    }

    SECTION("ebpf_ring_buffer_get_buffer with invalid index should fail")
    {
        ebpf_ring_buffer_opts ring_opts = {.sz = sizeof(ring_opts), .flags = 0};

        struct ring_buffer* rb =
            ebpf_ring_buffer__new(map_fd, ring_buffer_test_callback, &callback_context, &ring_opts);
        REQUIRE(rb != nullptr);

        ebpf_ring_buffer_consumer_page_t* consumer_page = nullptr;
        const ebpf_ring_buffer_producer_page_t* producer_page = nullptr;
        const uint8_t* data = nullptr;
        uint64_t data_size = 0;

        // Try to get buffer info for invalid index (should fail).
        ebpf_result_t result = ebpf_ring_buffer_get_buffer(rb, 999, &consumer_page, &producer_page, &data, &data_size);
        REQUIRE(result == EBPF_OBJECT_NOT_FOUND);

        ring_buffer__free(rb);
    }

    SECTION("ebpf_ring_buffer_get_buffer should fail for async mode")
    {
        ebpf_ring_buffer_opts ring_opts{.sz = sizeof(ring_opts), .flags = EBPF_RINGBUF_FLAG_AUTO_CALLBACK};

        struct ring_buffer* rb =
            ebpf_ring_buffer__new(map_fd, ring_buffer_test_callback, &callback_context, &ring_opts);
        REQUIRE(rb != nullptr);

        ebpf_ring_buffer_consumer_page_t* consumer_page = nullptr;
        const ebpf_ring_buffer_producer_page_t* producer_page = nullptr;
        const uint8_t* data = nullptr;
        uint64_t data_size = 0;

        // Should fail for async mode.
        ebpf_result_t result = ebpf_ring_buffer_get_buffer(rb, 0, &consumer_page, &producer_page, &data, &data_size);
        REQUIRE(result == EBPF_INVALID_ARGUMENT);

        ring_buffer__free(rb);
    }

    // No null parameter tests (violates SAL).

    Platform::_close(map_fd);
#pragma warning(pop)
}

// Test helper for perf buffer callback.
struct perf_buffer_test_callback_context
{
    std::vector<std::tuple<int, std::vector<uint8_t>>> received_records; // (cpu, data)
    std::atomic<size_t> lost_count{0};
    bool should_stop = false;
    std::mutex mutex;

    void
    add_record(int cpu, const void* data, size_t size)
    {
        std::lock_guard<std::mutex> lock(mutex);
        const uint8_t* bytes = static_cast<const uint8_t*>(data);
        received_records.emplace_back(cpu, std::vector<uint8_t>(bytes, bytes + size));
    }

    size_t
    get_record_count()
    {
        std::lock_guard<std::mutex> lock(mutex);
        return received_records.size();
    }

    void
    add_lost(size_t count)
    {
        lost_count += count;
    }

    void
    clear()
    {
        std::lock_guard<std::mutex> lock(mutex);
        received_records.clear();
        lost_count = 0;
    }
};

static void
perf_buffer_test_sample_callback(_In_ void* ctx, int cpu, _In_reads_bytes_(size) void* data, uint32_t size)
{
    auto* context = static_cast<perf_buffer_test_callback_context*>(ctx);
    if (context->should_stop) {
        return; // Stop processing.
    }

    context->add_record(cpu, data, size);
}

static void
perf_buffer_test_lost_callback(_In_ void* ctx, int cpu, uint64_t cnt)
{
    UNREFERENCED_PARAMETER(cpu);
    auto* context = static_cast<perf_buffer_test_callback_context*>(ctx);
    context->add_lost(static_cast<size_t>(cnt));
}

TEST_CASE("perf buffer Linux-compatible APIs", "[libbpf][perf_event_array]")
{
    _test_helper_libbpf test_helper;
    test_helper.initialize();

    // Create a perf event array map.
    const uint32_t max_entries = 64 * 1024;
    int map_fd = bpf_map_create(BPF_MAP_TYPE_PERF_EVENT_ARRAY, "TestPerfBuf", 0, 0, max_entries, nullptr);
    REQUIRE(map_fd > 0);

    perf_buffer_test_callback_context callback_context;

    SECTION("perf_buffer__new with null sample_cb should fail")
    {
        struct perf_buffer* pb =
            perf_buffer__new(map_fd, 0, nullptr, perf_buffer_test_lost_callback, &callback_context, nullptr);
        REQUIRE(pb == nullptr);
        REQUIRE(errno == EINVAL);
    }

    SECTION("perf_buffer__new with null lost_cb should fail")
    {
        struct perf_buffer* pb =
            perf_buffer__new(map_fd, 0, perf_buffer_test_sample_callback, nullptr, &callback_context, nullptr);
        REQUIRE(pb == nullptr);
        REQUIRE(errno == EINVAL);
    }

    SECTION("perf_buffer__new with non-zero page_cnt should fail")
    {
        struct perf_buffer* pb = perf_buffer__new(
            map_fd, 16, perf_buffer_test_sample_callback, perf_buffer_test_lost_callback, &callback_context, nullptr);
        REQUIRE(pb == nullptr);
        REQUIRE(errno == EINVAL);
    }

    SECTION("perf_buffer__new with invalid map_fd should fail")
    {
        struct perf_buffer* pb = perf_buffer__new(
            -1, 0, perf_buffer_test_sample_callback, perf_buffer_test_lost_callback, &callback_context, nullptr);
        REQUIRE(pb == nullptr);
        REQUIRE(errno == EBADF);
    }

    SECTION("perf_buffer__new with wrong map type should fail")
    {
        // Create a ring buffer map (wrong type for perf_buffer).
        int ringbuf_fd = bpf_map_create(BPF_MAP_TYPE_RINGBUF, "TestRingBuf", 0, 0, 128 * 1024, nullptr);
        REQUIRE(ringbuf_fd > 0);

        struct perf_buffer* pb = perf_buffer__new(
            ringbuf_fd,
            0,
            perf_buffer_test_sample_callback,
            perf_buffer_test_lost_callback,
            &callback_context,
            nullptr);
        REQUIRE(pb == nullptr);
        REQUIRE(errno == EINVAL);

        Platform::_close(ringbuf_fd);
    }

    SECTION("perf_buffer__new should create perf buffer manager")
    {
        struct perf_buffer* pb = perf_buffer__new(
            map_fd, 0, perf_buffer_test_sample_callback, perf_buffer_test_lost_callback, &callback_context, nullptr);
        REQUIRE(pb != nullptr);

        // Test perf_buffer__poll with timeout 0 (non-blocking).
        int result = perf_buffer__poll(pb, 0);
        REQUIRE(result >= 0); // Should not error, but may be 0 records.

        // Test perf_buffer__consume.
        result = perf_buffer__consume(pb);
        REQUIRE(result >= 0); // Should not error, but may be 0 records.

        perf_buffer__free(pb);
    }

    SECTION("perf_buffer__buffer_cnt should return CPU count")
    {
        struct perf_buffer* pb = perf_buffer__new(
            map_fd, 0, perf_buffer_test_sample_callback, perf_buffer_test_lost_callback, &callback_context, nullptr);
        REQUIRE(pb != nullptr);

        // Buffer count should match the number of CPUs.
        size_t buffer_cnt = perf_buffer__buffer_cnt(pb);
        int cpu_count = libbpf_num_possible_cpus();
        REQUIRE(cpu_count > 0);
        REQUIRE(buffer_cnt == static_cast<size_t>(cpu_count));

        perf_buffer__free(pb);
    }

    SECTION("perf_buffer__consume_buffer with valid CPU index should succeed")
    {
        struct perf_buffer* pb = perf_buffer__new(
            map_fd, 0, perf_buffer_test_sample_callback, perf_buffer_test_lost_callback, &callback_context, nullptr);
        REQUIRE(pb != nullptr);

        // Consume from CPU 0.
        int result = perf_buffer__consume_buffer(pb, 0);
        REQUIRE(result >= 0);

        perf_buffer__free(pb);
    }

    SECTION("perf_buffer__consume_buffer with invalid CPU index should fail")
    {
        struct perf_buffer* pb = perf_buffer__new(
            map_fd, 0, perf_buffer_test_sample_callback, perf_buffer_test_lost_callback, &callback_context, nullptr);
        REQUIRE(pb != nullptr);

        // Consume from invalid CPU index.
        int result = perf_buffer__consume_buffer(pb, 9999);
        REQUIRE(result < 0);
        REQUIRE(errno == EINVAL);

        perf_buffer__free(pb);
    }

    SECTION("perf_buffer operations should not crash with empty buffer")
    {
        struct perf_buffer* pb = perf_buffer__new(
            map_fd, 0, perf_buffer_test_sample_callback, perf_buffer_test_lost_callback, &callback_context, nullptr);
        REQUIRE(pb != nullptr);

        // Poll and consume on empty buffer should succeed with 0 records.
        int poll_result = perf_buffer__poll(pb, 0);
        REQUIRE(poll_result >= 0);

        int consume_result = perf_buffer__consume(pb);
        REQUIRE(consume_result >= 0);

        // Consume from specific CPU should also succeed.
        int consume_cpu_result = perf_buffer__consume_buffer(pb, 0);
        REQUIRE(consume_cpu_result >= 0);

        perf_buffer__free(pb);
    }

    Platform::_close(map_fd);
}

TEST_CASE("perf buffer Windows-specific APIs", "[libbpf][perf_event_array]")
{
#pragma warning(push)
#pragma warning(disable : 4996) // deprecated
    _test_helper_libbpf test_helper;
    test_helper.initialize();

    // Create a perf event array map.
    const uint32_t max_entries = 64 * 1024;
    int map_fd = bpf_map_create(BPF_MAP_TYPE_PERF_EVENT_ARRAY, "TestPerfBuf", 0, 0, max_entries, nullptr);
    REQUIRE(map_fd > 0);

    perf_buffer_test_callback_context callback_context;

    SECTION("ebpf_perf_buffer__new with AUTO_CALLBACK flag")
    {
        ebpf_perf_buffer_opts perf_opts{.sz = sizeof(perf_opts), .flags = EBPF_PERFBUF_FLAG_AUTO_CALLBACK};

        struct perf_buffer* pb = ebpf_perf_buffer__new(
            map_fd, 0, perf_buffer_test_sample_callback, perf_buffer_test_lost_callback, &callback_context, &perf_opts);
        REQUIRE(pb != nullptr);

        perf_buffer__free(pb);
    }

    SECTION("perf_buffer__poll on async mode should return ENOTSUP")
    {
        ebpf_perf_buffer_opts perf_opts{.sz = sizeof(perf_opts), .flags = EBPF_PERFBUF_FLAG_AUTO_CALLBACK};

        struct perf_buffer* pb = ebpf_perf_buffer__new(
            map_fd, 0, perf_buffer_test_sample_callback, perf_buffer_test_lost_callback, &callback_context, &perf_opts);
        REQUIRE(pb != nullptr);

        int result = perf_buffer__poll(pb, 0);
        REQUIRE(result < 0);
        REQUIRE(errno == ENOTSUP);

        perf_buffer__free(pb);
    }

    SECTION("perf_buffer__consume on async mode should return ENOTSUP")
    {
        ebpf_perf_buffer_opts perf_opts{.sz = sizeof(perf_opts), .flags = EBPF_PERFBUF_FLAG_AUTO_CALLBACK};

        struct perf_buffer* pb = ebpf_perf_buffer__new(
            map_fd, 0, perf_buffer_test_sample_callback, perf_buffer_test_lost_callback, &callback_context, &perf_opts);
        REQUIRE(pb != nullptr);

        int result = perf_buffer__consume(pb);
        REQUIRE(result < 0);
        REQUIRE(errno == ENOTSUP);

        perf_buffer__free(pb);
    }

    SECTION("perf_buffer__consume_buffer on async mode should return ENOTSUP")
    {
        ebpf_perf_buffer_opts perf_opts{.sz = sizeof(perf_opts), .flags = EBPF_PERFBUF_FLAG_AUTO_CALLBACK};

        struct perf_buffer* pb = ebpf_perf_buffer__new(
            map_fd, 0, perf_buffer_test_sample_callback, perf_buffer_test_lost_callback, &callback_context, &perf_opts);
        REQUIRE(pb != nullptr);

        int result = perf_buffer__consume_buffer(pb, 0);
        REQUIRE(result < 0);
        REQUIRE(errno == ENOTSUP);

        perf_buffer__free(pb);
    }

    SECTION("ebpf_perf_buffer__new with default flags")
    {
        ebpf_perf_buffer_opts perf_opts = {.sz = sizeof(perf_opts), .flags = 0};

        struct perf_buffer* pb = ebpf_perf_buffer__new(
            map_fd, 0, perf_buffer_test_sample_callback, perf_buffer_test_lost_callback, &callback_context, &perf_opts);
        REQUIRE(pb != nullptr);

        // Test Windows-specific poll function.
        int result = perf_buffer__poll(pb, 0);
        REQUIRE(result >= 0);

        // Test Windows-specific consume function.
        result = perf_buffer__consume(pb);
        REQUIRE(result >= 0);

        perf_buffer__free(pb);
    }

    SECTION("ebpf_perf_buffer__new with null opts should create sync mode")
    {
        struct perf_buffer* pb = ebpf_perf_buffer__new(
            map_fd, 0, perf_buffer_test_sample_callback, perf_buffer_test_lost_callback, &callback_context, nullptr);
        REQUIRE(pb != nullptr);

        // In sync mode, wait handle should be valid.
        ebpf_handle_t wait_handle = ebpf_perf_buffer_get_wait_handle(pb);
        REQUIRE(wait_handle != ebpf_handle_invalid);

        perf_buffer__free(pb);
    }

    Platform::_close(map_fd);
#pragma warning(pop)
}

TEST_CASE("perf buffer manager APIs", "[libbpf][perf_event_array]")
{
    _test_helper_libbpf test_helper;
    test_helper.initialize();

    // Create a perf event array map.
    const uint32_t max_entries = 64 * 1024;
    int map_fd = bpf_map_create(BPF_MAP_TYPE_PERF_EVENT_ARRAY, "TestPerfBuf", 0, 0, max_entries, nullptr);
    REQUIRE(map_fd > 0);

    perf_buffer_test_callback_context callback_context;

    SECTION("ebpf_perf_buffer_get_wait_handle should return valid handle for sync mode")
    {
        ebpf_perf_buffer_opts perf_opts = {.sz = sizeof(perf_opts), .flags = 0};

#pragma warning(suppress : 4996) // deprecated
        struct perf_buffer* pb = ebpf_perf_buffer__new(
            map_fd, 0, perf_buffer_test_sample_callback, perf_buffer_test_lost_callback, &callback_context, &perf_opts);
        REQUIRE(pb != nullptr);

        // Get the wait handle.
        ebpf_handle_t wait_handle = ebpf_perf_buffer_get_wait_handle(pb);
        REQUIRE(wait_handle != ebpf_handle_invalid);

        // The handle should be a valid Windows event handle.
        REQUIRE(WaitForSingleObject(reinterpret_cast<HANDLE>(wait_handle), 0) == WAIT_TIMEOUT);

        perf_buffer__free(pb);
    }

    SECTION("ebpf_perf_buffer_get_wait_handle should return invalid handle for async mode")
    {
        ebpf_perf_buffer_opts perf_opts{.sz = sizeof(perf_opts), .flags = EBPF_PERFBUF_FLAG_AUTO_CALLBACK};

#pragma warning(suppress : 4996) // deprecated
        struct perf_buffer* pb = ebpf_perf_buffer__new(
            map_fd, 0, perf_buffer_test_sample_callback, perf_buffer_test_lost_callback, &callback_context, &perf_opts);
        REQUIRE(pb != nullptr);

        // Get the wait handle - should be invalid for async mode.
        ebpf_handle_t wait_handle = ebpf_perf_buffer_get_wait_handle(pb);
        REQUIRE(wait_handle == ebpf_handle_invalid);

        perf_buffer__free(pb);
    }

    // No test for null perf buffer (violates SAL).
    Platform::_close(map_fd);
}

TEST_CASE("perf buffer lost callback", "[libbpf][perf_event_array]")
{
    _test_helper_libbpf test_helper;
    test_helper.initialize();

    // Create a perf event array map.
    const uint32_t max_entries = 64 * 1024;
    int map_fd = bpf_map_create(BPF_MAP_TYPE_PERF_EVENT_ARRAY, "TestPerfBuf", 0, 0, max_entries, nullptr);
    REQUIRE(map_fd > 0);

    perf_buffer_test_callback_context callback_context;

    SECTION("lost callback should be accepted during creation")
    {
        struct perf_buffer* pb = perf_buffer__new(
            map_fd, 0, perf_buffer_test_sample_callback, perf_buffer_test_lost_callback, &callback_context, nullptr);
        REQUIRE(pb != nullptr);

        // Verify the callback context is initialized properly.
        REQUIRE(callback_context.lost_count == 0);
        REQUIRE(callback_context.get_record_count() == 0);

        perf_buffer__free(pb);
    }

    Platform::_close(map_fd);
}

TEST_CASE("perf buffer error handling", "[libbpf][perf_event_array]")
{
    _test_helper_libbpf test_helper;
    test_helper.initialize();

    const uint32_t max_entries = 64 * 1024;
    int map_fd = bpf_map_create(BPF_MAP_TYPE_PERF_EVENT_ARRAY, "TestPerfBuf", 0, 0, max_entries, nullptr);
    REQUIRE(map_fd > 0);

    perf_buffer_test_callback_context callback_context;

    SECTION("perf_buffer__new should reject closed file descriptor")
    {
        int temp_fd = bpf_map_create(BPF_MAP_TYPE_PERF_EVENT_ARRAY, "TempPerfBuf", 0, 0, max_entries, nullptr);
        REQUIRE(temp_fd > 0);
        Platform::_close(temp_fd);

        // Try to create perf buffer with closed fd.
        struct perf_buffer* pb = perf_buffer__new(
            temp_fd, 0, perf_buffer_test_sample_callback, perf_buffer_test_lost_callback, &callback_context, nullptr);
        REQUIRE(pb == nullptr);
        REQUIRE(errno == EBADF);
    }

    SECTION("multiple perf buffers can be created for different maps")
    {
        int map_fd2 = bpf_map_create(BPF_MAP_TYPE_PERF_EVENT_ARRAY, "TestPerfBuf2", 0, 0, max_entries, nullptr);
        REQUIRE(map_fd2 > 0);

        // Create first perf buffer.
        struct perf_buffer* pb1 = perf_buffer__new(
            map_fd, 0, perf_buffer_test_sample_callback, perf_buffer_test_lost_callback, &callback_context, nullptr);
        REQUIRE(pb1 != nullptr);

        // Create second perf buffer for different map.
        struct perf_buffer* pb2 = perf_buffer__new(
            map_fd2, 0, perf_buffer_test_sample_callback, perf_buffer_test_lost_callback, &callback_context, nullptr);
        REQUIRE(pb2 != nullptr);

        // Both should be valid and independent.
        REQUIRE(pb1 != pb2);

        perf_buffer__free(pb1);
        perf_buffer__free(pb2);
        Platform::_close(map_fd2);
    }

    SECTION("ebpf_perf_buffer__new with unknown flags should be accepted or fail gracefully")
    {
        // Test with a flag value that's not defined.
        ebpf_perf_buffer_opts opts_with_unknown_flag{.sz = sizeof(ebpf_perf_buffer_opts), .flags = 0xFFFFFFFF};

#pragma warning(suppress : 4996) // deprecated
        struct perf_buffer* pb = ebpf_perf_buffer__new(
            map_fd,
            0,
            perf_buffer_test_sample_callback,
            perf_buffer_test_lost_callback,
            &callback_context,
            &opts_with_unknown_flag);
        // Implementation may accept or reject unknown flags.
        // If rejected, should return NULL with errno set.
        if (pb == nullptr) {
            REQUIRE((errno == EINVAL || errno == ENOTSUP));
        } else {
            perf_buffer__free(pb);
        }
    }

    Platform::_close(map_fd);
}

TEST_CASE("perf buffer resource cleanup", "[libbpf][perf_event_array]")
{
    _test_helper_libbpf test_helper;
    test_helper.initialize();

    const uint32_t max_entries = 64 * 1024;
    perf_buffer_test_callback_context callback_context;

    SECTION("perf_buffer__free with NULL should be safe")
    {
        // Should not crash.
        perf_buffer__free(nullptr);
        REQUIRE(true); // If we get here, it didn't crash.
    }

    SECTION("perf_buffer__free should clean up resources properly")
    {
        int map_fd = bpf_map_create(BPF_MAP_TYPE_PERF_EVENT_ARRAY, "TestPerfBuf", 0, 0, max_entries, nullptr);
        REQUIRE(map_fd > 0);

        struct perf_buffer* pb = perf_buffer__new(
            map_fd, 0, perf_buffer_test_sample_callback, perf_buffer_test_lost_callback, &callback_context, nullptr);
        REQUIRE(pb != nullptr);

        // Free the perf buffer before closing the map.
        perf_buffer__free(pb);

        // Map should still be valid and closeable.
        int close_result = Platform::_close(map_fd);
        REQUIRE(close_result == 0);
    }

    SECTION("cleanup after failed creation should not leak")
    {
        // Try to create with invalid fd - should fail cleanly.
        struct perf_buffer* pb = perf_buffer__new(
            -1, 0, perf_buffer_test_sample_callback, perf_buffer_test_lost_callback, &callback_context, nullptr);
        REQUIRE(pb == nullptr);

        // Calling free on NULL should be safe (tested above, but ensure no issues).
        perf_buffer__free(pb);
        REQUIRE(true);
    }

    SECTION("map can be closed while perf buffer is active")
    {
        int map_fd = bpf_map_create(BPF_MAP_TYPE_PERF_EVENT_ARRAY, "TestPerfBuf", 0, 0, max_entries, nullptr);
        REQUIRE(map_fd > 0);

        struct perf_buffer* pb = perf_buffer__new(
            map_fd, 0, perf_buffer_test_sample_callback, perf_buffer_test_lost_callback, &callback_context, nullptr);
        REQUIRE(pb != nullptr);

        // Close the map fd while perf buffer is still active.
        int close_result = Platform::_close(map_fd);
        REQUIRE(close_result == 0);

        // Perf buffer should still be valid (holds its own reference).
        // Operations should not crash.
        int poll_result = perf_buffer__poll(pb, 0);
        REQUIRE(poll_result >= 0);

        // Clean up perf buffer.
        perf_buffer__free(pb);
    }
}

static void
_test_libbpf_map_binding(ebpf_execution_type_t execution_type)
{
    _test_helper_libbpf test_helper;
    test_helper.initialize();

    const char* file_name =
        (execution_type == EBPF_EXECUTION_NATIVE ? "test_sample_ebpf_um.dll" : "test_sample_ebpf.o");
    struct bpf_object* object = bpf_object__open(file_name);
    REQUIRE(object != nullptr);

    // Load the program(s).
    REQUIRE(bpf_object__load(object) == 0);

    struct bpf_program* program = bpf_object__next_program(object, nullptr);
    REQUIRE(program != nullptr);
    int program_fd = bpf_program__fd(const_cast<const bpf_program*>(program));

    // Create a map.
    int map_fd = bpf_map_create(BPF_MAP_TYPE_ARRAY, nullptr, sizeof(uint32_t), sizeof(uint32_t), 2, nullptr);
    REQUIRE(map_fd > 0);
    bpf_map_info info;
    uint32_t info_size = sizeof(info);
    REQUIRE(bpf_obj_get_info_by_fd(map_fd, &info, &info_size) == 0);
    ebpf_id_t map_id = info.id;

    // Try some invalid FDs.
    int error = bpf_prog_bind_map(ebpf_fd_invalid, map_fd, nullptr);
    REQUIRE(error < 0);
    REQUIRE(errno == EBADF);

    error = bpf_prog_bind_map(map_fd, map_fd, nullptr);
    REQUIRE(error < 0);
    REQUIRE(errno == EINVAL);

    error = bpf_prog_bind_map(program_fd, ebpf_fd_invalid, nullptr);
    REQUIRE(error < 0);
    REQUIRE(errno == EBADF);

    error = bpf_prog_bind_map(program_fd, program_fd, nullptr);
    REQUIRE(error < 0);
    REQUIRE(errno == EINVAL);

    // Bind it to the program.
    error = bpf_prog_bind_map(program_fd, map_fd, nullptr);
    REQUIRE(error == 0);

    // Release our own reference on the map.
    Platform::_close(map_fd);

    // Verify that the map still exists.
    map_fd = bpf_map_get_fd_by_id(map_id);
    REQUIRE(map_fd > 0);
    Platform::_close(map_fd);

    // Close the object, which should cause the map to be deleted.
    bpf_object__close(object);
    REQUIRE(bpf_map_get_fd_by_id(map_id) < 0);
}

DECLARE_ALL_TEST_CASES("libbpf map binding", "[libbpf]", _test_libbpf_map_binding);

static void
_test_libbpf_map_pinning(ebpf_execution_type_t execution_type)
{
    _test_helper_libbpf test_helper;
    test_helper.initialize();
    const char* pin_path = "\\temp\\test";

    const char* file_name =
        (execution_type == EBPF_EXECUTION_NATIVE ? "test_sample_ebpf_um.dll" : "test_sample_ebpf.o");
    struct bpf_object* object = bpf_object__open(file_name);
    REQUIRE(object != nullptr);

    // Load the program(s).
    REQUIRE(bpf_object__load(object) == 0);

    struct bpf_map* map = bpf_object__next_map(object, nullptr);
    REQUIRE(map != nullptr);

    REQUIRE(bpf_map__is_pinned(map) == false);

    // Try to pin the map.
    int result = bpf_map__pin(map, pin_path);
    REQUIRE(result == 0);

    REQUIRE(bpf_map__is_pinned(map) == true);

    // Make sure a duplicate pin fails.
    result = bpf_map__pin(map, pin_path);
    REQUIRE(result < 0);
    REQUIRE(errno == EEXIST);

    result = bpf_map__unpin(map, pin_path);
    REQUIRE(result == 0);

    REQUIRE(bpf_map__is_pinned(map) == false);

    // Make sure pinning with a different name fails.
    result = bpf_map__pin(map, "second_pin_path");
    REQUIRE(result < 0);
    REQUIRE(errno == EINVAL);

    // Make sure an invalid path fails.
    result = bpf_map__unpin(map, NULL);
    REQUIRE(result < 0);
    REQUIRE(errno == ENOENT);

    // Make sure a duplicate unpin fails.
    result = bpf_map__unpin(map, pin_path);
    REQUIRE(result < 0);
    REQUIRE(errno == ENOENT);

    // Clear pin path for the map.
    result = bpf_map__set_pin_path(map, nullptr);
    REQUIRE(result == 0);

    // Set pin path for the map.
    result = bpf_map__set_pin_path(map, pin_path);
    REQUIRE(result == 0);

    // Clear pin path for the map.
    result = bpf_map__set_pin_path(map, nullptr);
    REQUIRE(result == 0);

    // Try to pin all (1) maps in the object.
    result = bpf_object__pin_maps(object, pin_path);
    REQUIRE(result == 0);

    REQUIRE(bpf_map__is_pinned(map) == true);

    // Make sure a duplicate pin fails.
    result = bpf_object__pin_maps(object, pin_path);
    REQUIRE(result < 0);
    REQUIRE(errno == EEXIST);

    result = bpf_object__unpin_maps(object, pin_path);
    REQUIRE(result == 0);

    REQUIRE(bpf_map__is_pinned(map) == false);

    // Try to pin all programs and maps in the object.
    result = bpf_object__pin(object, pin_path);
    REQUIRE(result == 0);

    REQUIRE(bpf_map__is_pinned(map) == true);

    // Make sure a duplicate pin fails.
    result = bpf_object__pin_maps(object, pin_path);
    REQUIRE(result < 0);
    REQUIRE(errno == EEXIST);

    // There is no bpf_object__unpin API, so
    // we have to unpin programs and maps separately.
    result = bpf_object__unpin_programs(object, pin_path);
    REQUIRE(result == 0);

    result = bpf_object__unpin_maps(object, pin_path);
    REQUIRE(result == 0);

    REQUIRE(bpf_map__is_pinned(map) == false);

    bpf_object__close(object);
}

DECLARE_ALL_TEST_CASES("libbpf map pinning", "[libbpf]", _test_libbpf_map_pinning);

static void
_test_libbpf_obj_pinning(ebpf_execution_type_t execution_type)
{
    _test_helper_libbpf test_helper;
    test_helper.initialize();
    const char* pin_path = "\\temp\\test";

    const char* file_name =
        (execution_type == EBPF_EXECUTION_NATIVE ? "test_sample_ebpf_um.dll" : "test_sample_ebpf.o");
    struct bpf_object* object = bpf_object__open(file_name);
    REQUIRE(object != nullptr);

    // Load the program(s).
    REQUIRE(bpf_object__load(object) == 0);

    struct bpf_map* map = bpf_object__next_map(object, nullptr);
    REQUIRE(map != nullptr);

    int map_fd = bpf_map__fd(map);
    REQUIRE(map_fd > 0);

    int result = bpf_obj_pin(map_fd, pin_path);
    REQUIRE(result == 0);

    // Linux lacks a bpf_object_unpin, so call the ebpf_ variety.
    REQUIRE(ebpf_object_unpin(pin_path) == EBPF_SUCCESS);

    result = bpf_obj_pin(-1, "invalid_fd");
    REQUIRE(result < 0);
    REQUIRE(errno == EINVAL);

    result = bpf_obj_pin(map_fd, NULL);
    REQUIRE(result < 0);
    REQUIRE(errno == EINVAL);

    result = bpf_obj_pin(nonexistent_fd, "not_a_real_fd");
    REQUIRE(result < 0);
    REQUIRE(errno == EBADF);

    bpf_object__close(object);
}

DECLARE_ALL_TEST_CASES("libbpf obj pinning", "[libbpf]", _test_libbpf_obj_pinning);

TEST_CASE("good_tail_call-native", "[libbpf]")
{
    // Verify that 42 is returned, which is done by the callee.
    ebpf_test_tail_call("tail_call_um.dll", 42);
}

TEST_CASE("good_tail_call_same_section-native", "[libbpf]")
{
    // Verify that 42 is returned, which is done by the callee.
    ebpf_test_tail_call("tail_call_same_section_um.dll", 42);
}

static void
_test_multi_prog_same_section(ebpf_execution_type_t execution_type)
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();
    program_info_provider_t bind_program_info;
    REQUIRE(bind_program_info.initialize(EBPF_PROGRAM_TYPE_BIND) == EBPF_SUCCESS);

    const char* file_name =
        (execution_type == EBPF_EXECUTION_NATIVE ? "multi_prog_same_section_um.dll" : "multi_prog_same_section.o");
    struct bpf_object* object = bpf_object__open(file_name);
    REQUIRE(object != nullptr);

    // Verify both programs are found by name.
    struct bpf_program* prog1 = bpf_object__find_program_by_name(object, "prog1");
    REQUIRE(prog1 != nullptr);
    struct bpf_program* prog2 = bpf_object__find_program_by_name(object, "prog2");
    REQUIRE(prog2 != nullptr);

    // Both programs should be in the "bind" section.
    REQUIRE(strcmp(bpf_program__section_name(prog1), "bind") == 0);
    REQUIRE(strcmp(bpf_program__section_name(prog2), "bind") == 0);

    // Verify program names.
    REQUIRE(strcmp(bpf_program__name(prog1), "prog1") == 0);
    REQUIRE(strcmp(bpf_program__name(prog2), "prog2") == 0);

    // Verify programs are distinct.
    REQUIRE(prog1 != prog2);

    // Load the programs.
    REQUIRE(bpf_object__load(object) == 0);

    // Verify both programs were loaded successfully.
    REQUIRE(bpf_program__fd(const_cast<const bpf_program*>(prog1)) > 0);
    REQUIRE(bpf_program__fd(const_cast<const bpf_program*>(prog2)) > 0);

    bpf_object__close(object);
}

DECLARE_ALL_TEST_CASES("multi_prog_same_section", "[libbpf]", _test_multi_prog_same_section);

TEST_CASE("bad_tail_call-native", "[libbpf]")
{
    ebpf_test_tail_call("tail_call_bad_um.dll", (uint32_t)(-EBPF_INVALID_ARGUMENT));
}

static void
_multiple_tail_calls_test(ebpf_execution_type_t execution_type)
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();
    single_instance_hook_t hook(EBPF_PROGRAM_TYPE_SAMPLE, EBPF_ATTACH_TYPE_SAMPLE);
    REQUIRE(hook.initialize() == EBPF_SUCCESS);
    program_info_provider_t sample_program_info;
    REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);

    const char* file_name =
        (execution_type == EBPF_EXECUTION_NATIVE ? "tail_call_multiple_um.dll" : "tail_call_multiple.o");

    struct bpf_object* object = bpf_object__open(file_name);
    REQUIRE(object != nullptr);

    // Load the program(s).
    REQUIRE(bpf_object__load(object) == 0);

    struct bpf_program* caller = bpf_object__find_program_by_name(object, "caller");
    REQUIRE(caller != nullptr);

    struct bpf_program* callee0 = bpf_object__find_program_by_name(object, "callee0");
    REQUIRE(callee0 != nullptr);

    struct bpf_program* callee1 = bpf_object__find_program_by_name(object, "callee1");
    REQUIRE(callee1 != nullptr);

    struct bpf_map* map = bpf_object__next_map(object, nullptr);
    REQUIRE(map != nullptr);

    int callee0_fd = bpf_program__fd(callee0);
    REQUIRE(callee0_fd >= 0);

    int callee1_fd = bpf_program__fd(callee1);
    REQUIRE(callee1_fd >= 0);

    int map_fd = bpf_map__fd(map);
    REQUIRE(map_fd >= 0);

    // Store callee0 at index 0.
    int index = 0;
    int error = bpf_map_update_elem(map_fd, (uint8_t*)&index, (uint8_t*)&callee0_fd, 0);
    REQUIRE(error == 0);

    // Store callee1 at index 9.
    index = 9;
    error = bpf_map_update_elem(map_fd, (uint8_t*)&index, (uint8_t*)&callee1_fd, 0);
    REQUIRE(error == 0);

    ebpf_id_t callee_id;
    // Verify that we can read the values back.
    index = 0;
    REQUIRE(bpf_map_lookup_elem(map_fd, &index, &callee_id) == 0);

    // Verify that we can convert the ID to a new fd, so we know it is actually
    // a valid program ID.
    int callee0_fd2 = bpf_prog_get_fd_by_id(callee_id);
    REQUIRE(callee0_fd2 > 0);
    Platform::_close(callee0_fd2);

    index = 9;
    REQUIRE(bpf_map_lookup_elem(map_fd, &index, &callee_id) == 0);

    // Verify that we can convert the ID to a new fd, so we know it is actually
    // a valid program ID.
    int callee1_fd2 = bpf_prog_get_fd_by_id(callee_id);
    REQUIRE(callee1_fd2 > 0);
    Platform::_close(callee1_fd2);

    bpf_link_ptr link(bpf_program__attach(caller));
    REQUIRE(link != nullptr);

    auto packet = prepare_udp_packet(0, ETHERNET_TYPE_IPV4);
    INITIALIZE_SAMPLE_CONTEXT
    uint32_t result;
    REQUIRE(hook.fire(ctx, &result) == EBPF_SUCCESS);
    REQUIRE(result == 3);

    // Clear the prog array map entries. This is needed to release reference on the
    // programs which are inserted in the prog array.
    index = 0;
    REQUIRE(bpf_map_update_elem(map_fd, (uint8_t*)&index, (uint8_t*)&ebpf_fd_invalid, 0) == 0);
    REQUIRE(error == 0);

    index = 9;
    REQUIRE(bpf_map_update_elem(map_fd, (uint8_t*)&index, (uint8_t*)&ebpf_fd_invalid, 0) == 0);
    REQUIRE(error == 0);

    result = bpf_link__destroy(link.release());
    REQUIRE(result == 0);
    bpf_object__close(object);
}

DECLARE_JIT_TEST_CASES("multiple tail calls", "[libbpf]", _multiple_tail_calls_test);

static void
_test_bind_fd_to_prog_array(ebpf_execution_type_t execution_type)
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();
    program_info_provider_t bind_program_info;
    REQUIRE(bind_program_info.initialize(EBPF_PROGRAM_TYPE_BIND) == EBPF_SUCCESS);
    program_info_provider_t sample_program_info;
    REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);

    const char* file_name = (execution_type == EBPF_EXECUTION_NATIVE ? "tail_call_um.dll" : "tail_call.o");
    struct bpf_object* sample_object = bpf_object__open(file_name);
    REQUIRE(sample_object != nullptr);

    // Load the program(s).
    REQUIRE(bpf_object__load(sample_object) == 0);

    struct bpf_map* map = bpf_object__find_map_by_name(sample_object, "map");
    REQUIRE(map != nullptr);

    // Load a program of any other type.
    // Note: We are deliberately using "bindmonitor_um.dll" here as we want the programs to be loaded from
    // the individual dll, instead of the combined DLL. This helps in testing the DLL stub which is generated
    // bpf2c.exe tool.
    const char* another_file_name = (execution_type == EBPF_EXECUTION_NATIVE ? "bindmonitor_um.dll" : "bindmonitor.o");
    struct bpf_object* bind_object = bpf_object__open(another_file_name);
    REQUIRE(bind_object != nullptr);
    // Load the program(s).
    REQUIRE(bpf_object__load(bind_object) == 0);

    struct bpf_program* callee = bpf_object__find_program_by_name(bind_object, "BindMonitor");
    REQUIRE(callee != nullptr);

    int callee_fd = bpf_program__fd(callee);
    REQUIRE(callee_fd >= 0);

    int map_fd = bpf_map__fd(map);
    REQUIRE(map_fd >= 0);

    bpf_prog_info program_info = {};
    uint32_t program_info_size = sizeof(program_info);
    REQUIRE(bpf_obj_get_info_by_fd(callee_fd, &program_info, &program_info_size) == 0);
    REQUIRE(program_info_size == sizeof(program_info));
    REQUIRE(strcmp(program_info.name, "BindMonitor") == 0);
    REQUIRE(program_info.type == BPF_PROG_TYPE_BIND);

    // Verify that we cannot add a BIND program fd to a prog_array map already
    // associated with a SAMPLE program.
    int index = 0;
    int error = bpf_map_update_elem(map_fd, (uint8_t*)&index, (uint8_t*)&callee_fd, 0);
    REQUIRE(error < 0);
    REQUIRE(errno == EBADF);

    bpf_object__close(bind_object);
    bpf_object__close(sample_object);
}

DECLARE_ALL_TEST_CASES("disallow setting bind fd in sample prog array", "[libbpf]", _test_bind_fd_to_prog_array);

static void
_load_inner_map(ebpf_execution_type_t execution_type)
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();
    program_info_provider_t sample_program_info;
    REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);

    const char* file_name = (execution_type == EBPF_EXECUTION_NATIVE ? "inner_map_um.dll" : "inner_map.o");
    struct bpf_object* sample_object = bpf_object__open(file_name);
    REQUIRE(sample_object != nullptr);

    // Load the program(s).
    REQUIRE(bpf_object__load(sample_object) == 0);

    struct bpf_map* map = bpf_object__find_map_by_name(sample_object, "outer_map");
    REQUIRE(map != nullptr);
    REQUIRE(bpf_map__type(map) == BPF_MAP_TYPE_HASH_OF_MAPS);

    bpf_object__close(sample_object);
}

DECLARE_ALL_TEST_CASES("Test loading BPF program with anonymous inner map", "[libbpf]", _load_inner_map);

static void
_test_disallow_prog_array_mixed_program_type_values(ebpf_execution_type_t execution_type)
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();
    program_info_provider_t bind_program_info;
    REQUIRE(bind_program_info.initialize(EBPF_PROGRAM_TYPE_BIND) == EBPF_SUCCESS);
    program_info_provider_t sample_program_info;
    REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);

    const char* sample_object_file_name =
        (execution_type == EBPF_EXECUTION_NATIVE ? "test_sample_ebpf_um.dll" : "test_sample_ebpf.o");
    struct bpf_object* sample_object = bpf_object__open(sample_object_file_name);
    REQUIRE(sample_object != nullptr);
    // Load the program(s).
    REQUIRE(bpf_object__load(sample_object) == 0);
    struct bpf_program* sample_program = bpf_object__find_program_by_name(sample_object, "test_program_entry");
    int sample_program_fd = bpf_program__fd(const_cast<const bpf_program*>(sample_program));

    const char* bind_object_file_name =
        (execution_type == EBPF_EXECUTION_NATIVE ? "bindmonitor_um.dll" : "bindmonitor.o");
    struct bpf_object* bind_object = bpf_object__open(bind_object_file_name);
    REQUIRE(bind_object != nullptr);
    // Load the program(s).
    REQUIRE(bpf_object__load(bind_object) == 0);
    struct bpf_program* bind_program = bpf_object__find_program_by_name(bind_object, "BindMonitor");
    int bind_program_fd = bpf_program__fd(const_cast<const bpf_program*>(bind_program));

    // Create a map.
    int map_fd = bpf_map_create(BPF_MAP_TYPE_PROG_ARRAY, nullptr, sizeof(uint32_t), sizeof(uint32_t), 2, nullptr);
    REQUIRE(map_fd > 0);

    // Since the map is not yet associated with a program, the first program fd
    // we add will become the PROG_ARRAY's program type.
    int index = 0;
    int error = bpf_map_update_elem(map_fd, (uint8_t*)&index, (uint8_t*)&sample_program_fd, 0);
    REQUIRE(error == 0);

    // Adding an entry with a different program type should fail.
    error = bpf_map_update_elem(map_fd, (uint8_t*)&index, (uint8_t*)&bind_program_fd, 0);
    REQUIRE(error < 0);
    REQUIRE(errno == EBADF);

    Platform::_close(map_fd);
    bpf_object__close(bind_object);
    bpf_object__close(sample_object);
}

DECLARE_ALL_TEST_CASES(
    "disallow prog_array mixed program type values", "[libbpf]", _test_disallow_prog_array_mixed_program_type_values);

static void
_enumerate_program_ids_test(ebpf_execution_type_t execution_type)
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();
    program_info_provider_t sample_program_info;
    REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);

    // Verify the enumeration is empty.
    uint32_t id1;
    REQUIRE(bpf_prog_get_next_id(0, &id1) < 0);
    REQUIRE(errno == ENOENT);

    REQUIRE(bpf_prog_get_next_id(EBPF_ID_NONE, &id1) < 0);
    REQUIRE(errno == ENOENT);

    // Load a file with multiple programs.
    const char* file_name = (execution_type == EBPF_EXECUTION_NATIVE ? "tail_call_um.dll" : "tail_call.o");
    struct bpf_object* sample_object = bpf_object__open(file_name);
    REQUIRE(sample_object != nullptr);

    // Load the program(s).
    REQUIRE(bpf_object__load(sample_object) == 0);

    // Now enumerate the IDs.
    REQUIRE(bpf_prog_get_next_id(0, &id1) == 0);
    fd_t fd1 = bpf_prog_get_fd_by_id(id1);
    REQUIRE(fd1 >= 0);
    Platform::_close(fd1);

    uint32_t id2;
    REQUIRE(bpf_prog_get_next_id(id1, &id2) == 0);
    fd_t fd2 = bpf_prog_get_fd_by_id(id2);
    REQUIRE(fd2 >= 0);
    Platform::_close(fd2);

    uint32_t id3;
    REQUIRE(bpf_prog_get_next_id(id2, &id3) < 0);
    REQUIRE(errno == ENOENT);

    bpf_object__close(sample_object);
}

DECLARE_JIT_TEST_CASES("enumerate program IDs", "[libbpf]", _enumerate_program_ids_test);

static uint32_t
_ebpf_test_count_entries_map_in_map(int outer_map_fd)
{
    uint32_t entries_count = 0;
    uint32_t outer_key = 0;
    void* old_key = nullptr;
    void* key = &outer_key;

    while (bpf_map_get_next_key(outer_map_fd, old_key, key) == 0) {
        old_key = key;
        entries_count++;
    }
    return entries_count;
}

// Verify libbpf can create and update arrays and hash tables of maps.
TEMPLATE_TEST_CASE("simple map of maps", "[libbpf]", MAP_OF_MAPS_TYPES)
{
    constexpr ebpf_map_type_t type = TestType::value;
    _test_helper_end_to_end test_helper;
    test_helper.initialize();

    // Create an inner map that we'll use both as a template and as an actual entry.
    int inner_map_fd = bpf_map_create(BPF_MAP_TYPE_ARRAY, "inner_map", sizeof(__u32), sizeof(__u32), 1, nullptr);
    REQUIRE(inner_map_fd > 0);

    // Verify that we cannot simply create an outer map without a template.
    REQUIRE(bpf_map_create(type, "array_map_of_maps", sizeof(__u32), sizeof(__u32), 2, nullptr) < 0);
    REQUIRE(errno == EBADF);

    // Verify that we cannot create an outer map with an invalid fd for the inner map.
    bpf_map_create_opts opts = {.inner_map_fd = (uint32_t)ebpf_fd_invalid};
    REQUIRE(bpf_map_create(type, "array_map_of_maps", sizeof(__u32), sizeof(fd_t), 2, &opts) < 0);
    REQUIRE(errno == EBADF);

    // Verify we can create an outer map with a template.
    opts.inner_map_fd = inner_map_fd;
    int outer_map_fd = bpf_map_create(type, "array_map_of_maps", sizeof(__u32), sizeof(fd_t), 2, &opts);
    REQUIRE(outer_map_fd > 0);

    // Verify that lookup of an empty slot in the map returns ENOENT.
    ebpf_id_t inner_map_id;
    __u32 outer_key = 0;
    REQUIRE(bpf_map_lookup_elem(outer_map_fd, &outer_key, &inner_map_id) == -ENOENT);
    REQUIRE(errno == ENOENT);

    // Verify we can insert the inner map into the outer map.
    int error = bpf_map_update_elem(outer_map_fd, &outer_key, &inner_map_fd, 0);
    REQUIRE(error == 0);

    uint32_t count = _ebpf_test_count_entries_map_in_map(outer_map_fd);
    // Verify the number of elements in the outer map.
    if constexpr (type == BPF_MAP_TYPE_HASH_OF_MAPS) {
        REQUIRE(count == 1);
    } else {
        // For ARRAY_OF_MAPS, the count is max_entries.
        REQUIRE(count == 2);
    }

    // Verify that we can read it back.
    REQUIRE(bpf_map_lookup_elem(outer_map_fd, &outer_key, &inner_map_id) == 0);

    if constexpr (type == BPF_MAP_TYPE_HASH_OF_MAPS) {
        // Replacing an existing hash-of-maps entry must release the stored object pointer.
        REQUIRE(bpf_map_update_elem(outer_map_fd, &outer_key, &inner_map_fd, 0) == 0);
        ebpf_id_t replaced_inner_map_id;
        REQUIRE(bpf_map_lookup_elem(outer_map_fd, &outer_key, &replaced_inner_map_id) == 0);
        REQUIRE(replaced_inner_map_id == inner_map_id);
    }

    // Verify that we can convert the ID to a new fd, so we know it is actually
    // a valid map ID.
    int inner_map_fd2 = bpf_map_get_fd_by_id(inner_map_id);
    REQUIRE(inner_map_fd2 > 0);
    Platform::_close(inner_map_fd2);

    // Verify we can't insert an integer into the outer map.
    __u32 bad_value = 12345678;
    outer_key = 1;
    error = bpf_map_update_elem(outer_map_fd, &outer_key, &bad_value, 0);
    REQUIRE(error < 0);
    REQUIRE(errno == EBADF);

    if constexpr (type == BPF_MAP_TYPE_HASH_OF_MAPS) {
        // Try deleting outer key that doesn't exist.
        error = bpf_map_delete_elem(outer_map_fd, &outer_key);
        REQUIRE(error < 0);
        REQUIRE(errno == ENOENT);
    }

    // Try calling bpf_map_lookup_and_delete_elem on existing key, it should fail.
    outer_key = 0;
    error = bpf_map_lookup_and_delete_elem(outer_map_fd, &outer_key, &inner_map_id);
    REQUIRE(error < 0);
    REQUIRE(errno == EINVAL);

    // Lookup should still succeed, proving that the key wasn't deleted.
    REQUIRE(bpf_map_lookup_elem(outer_map_fd, &outer_key, &inner_map_id) == 0);
    REQUIRE(inner_map_id > 0);

    // Try deleting outer key that does exist.
    error = bpf_map_delete_elem(outer_map_fd, &outer_key);
    REQUIRE(error == 0);

    // Verify the number of elements in the outer map is 0.
    if constexpr (type == BPF_MAP_TYPE_HASH_OF_MAPS) {
        REQUIRE(_ebpf_test_count_entries_map_in_map(outer_map_fd) == 0);
    } else {
        // For ARRAY_OF_MAPS, the count is max_entries.
        REQUIRE(_ebpf_test_count_entries_map_in_map(outer_map_fd) == 2);
    }

    Platform::_close(inner_map_fd);
    Platform::_close(outer_map_fd);

    // Verify that all maps were successfully removed.
    uint32_t id;
    REQUIRE(bpf_map_get_next_id(0, &id) < 0);
    REQUIRE(errno == ENOENT);
}

// Verify an app can communicate with an eBPF program via an array of maps.
static void
_array_of_maps_test(ebpf_execution_type_t execution_type, _In_ PCSTR dll_name, _In_ PCSTR obj_name)
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();
    single_instance_hook_t hook(EBPF_PROGRAM_TYPE_SAMPLE, EBPF_ATTACH_TYPE_SAMPLE);
    REQUIRE(hook.initialize() == EBPF_SUCCESS);
    program_info_provider_t sample_program_info;
    REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);

    const char* file_name = (execution_type == EBPF_EXECUTION_NATIVE ? dll_name : obj_name);
    struct bpf_object* sample_object = bpf_object__open(file_name);
    REQUIRE(sample_object != nullptr);

    // Load the program(s).
    REQUIRE(bpf_object__load(sample_object) == 0);

    struct bpf_program* caller = bpf_object__find_program_by_name(sample_object, "lookup");
    REQUIRE(caller != nullptr);

    struct bpf_map* outer_map = bpf_object__find_map_by_name(sample_object, "outer_map");
    REQUIRE(outer_map != nullptr);

    int outer_map_fd = bpf_map__fd(outer_map);
    REQUIRE(outer_map_fd > 0);

    // Create an inner map.
    int inner_map_fd = bpf_map_create(BPF_MAP_TYPE_HASH, nullptr, sizeof(__u32), sizeof(__u32), 1, nullptr);
    REQUIRE(inner_map_fd > 0);

    // Add a value to the inner map.
    uint32_t inner_value = 42;
    uint32_t inner_key = 0;
    int error = bpf_map_update_elem(inner_map_fd, &inner_key, &inner_value, 0);
    REQUIRE(error == 0);

    // Add inner map to outer map.
    __u32 outer_key = 0;
    error = bpf_map_update_elem(outer_map_fd, &outer_key, &inner_map_fd, 0);
    REQUIRE(error == 0);

    bpf_link_ptr link(bpf_program__attach(caller));
    REQUIRE(link != nullptr);

    // Now run the ebpf program.
    INITIALIZE_SAMPLE_CONTEXT
    uint32_t result;
    REQUIRE(hook.fire(ctx, &result) == EBPF_SUCCESS);

    // Verify the return value is what we saved in the inner map.
    REQUIRE(result == inner_value);

    Platform::_close(inner_map_fd);
    result = bpf_link__destroy(link.release());
    REQUIRE(result == 0);
    bpf_object__close(sample_object);
}

// Create a map-in-map using BTF ids.
static void
_array_of_btf_maps_test(ebpf_execution_type_t execution_type)
{
    _array_of_maps_test(execution_type, "map_in_map_btf_um.dll", "map_in_map_btf.o");
}

DECLARE_JIT_TEST_CASES("array of btf maps", "[libbpf]", _array_of_btf_maps_test);

// Create a map-in-map using id and inner_id.
static void
_array_of_id_maps_test(ebpf_execution_type_t execution_type)
{
    _array_of_maps_test(execution_type, "map_in_map_legacy_id_um.dll", "map_in_map_legacy_id.o");
}

DECLARE_JIT_TEST_CASES("array of id maps", "[libbpf]", _array_of_id_maps_test);

// Create a map-in-map using map indices.
static void
_array_of_idx_maps_test(ebpf_execution_type_t execution_type)
{
    _array_of_maps_test(execution_type, "map_in_map_legacy_idx_um.dll", "map_in_map_legacy_idx.o");
}

DECLARE_JIT_TEST_CASES("array of idx maps", "[libbpf]", _array_of_idx_maps_test);

static void
_wrong_inner_map_types_test(ebpf_execution_type_t execution_type)
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();
    program_info_provider_t sample_program_info;
    REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);

    const char* file_name = (execution_type == EBPF_EXECUTION_NATIVE ? "map_in_map_btf_um.dll" : "map_in_map_btf.o");
    struct bpf_object* sample_object = bpf_object__open(file_name);
    REQUIRE(sample_object != nullptr);

    // Load the program(s).
    REQUIRE(bpf_object__load(sample_object) == 0);

    struct bpf_map* outer_map = bpf_object__find_map_by_name(sample_object, "outer_map");
    REQUIRE(outer_map != nullptr);

    int outer_map_fd = bpf_map__fd(outer_map);
    REQUIRE(outer_map_fd > 0);

    // Create an inner map of the wrong type.
    int inner_map_fd = bpf_map_create(BPF_MAP_TYPE_ARRAY, nullptr, sizeof(__u32), sizeof(__u32), 1, nullptr);
    REQUIRE(inner_map_fd > 0);

    // Try to add the array map to the outer map.
    __u32 outer_key = 0;
    int error = bpf_map_update_elem(outer_map_fd, &outer_key, &inner_map_fd, 0);
    REQUIRE(error < 0);
    REQUIRE(errno == EINVAL);

    Platform::_close(inner_map_fd);

    // Try an inner map with wrong key_size.
    inner_map_fd = bpf_map_create(BPF_MAP_TYPE_HASH, nullptr, sizeof(__u64), sizeof(__u32), 1, nullptr);
    REQUIRE(inner_map_fd > 0);
    error = bpf_map_update_elem(outer_map_fd, &outer_key, &inner_map_fd, 0);
    REQUIRE(error < 0);
    REQUIRE(errno == EINVAL);
    Platform::_close(inner_map_fd);

    // Try an inner map of the wrong value size.
    inner_map_fd = bpf_map_create(BPF_MAP_TYPE_HASH, nullptr, sizeof(__u32), sizeof(__u64), 1, nullptr);
    REQUIRE(inner_map_fd > 0);
    error = bpf_map_update_elem(outer_map_fd, &outer_key, &inner_map_fd, 0);
    REQUIRE(error < 0);
    REQUIRE(errno == EINVAL);
    Platform::_close(inner_map_fd);

    // Try an inner map with wrong max_entries.
    inner_map_fd = bpf_map_create(BPF_MAP_TYPE_HASH, nullptr, sizeof(__u32), sizeof(__u32), 2, nullptr);
    REQUIRE(inner_map_fd > 0);
    error = bpf_map_update_elem(outer_map_fd, &outer_key, &inner_map_fd, 0);
    REQUIRE(error < 0);
    REQUIRE(errno == EINVAL);
    Platform::_close(inner_map_fd);

    bpf_object__close(sample_object);
}

DECLARE_JIT_TEST_CASES("disallow wrong inner map types", "[libbpf]", _wrong_inner_map_types_test);

TEST_CASE("create map with name", "[libbpf]")
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();

    // Create a map with a given name.
    PCSTR name = "mymapname";
    int map_fd = bpf_map_create(BPF_MAP_TYPE_ARRAY, name, sizeof(__u32), sizeof(__u32), 1, nullptr);
    REQUIRE(map_fd > 0);

    // Make sure the name matches what we set.
    bpf_map_info info;
    uint32_t info_size = sizeof(info);
    REQUIRE(bpf_obj_get_info_by_fd(map_fd, &info, &info_size) == 0);
    REQUIRE(strcmp(info.name, name) == 0);

    Platform::_close(map_fd);
}

TEST_CASE("enumerate map IDs", "[libbpf]")
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();

    // Verify the enumeration is empty.
    uint32_t id1;
    REQUIRE(bpf_map_get_next_id(0, &id1) < 0);
    REQUIRE(errno == ENOENT);

    REQUIRE(bpf_map_get_next_id(EBPF_ID_NONE, &id1) < 0);
    REQUIRE(errno == ENOENT);

    // Create two maps.
    int map1_fd = bpf_map_create(BPF_MAP_TYPE_ARRAY, nullptr, sizeof(__u32), sizeof(__u32), 1, nullptr);
    REQUIRE(map1_fd > 0);

    int map2_fd = bpf_map_create(BPF_MAP_TYPE_HASH, nullptr, sizeof(__u32), sizeof(__u32), 1, nullptr);
    REQUIRE(map2_fd > 0);

    // Now enumerate the IDs.
    REQUIRE(bpf_map_get_next_id(0, &id1) == 0);
    fd_t fd1 = bpf_map_get_fd_by_id(id1);
    REQUIRE(fd1 >= 0);
    Platform::_close(fd1);

    uint32_t id2;
    REQUIRE(bpf_map_get_next_id(id1, &id2) == 0);
    fd_t fd2 = bpf_map_get_fd_by_id(id2);
    REQUIRE(fd2 >= 0);
    Platform::_close(fd2);

    uint32_t id3;
    REQUIRE(bpf_map_get_next_id(id2, &id3) < 0);
    REQUIRE(errno == ENOENT);

    Platform::_close(map1_fd);
    Platform::_close(map2_fd);
    Platform::_close(fd1);
    Platform::_close(fd2);
}

static void
_test_enumerate_link_IDs(ebpf_execution_type_t execution_type)
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();
    program_info_provider_t sample_program_info;
    REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);
    program_info_provider_t bind_program_info;
    REQUIRE(bind_program_info.initialize(EBPF_PROGRAM_TYPE_BIND) == EBPF_SUCCESS);
    single_instance_hook_t sample_hook(EBPF_PROGRAM_TYPE_SAMPLE, EBPF_ATTACH_TYPE_SAMPLE);
    REQUIRE(sample_hook.initialize() == EBPF_SUCCESS);
    single_instance_hook_t bind_hook(EBPF_PROGRAM_TYPE_BIND, EBPF_ATTACH_TYPE_BIND);
    REQUIRE(bind_hook.initialize() == EBPF_SUCCESS);

    // Verify the enumeration is empty.
    uint32_t id1;
    REQUIRE(bpf_link_get_next_id(0, &id1) < 0);
    REQUIRE(errno == ENOENT);

    REQUIRE(bpf_link_get_next_id(EBPF_ID_NONE, &id1) < 0);
    REQUIRE(errno == ENOENT);

    // Load and attach some programs.
    program_load_attach_helper_t sample_helper;
    const char* sample_object_file_name =
        (execution_type == EBPF_EXECUTION_NATIVE ? "test_sample_ebpf_um.dll" : "test_sample_ebpf.o");
    sample_helper.initialize(
        sample_object_file_name, BPF_PROG_TYPE_SAMPLE, "test_program_entry", execution_type, nullptr, 0, sample_hook);
    program_load_attach_helper_t bind_helper;
    const char* bind_object_file_name =
        (execution_type == EBPF_EXECUTION_NATIVE ? "bindmonitor_um.dll" : "bindmonitor.o");
    bind_helper.initialize(
        bind_object_file_name, BPF_PROG_TYPE_BIND, "BindMonitor", execution_type, nullptr, 0, bind_hook);

    // Now enumerate the IDs.
    REQUIRE(bpf_link_get_next_id(0, &id1) == 0);
    fd_t fd1 = bpf_link_get_fd_by_id(id1);
    REQUIRE(fd1 >= 0);
    Platform::_close(fd1);

    uint32_t id2;
    REQUIRE(bpf_link_get_next_id(id1, &id2) == 0);
    fd_t fd2 = bpf_link_get_fd_by_id(id2);
    REQUIRE(fd2 >= 0);
    Platform::_close(fd2);

    uint32_t id3;
    REQUIRE(bpf_link_get_next_id(id2, &id3) < 0);
    REQUIRE(errno == ENOENT);
}

DECLARE_ALL_TEST_CASES("enumerate link IDs", "[libbpf]", _test_enumerate_link_IDs);

static void
_test_enumerate_link_IDs_with_bpf(ebpf_execution_type_t execution_type)
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();
    program_info_provider_t sample_program_info;
    REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);
    program_info_provider_t bind_program_info;
    REQUIRE(bind_program_info.initialize(EBPF_PROGRAM_TYPE_BIND) == EBPF_SUCCESS);
    single_instance_hook_t sample_hook(EBPF_PROGRAM_TYPE_SAMPLE, EBPF_ATTACH_TYPE_SAMPLE, BPF_LINK_TYPE_UNSPEC);
    REQUIRE(sample_hook.initialize() == EBPF_SUCCESS);
    single_instance_hook_t bind_hook(EBPF_PROGRAM_TYPE_BIND, EBPF_ATTACH_TYPE_BIND, BPF_LINK_TYPE_PLAIN);
    REQUIRE(bind_hook.initialize() == EBPF_SUCCESS);

    // Verify the enumeration is empty.
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    REQUIRE(bpf(BPF_LINK_GET_NEXT_ID, &attr, sizeof(attr)) == -ENOENT);

    memset(&attr, 0, sizeof(attr));
    attr.link_id = EBPF_ID_NONE;
    REQUIRE(bpf(BPF_LINK_GET_NEXT_ID, &attr, sizeof(attr)) == -ENOENT);

    // Load and attach some programs.
    program_load_attach_helper_t sample_helper;
    const char* sample_object_file_name =
        (execution_type == EBPF_EXECUTION_NATIVE ? "test_sample_ebpf_um.dll" : "test_sample_ebpf.o");
    sample_helper.initialize(
        sample_object_file_name, BPF_PROG_TYPE_SAMPLE, "test_program_entry", execution_type, nullptr, 0, sample_hook);
    program_load_attach_helper_t bind_helper;
    const char* bind_object_file_name =
        (execution_type == EBPF_EXECUTION_NATIVE ? "bindmonitor_um.dll" : "bindmonitor.o");
    bind_helper.initialize(
        bind_object_file_name, BPF_PROG_TYPE_BIND, "BindMonitor", execution_type, nullptr, 0, bind_hook);

    // Now enumerate the IDs.
    memset(&attr, 0, sizeof(attr));
    REQUIRE(bpf(BPF_LINK_GET_NEXT_ID, &attr, sizeof(attr)) == 0);
    uint32_t id1 = attr.link_get_next_id.next_id;

    memset(&attr, 0, sizeof(attr));
    attr.link_id = id1;
    fd_t fd1 = bpf(BPF_LINK_GET_FD_BY_ID, &attr, sizeof(attr));
    REQUIRE(fd1 >= 0);

    REQUIRE(bpf(BPF_LINK_GET_NEXT_ID, &attr, sizeof(attr)) == 0);
    uint32_t id2 = attr.link_get_next_id.next_id;

    memset(&attr, 0, sizeof(attr));
    attr.link_id = id2;
    fd_t fd2 = bpf(BPF_LINK_GET_FD_BY_ID, &attr, sizeof(attr));
    REQUIRE(fd2 >= 0);

    REQUIRE(bpf(BPF_LINK_GET_NEXT_ID, &attr, sizeof(attr)) == -ENOENT);

    // Get info on the first link.
    memset(&attr, 0, sizeof(attr));
    sys_bpf_link_info_t info = {};
    attr.info.bpf_fd = fd1;
    attr.info.info = (uintptr_t)&info;
    attr.info.info_len = sizeof(info);
    REQUIRE(bpf(BPF_OBJ_GET_INFO_BY_FD, &attr, sizeof(attr)) == 0);
    REQUIRE(info.type == BPF_LINK_TYPE_UNSPEC);
    REQUIRE(info.id == id1);
    REQUIRE(info.prog_id != 0);

    // Detach the first link.
    memset(&attr, 0, sizeof(attr));
    attr.link_detach.link_fd = fd1;
    REQUIRE(bpf(BPF_LINK_DETACH, &attr, sizeof(attr)) == 0);

    // Get info on the detached link.
    memset(&attr, 0, sizeof(attr));
    attr.info.bpf_fd = fd1;
    attr.info.info = (uintptr_t)&info;
    attr.info.info_len = sizeof(info);
    REQUIRE(bpf(BPF_OBJ_GET_INFO_BY_FD, &attr, sizeof(attr)) == 0);
    REQUIRE(info.type == BPF_LINK_TYPE_UNSPEC);
    REQUIRE(info.id == id1);
    REQUIRE(info.prog_id == 0);

    // Pin the detached link.
    memset(&attr, 0, sizeof(attr));
    attr.obj_pin.bpf_fd = fd1;
    attr.obj_pin.pathname = (uintptr_t) "MyPath";
    REQUIRE(bpf(BPF_OBJ_PIN, &attr, sizeof(attr)) == 0);

    // Verify that bpf_fd must be 0 when calling BPF_OBJ_GET.
    REQUIRE(bpf(BPF_OBJ_GET, &attr, sizeof(attr)) == -EINVAL);

    // Retrieve a new fd from the pin path.
    attr.obj_pin.bpf_fd = 0;
    fd_t fd3 = bpf(BPF_OBJ_GET, &attr, sizeof(attr));
    REQUIRE(fd3 > 0);

    // Get info on the new fd.
    memset(&attr, 0, sizeof(attr));
    attr.info.bpf_fd = fd3;
    attr.info.info = (uintptr_t)&info;
    attr.info.info_len = sizeof(info);
    REQUIRE(bpf(BPF_OBJ_GET_INFO_BY_FD, &attr, sizeof(attr)) == 0);
    REQUIRE(info.id == id1);

    // Get info on the second link.
    memset(&attr, 0, sizeof(attr));
    info = {};
    attr.info.bpf_fd = fd2;
    attr.info.info = (uintptr_t)&info;
    attr.info.info_len = sizeof(info);
    REQUIRE(bpf(BPF_OBJ_GET_INFO_BY_FD, &attr, sizeof(attr)) == 0);
    REQUIRE(info.type == BPF_LINK_TYPE_PLAIN);
    REQUIRE(info.id == id2);
    REQUIRE(info.prog_id != 0);

    // And for completeness, try an invalid bpf() call.
    REQUIRE(bpf(-1, &attr, sizeof(attr)) == -EINVAL);

    // Unpin the link.
    REQUIRE(ebpf_object_unpin("MyPath") == EBPF_SUCCESS);

    Platform::_close(fd1);
    Platform::_close(fd2);
    Platform::_close(fd3);
}

DECLARE_ALL_TEST_CASES("enumerate link IDs with bpf", "[libbpf][bpf]", _test_enumerate_link_IDs_with_bpf);

static void
_test_bpf_prog_attach(ebpf_execution_type_t execution_type)
{
    _test_helper_libbpf test_helper;
    test_helper.initialize();

    const char* file_name =
        (execution_type == EBPF_EXECUTION_NATIVE ? "cgroup_sock_addr_um.dll" : "cgroup_sock_addr.o");
    struct bpf_object* object = bpf_object__open(file_name);
    REQUIRE(object != nullptr);

    struct bpf_program* program = bpf_object__find_program_by_name(object, "authorize_connect4");
    REQUIRE(program != nullptr);

    REQUIRE(bpf_object__load(object) == 0);

    int program_fd = bpf_program__fd(program);
    REQUIRE(program_fd > 0);

    // Verify we can't attach the program to an attach type that doesn't work with this API.
    REQUIRE(bpf_prog_attach(program_fd, 0, BPF_ATTACH_TYPE_SAMPLE, 0) == -ENOTSUP);

    // Verify we can't use an illegal program fd.
    REQUIRE(bpf_prog_attach(ebpf_fd_invalid, 0, BPF_CGROUP_INET4_CONNECT, 0) == -EBADF);

    // TODO (issue #1028): Currently one can pass an invalid attachable fd and bpf_prog_attach
    // will succeed because it's temporarily just treated as a compartment id. The following
    // should instead return errors.
    REQUIRE(bpf_prog_attach(program_fd, ebpf_fd_invalid, BPF_CGROUP_INET4_CONNECT, 0) == 0);
    uint32_t link_id;
    REQUIRE(bpf_link_get_next_id(0, &link_id) == 0);
    fd_t link_fd = bpf_link_get_fd_by_id(link_id);
    REQUIRE(link_fd >= 0);
    REQUIRE(bpf_link_detach(link_fd) == 0);
    REQUIRE(bpf_prog_attach(program_fd, program_fd, BPF_CGROUP_INET4_CONNECT, 0) == 0);

    bpf_object__close(object);
}

DECLARE_ALL_TEST_CASES("bpf_prog_attach", "[libbpf]", _test_bpf_prog_attach);

static void
_test_bpf_link_pin(ebpf_execution_type_t execution_type)
{
    _test_helper_libbpf test_helper;
    test_helper.initialize();

    const char* file_name =
        (execution_type == EBPF_EXECUTION_NATIVE ? "test_sample_ebpf_um.dll" : "test_sample_ebpf.o");
    struct bpf_object* object = bpf_object__open(file_name);
    REQUIRE(object != nullptr);

    struct bpf_program* program = bpf_object__find_program_by_name(object, "test_program_entry");
    REQUIRE(program != nullptr);

    // Load and pin the program.
    REQUIRE(bpf_object__load(object) == 0);
    const char* program_pin_name = "ProgramPinName";
    REQUIRE(bpf_program__pin(program, program_pin_name) == 0);
    int program_fd = bpf_program__fd(program);
    REQUIRE(program_fd > 0);

    // Verify we can't attach the program to a different attach type.
    REQUIRE(bpf_prog_attach(program_fd, 0, BPF_CGROUP_INET4_CONNECT, 0) == -EINVAL);

    // Attach the program so we get a link object.
    bpf_link_ptr link(bpf_program__attach(program));
    REQUIRE(link != nullptr);

    // Verify that unpinning an unpinned link fails.
    REQUIRE(bpf_link__unpin(link.get()) == -ENOENT);

    // Verify that pinning a link to an already-in-use path fails.
    REQUIRE(bpf_link__pin(link.get(), program_pin_name) == -EEXIST);

    // Verify that pinning a link to a new path works.
    REQUIRE(bpf_link__pin(link.get(), "MyPath") == 0);

    // Verify that pinning an already-pinned link fails.
    REQUIRE(bpf_link__pin(link.get(), "MyPath2") == -EBUSY);

    REQUIRE(bpf_link__unpin(link.get()) == 0);

    REQUIRE(bpf_link__destroy(link.release()) == 0);
    REQUIRE(bpf_program__unpin(program, program_pin_name) == 0);

    bpf_program__unload(program);

    bpf_object__close(object);
}

DECLARE_ALL_TEST_CASES("bpf_link__pin", "[libbpf]", _test_bpf_link_pin);

static void
_test_bpf_obj_get_info_by_fd(ebpf_execution_type_t execution_type)
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();
    program_info_provider_t sample_program_info;
    REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);
    single_instance_hook_t sample_hook(EBPF_PROGRAM_TYPE_SAMPLE, EBPF_ATTACH_TYPE_SAMPLE);
    REQUIRE(sample_hook.initialize() == EBPF_SUCCESS);
    program_load_attach_helper_t sample_helper;
    const char* file_name = (execution_type == EBPF_EXECUTION_NATIVE ? "map_reuse_um.dll" : "map_reuse.o");
    sample_helper.initialize(file_name, BPF_PROG_TYPE_SAMPLE, "lookup_update", execution_type, nullptr, 0, sample_hook);

    struct bpf_object* object = sample_helper.get_object();
    REQUIRE(object != nullptr);

    struct bpf_program* program = bpf_object__next_program(object, nullptr);
    REQUIRE(program != nullptr);

    const char* program_name = bpf_program__name(program);
    REQUIRE(program_name != nullptr);

    int program_fd = bpf_program__fd(program);
    REQUIRE(program_fd > 0);

    // Fetch info about the maps and verify it matches what we'd expect.
    bpf_map_info map_info[3];
    uint32_t map_info_size = sizeof(bpf_map_info);

    // Find the inner map.
    struct bpf_map* map = bpf_object__find_map_by_name(object, "inner_map");
    REQUIRE(map != nullptr);

    int map_fd = bpf_map__fd(map);
    REQUIRE(map_fd > 0);

    bpf_map_info inner_map_info;
    REQUIRE(bpf_obj_get_info_by_fd(map_fd, &inner_map_info, &map_info_size) == 0);

    // Find the outer map.
    map = bpf_object__find_map_by_name(object, "outer_map");
    REQUIRE(map != nullptr);

    map_fd = bpf_map__fd(map);
    REQUIRE(map_fd > 0);

    const char* map_name = bpf_map__name(map);
    REQUIRE(map_name != nullptr);

    REQUIRE(bpf_obj_get_info_by_fd(map_fd, &map_info[0], &map_info_size) == 0);

    bpf_map_info expected_map_info = {
        .type = BPF_MAP_TYPE_HASH_OF_MAPS,
        .key_size = sizeof(uint32_t),
        .value_size = sizeof(uint32_t),
        .max_entries = 1,
        .name = {0},
        .pinned_path_count = 1};
    expected_map_info.id = map_info[0].id;
    expected_map_info.inner_map_id = inner_map_info.id;
    strcpy_s(expected_map_info.name, sizeof(expected_map_info.name), map_name);
    if (strlen(map_name) < sizeof(expected_map_info.name)) {
        memset(expected_map_info.name + strlen(map_name), 0, sizeof(expected_map_info.name) - strlen(map_name));
    }

    // Verify the map info matches what we expect.
    REQUIRE(memcmp(&map_info[0], &expected_map_info, sizeof(expected_map_info)) == 0);

    // Find the second map.
    map = bpf_object__find_map_by_name(object, "port_map");
    REQUIRE(map != nullptr);

    map_fd = bpf_map__fd(map);
    REQUIRE(map_fd > 0);

    map_name = bpf_map__name(map);
    REQUIRE(map_name != nullptr);

    REQUIRE(bpf_obj_get_info_by_fd(map_fd, &map_info[1], &map_info_size) == 0);

    expected_map_info.type = BPF_MAP_TYPE_ARRAY;
    expected_map_info.id = map_info[1].id;
    expected_map_info.inner_map_id = 0;
    strcpy_s(expected_map_info.name, sizeof(expected_map_info.name), map_name);
    if (strlen(map_name) < sizeof(expected_map_info.name)) {
        memset(expected_map_info.name + strlen(map_name), 0, sizeof(expected_map_info.name) - strlen(map_name));
    }

    // Verify the map info matches what we expect.
    REQUIRE(memcmp(&map_info[1], &expected_map_info, sizeof(expected_map_info)) == 0);

    // Get info but pass in a buffer that is too small.
    uint32_t reduced_map_info_size = sizeof(bpf_map_info) / 2;
    memset(&map_info[2], 0xa, sizeof(map_info[2]));
    REQUIRE(bpf_obj_get_info_by_fd(map_fd, &map_info[2], &reduced_map_info_size) == 0);
    // Verify the map info matches what we expect.
    REQUIRE(memcmp(&map_info[2], &expected_map_info, reduced_map_info_size) == 0);
    const std::vector<std::byte> buf(sizeof(bpf_map_info) - reduced_map_info_size, std::byte{0xa});
    REQUIRE(
        memcmp(
            reinterpret_cast<std::byte*>(&map_info[2]) + reduced_map_info_size,
            buf.data(),
            sizeof(bpf_map_info) - reduced_map_info_size) == 0);

    // Fetch info about the program and verify it matches what we'd expect.
    bpf_prog_info program_info = {};
    uint32_t program_info_size = sizeof(program_info);
    REQUIRE(bpf_obj_get_info_by_fd(program_fd, &program_info, &program_info_size) == 0);
    REQUIRE(program_info_size == sizeof(program_info));
    REQUIRE(strcmp(program_info.name, program_name) == 0);
    REQUIRE(program_info.nr_map_ids == 2);
    REQUIRE(program_info.map_ids == 0);
    REQUIRE(program_info.type == BPF_PROG_TYPE_SAMPLE);

    // Get info but pass in a buffer that smaller than the minimum required input size.
    bpf_prog_info reduced_program_info = {};
    uint32_t reduced_prog_info_size = EBPF_OFFSET_OF(bpf_prog_info, name) - 1;
    REQUIRE(bpf_obj_get_info_by_fd(program_fd, &reduced_program_info, &reduced_prog_info_size) == -EINVAL);

    // Get info but pass in a output buffer that is smaller than the full size of bpf_prog_info.
    reduced_prog_info_size = sizeof(bpf_prog_info) / 2;
    memset(&reduced_program_info, 0xa, sizeof(reduced_program_info));
    reduced_program_info.nr_map_ids = 0;
    reduced_program_info.map_ids = 0;
    REQUIRE(bpf_obj_get_info_by_fd(program_fd, &reduced_program_info, &reduced_prog_info_size) == 0);
    // Verify the program info matches what we expect.
    REQUIRE(memcmp(&reduced_program_info, &program_info, reduced_prog_info_size) == 0);
    const std::vector<std::byte> buf2(sizeof(bpf_prog_info) - reduced_prog_info_size, std::byte{0xa});
    REQUIRE(
        memcmp(
            reinterpret_cast<std::byte*>(&reduced_program_info) + reduced_prog_info_size,
            buf2.data(),
            sizeof(bpf_prog_info) - reduced_prog_info_size) == 0);

    // Fetch info about the maps and verify it matches what we'd expect.
    ebpf_id_t map_ids[2] = {0};
    program_info.map_ids = (uintptr_t)map_ids;
    REQUIRE(bpf_obj_get_info_by_fd(program_fd, &program_info, &program_info_size) == 0);
    REQUIRE(map_ids[0] == map_info[0].id);
    REQUIRE(map_ids[1] == map_info[1].id);

    // Try again with nr_map_ids set to get only partial.
    map_ids[0] = map_ids[1] = 0;
    program_info.nr_map_ids = 1;
    program_info.map_ids = (uintptr_t)map_ids;
    REQUIRE(bpf_obj_get_info_by_fd(program_fd, &program_info, &program_info_size) == -EFAULT);
    REQUIRE(map_ids[0] == map_info[0].id);

    // Try again with an invalid pointer.
    program_info.map_ids++;
    REQUIRE(bpf_obj_get_info_by_fd(program_fd, &program_info, &program_info_size) == -EFAULT);

    // Fetch info about the attachment and verify it matches what we'd expect.
    uint32_t link_id;
    REQUIRE(bpf_link_get_next_id(0, &link_id) == 0);
    fd_t link_fd = bpf_link_get_fd_by_id(link_id);
    REQUIRE(link_fd >= 0);

    bpf_link_info link_info;
    uint32_t link_info_size = sizeof(link_info);
    REQUIRE(bpf_obj_get_info_by_fd(link_fd, &link_info, &link_info_size) == 0);
    REQUIRE(link_info_size == sizeof(link_info));

    REQUIRE(link_info.prog_id == program_info.id);
    REQUIRE(link_info.attach_type == BPF_ATTACH_TYPE_SAMPLE);

    // Get info but pass in a buffer that is too small.
    bpf_link_info reduced_link_info = {};
    uint32_t reduced_link_info_size = sizeof(bpf_link_info) / 2;
    memset(&reduced_link_info, 0xa, sizeof(reduced_link_info));
    REQUIRE(bpf_obj_get_info_by_fd(link_fd, &reduced_link_info, &reduced_link_info_size) == 0);
    // Verify the link info matches what we expect.
    REQUIRE(memcmp(&reduced_link_info, &link_info, reduced_link_info_size) == 0);
    const std::vector<std::byte> buf3(sizeof(bpf_link_info) - reduced_link_info_size, std::byte{0xa});
    REQUIRE(
        memcmp(
            reinterpret_cast<std::byte*>(&reduced_link_info) + reduced_link_info_size,
            buf3.data(),
            sizeof(bpf_link_info) - reduced_link_info_size) == 0);

    // Verify we can detach using this link fd.
    // This is the flow used by bpftool to detach a link.
    REQUIRE(bpf_link_detach(link_fd) == 0);

    Platform::_close(link_fd);
}

DECLARE_ALL_TEST_CASES("bpf_obj_get_info_by_fd", "[libbpf]", _test_bpf_obj_get_info_by_fd);

static void
_test_bpf_obj_get_info_by_fd_2(ebpf_execution_type_t execution_type)
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();
    program_info_provider_t sock_addr_program_info;
    REQUIRE(sock_addr_program_info.initialize(EBPF_PROGRAM_TYPE_CGROUP_SOCK_ADDR) == EBPF_SUCCESS);
    single_instance_hook_t v4_connect_hook(EBPF_PROGRAM_TYPE_CGROUP_SOCK_ADDR, EBPF_ATTACH_TYPE_CGROUP_INET4_CONNECT);
    REQUIRE(v4_connect_hook.initialize() == EBPF_SUCCESS);

    program_load_attach_helper_t sock_addr_helper;
    const char* file_name =
        (execution_type == EBPF_EXECUTION_NATIVE ? "cgroup_sock_addr_um.dll" : "cgroup_sock_addr.o");
    sock_addr_helper.initialize(
        file_name, BPF_PROG_TYPE_CGROUP_SOCK_ADDR, "authorize_connect4", execution_type, nullptr, 0, v4_connect_hook);

    struct bpf_object* object = sock_addr_helper.get_object();
    REQUIRE(object != nullptr);

    struct bpf_program* program = bpf_object__find_program_by_name(object, "authorize_connect4");
    REQUIRE(program != nullptr);

    int program_fd = bpf_program__fd(program);
    REQUIRE(program_fd > 0);

    // Fetch info about the program and verify it matches what we'd expect.
    bpf_prog_info program_info = {};
    uint32_t program_info_size = sizeof(program_info);
    REQUIRE(bpf_obj_get_info_by_fd(program_fd, &program_info, &program_info_size) == 0);
    REQUIRE(program_info_size == sizeof(program_info));
    REQUIRE(strcmp(program_info.name, "authorize_connect4") == 0);
    REQUIRE(program_info.nr_map_ids == 2);
    REQUIRE(program_info.map_ids == 0);
    REQUIRE(program_info.type == BPF_PROG_TYPE_CGROUP_SOCK_ADDR);

    // Fetch info about the attachment and verify it matches what we'd expect.
    uint32_t link_id;
    REQUIRE(bpf_link_get_next_id(0, &link_id) == 0);
    fd_t link_fd = bpf_link_get_fd_by_id(link_id);
    REQUIRE(link_fd >= 0);

    bpf_link_info link_info;
    uint32_t link_info_size = sizeof(link_info);
    REQUIRE(bpf_obj_get_info_by_fd(link_fd, &link_info, &link_info_size) == 0);
    REQUIRE(link_info_size == sizeof(link_info));

    REQUIRE(link_info.prog_id == program_info.id);
    REQUIRE(link_info.attach_type == BPF_CGROUP_INET4_CONNECT);

    // Verify we can detach using this link fd.
    // This is the flow used by bpftool to detach a link.
    REQUIRE(bpf_link_detach(link_fd) == 0);

    Platform::_close(link_fd);
}

DECLARE_ALL_TEST_CASES("bpf_obj_get_info_by_fd_2", "[libbpf]", _test_bpf_obj_get_info_by_fd_2);

TEST_CASE("libbpf_prog_type_by_name_test", "[libbpf]")
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();
    bpf_prog_type prog_type;
    bpf_attach_type expected_attach_type;

    // Try a cross-platform type.
    REQUIRE(libbpf_prog_type_by_name("sockops", &prog_type, &expected_attach_type) == 0);
    REQUIRE(prog_type == BPF_PROG_TYPE_SOCK_OPS);
    REQUIRE(expected_attach_type == BPF_CGROUP_SOCK_OPS);

    // Try a Windows-specific type.
    REQUIRE(libbpf_prog_type_by_name("bind", &prog_type, &expected_attach_type) == 0);
    REQUIRE(prog_type == BPF_PROG_TYPE_BIND);
    REQUIRE(expected_attach_type == BPF_ATTACH_TYPE_BIND);

    // Try a random name. This should fail.
    REQUIRE(libbpf_prog_type_by_name("default", &prog_type, &expected_attach_type) == -ESRCH);
    REQUIRE(errno == ESRCH);

    REQUIRE(libbpf_prog_type_by_name(nullptr, &prog_type, &expected_attach_type) == -EINVAL);
    REQUIRE(errno == EINVAL);
}

TEST_CASE("libbpf_bpf_prog_type_str", "[libbpf]")
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();

    const char* prog_type_str_sample = libbpf_bpf_prog_type_str(BPF_PROG_TYPE_SAMPLE);
    REQUIRE(prog_type_str_sample);
    REQUIRE(strcmp(prog_type_str_sample, "sample") == 0);
    const char* prog_type_str_unspec = libbpf_bpf_prog_type_str(BPF_PROG_TYPE_UNSPEC);
    REQUIRE(prog_type_str_unspec);
    REQUIRE(strcmp(prog_type_str_unspec, "unspec") == 0);
    REQUIRE(libbpf_bpf_prog_type_str((bpf_prog_type)123) == nullptr);
}

TEST_CASE("libbpf_get_error", "[libbpf]")
{
    errno = 123;
    REQUIRE(libbpf_get_error(nullptr) == -123);

    char buffer[80];
    REQUIRE(libbpf_strerror(errno, buffer, sizeof(buffer)) == -ENOENT);
    REQUIRE(strcmp(buffer, "Unknown libbpf error 123") == 0);
}

TEST_CASE("libbpf attach type names", "[libbpf]")
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();

    enum bpf_attach_type attach_type;
    for (int i = 1; i < __MAX_BPF_ATTACH_TYPE; i++) {
        // Skip types that are not defined in ebpfcore.
        if (ebpf_core_attach_types.find(static_cast<bpf_attach_type>(i)) == ebpf_core_attach_types.end())
            continue;
        const char* type_str = libbpf_bpf_attach_type_str((enum bpf_attach_type)i);

        REQUIRE(libbpf_attach_type_by_name(type_str, &attach_type) == 0);
        REQUIRE(attach_type == i);
    }
    REQUIRE(strcmp(libbpf_bpf_attach_type_str(BPF_ATTACH_TYPE_UNSPEC), "unspec") == 0);
    REQUIRE(libbpf_bpf_attach_type_str((bpf_attach_type)123) == nullptr);
    REQUIRE(libbpf_attach_type_by_name("other", &attach_type) == -ESRCH);
    REQUIRE(libbpf_attach_type_by_name(nullptr, &attach_type) == -EINVAL);
}

TEST_CASE("libbpf link type names", "[libbpf]")
{
    REQUIRE(strcmp(libbpf_bpf_link_type_str(BPF_LINK_TYPE_PLAIN), "plain") == 0);
    REQUIRE(strcmp(libbpf_bpf_link_type_str(BPF_LINK_TYPE_UNSPEC), "unspec") == 0);
    REQUIRE(strcmp(libbpf_bpf_link_type_str(BPF_LINK_TYPE_CGROUP), "cgroup") == 0);
    REQUIRE(strcmp(libbpf_bpf_link_type_str(BPF_LINK_TYPE_XDP), "xdp") == 0);
    REQUIRE(libbpf_bpf_link_type_str((bpf_link_type)123) == nullptr);
}

TEST_CASE("libbpf map type names", "[libbpf]")
{
    REQUIRE(strcmp(libbpf_bpf_map_type_str(BPF_MAP_TYPE_UNSPEC), "unspec") == 0);
    REQUIRE(strcmp(libbpf_bpf_map_type_str(BPF_MAP_TYPE_HASH), "hash") == 0);
    REQUIRE(strcmp(libbpf_bpf_map_type_str(BPF_MAP_TYPE_ARRAY), "array") == 0);
    REQUIRE(strcmp(libbpf_bpf_map_type_str(BPF_MAP_TYPE_PROG_ARRAY), "prog_array") == 0);
    REQUIRE(strcmp(libbpf_bpf_map_type_str(BPF_MAP_TYPE_PERCPU_HASH), "percpu_hash") == 0);
    REQUIRE(strcmp(libbpf_bpf_map_type_str(BPF_MAP_TYPE_PERCPU_ARRAY), "percpu_array") == 0);
    REQUIRE(strcmp(libbpf_bpf_map_type_str(BPF_MAP_TYPE_HASH_OF_MAPS), "hash_of_maps") == 0);
    REQUIRE(strcmp(libbpf_bpf_map_type_str(BPF_MAP_TYPE_ARRAY_OF_MAPS), "array_of_maps") == 0);
    REQUIRE(strcmp(libbpf_bpf_map_type_str(BPF_MAP_TYPE_LRU_HASH), "lru_hash") == 0);
    REQUIRE(strcmp(libbpf_bpf_map_type_str(BPF_MAP_TYPE_LPM_TRIE), "lpm_trie") == 0);
    REQUIRE(strcmp(libbpf_bpf_map_type_str(BPF_MAP_TYPE_QUEUE), "queue") == 0);
    REQUIRE(strcmp(libbpf_bpf_map_type_str(BPF_MAP_TYPE_LRU_PERCPU_HASH), "lru_percpu_hash") == 0);
    REQUIRE(strcmp(libbpf_bpf_map_type_str(BPF_MAP_TYPE_STACK), "stack") == 0);
    REQUIRE(strcmp(libbpf_bpf_map_type_str(BPF_MAP_TYPE_RINGBUF), "ringbuf") == 0);
    REQUIRE(strcmp(libbpf_bpf_map_type_str(BPF_MAP_TYPE_PERF_EVENT_ARRAY), "perf_event_array") == 0);
    REQUIRE(libbpf_bpf_map_type_str((bpf_map_type)123) == nullptr);
}

TEST_CASE("bpf_object__open with .dll", "[libbpf]")
{
    _test_helper_libbpf test_helper;
    test_helper.initialize();

    struct bpf_object* object = bpf_object__open("test_sample_ebpf_um.dll");
    REQUIRE(object != nullptr);

    struct bpf_program* program = bpf_object__next_program(object, nullptr);
    REQUIRE(program != nullptr);
    REQUIRE(bpf_program__type(program) == BPF_PROG_TYPE_SAMPLE);
    REQUIRE(bpf_program__get_expected_attach_type(program) == BPF_ATTACH_TYPE_SAMPLE);

    REQUIRE(bpf_object__next_program(object, program) == nullptr);

    // Trying to attach the program should fail since it's not loaded yet.
    bpf_link_ptr link(bpf_program__attach(program));
    REQUIRE(link == nullptr);
    REQUIRE(libbpf_get_error(link.get()) == -EINVAL);

    // Load the program.
    REQUIRE(bpf_object__load(object) == 0);

    // Attach should now succeed.
    link.reset(bpf_program__attach(program));
    REQUIRE(link != nullptr);

    REQUIRE(bpf_link__destroy(link.release()) == 0);

    bpf_object__close(object);
}

TEST_CASE("bpf_object__open_file with .dll", "[libbpf]")
{
    _test_helper_libbpf test_helper;
    test_helper.initialize();

    const char* my_object_name = "my_object_name";
    struct bpf_object_open_opts opts = {0};
    opts.object_name = my_object_name;
    struct bpf_object* object = bpf_object__open_file("test_sample_ebpf_um.dll", &opts);
    REQUIRE(object != nullptr);

    REQUIRE(strcmp(bpf_object__name(object), my_object_name) == 0);

    struct bpf_program* program = bpf_object__next_program(object, nullptr);
    REQUIRE(program != nullptr);
    REQUIRE(bpf_program__type(program) == BPF_PROG_TYPE_SAMPLE);
    REQUIRE(bpf_program__get_expected_attach_type(program) == BPF_ATTACH_TYPE_SAMPLE);

    REQUIRE(bpf_object__next_program(object, program) == nullptr);

    struct bpf_map* map = bpf_object__next_map(object, nullptr);
    REQUIRE(map != nullptr);
    REQUIRE(strcmp(bpf_map__name(map), "test_map") == 0);
    REQUIRE(bpf_map__fd(map) == ebpf_fd_invalid);
    map = bpf_object__next_map(object, map);
    REQUIRE(map == nullptr);

    // Trying to attach the program should fail since it's not loaded yet.
    bpf_link_ptr link(bpf_program__attach(program));
    REQUIRE(link == nullptr);
    REQUIRE(libbpf_get_error(link.get()) == -EINVAL);

    // Load the program.
    REQUIRE(bpf_object__load(object) == 0);

    // The maps should now have FDs.
    map = bpf_object__next_map(object, nullptr);
    REQUIRE(map != nullptr);
    REQUIRE(strcmp(bpf_map__name(map), "test_map") == 0);
    REQUIRE(bpf_map__fd(map) != ebpf_fd_invalid);
    map = bpf_object__next_map(object, map);
    REQUIRE(map == nullptr);

    // Attach should now succeed.
    link.reset(bpf_program__attach(program));
    REQUIRE(link != nullptr);

    REQUIRE(bpf_link__destroy(link.release()) == 0);

    bpf_object__close(object);
}

TEST_CASE("bpf_object__load with _um.dll-native", "[libbpf]")
{
    _test_helper_libbpf test_helper;
    test_helper.initialize();

    const char* my_object_name = "my_object_name";
    struct bpf_object_open_opts opts = {0};
    opts.object_name = my_object_name;
    struct bpf_object* object = bpf_object__open_file("test_sample_ebpf_um.dll", &opts);
    REQUIRE(object != nullptr);

    REQUIRE(strcmp(bpf_object__name(object), my_object_name) == 0);

    struct bpf_program* program = bpf_object__find_program_by_name(object, "test_program_entry");
    REQUIRE(program != nullptr);

    REQUIRE(bpf_program__fd(program) == ebpf_fd_invalid);
    REQUIRE(bpf_program__type(program) == BPF_PROG_TYPE_SAMPLE);

    // Make sure we cannot override the program type, since this is a native program.
    REQUIRE(bpf_program__set_type(program, BPF_PROG_TYPE_BIND) < 0);
    REQUIRE(errno == EINVAL);
    REQUIRE(bpf_program__type(program) == BPF_PROG_TYPE_SAMPLE);

    struct bpf_map* map = bpf_object__next_map(object, nullptr);
    REQUIRE(map != nullptr);
    REQUIRE(strcmp(bpf_map__name(map), "test_map") == 0);
    REQUIRE(bpf_map__fd(map) == ebpf_fd_invalid);

    // Trying to attach the program should fail since it's not loaded yet.
    bpf_link_ptr link(bpf_program__attach(program));
    REQUIRE(link == nullptr);
    REQUIRE(libbpf_get_error(link.get()) == -EINVAL);

    // Load the program.
    REQUIRE(bpf_object__load(object) == 0);

    // Attach should now succeed.
    link.reset(bpf_program__attach(program));
    REQUIRE(link != nullptr);

    // The maps should now have FDs.
    map = bpf_object__next_map(object, nullptr);
    REQUIRE(map != nullptr);
    REQUIRE(strcmp(bpf_map__name(map), "test_map") == 0);
    REQUIRE(bpf_map__fd(map) != ebpf_fd_invalid);
    REQUIRE(bpf_link__destroy(link.release()) == 0);
    bpf_object__close(object);
}

static void
_test_load_with_default_pin_root_path(ebpf_execution_type_t execution_type)
{
    _test_helper_libbpf test_helper;
    test_helper.initialize();

    const char* file_name = execution_type == EBPF_EXECUTION_NATIVE ? "map_reuse_um.dll" : "map_reuse.o";
    struct bpf_object_open_opts opts = {};
    opts.pin_root_path = GENERATE(static_cast<const char*>(nullptr), "");
    const bool null_options = GENERATE(false, true);
    bpf_object_ptr object;
    const bool from_memory = execution_type != EBPF_EXECUTION_NATIVE && GENERATE(false, true);
    if (from_memory) {
        std::ifstream file(file_name, std::ios::binary | std::ios::ate);
        REQUIRE(file.is_open());
        const auto file_size = file.tellg();
        REQUIRE(file_size > 0);
        std::vector<uint8_t> data(static_cast<size_t>(file_size));
        file.seekg(0, std::ios::beg);
        file.read(reinterpret_cast<char*>(data.data()), static_cast<std::streamsize>(data.size()));
        REQUIRE(file.good());
        object.reset(bpf_object__open_mem(data.data(), data.size(), null_options ? nullptr : &opts));
    } else {
        object.reset(bpf_object__open_file(file_name, null_options ? nullptr : &opts));
    }
    REQUIRE(object != nullptr);
    REQUIRE(object->pin_root_path == nullptr);
    REQUIRE(ebpf_object_set_execution_type(object.get(), execution_type) == EBPF_SUCCESS);

    for (auto* map : object->maps) {
        if (map->map_definition.pinning == LIBBPF_PIN_BY_NAME) {
            REQUIRE(map->pin_path == std::string("/ebpf/global/") + map->name);
        } else {
            REQUIRE(map->pin_path == nullptr);
        }
    }
    REQUIRE(bpf_object__load(object.get()) == 0);
    for (auto* map : object->maps) {
        if (map->map_definition.pinning != LIBBPF_PIN_BY_NAME) {
            REQUIRE_FALSE(bpf_map__is_pinned(map));
            continue;
        }
        REQUIRE(bpf_map__is_pinned(map));
        fd_t pinned_fd = bpf_obj_get(map->name);
        REQUIRE(pinned_fd > 0);
        struct bpf_map_info pinned_info = {};
        struct bpf_map_info map_info = {};
        uint32_t info_size = sizeof(pinned_info);
        REQUIRE(bpf_obj_get_info_by_fd(pinned_fd, &pinned_info, &info_size) == 0);
        info_size = sizeof(map_info);
        REQUIRE(bpf_obj_get_info_by_fd(bpf_map__fd(map), &map_info, &info_size) == 0);
        REQUIRE(pinned_info.id == map_info.id);
        Platform::_close(pinned_fd);
        REQUIRE(bpf_map__unpin(map, nullptr) == 0);
        REQUIRE(bpf_obj_get(map->pin_path) < 0);
    }
}

DECLARE_ALL_TEST_CASES(
    "bpf_object__load with default pin root path", "[libbpf]", _test_load_with_default_pin_root_path);

static void
_test_load_with_per_map_pin_path(ebpf_execution_type_t execution_type)
{
    _test_helper_libbpf test_helper;
    test_helper.initialize();

    const char* file_name = execution_type == EBPF_EXECUTION_NATIVE ? "test_sample_ebpf_um.dll" : "test_sample_ebpf.o";
    bpf_object_ptr object(bpf_object__open_file(file_name, nullptr));
    REQUIRE(object != nullptr);
    REQUIRE(ebpf_object_set_execution_type(object.get(), execution_type) == EBPF_SUCCESS);

    struct bpf_map* map = bpf_object__find_map_by_name(object.get(), "test_map");
    REQUIRE(map != nullptr);
    const char* pin_path = "/custompath/test_map";
    bool pinned_on_load = true;

    SECTION("set before load") { REQUIRE(bpf_map__set_pin_path(map, pin_path) == 0); }
    SECTION("clear before load")
    {
        REQUIRE(bpf_map__set_pin_path(map, pin_path) == 0);
        REQUIRE(bpf_map__set_pin_path(map, nullptr) == 0);
        pinned_on_load = false;
    }
    SECTION("set after load") { pinned_on_load = false; }

    REQUIRE_FALSE(bpf_map__is_pinned(map));
    REQUIRE(bpf_object__load(object.get()) == 0);
    REQUIRE(bpf_map__is_pinned(map) == pinned_on_load);
    if (!pinned_on_load) {
        REQUIRE(bpf_obj_get(pin_path) < 0);
        REQUIRE(bpf_map__set_pin_path(map, pin_path) == 0);
        REQUIRE_FALSE(bpf_map__is_pinned(map));
        REQUIRE(bpf_map__pin(map, nullptr) == 0);
        REQUIRE(bpf_map__is_pinned(map));
    }

    fd_t pinned_fd = bpf_obj_get(pin_path);
    REQUIRE(pinned_fd > 0);
    struct bpf_map_info pinned_info = {};
    struct bpf_map_info map_info = {};
    uint32_t info_size = sizeof(pinned_info);
    REQUIRE(bpf_obj_get_info_by_fd(pinned_fd, &pinned_info, &info_size) == 0);
    info_size = sizeof(map_info);
    REQUIRE(bpf_obj_get_info_by_fd(bpf_map__fd(map), &map_info, &info_size) == 0);
    REQUIRE(pinned_info.id == map_info.id);
    Platform::_close(pinned_fd);

    REQUIRE(bpf_map__unpin(map, nullptr) == 0);
    REQUIRE_FALSE(bpf_map__is_pinned(map));
    REQUIRE(bpf_obj_get(pin_path) < 0);
}

DECLARE_ALL_TEST_CASES("bpf_object__load with per-map pin path", "[libbpf]", _test_load_with_per_map_pin_path);

TEST_CASE("ebpf_build_map_pin_path", "[shared]")
{
    const struct
    {
        const char* root;
        const char* expected_path;
    } test_cases[] = {
        {nullptr, "map"},
        {"", "/map"},
        {"/", "/map"},
        {"\\", "\\map"},
        {"/custom", "/custom/map"},
        {"/custom/", "/custom/map"},
        {"/custom\\", "/custom\\map"},
    };
    char output[EBPF_MAX_PIN_PATH_LENGTH];
    for (const auto& test_case : test_cases) {
        CAPTURE(test_case.root);
        REQUIRE(ebpf_build_map_pin_path(output, sizeof(output), test_case.root, "map") == EBPF_SUCCESS);
        REQUIRE(std::string(output) == test_case.expected_path);
    }

    std::string root(EBPF_MAX_PIN_PATH_LENGTH - sizeof("map"), 'a');
    root.front() = '/';
    root.back() = GENERATE('/', '\\');
    REQUIRE(ebpf_build_map_pin_path(output, sizeof(output), root.c_str(), "map") == EBPF_SUCCESS);
    REQUIRE(std::string(output) == root + "map");
    REQUIRE(strlen(output) == EBPF_MAX_PIN_PATH_LENGTH - 1);
    REQUIRE(ebpf_build_map_pin_path(output, sizeof(output) - 1, root.c_str(), "map") == EBPF_INVALID_ARGUMENT);
    root.insert(1, 1, 'a');
    REQUIRE(ebpf_build_map_pin_path(output, sizeof(output), root.c_str(), "map") == EBPF_INVALID_ARGUMENT);
}

TEST_CASE("bpf_map__set_pin_path with native automatic pin path", "[libbpf]")
{
    _test_helper_libbpf test_helper;
    test_helper.initialize();

    struct bpf_object_open_opts opts = {};
    opts.pin_root_path = GENERATE("/ebpf/global", "/custompath/global");
    bpf_object_ptr object(bpf_object__open_file("map_reuse_um.dll", &opts));
    REQUIRE(object != nullptr);

    struct bpf_map* map = bpf_object__find_map_by_name(object.get(), "port_map");
    REQUIRE(map != nullptr);
    const std::string original_path = map->pin_path;

    SECTION("override")
    {
        REQUIRE(bpf_map__set_pin_path(map, "/unsupported/port_map") == -EINVAL);
        REQUIRE(errno == EINVAL);
        REQUIRE(map->pin_path == original_path);
    }

    SECTION("clear")
    {
        REQUIRE(bpf_map__set_pin_path(map, nullptr) == -EINVAL);
        REQUIRE(errno == EINVAL);
        REQUIRE(map->pin_path == original_path);
    }

    SECTION("same path") { REQUIRE(bpf_map__set_pin_path(map, original_path.c_str()) == 0); }
    SECTION("canonical alias")
    {
        char canonical_path[EBPF_MAX_PIN_PATH_LENGTH];
        REQUIRE(ebpf_canonicalize_path(canonical_path, sizeof(canonical_path), original_path.c_str()) == EBPF_SUCCESS);
        REQUIRE(bpf_map__set_pin_path(map, canonical_path) == 0);
    }

    REQUIRE(bpf_object__load(object.get()) == 0);
    REQUIRE(bpf_map__is_pinned(map));
    REQUIRE(bpf_map__set_pin_path(map, "/unsupported/port_map") == -EINVAL);
    REQUIRE(bpf_map__set_pin_path(map, nullptr) == -EINVAL);
    REQUIRE(bpf_map__unpin(map, nullptr) == 0);

    struct bpf_map* outer_map = bpf_object__find_map_by_name(object.get(), "outer_map");
    REQUIRE(outer_map != nullptr);
    REQUIRE(bpf_map__unpin(outer_map, nullptr) == 0);

    REQUIRE(bpf_map__set_pin_path(map, "/explicit/port_map") == 0);
    REQUIRE(bpf_map__pin(map, nullptr) == 0);
    REQUIRE(bpf_map__set_pin_path(map, "/explicit/port_map") == 0);
    REQUIRE(bpf_map__set_pin_path(map, nullptr) == -EINVAL);
    REQUIRE(bpf_map__unpin(map, nullptr) == 0);
    REQUIRE(bpf_map__set_pin_path(map, nullptr) == 0);
}

TEST_CASE("bpf_object__load with native per-map pin path rollback", "[libbpf]")
{
    _test_helper_libbpf test_helper;
    test_helper.initialize();

    bpf_object_ptr object(bpf_object__open_file("droppacket_um.dll", nullptr));
    REQUIRE(object != nullptr);
    REQUIRE(object->maps.size() == 2);
    const char* pin_path = "/custompath/native_rollback";
    REQUIRE(bpf_map__set_pin_path(object->maps[0], pin_path) == 0);
    REQUIRE(bpf_map__set_pin_path(object->maps[1], pin_path) == 0);

    SECTION("remove a newly created pin")
    {
        REQUIRE(bpf_object__load(object.get()) == -EEXIST);
        REQUIRE(bpf_obj_get(pin_path) < 0);
    }

    SECTION("preserve a pre-existing pin")
    {
        fd_t existing_fd = bpf_map_create(BPF_MAP_TYPE_ARRAY, nullptr, sizeof(uint32_t), sizeof(uint32_t), 1, nullptr);
        REQUIRE(existing_fd > 0);
        REQUIRE(bpf_obj_pin(existing_fd, pin_path) == 0);
        REQUIRE(bpf_object__load(object.get()) == -EEXIST);

        fd_t pinned_fd = bpf_obj_get(pin_path);
        REQUIRE(pinned_fd > 0);
        struct bpf_map_info existing_info = {};
        struct bpf_map_info pinned_info = {};
        uint32_t info_size = sizeof(existing_info);
        REQUIRE(bpf_obj_get_info_by_fd(existing_fd, &existing_info, &info_size) == 0);
        info_size = sizeof(pinned_info);
        REQUIRE(bpf_obj_get_info_by_fd(pinned_fd, &pinned_info, &info_size) == 0);
        REQUIRE(existing_info.id == pinned_info.id);
        Platform::_close(pinned_fd);
        REQUIRE(ebpf_object_unpin(pin_path) == EBPF_SUCCESS);
        Platform::_close(existing_fd);
    }
}

TEST_CASE("bpf_object__load with native automatic pin path rollback", "[libbpf]")
{
    _test_helper_libbpf test_helper;
    test_helper.initialize();

    const bool reuse_outer = GENERATE(false, true);
    const bool reuse_port = GENERATE(false, true);
    struct bpf_object_open_opts opts = {};
    opts.pin_root_path = "/custompath/native_rollback";
    bpf_object_ptr existing_object(bpf_object__open_file("map_reuse_um.dll", &opts));
    REQUIRE(existing_object != nullptr);
    REQUIRE(bpf_object__load(existing_object.get()) == 0);

    struct bpf_map* existing_outer = bpf_object__find_map_by_name(existing_object.get(), "outer_map");
    struct bpf_map* existing_port = bpf_object__find_map_by_name(existing_object.get(), "port_map");
    REQUIRE(existing_outer != nullptr);
    REQUIRE(existing_port != nullptr);
    if (!reuse_outer) {
        REQUIRE(bpf_map__unpin(existing_outer, nullptr) == 0);
    }
    if (!reuse_port) {
        REQUIRE(bpf_map__unpin(existing_port, nullptr) == 0);
    }

    const char* explicit_path = "/custompath/native_rollback/explicit";
    fd_t collision_fd = bpf_map_create(BPF_MAP_TYPE_ARRAY, nullptr, sizeof(uint32_t), sizeof(uint32_t), 1, nullptr);
    REQUIRE(collision_fd > 0);
    REQUIRE(bpf_obj_pin(collision_fd, explicit_path) == 0);

    bpf_object_ptr object(bpf_object__open_file("map_reuse_um.dll", &opts));
    REQUIRE(object != nullptr);
    struct bpf_map* inner = bpf_object__find_map_by_name(object.get(), "inner_map");
    REQUIRE(inner != nullptr);
    REQUIRE(bpf_map__set_pin_path(inner, explicit_path) == 0);

    SECTION("per-map pinning fails") { REQUIRE(bpf_object__load(object.get()) == -EEXIST); }

    SECTION("program initialization fails before map initialization")
    {
        std::vector<ebpf_program_t*> saved_programs;
        saved_programs.swap(object->programs);
        int result = bpf_object__load(object.get());
        saved_programs.swap(object->programs);
        REQUIRE(result == -EINVAL);
    }

    auto check_pin = [](const char* path, fd_t original_fd, bool expected, bool reused) {
        fd_t pinned_fd = bpf_obj_get(path);
        if (!expected) {
            REQUIRE(pinned_fd < 0);
            REQUIRE(errno == ENOENT);
            return;
        }
        REQUIRE(pinned_fd > 0);
        struct bpf_map_info original_info = {};
        struct bpf_map_info pinned_info = {};
        uint32_t info_size = sizeof(original_info);
        REQUIRE(bpf_obj_get_info_by_fd(original_fd, &original_info, &info_size) == 0);
        info_size = sizeof(pinned_info);
        REQUIRE(bpf_obj_get_info_by_fd(pinned_fd, &pinned_info, &info_size) == 0);
        if (reused) {
            REQUIRE(pinned_info.id == original_info.id);
        } else {
            REQUIRE(pinned_info.id != original_info.id);
        }
        Platform::_close(pinned_fd);
    };

    check_pin(existing_outer->pin_path, bpf_map__fd(existing_outer), true, reuse_outer);
    check_pin(existing_port->pin_path, bpf_map__fd(existing_port), true, reuse_port);
    check_pin(explicit_path, collision_fd, true, true);

    if (reuse_outer) {
        REQUIRE(bpf_map__unpin(existing_outer, nullptr) == 0);
    } else {
        REQUIRE(ebpf_object_unpin(existing_outer->pin_path) == EBPF_SUCCESS);
    }
    if (reuse_port) {
        REQUIRE(bpf_map__unpin(existing_port, nullptr) == 0);
    } else {
        REQUIRE(ebpf_object_unpin(existing_port->pin_path) == EBPF_SUCCESS);
    }
    REQUIRE(ebpf_object_unpin(explicit_path) == EBPF_SUCCESS);
    Platform::_close(collision_fd);
}

TEST_CASE("native handle-only reply size limit", "[libbpf]")
{
    _test_helper_libbpf test_helper;
    test_helper.initialize();

    const size_t map_count = GENERATE(size_t{4}, size_t{5});
    const size_t program_count = 8184;
    const size_t reply_size = offsetof(ebpf_operation_load_native_programs_reply_t, data) +
                              (map_count + program_count) * sizeof(ebpf_handle_t);
    REQUIRE(reply_size + map_count + sizeof(uint32_t) > UINT16_MAX);

    bool programs_requested = false;
    auto original_handler = device_io_control_handler;
    auto restore_handler = std::unique_ptr<void, std::function<void(void*)>>(
        &original_handler, [&](void*) { device_io_control_handler.swap(original_handler); });
    device_io_control_handler = [&](HANDLE device,
                                    DWORD code,
                                    void* input,
                                    DWORD input_size,
                                    void* output,
                                    DWORD output_size,
                                    DWORD* bytes_returned,
                                    OVERLAPPED* overlapped) -> BOOL {
        auto* request = static_cast<ebpf_operation_header_t*>(input);
        if (input != nullptr && input_size >= sizeof(*request) && request->id == EBPF_OPERATION_LOAD_NATIVE_PROGRAMS) {
            programs_requested = true;
            REQUIRE(output_size == reply_size);
            SetLastError(ERROR_ACCESS_DENIED);
            return FALSE;
        }
        BOOL success =
            original_handler(device, code, input, input_size, output, output_size, bytes_returned, overlapped);
        if (success && input != nullptr && input_size >= sizeof(*request) &&
            request->id == EBPF_OPERATION_LOAD_NATIVE_MODULE) {
            auto* reply = static_cast<ebpf_operation_load_native_module_reply_t*>(output);
            reply->count_of_maps = map_count;
            reply->count_of_programs = program_count;
        }
        return success;
    };

    size_t maps = map_count;
    size_t programs = program_count;
    std::vector<fd_t> map_fds(maps);
    std::vector<fd_t> program_fds(programs);
    REQUIRE(
        ebpf_object_load_native_by_fds("droppacket_um.dll", &maps, map_fds.data(), &programs, program_fds.data()) ==
        (reply_size <= UINT16_MAX ? EBPF_ACCESS_DENIED : EBPF_ARITHMETIC_OVERFLOW));
    REQUIRE(programs_requested == (reply_size <= UINT16_MAX));
}

// Test bpf() with the following command ids:
// BPF_MAP_CREATE, BPF_MAP_UPDATE_ELEM, BPF_MAP_LOOKUP_ELEM,
// BPF_MAP_GET_NEXT_KEY, BPF_MAP_LOOKUP_AND_DELETE_ELEM, and BPF_MAP_DELETE_ELEM.
TEST_CASE("BPF_MAP_GET_NEXT_KEY etc.", "[libbpf][bpf]")
{
    _test_helper_libbpf test_helper;
    test_helper.initialize();

    // Create a hash map.
    union bpf_attr attr = {};
    attr.map_create.map_type = BPF_MAP_TYPE_HASH;
    attr.map_create.key_size = sizeof(uint32_t);
    attr.map_create.value_size = sizeof(uint32_t);
    attr.map_create.max_entries = 3;
    attr.map_create.map_flags = 0;
    int map_fd = bpf(BPF_MAP_CREATE, &attr, sizeof(attr));
    REQUIRE(map_fd > 0);

    // Add an entry.
    uint64_t value = 12345;
    uint32_t key = 42;
    memset(&attr, 0, sizeof(attr));
    attr.map_update.map_fd = map_fd;
    attr.map_update.key = (uintptr_t)&key;
    attr.map_update.value = (uintptr_t)&value;
    attr.map_update.flags = 0;
    REQUIRE(bpf(BPF_MAP_UPDATE_ELEM, &attr, sizeof(attr)) == 0);

    // Look up the entry.
    value = 0;
    memset(&attr, 0, sizeof(attr));
    attr.map_lookup.map_fd = map_fd;
    attr.map_lookup.key = (uintptr_t)&key;
    attr.map_lookup.value = (uintptr_t)&value;
    REQUIRE(bpf(BPF_MAP_LOOKUP_ELEM, &attr, sizeof(attr)) == 0);
    REQUIRE(value == 12345);

    // Enumerate the entry.
    uint32_t next_key;
    memset(&attr, 0, sizeof(attr));
    attr.map_get_next_key.map_fd = map_fd;
    attr.map_get_next_key.key = 0;
    attr.map_get_next_key.next_key = (uintptr_t)&next_key;
    REQUIRE(bpf(BPF_MAP_GET_NEXT_KEY, &attr, sizeof(attr)) == 0);
    REQUIRE(next_key == key);

    // Verify the entry is the last entry.
    memset(&attr, 0, sizeof(attr));
    attr.map_get_next_key.map_fd = map_fd;
    attr.map_get_next_key.key = (uintptr_t)&key;
    attr.map_get_next_key.next_key = (uintptr_t)&next_key;
    REQUIRE(bpf(BPF_MAP_GET_NEXT_KEY, &attr, sizeof(attr)) < 0);
    REQUIRE(errno == ENOENT);

    // Delete the entry.
    memset(&attr, 0, sizeof(attr));
    attr.map_delete.map_fd = map_fd;
    attr.map_delete.key = (uintptr_t)&key;
    REQUIRE(bpf(BPF_MAP_DELETE_ELEM, &attr, sizeof(attr)) == 0);

    // Look up and delete the entry.
    memset(&attr, 0, sizeof(attr));
    value = 0;
    key = 42;
    attr.map_lookup.map_fd = map_fd;
    attr.map_lookup.key = (uintptr_t)&key;
    attr.map_lookup.value = (uintptr_t)&value;

    // Add the element back to the entry after the previous test entry deletion.
    bpf(BPF_MAP_UPDATE_ELEM, &attr, sizeof(attr));
    REQUIRE(bpf(BPF_MAP_LOOKUP_AND_DELETE_ELEM, &attr, sizeof(attr)) == 0);

    // Test the API again and verify looking up and deleting fails.
    REQUIRE(bpf(BPF_MAP_LOOKUP_AND_DELETE_ELEM, &attr, sizeof(attr)) < 0);
    REQUIRE(errno == ENOENT);

    // Verify that no entries exist.
    memset(&attr, 0, sizeof(attr));
    attr.map_get_next_key.map_fd = map_fd;
    attr.map_get_next_key.key = 0;
    attr.map_get_next_key.next_key = (uintptr_t)&next_key;
    REQUIRE(bpf(BPF_MAP_GET_NEXT_KEY, &attr, sizeof(attr)) < 0);
    REQUIRE(errno == ENOENT);

    // Test that the bpf_map_get_next_key returns the first key of the map if the previous key is not found.
    // Add 3 entries into the now empty map.
    for (key = 100; key < 400; key += 100) {
        value = 0;
        memset(&attr, 0, sizeof(attr));
        attr.map_update.map_fd = map_fd;
        attr.map_update.key = (uintptr_t)&key;
        attr.map_update.value = (uintptr_t)&value;
        REQUIRE(bpf(BPF_MAP_UPDATE_ELEM, &attr, sizeof(attr)) == 0);
    }

    // Look up the first key in the map, so we can check that it's returned later.
    memset(&attr, 0, sizeof(attr));
    attr.map_get_next_key.map_fd = map_fd;
    attr.map_get_next_key.key = NULL;
    attr.map_get_next_key.next_key = (uintptr_t)&next_key;
    REQUIRE(bpf(BPF_MAP_GET_NEXT_KEY, &attr, sizeof(attr)) == 0);
    uint64_t first_key = next_key;

    // Look up a key that is not present in the map, and check that the first key is returned.
    key = 123;
    memset(&attr, 0, sizeof(attr));
    attr.map_get_next_key.map_fd = map_fd;
    attr.map_get_next_key.key = (uintptr_t)&key;
    attr.map_get_next_key.next_key = (uintptr_t)&next_key;
    REQUIRE(bpf(BPF_MAP_GET_NEXT_KEY, &attr, sizeof(attr)) == 0);
    REQUIRE(next_key == first_key);

    Platform::_close(map_fd);
}

TEST_CASE("Map and program information", "[libbpf][bpf]")
{
    _test_helper_libbpf test_helper;
    test_helper.initialize();

    // Create a map.
    sys_bpf_map_create_attr_t map_create = {};
    map_create.map_type = BPF_MAP_TYPE_ARRAY;
    map_create.key_size = sizeof(uint32_t);
    map_create.value_size = sizeof(uint32_t);
    map_create.max_entries = 2;
    strncpy_s(map_create.map_name, "testing", sizeof(map_create.map_name));
    int map_fd = bpf(BPF_MAP_CREATE, (union bpf_attr*)&map_create, sizeof(map_create));
    REQUIRE(map_fd > 0);

    // Retrieve a prefix of map info.
    sys_bpf_map_info_t map_info = {};
    union bpf_attr attr = {};
    attr.info.bpf_fd = map_fd;
    attr.info.info = (uintptr_t)&map_info;
    attr.info.info_len = offsetof(sys_bpf_map_info_t, key_size);
    REQUIRE(bpf(BPF_OBJ_GET_INFO_BY_FD, &attr, sizeof(attr)) == 0);
    REQUIRE(attr.info.info_len == offsetof(sys_bpf_map_info_t, key_size));
    REQUIRE(map_info.type == map_create.map_type);
    REQUIRE(map_info.id != 0);
    REQUIRE(map_info.key_size == 0);

    // Retrieve the map info.
    attr = {};
    attr.info.bpf_fd = map_fd;
    attr.info.info = (uintptr_t)&map_info;
    attr.info.info_len = sizeof(map_info);
    REQUIRE(bpf(BPF_OBJ_GET_INFO_BY_FD, &attr, sizeof(attr)) == 0);
    REQUIRE(attr.info.info_len == sizeof(map_info));
    REQUIRE(map_info.type == map_create.map_type);
    REQUIRE(map_info.id != 0);
    REQUIRE(map_info.key_size == map_create.key_size);
    REQUIRE(map_info.value_size == map_create.value_size);
    REQUIRE(map_info.max_entries == map_create.max_entries);
    REQUIRE(map_info.map_flags == map_create.map_flags);
    REQUIRE(strncmp(map_info.name, map_create.map_name, sizeof(map_info.name)) == 0);

#if !defined(CONFIG_BPF_JIT_DISABLED)
    prevail::EbpfInst instructions[] = {
        {INST_ALU_OP_MOV | INST_CLS_ALU64, R0_RETURN_VALUE, 0}, // r0 = 0
        {INST_OP_EXIT},                                         // return r0
    };

    // Load and verify the eBPF program.
    attr = {};
    attr.prog_load.prog_type = BPF_PROG_TYPE_SAMPLE;
    attr.prog_load.insns = (uintptr_t)instructions;
    attr.prog_load.insn_cnt = _countof(instructions);
    strncpy_s(attr.prog_load.prog_name, "testing", sizeof(attr.prog_load.prog_name));
    int program_fd = bpf(BPF_PROG_LOAD, &attr, sizeof(attr));
    REQUIRE(program_fd >= 0);

    // Query full program info before any maps are bound. A non-null map_ids pointer must be ignored
    // when there are no map IDs to return.
    sys_bpf_prog_info_t program_info = {};
    attr = {};
    attr.info.bpf_fd = program_fd;
    attr.info.info = (uintptr_t)&program_info;
    attr.info.info_len = sizeof(program_info);
    program_info.nr_map_ids = 1024 * 1024;
    program_info.map_ids = (uintptr_t)1;
    REQUIRE(bpf(BPF_OBJ_GET_INFO_BY_FD, &attr, sizeof(attr)) == 0);
    REQUIRE(attr.info.info_len == sizeof(program_info));
    REQUIRE(program_info.id != 0);
    REQUIRE(program_info.nr_map_ids == 0);
    REQUIRE(strncmp(program_info.name, "testing", sizeof(program_info.name)) == 0);

    // Bind map to the program so that the ID is returned in the info.
    attr = {};
    attr.prog_bind_map.prog_fd = program_fd;
    attr.prog_bind_map.map_fd = map_fd;
    REQUIRE(bpf(BPF_PROG_BIND_MAP, &attr, sizeof(attr)) == 0);

    // Verify that we can query a prefix of fields.
    program_info = {};
    attr = {};
    attr.info.bpf_fd = program_fd;
    attr.info.info = (uintptr_t)&program_info;
    attr.info.info_len = offsetof(sys_bpf_prog_info_t, tag);
    REQUIRE(bpf(BPF_OBJ_GET_INFO_BY_FD, &attr, sizeof(attr)) == 0);
    REQUIRE(attr.info.info_len == offsetof(sys_bpf_prog_info_t, tag));
    REQUIRE(program_info.id != 0);
    REQUIRE(program_info.nr_map_ids == 0);
    REQUIRE(strnlen(program_info.name, sizeof(program_info.name)) == 0);

    // Query the full program info.
    ebpf_id_t map_ids[2] = {};
    attr.info.info_len = sizeof(program_info);
    program_info.nr_map_ids = sizeof(map_ids) / sizeof(map_ids[0]);
    program_info.map_ids = (uintptr_t)map_ids;
    REQUIRE(bpf(BPF_OBJ_GET_INFO_BY_FD, &attr, sizeof(attr)) == 0);
    REQUIRE(attr.info.info_len == sizeof(program_info));
    REQUIRE(program_info.tag[0] == 0);
    REQUIRE(program_info.jited_prog_len == 0);
    REQUIRE(program_info.xlated_prog_len == 0);
    REQUIRE(program_info.jited_prog_insns == 0);
    REQUIRE(program_info.xlated_prog_insns == 0);
    REQUIRE(program_info.load_time == 0);
    REQUIRE(program_info.created_by_uid == 0);
    REQUIRE(program_info.nr_map_ids == 1);
    REQUIRE(map_ids[0] == map_info.id);
    REQUIRE(strncmp(program_info.name, "testing", sizeof(program_info.name)) == 0);
#endif
}

TEST_CASE("libbpf_num_possible_cpus", "[libbpf]")
{
    int cpu_count = libbpf_num_possible_cpus();
    REQUIRE(cpu_count > 0);
}

TEMPLATE_TEST_CASE("map_of_maps", "[libbpf]", MAP_OF_MAPS_TYPES)
{
    constexpr bpf_map_type map_type = TestType::value;
    _test_helper_end_to_end test_helper;
    test_helper.initialize();

    // First, create an inner map.
    fd_t inner_map_fd1 =
        bpf_map_create(BPF_MAP_TYPE_ARRAY, "inner_map1", sizeof(uint32_t), sizeof(uint32_t), 1, nullptr);
    REQUIRE(inner_map_fd1 > 0);

    // Create outer map with the inner map handle in options.
    bpf_map_create_opts opts = {.inner_map_fd = (uint32_t)inner_map_fd1};
    fd_t outer_map_fd = bpf_map_create(map_type, "outer_map", sizeof(uint32_t), sizeof(fd_t), 10, &opts);
    REQUIRE(outer_map_fd > 0);

    // Create second inner map.
    fd_t inner_map_fd2 =
        bpf_map_create(BPF_MAP_TYPE_ARRAY, "inner_map2", sizeof(uint32_t), sizeof(uint32_t), 1, nullptr);
    REQUIRE(inner_map_fd2 > 0);

    // Insert both inner maps in outer map.
    uint32_t key = 1;
    uint32_t result = bpf_map_update_elem(outer_map_fd, &key, &inner_map_fd1, 0);
    REQUIRE(result == ERROR_SUCCESS);

    key = 2;
    result = bpf_map_update_elem(outer_map_fd, &key, &inner_map_fd2, 0);
    REQUIRE(result == ERROR_SUCCESS);

    // Remove the inner maps from outer map.
    key = 1;
    result = bpf_map_delete_elem(outer_map_fd, &key);
    REQUIRE(result == ERROR_SUCCESS);

    key = 2;
    result = bpf_map_delete_elem(outer_map_fd, &key);
    REQUIRE(result == ERROR_SUCCESS);

    Platform::_close(inner_map_fd2);
    Platform::_close(inner_map_fd1);
    Platform::_close(outer_map_fd);
}

TEST_CASE("libbpf_load_stress", "[libbpf]")
{
    _test_helper_libbpf test_helper;
    test_helper.initialize();

    std::vector<std::jthread> threads;
    // Schedule 4 threads per CPU to force contention.
    for (size_t i = 0; i < static_cast<size_t>(ebpf_get_cpu_count()) * 4; i++) {
        // Initialize thread object with lambda plus stop token
        threads.emplace_back([i](std::stop_token stop_token) {
            while (!stop_token.stop_requested()) {
                struct bpf_object* object = bpf_object__open("test_sample_ebpf_um.dll");
                if (!object) {
                    break;
                }
                // Enumerate maps and programs.
                bpf_program* program;
                bpf_object__for_each_program(program, object) {}
                bpf_map* map;
                bpf_object__for_each_map(map, object) {}
                bpf_object__close(object);
            }
        });
    }

    // Wait for 10 seconds.
    std::this_thread::sleep_for(std::chrono::seconds(10));

    // Stop all threads.
    for (auto& thread : threads) {
        thread.request_stop();
    }

    // Wait for all threads to stop.
    for (auto& thread : threads) {
        thread.join();
    }
}

TEST_CASE("recursive_tail_call", "[libbpf]")
{
    _test_helper_libbpf test_helper;
    test_helper.initialize();
    struct bpf_object* object = bpf_object__open("tail_call_recursive_um.dll");
    REQUIRE(object != nullptr);

    // Load the BPF program.
    REQUIRE(bpf_object__load(object) == 0);

    struct bpf_program* program = bpf_object__find_program_by_name(object, "recurse");
    REQUIRE(program != nullptr);

    // Get the map used to store the next program to call.
    struct bpf_map* map = bpf_object__find_map_by_name(object, "map");
    REQUIRE(map != nullptr);

    // Get the map used to record the number of times the program was called.
    struct bpf_map* canary_map = bpf_object__find_map_by_name(object, "canary");
    REQUIRE(canary_map != nullptr);

    // Get the fd for the program.
    fd_t program_fd = bpf_program__fd(program);
    REQUIRE(program_fd > 0);

    // Get the fd of the map.
    fd_t map_fd = bpf_map__fd(map);
    REQUIRE(map_fd > 0);

    // Get the fd of the canary map.
    fd_t canary_map_fd = bpf_map__fd(canary_map);
    REQUIRE(canary_map_fd > 0);

    uint32_t key = 0;
    uint32_t value = 0;
    REQUIRE(bpf_map_update_elem(canary_map_fd, &key, &value, 0) == 0);

    bpf_test_run_opts opts = {};
    sample_program_context_t in_ctx{0};
    sample_program_context_t out_ctx{0};
    opts.repeat = 1;
    opts.ctx_in = reinterpret_cast<uint8_t*>(&in_ctx);
    opts.ctx_size_in = sizeof(in_ctx);
    opts.ctx_out = reinterpret_cast<uint8_t*>(&out_ctx);
    opts.ctx_size_out = sizeof(out_ctx);

    capture_helper_t capture;
    std::vector<std::string> output;
    errno_t error = capture.begin_capture();
    if (error == NO_ERROR) {
        // Run the program.
        usersim_trace_logging_set_enabled(true, EBPF_TRACELOG_LEVEL_INFO, EBPF_TRACELOG_KEYWORD_PRINTK);
        int result = bpf_prog_test_run_opts(program_fd, &opts);
        usersim_trace_logging_set_enabled(false, 0, 0);

        output = capture.buffer_to_printk_vector(capture.get_stdout_contents());
        REQUIRE(result == 0);
    }

    // Verify that the printk output is correct.
    // In 'recurse' ebpf program, the printk is added even to the caller.
    // Hence the printk count is called MAX_TAIL_CALL_CNT + 1 times.
    REQUIRE(output.size() == MAX_TAIL_CALL_CNT + 1);
    for (size_t i = 0; i < MAX_TAIL_CALL_CNT + 1; i++) {
        REQUIRE(output[i] == std::format("recurse: *value={}", i));
    }

    // The program should have returned -EBPF_NO_MORE_TAIL_CALLS.
    REQUIRE(opts.retval == -EBPF_NO_MORE_TAIL_CALLS);

    // Read the map to determine how many times the program was called.
    REQUIRE(bpf_map_lookup_elem(canary_map_fd, &key, &value) == 0);

    // The program should have been called MAX_TAIL_CALL_CNT + 1 times.
    REQUIRE(value == MAX_TAIL_CALL_CNT + 1);

    // Close the map and programs.
    bpf_object__close(object);
}

TEST_CASE("sequential_tail_call", "[libbpf]")
{
    _test_helper_libbpf test_helper;
    test_helper.initialize();
    struct bpf_object* object = bpf_object__open("tail_call_sequential_um.dll");
    REQUIRE(object != nullptr);

    // Load the BPF program.
    REQUIRE(bpf_object__load(object) == 0);

    // Get the map used to store the next program to call.
    struct bpf_map* map = bpf_object__find_map_by_name(object, "map");
    REQUIRE(map != nullptr);

    // Get the map used to record the number of times the program was called.
    struct bpf_map* canary_map = bpf_object__find_map_by_name(object, "canary");
    REQUIRE(canary_map != nullptr);

    // Get the fd of the map.
    fd_t map_fd = bpf_map__fd(map);
    REQUIRE(map_fd > 0);

    // Get the fd of the canary map.
    fd_t canary_map_fd = bpf_map__fd(canary_map);
    REQUIRE(canary_map_fd > 0);

    struct bpf_program* program = bpf_object__find_program_by_name(object, "sequential0");
    REQUIRE(program);
    // Get the fd for the program.
    fd_t program_fd = bpf_program__fd(program);
    REQUIRE(program_fd > 0);

    // Invoke the first program in the chain.
    bpf_test_run_opts opts = {};
    sample_program_context_t in_ctx{0};
    sample_program_context_t out_ctx{0};
    opts.repeat = 1;
    opts.ctx_in = reinterpret_cast<uint8_t*>(&in_ctx);
    opts.ctx_size_in = sizeof(in_ctx);
    opts.ctx_out = reinterpret_cast<uint8_t*>(&out_ctx);
    opts.ctx_size_out = sizeof(out_ctx);

    capture_helper_t capture;
    std::vector<std::string> output;
    errno_t error = capture.begin_capture();
    if (error == NO_ERROR) {
        // Run the program.
        usersim_trace_logging_set_enabled(true, EBPF_TRACELOG_LEVEL_INFO, EBPF_TRACELOG_KEYWORD_PRINTK);
        int result = bpf_prog_test_run_opts(program_fd, &opts);
        usersim_trace_logging_set_enabled(false, 0, 0);

        output = capture.buffer_to_printk_vector(capture.get_stdout_contents());
        REQUIRE(result == 0);
    }

    // Verify that the printk output is correct.
    // In 'sequential' ebpf program, the printk is added even to the caller.
    // Hence the printk count is called MAX_TAIL_CALL_CNT + 1 times.
    REQUIRE(output.size() == MAX_TAIL_CALL_CNT + 1);
    for (size_t i = 0; i < MAX_TAIL_CALL_CNT + 1; i++) {
        REQUIRE(output[i] == std::format("sequential{}: *value={}", i, i));
    }

    // Read the map to determine how many times the program was called.
    uint32_t key = 0;
    uint32_t value = 0;
    REQUIRE(bpf_map_lookup_elem(canary_map_fd, &key, &value) == 0);

    // The program should have been called MAX_TAIL_CALL_CNT times.
    REQUIRE(value == MAX_TAIL_CALL_CNT + 1);

    // The last program should have returned -EBPF_NO_MORE_TAIL_CALLS.
    REQUIRE(opts.retval == -EBPF_NO_MORE_TAIL_CALLS);
}

uint32_t
emulate_sample_tail_call(std::function<ebpf_result_t(void*, uint32_t*)>& invoke)
{
    uint32_t result;
    INITIALIZE_SAMPLE_CONTEXT

    REQUIRE(invoke(reinterpret_cast<void*>(ctx), &result) == EBPF_SUCCESS);

    return result;
}

TEST_CASE("sample_tail_call_max_exceed", "[libbpf]")
{
    const int TOTAL_TAIL_CALL = MAX_TAIL_CALL_CNT + 2;

    _test_helper_end_to_end test_helper;
    test_helper.initialize();

    program_info_provider_t sample_program_info;
    REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);

        const char* file_name =
    #if defined(CONFIG_BPF_JIT_DISABLED)
        "tail_call_max_exceed_um.dll";
    #else
        "tail_call_max_exceed.o";
    #endif
        struct bpf_object* object = bpf_object__open(file_name);
    REQUIRE(object != nullptr);

    // Load the BPF program.
    REQUIRE(bpf_object__load(object) == 0);

    // Get the map used to store the next program to call.
    struct bpf_map* map = bpf_object__find_map_by_name(object, "sample_tail_call_map");
    REQUIRE(map != nullptr);

    // Get the fd of the prog array map.
    fd_t map_fd = bpf_map__fd(map);
    REQUIRE(map_fd > 0);

    std::string first_program_name{"sample_test_caller"};
    struct bpf_program* first_program = bpf_object__find_program_by_name(object, first_program_name.c_str());
    REQUIRE(first_program != nullptr);

    fd_t first_program_fd = bpf_program__fd(first_program);
    REQUIRE(first_program_fd > 0);

    // Verify that the prog_array map contains the correct number of TOTAL_TAIL_CALL programs.
    uint32_t key = 0;
    uint32_t val = 0;
    bpf_map_lookup_elem(map_fd, &key, &val);
    for (int x = 0; x < TOTAL_TAIL_CALL - 1; x++) {
        REQUIRE(bpf_map_get_next_key(map_fd, &key, &key) == 0);
        uint32_t value = 0;
        bpf_map_lookup_elem(map_fd, &key, &value);
        REQUIRE(key != 0);
    }
    REQUIRE(bpf_map_get_next_key(map_fd, &key, &key) < 0);
    REQUIRE(errno == ENOENT);

    // Create a hook for the sample program.
    single_instance_hook_t hook(EBPF_PROGRAM_TYPE_SAMPLE, EBPF_ATTACH_TYPE_SAMPLE);
    REQUIRE(hook.initialize() == EBPF_SUCCESS);

    // Attach the hook.
    bpf_link_ptr link;
    uint32_t ifindex = 0;
    REQUIRE(hook.attach_link(first_program_fd, &ifindex, sizeof(ifindex), &link) == EBPF_SUCCESS);

    std::function<ebpf_result_t(void*, uint32_t*)> invoke =
        [&hook](_Inout_ void* context, _Out_ uint32_t* result) -> ebpf_result_t { return hook.fire(context, result); };

    // The final program returns 1. A result of 2 proves execution stopped when the tail call limit was reached.
    REQUIRE(emulate_sample_tail_call(invoke) == 2);

    hook.detach_and_close_link(&link);
}

void
_test_batch_iteration_maps(
    fd_t& map_fd, uint32_t batch_size, bpf_map_batch_opts* opts, size_t value_size, int num_of_cpus)
{
    // Retrieve in batches.
    const uint8_t batch_size_divisor = 10;
    uint32_t* in_batch = nullptr;
    uint32_t out_batch = 0;
    std::vector<uint32_t> returned_keys(0);
    std::vector<uint64_t> returned_values(0);
    int32_t requested_batch_size = (batch_size / batch_size_divisor) - 2;
    uint32_t batch_size_count = 0;
    int result = 0;

    if (requested_batch_size <= 0) {
        requested_batch_size = 1;
    }

    for (;;) {
        std::vector<uint32_t> batch_keys(requested_batch_size, 0);
        std::vector<uint64_t> batch_values(requested_batch_size * value_size, 0);

        batch_size_count = static_cast<uint32_t>(batch_keys.size());
        result = bpf_map_lookup_batch(
            map_fd, in_batch, &out_batch, batch_keys.data(), batch_values.data(), &batch_size_count, opts);
        if (result == -ENOENT) {
            printf("No more entries. End of map reached.\n");
            break;
        }

        REQUIRE(result == 0);
        // Number of entries retrieved (batch_size_count) should be less than or equal to requested_batch_size.
        REQUIRE(batch_size_count <= static_cast<uint32_t>(batch_keys.size()));
        REQUIRE(batch_size_count <= static_cast<uint32_t>(batch_values.size()) / value_size);

        batch_keys.resize(batch_size_count);
        batch_values.resize(batch_size_count * value_size);
        returned_keys.insert(returned_keys.end(), batch_keys.begin(), batch_keys.end());
        returned_values.insert(returned_values.end(), batch_values.begin(), batch_values.end());

        in_batch = &out_batch;
    }

    REQUIRE(returned_keys.size() == batch_size);
    REQUIRE(returned_values.size() == batch_size * value_size);

    // Verify the returned keys and values.
    uint32_t key = 0;
    for (uint32_t i = 0; i < batch_size; i++) {
        key = returned_keys[i];
        for (int cpu = 0; cpu < num_of_cpus; cpu++) {
            REQUIRE(returned_values[(i * value_size) + cpu] == static_cast<uint64_t>(key) * 2ul);
        }
    }
    // Hash maps do not guarantee order of keys.
    // The keys in the returned_keys vector should be in the range [0, batch_size-1].
    std::sort(returned_keys.begin(), returned_keys.end());
    for (uint32_t i = 0; i < batch_size; i++) {
        REQUIRE(returned_keys[i] == i);
    }
}

void
_test_maps_batch(bpf_map_type map_type)
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();
    int num_of_cpus = 1;
    size_t value_size = 1;

    if (BPF_MAP_TYPE_PER_CPU(map_type)) {
        // Get the number of possible CPUs that the host kernel supports and expects.
        num_of_cpus = libbpf_num_possible_cpus();
        REQUIRE(num_of_cpus > 0);

        // The value size is the size of the value multiplied by the number of CPUs.
        // Also, the value size should be closest 8-byte aligned.
        //       value_size = EBPF_PAD_8(sizeof(uint8_t)) * num_of_cpus
        //
        // If you use vector<uint8_t> to initialize the values, then use
        //       value_size = EBPF_PAD_8(sizeof(uint8_t)) * num_of_cpus
        //       vector<uint8_t> values(batch_size * value_size);
        //
        // In this test case, we use vector<uint64_t> to initialize the values, which is already 8-byte aligned.
        value_size = num_of_cpus;
    }

    // Create a hash map.
    union bpf_attr attr = {};
    attr.map_create.map_type = map_type;
    attr.map_create.key_size = sizeof(uint32_t);
    attr.map_create.value_size = sizeof(uint64_t);
    attr.map_create.max_entries = 1024 * 1024;

    fd_t map_fd = bpf(BPF_MAP_CREATE, &attr, sizeof(attr));
    REQUIRE(map_fd > 0);

    uint32_t batch_size = 20000;
    std::vector<uint32_t> keys(batch_size);
    std::vector<uint64_t> values(batch_size * value_size);
    for (uint32_t i = 0; i < batch_size; i++) {
        keys[i] = i;
        // Populate the value.
        for (int cpu = 0; cpu < num_of_cpus; cpu++) {
            values[(i * value_size) + cpu] = static_cast<uint64_t>(i) * 2ul;
        }
    }

    // Update the map with the batch.
    bpf_map_batch_opts opts = {.elem_flags = BPF_NOEXIST};

    uint32_t update_batch_size = batch_size;

    // Insert keys in batch.
    REQUIRE(bpf_map_update_batch(map_fd, keys.data(), values.data(), &update_batch_size, &opts) == 0);
    REQUIRE(update_batch_size == batch_size);

    // Fetch the batch.
    uint32_t fetched_batch_size = batch_size;
    std::vector<uint32_t> fetched_keys(batch_size);
    std::vector<uint64_t> fetched_values(batch_size * value_size);
    uint32_t next_key = 0;
    opts.elem_flags = 0;

    // Fetch all keys in one batch.
    REQUIRE(
        bpf_map_lookup_batch(
            map_fd, nullptr, &next_key, fetched_keys.data(), fetched_values.data(), &fetched_batch_size, &opts) == 0);
    REQUIRE(fetched_batch_size == batch_size);
    _test_batch_iteration_maps(map_fd, batch_size, &opts, value_size, num_of_cpus);

    // Request more keys than present.
    uint32_t large_fetched_batch_size = fetched_batch_size * 2;
    REQUIRE(
        bpf_map_lookup_batch(
            map_fd, nullptr, &next_key, fetched_keys.data(), fetched_values.data(), &large_fetched_batch_size, &opts) ==
        0);
    REQUIRE(large_fetched_batch_size == batch_size);

    // Search at end of map.
    REQUIRE(
        bpf_map_lookup_batch(
            map_fd,
            &next_key,
            &next_key,
            fetched_keys.data(),
            fetched_values.data(),
            &large_fetched_batch_size,
            &opts) == -ENOENT);

    // Verify all keys and values in batches.
    _test_batch_iteration_maps(map_fd, batch_size, &opts, value_size, num_of_cpus);

    // Delete all keys in one batch.
    uint32_t delete_batch_size = batch_size;
    opts.elem_flags = 0;
    REQUIRE(bpf_map_delete_batch(map_fd, keys.data(), &delete_batch_size, &opts) == 0);
    REQUIRE(delete_batch_size == batch_size);

    // Verify there are no entries, after deletion.
    REQUIRE(
        bpf_map_lookup_batch(
            map_fd, nullptr, &next_key, fetched_keys.data(), fetched_values.data(), &fetched_batch_size, &opts) ==
        -ENOENT);

    // Lookup and Delete batch operation.
    opts.elem_flags = BPF_NOEXIST;
    update_batch_size = batch_size;

    // Populate the map with the keys and values.
    REQUIRE(bpf_map_update_batch(map_fd, keys.data(), values.data(), &update_batch_size, &opts) == 0);
    REQUIRE(update_batch_size == batch_size);

    next_key = 0;
    opts.elem_flags = BPF_ANY;
    fetched_batch_size = batch_size;
    REQUIRE(
        bpf_map_lookup_batch(
            map_fd, nullptr, &next_key, fetched_keys.data(), fetched_values.data(), &fetched_batch_size, &opts) == 0);
    REQUIRE(fetched_batch_size == batch_size);
    _test_batch_iteration_maps(map_fd, batch_size, &opts, value_size, num_of_cpus);
    // Verify the fetched_keys and fetched_values are returned correctly.
    std::sort(fetched_keys.begin(), fetched_keys.end());
    REQUIRE(fetched_keys == keys);
    std::sort(fetched_values.begin(), fetched_values.end());
    REQUIRE(fetched_values == values);

    next_key = 0;
    REQUIRE(
        bpf_map_lookup_and_delete_batch(
            map_fd, nullptr, &next_key, fetched_keys.data(), fetched_values.data(), &fetched_batch_size, &opts) == 0);
    REQUIRE(fetched_batch_size == batch_size);
    REQUIRE(next_key == 0);
    // Verify the fetched_keys and fetched_values are returned correctly.
    std::sort(fetched_keys.begin(), fetched_keys.end());
    REQUIRE(fetched_keys == keys);
    std::sort(fetched_values.begin(), fetched_values.end());
    REQUIRE(fetched_values == values);

    // Verify there are no entries, after deletion.
    REQUIRE(
        bpf_map_lookup_batch(
            map_fd, nullptr, &next_key, fetched_keys.data(), fetched_values.data(), &fetched_batch_size, &opts) ==
        -ENOENT);

    // Negative tests.
    // Batch size 0

    update_batch_size = 0;
    REQUIRE(bpf_map_update_batch(map_fd, keys.data(), values.data(), &update_batch_size, &opts) == -EINVAL);

    fetched_batch_size = 0;
    REQUIRE(
        bpf_map_lookup_batch(
            map_fd, nullptr, &next_key, fetched_keys.data(), fetched_values.data(), &fetched_batch_size, &opts) ==
        -EINVAL);

    delete_batch_size = 0;
    REQUIRE(bpf_map_delete_batch(map_fd, keys.data(), &delete_batch_size, &opts) == -EINVAL);

    // opts.flags has invalid value.
    opts.flags = 0x100;
    update_batch_size = batch_size;
    REQUIRE(bpf_map_update_batch(map_fd, keys.data(), values.data(), &update_batch_size, &opts) == -EINVAL);

    fetched_batch_size = batch_size;
    REQUIRE(
        bpf_map_lookup_batch(
            map_fd, nullptr, &next_key, fetched_keys.data(), fetched_values.data(), &fetched_batch_size, &opts) ==
        -EINVAL);

    delete_batch_size = batch_size;
    REQUIRE(bpf_map_delete_batch(map_fd, keys.data(), &delete_batch_size, &opts) == -EINVAL);

    // opts.elem_flags has invalid value.
    opts.elem_flags = 0x100;
    opts.flags = 0;
    update_batch_size = batch_size;
    REQUIRE(bpf_map_update_batch(map_fd, keys.data(), values.data(), &update_batch_size, &opts) == -EINVAL);

    fetched_batch_size = batch_size;
    REQUIRE(
        bpf_map_lookup_batch(
            map_fd, nullptr, &next_key, fetched_keys.data(), fetched_values.data(), &fetched_batch_size, &opts) ==
        -EINVAL);

    delete_batch_size = batch_size;
    REQUIRE(bpf_map_delete_batch(map_fd, keys.data(), &delete_batch_size, &opts) == -EINVAL);

    // invalid map fd.
    fd_t invalid_map_fd = 0x10000000;

    opts.flags = 0;
    opts.elem_flags = 0;
    update_batch_size = batch_size;

    REQUIRE(bpf_map_update_batch(invalid_map_fd, keys.data(), values.data(), &update_batch_size, &opts) == -EBADF);

    fetched_batch_size = batch_size;
    REQUIRE(
        bpf_map_lookup_batch(
            invalid_map_fd,
            nullptr,
            &next_key,
            fetched_keys.data(),
            fetched_values.data(),
            &fetched_batch_size,
            &opts) == -EBADF);

    delete_batch_size = batch_size;
    REQUIRE(bpf_map_delete_batch(invalid_map_fd, keys.data(), &delete_batch_size, &opts) == -EBADF);
}

TEST_CASE("libbpf hash map batch", "[libbpf]") { _test_maps_batch(BPF_MAP_TYPE_HASH); }

TEST_CASE("libbpf lru hash map batch", "[libbpf]") { _test_maps_batch(BPF_MAP_TYPE_LRU_HASH); }

TEST_CASE("libbpf percpu hash map batch", "[libbpf]") { _test_maps_batch(BPF_MAP_TYPE_PERCPU_HASH); }

TEST_CASE("libbpf lru percpu hash map batch", "[libbpf]") { _test_maps_batch(BPF_MAP_TYPE_LRU_PERCPU_HASH); }

void
_hash_of_map_initial_value_test(ebpf_execution_type_t execution_type)
{
    _test_helper_libbpf test_helper;
    test_helper.initialize();

    std::string file_name = std::format("hash_of_map{}", execution_type == EBPF_EXECUTION_NATIVE ? "_um.dll" : ".o");

    bpf_object_ptr object(bpf_object__open(file_name.c_str()));
    REQUIRE(object != nullptr);

    REQUIRE(ebpf_object_set_execution_type(object.get(), execution_type) == EBPF_SUCCESS);

    // Load the BPF program.
    REQUIRE(bpf_object__load(object.get()) == 0);

    // Get the outer map.
    bpf_map* outer_map = bpf_object__find_map_by_name(object.get(), "outer_map");
    REQUIRE(outer_map != nullptr);

    bpf_map* inner_map = bpf_object__find_map_by_name(object.get(), "inner_map");
    REQUIRE(inner_map != nullptr);

    fd_t outer_map_fd = bpf_map__fd(outer_map);
    REQUIRE(outer_map_fd > 0);

    fd_t inner_map_fd = bpf_map__fd(inner_map);
    REQUIRE(inner_map_fd > 0);

    // Issue: https://github.com/microsoft/ebpf-for-windows/issues/3210
    // Only native execution supports map of maps with static initializers.
    if (execution_type != EBPF_EXECUTION_NATIVE) {
        return;
    }

    uint32_t key = 0;
    uint32_t inner_map_id = 0;

    // Get the map at index 0.
    REQUIRE(bpf_map_lookup_elem(outer_map_fd, &key, &inner_map_id) == 0);

    // Get id of the inner map.
    bpf_map_info info;
    uint32_t info_length = sizeof(info);
    memset(&info, 0, sizeof(info));
    REQUIRE(bpf_obj_get_info_by_fd(inner_map_fd, &info, &info_length) == 0);

    // Verify that the id of the inner map matches the id in the outer map.
    REQUIRE(inner_map_id == info.id);

    // Lookup in the inner map with a non-zero key should fail.
    uint32_t non_zero_key = 1;
    uint32_t value = 0;
    int result = bpf_map_lookup_elem(inner_map_fd, &non_zero_key, &value);
    REQUIRE(result != 0);
    REQUIRE(errno == ENOENT);

    // Lookup in the inner map with a clearly nonexistent key should also fail.
    uint32_t nonexistent_key = 12345;
    result = bpf_map_lookup_elem(inner_map_fd, &nonexistent_key, &value);
    REQUIRE(result != 0);
    REQUIRE(errno == ENOENT);
}

TEST_CASE("hash_of_map", "[libbpf]")
{
#if !defined(CONFIG_BPF_JIT_DISABLED)
    _hash_of_map_initial_value_test(EBPF_EXECUTION_JIT);
#endif
    _hash_of_map_initial_value_test(EBPF_EXECUTION_NATIVE);
}

static void
_utility_test(ebpf_execution_type_t execution_type)
{
    _test_helper_end_to_end test_helper;
    const char dll_name[] = "utility_um.dll";
    const char obj_name[] = "utility.o";
    test_helper.initialize();
    single_instance_hook_t hook(EBPF_PROGRAM_TYPE_SAMPLE, EBPF_ATTACH_TYPE_SAMPLE);
    REQUIRE(hook.initialize() == EBPF_SUCCESS);
    program_info_provider_t sample_program_info;
    REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);

    const char* file_name = (execution_type == EBPF_EXECUTION_NATIVE ? dll_name : obj_name);
    struct bpf_object* process_object = bpf_object__open(file_name);
    REQUIRE(process_object != nullptr);

    // Load the program(s).
    REQUIRE(bpf_object__load(process_object) == 0);

    struct bpf_program* caller = bpf_object__find_program_by_name(process_object, "UtilityTest");
    REQUIRE(caller != nullptr);

    bpf_link_ptr link(bpf_program__attach(caller));
    REQUIRE(link != nullptr);

    // Now run the ebpf program.
    INITIALIZE_SAMPLE_CONTEXT

    uint32_t result;
    REQUIRE(hook.fire(ctx, &result) == EBPF_SUCCESS);

    // Verify the result.
    REQUIRE(result == 0);

    result = bpf_link__destroy(link.release());
    REQUIRE(result == 0);

    bpf_object__close(process_object);
}

DECLARE_ALL_TEST_CASES("utility_test", "[libbpf]", _utility_test);

static void
_strings_test(ebpf_execution_type_t execution_type)
{
    _test_helper_end_to_end test_helper;
    const char dll_name[] = "strings_um.dll";
    const char obj_name[] = "strings.o";
    test_helper.initialize();
    single_instance_hook_t hook(EBPF_PROGRAM_TYPE_SAMPLE, EBPF_ATTACH_TYPE_SAMPLE);
    REQUIRE(hook.initialize() == EBPF_SUCCESS);
    program_info_provider_t sample_program_info;
    REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);

    const char* file_name = (execution_type == EBPF_EXECUTION_NATIVE ? dll_name : obj_name);
    struct bpf_object* process_object = bpf_object__open(file_name);
    REQUIRE(process_object != nullptr);

    // Load the program(s).
    REQUIRE(bpf_object__load(process_object) == 0);

    struct bpf_program* string_caller = bpf_object__find_program_by_name(process_object, "StringOpsTest");
    REQUIRE(string_caller != nullptr);

    bpf_link_ptr string_link(bpf_program__attach(string_caller));
    REQUIRE(string_link != nullptr);

    // Now run the ebpf program.
    INITIALIZE_SAMPLE_CONTEXT

    uint32_t result{};
    REQUIRE(hook.fire(ctx, &result) == EBPF_SUCCESS);

    REQUIRE(result == 0);

    result = bpf_link__destroy(string_link.release());
    REQUIRE(result == 0);

    bpf_object__close(process_object);
}
DECLARE_ALL_TEST_CASES("strings_test", "[libbpf]", _strings_test);

static void
_program_flags_test(ebpf_execution_type_t execution_type)
{
    _test_helper_end_to_end test_helper;
    const char dll_name[] = "utility_um.dll";
    const char obj_name[] = "utility.o";
    test_helper.initialize();
    single_instance_hook_t hook(EBPF_PROGRAM_TYPE_SAMPLE, EBPF_ATTACH_TYPE_SAMPLE);
    REQUIRE(hook.initialize() == EBPF_SUCCESS);
    program_info_provider_t sample_program_info;
    REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);

    const char* file_name = (execution_type == EBPF_EXECUTION_NATIVE ? dll_name : obj_name);
    struct bpf_object* process_object = bpf_object__open(file_name);
    REQUIRE(process_object != nullptr);

    // Set the flag on each program in the object.
    struct bpf_program* program;
    bpf_object__for_each_program(program, process_object)
    {
        // Set some flags on the program. The test attach provider does not use these flags.
        REQUIRE(bpf_program__set_flags(program, 0xCCCCCCCC) == 0);

        // Get the flags and verify they are correct.
        REQUIRE(bpf_program__flags(program) == 0xCCCCCCCC);
    }

    // Load the program(s).
    REQUIRE(bpf_object__load(process_object) == 0);

    // Verify that setting the flag after load fails.
    bpf_object__for_each_program(program, process_object)
    {
        REQUIRE(bpf_program__set_flags(program, 0xCCCCCCCC) == -EBUSY);
    }

    struct bpf_program* caller = bpf_object__find_program_by_name(process_object, "UtilityTest");
    REQUIRE(caller != nullptr);

    bpf_link_ptr link(bpf_program__attach(caller));
    REQUIRE(link != nullptr);

    auto client_data = hook.get_client_data();

    REQUIRE(client_data != nullptr);
    REQUIRE(client_data->header.version == EBPF_ATTACH_CLIENT_DATA_CURRENT_VERSION);
    REQUIRE(client_data->prog_attach_flags == 0xCCCCCCCC);

    // Now run the ebpf program.
    INITIALIZE_SAMPLE_CONTEXT

    uint32_t result;
    REQUIRE(hook.fire(ctx, &result) == EBPF_SUCCESS);

    // Verify the result.
    REQUIRE(result == 0);

    result = bpf_link__destroy(link.release());
    REQUIRE(result == 0);
    bpf_object__close(process_object);
}

DECLARE_ALL_TEST_CASES("program_flag_test", "[libbpf]", _program_flags_test);

// ============================================================================
// Regression test: native program count mismatch bounds validation
// ============================================================================

// Custom invalid parameter handler for debug builds.
// In debug mode, MSVC STL iterator debugging detects the out-of-bounds
// vector access and calls the invalid parameter handler instead of allowing
// the raw memory read. We convert it to an access violation structured
// exception so the SEH handler below can catch it uniformly.
static void
_test_oob_invalid_parameter_handler(
    const wchar_t* expression, const wchar_t* function, const wchar_t* file, unsigned int line, uintptr_t reserved)
{
    UNREFERENCED_PARAMETER(expression);
    UNREFERENCED_PARAMETER(function);
    UNREFERENCED_PARAMETER(file);
    UNREFERENCED_PARAMETER(line);
    UNREFERENCED_PARAMETER(reserved);
    RaiseException(EXCEPTION_ACCESS_VIOLATION, 0, 0, nullptr);
}

// SEH helper — must not contain C++ objects with non-trivial destructors,
// as SEH and C++ exception unwinding are incompatible under /EHsc.
static int
_try_bpf_object_load_detect_av(_Inout_ struct bpf_object* object, _Out_ bool* access_violation_detected)
{
    *access_violation_detected = false;
    int result = 0;
    __try {
        result = bpf_object__load(object);
    } __except (
        GetExceptionCode() == EXCEPTION_ACCESS_VIOLATION ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {
        *access_violation_detected = true;
        result = -1;
    }
    return result;
}

TEST_CASE("native_program_count_mismatch_oob_access", "[native][regression]")
{
    // Regression test: when the kernel-reported program count disagrees
    // with the user-mode parsed program count, native program loading
    // must return an error instead of accessing out-of-bounds memory.
    //
    // We simulate the mismatch by emptying object->programs after
    // bpf_object__open (which populates it from PE parsing) but before
    // bpf_object__load (which gets count_of_programs from the kernel).
    // The kernel (mock) will still report the original program count,
    // causing a mismatch with the empty programs vector.

    _test_helper_libbpf test_helper;
    test_helper.initialize();

    // Phase 1: Open a valid native module.
    // This parses the PE file's "programs" section and populates
    // object->programs with the discovered eBPF program entries.
    struct bpf_object* object = bpf_object__open("droppacket_um.dll");
    REQUIRE(object != nullptr);

    size_t original_program_count = object->programs.size();
    REQUIRE(original_program_count > 0);

    // Phase 2: Simulate kernel/PE program count mismatch.
    // A mismatch can occur when the kernel's native module exports a
    // compile-time program array size that differs from the count
    // derived by the user-mode PE parser (e.g., due to PE section
    // alignment differences caused by certain map types).
    //
    // We simulate this by swapping the programs vector to empty.
    std::vector<ebpf_program_t*> saved_programs;
    saved_programs.swap(object->programs);

    // Phase 3: Set up handlers for both debug and release builds.
    // - Release: operator[] on empty vector reads from nullptr -> AV.
    // - Debug: STL iterator debugging fires _invalid_parameter before
    //   the memory access. Our custom handler converts it to an AV.
    auto old_handler = _set_invalid_parameter_handler(_test_oob_invalid_parameter_handler);

    // Suppress the CRT assertion dialog in debug builds so it doesn't
    // block the test. Route assertions to debugger output only.
#ifdef _DEBUG
    int old_assert_mode = _CrtSetReportMode(_CRT_ASSERT, _CRTDBG_MODE_DEBUG);
    int old_error_mode = _CrtSetReportMode(_CRT_ERROR, _CRTDBG_MODE_DEBUG);
#endif

    // Suppress Windows Error Reporting dialogs and Watson dumps.
    UINT old_error_flags = SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
    unsigned int old_abort_behavior = _set_abort_behavior(0, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);

    // Phase 4: Attempt to load.
    // The kernel (mock) will report original_program_count programs via
    // the IOCTL reply, but object->programs has 0 entries, creating a
    // count mismatch that should be rejected with an error.
    set_native_module_failures(true);
    bool access_violation_detected = false;
    int result = _try_bpf_object_load_detect_av(object, &access_violation_detected);

    // Phase 5: Restore state.
    set_native_module_failures(false);
    _set_invalid_parameter_handler(old_handler);
#ifdef _DEBUG
    _CrtSetReportMode(_CRT_ASSERT, old_assert_mode);
    _CrtSetReportMode(_CRT_ERROR, old_error_mode);
#endif
    _set_abort_behavior(old_abort_behavior, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);
    SetErrorMode(old_error_flags);
    object->programs.swap(saved_programs);

    // Phase 6: Clean up and verify results.
    bpf_object__close(object);

    if (access_violation_detected) {
        FAIL("Native program loading crashed with an access violation due "
             "to an out-of-bounds access when the kernel-reported program "
             "count exceeds the user-mode parsed program count.");
    } else {
        // The count mismatch was correctly detected and an error was returned.
        REQUIRE(result < 0);
    }
}