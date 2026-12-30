// Copyright (c) eBPF for Windows contributors
// SPDX-License-Identifier: MIT

#define CATCH_CONFIG_MAIN

#include "..\..\libs\store_helper\user\ebpf_registry_helper.h"
#include "api_common.hpp"
#include "api_internal.h"
#include "api_service.h"
#include "bpf/bpf.h"
#include "bpf/libbpf.h"
#include "bpf2c.h"
#include "capture_helper.hpp"
#include "catch_wrapper.hpp"
#include "common_tests.h"
#include "cxplat_fault_injection.h"
#include "device_helper.hpp"
#include "ebpf_core.h"
#include "ebpf_store_helper.h"
#include "ebpf_tracelog.h"
#include "end_to_end_jit.h"
#include "helpers.h"
#include "ioctl_helper.h"
#include "mock.h"
namespace ebpf {
#include "net/if_ether.h"
#include "net/ip.h"
#include "net/udp.h"
}; // namespace ebpf
#include "cxplat_passed_test_log.h"
#include "platform.h"
#include "sample_test_common.h"
#include "test_helper.hpp"
#include "usersim/ke.h"
#include "watchdog.h"

#include <WinSock2.h>
#include <in6addr.h>
#include <array>
#include <atomic>
#include <barrier>
#include <cguid.h>
#include <chrono>
#include <lsalookup.h>
#include <mutex>
#include <set>
#define _NTDEF_ // UNICODE_STRING is already defined
#include <ntsecapi.h>
#include <thread>

using namespace Platform;

CATCH_REGISTER_LISTENER(cxplat_passed_test_log)
CATCH_REGISTER_LISTENER(_watchdog)

#define NATIVE_DRIVER_SERVICE_NAME L"test_service"
#define NATIVE_DRIVER_SERVICE_NAME_2 L"test_service2"
#define SERVICE_PATH_PREFIX L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\"
#define PARAMETERS_PATH_PREFIX L"System\\CurrentControlSet\\Services\\"
#define SERVICE_PARAMETERS L"Parameters"
#define NPI_MODULE_ID L"NpiModuleId"

#define BPF_PROG_TYPE_INVALID 100
#define BPF_ATTACH_TYPE_INVALID 100

static const GUID _btf_test_module_guid = SAMPLE_EXT_BTF_MODULE_GUID_INITIALIZER;

static const ebpf_btf_resolved_function_prototype_t _btf_test_prototype = {
    EBPF_BTF_RESOLVED_FUNCTION_PROTOTYPE_HEADER,
    SAMPLE_EXT_BTF_FUNCTION_NAME,
    EBPF_RETURN_TYPE_INTEGER,
    {EBPF_ARGUMENT_TYPE_ANYTHING,
     EBPF_ARGUMENT_TYPE_PTR_TO_WRITABLE_MEM,
     EBPF_ARGUMENT_TYPE_CONST_SIZE,
     EBPF_ARGUMENT_TYPE_DONTCARE,
     EBPF_ARGUMENT_TYPE_DONTCARE},
    0};

static uint64_t
_btf_test_lookup(
    uint64_t key, uint64_t value, uint64_t value_size, uint64_t reserved1, uint64_t reserved2, void* context)
{
    UNREFERENCED_PARAMETER(reserved1);
    UNREFERENCED_PARAMETER(reserved2);
    UNREFERENCED_PARAMETER(context);

    if (value != 0 && value_size >= sizeof(uint64_t)) {
        *reinterpret_cast<uint64_t*>(value) = key;
    }

    return key + value_size;
}

static uint64_t _btf_test_function_addresses[] = {(uint64_t)_btf_test_lookup};

static const ebpf_btf_resolved_function_provider_data_t _btf_test_provider_data = {
    EBPF_BTF_RESOLVED_FUNCTION_PROVIDER_DATA_HEADER, 1, &_btf_test_prototype, _btf_test_function_addresses};

static std::wstring
_get_btf_store_relative_path()
{
    return std::wstring(ebpf_store_root_sub_key) + L"\\" + EBPF_PROVIDERS_REGISTRY_KEY + L"\\" +
           EBPF_BTF_RESOLVED_FUNCTIONS_REGISTRY_KEY;
}

static ebpf_result_t
_clear_btf_store()
{
    ebpf_result_t result = ebpf_delete_registry_tree(ebpf_store_hkcu_root_key, _get_btf_store_relative_path().c_str());
    if (result != EBPF_SUCCESS && result != EBPF_FILE_NOT_FOUND) {
        return result;
    }

    result = ebpf_delete_registry_tree(ebpf_store_hklm_root_key, _get_btf_store_relative_path().c_str());
    if (result == EBPF_ACCESS_DENIED || result == EBPF_FILE_NOT_FOUND) {
        result = EBPF_SUCCESS;
    }

    return result;
}

static void
_publish_btf_test_provider()
{
    ebpf_btf_resolved_function_provider_info_t provider_info = {
        EBPF_BTF_RESOLVED_FUNCTION_PROVIDER_INFO_HEADER, _btf_test_module_guid, 1, &_btf_test_prototype};
    REQUIRE(ebpf_store_update_btf_resolved_function_provider_information(&provider_info) == EBPF_SUCCESS);
}

#define DECLARE_ALL_TEST_CASES(_name, _group, _function) \
    DECLARE_JIT_TEST(_name, _group, _function)           \
    DECLARE_NATIVE_TEST(_name, _group, _function)        \
    DECLARE_INTERPRET_TEST(_name, _group, _function)

#define DECLARE_JIT_TEST_CASES(_name, _group, _function) \
    DECLARE_JIT_TEST(_name, _group, _function)           \
    DECLARE_NATIVE_TEST(_name, _group, _function)

void
append_udp_header(uint16_t udp_length, std::vector<uint8_t>& ip_packet)
{
    ip_packet.resize(ip_packet.size() + sizeof(ebpf::UDP_HEADER));
    auto ethernet_header = reinterpret_cast<ebpf::ETHERNET_HEADER*>(ip_packet.data());
    ebpf::UDP_HEADER* udp;
    if (ethernet_header->Type == ntohs(ETHERNET_TYPE_IPV4)) {
        auto ipv4_header = reinterpret_cast<ebpf::IPV4_HEADER*>(ethernet_header + 1);
        ipv4_header->Protocol = IPPROTO_UDP;
        udp = reinterpret_cast<ebpf::UDP_HEADER*>(ipv4_header + 1);
    } else {
        auto ipv6 = reinterpret_cast<ebpf::IPV6_HEADER*>(ethernet_header + 1);
        ipv6->NextHeader = IPPROTO_UDP;
        udp = reinterpret_cast<ebpf::UDP_HEADER*>(ipv6 + 1);
    }
    udp->length = udp_length;
}

std::vector<uint8_t>
prepare_udp_packet(uint16_t udp_length, uint16_t ethernet_type)
{
    auto packet = prepare_ip_packet(ethernet_type);
    append_udp_header(udp_length, packet);
    return packet;
}

typedef class _udp_packet : public ip_packet_t
{
  public:
    _udp_packet(
        ADDRESS_FAMILY address_family,
        _In_ const std::array<uint8_t, 6>& source_mac = _test_source_mac,
        _In_ const std::array<uint8_t, 6>& destination_mac = _test_destination_mac,
        _In_opt_ const void* ip_addresses = nullptr,
        uint16_t datagram_length = 1024)
        : ip_packet_t{address_family, source_mac, destination_mac, ip_addresses}
    {
        append_udp_header(sizeof(ebpf::UDP_HEADER) + datagram_length, _packet);
    }

    static const ebpf::UDP_HEADER*
    _get_udp_header(_In_ const uint8_t* packet_buffer, ADDRESS_FAMILY address_family)
    {
        auto ethernet_header = reinterpret_cast<const ebpf::ETHERNET_HEADER*>(packet_buffer);
        const ebpf::UDP_HEADER* udp = nullptr;
        if (address_family == AF_INET) {
            auto ip = reinterpret_cast<const ebpf::IPV4_HEADER*>(ethernet_header + 1);
            udp = reinterpret_cast<const ebpf::UDP_HEADER*>(ip + 1);
        } else {
            REQUIRE(address_family == AF_INET6);
            auto ip = reinterpret_cast<const ebpf::IPV6_HEADER*>(ethernet_header + 1);
            udp = reinterpret_cast<const ebpf::UDP_HEADER*>(ip + 1);
        }
        return udp;
    }

    void
    set_source_port(uint16_t source_port)
    {
        auto udp = const_cast<ebpf::UDP_HEADER*>(_get_udp_header(_packet.data(), _address_family));
        udp->srcPort = source_port;
    }

    void
    set_destination_port(uint16_t destination_port)
    {
        auto udp = const_cast<ebpf::UDP_HEADER*>(_get_udp_header(_packet.data(), _address_family));
        udp->destPort = destination_port;
    }

} udp_packet_t;

#define TEST_IFINDEX 17

static ebpf_result_t
ebpf_authorize_native_module_wrapper(_In_ const GUID* module_id, _In_z_ const char* filename)
{
    HANDLE file_handle = INVALID_HANDLE_VALUE;
    ebpf_result_t result = ebpf_verify_signature_and_open_file(filename, &file_handle);
    if (result != EBPF_SUCCESS) {
        return result;
    }

    result = ebpf_authorize_native_module(module_id, file_handle);
    CloseHandle(file_handle);
    return result;
}

// This test validates the User Mode Mock Test XDP Provider.
void
droppacket_test(ebpf_execution_type_t execution_type)
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();

    int result;
    const char* error_message = nullptr;
    bpf_object_ptr unique_object;
    fd_t program_fd;
    bpf_link_ptr link;

    single_instance_hook_t hook(EBPF_PROGRAM_TYPE_XDP, EBPF_ATTACH_TYPE_XDP);
    REQUIRE(hook.initialize() == EBPF_SUCCESS);
    program_info_provider_t xdp_program_info;
    REQUIRE(xdp_program_info.initialize(EBPF_PROGRAM_TYPE_XDP) == EBPF_SUCCESS);

    const char* file_name = (execution_type == EBPF_EXECUTION_NATIVE ? "droppacket_um.dll" : "droppacket.o");
    result =
        ebpf_program_load(file_name, BPF_PROG_TYPE_UNSPEC, execution_type, &unique_object, &program_fd, &error_message);

    if (error_message) {
        printf("ebpf_program_load failed with %s\n", error_message);
        ebpf_free((void*)error_message);
    }
    REQUIRE(result == 0);
    fd_t dropped_packet_map_fd = bpf_object__find_map_fd_by_name(unique_object.get(), "dropped_packet_map");

    // Tell the program which interface to filter on.
    fd_t interface_index_map_fd = bpf_object__find_map_fd_by_name(unique_object.get(), "interface_index_map");
    uint32_t key = 0;
    uint32_t if_index = TEST_IFINDEX;
    REQUIRE(bpf_map_update_elem(interface_index_map_fd, &key, &if_index, EBPF_ANY) == EBPF_SUCCESS);

    // Attach only to the single interface being tested.
    REQUIRE(hook.attach_link(program_fd, &if_index, sizeof(if_index), &link) == EBPF_SUCCESS);

    // Create a 0-byte UDP packet.
    auto packet0 = prepare_udp_packet(0, ETHERNET_TYPE_IPV4);

    uint64_t value = 1000;
    REQUIRE(bpf_map_update_elem(dropped_packet_map_fd, &key, &value, EBPF_ANY) == EBPF_SUCCESS);

    // Test that we drop the packet and increment the map
    xdp_md_header_t ctx0_header{{0}, {packet0.data(), packet0.data() + packet0.size(), 0, TEST_IFINDEX}};
    xdp_md_t* ctx0 = &ctx0_header.context;

    uint32_t hook_result = 0;
    REQUIRE(hook.fire(ctx0, &hook_result) == EBPF_SUCCESS);
    REQUIRE(hook_result == XDP_DROP);

    REQUIRE(bpf_map_lookup_elem(dropped_packet_map_fd, &key, &value) == EBPF_SUCCESS);
    REQUIRE(value == 1001);

    REQUIRE(bpf_map_delete_elem(dropped_packet_map_fd, &key) == EBPF_SUCCESS);

    REQUIRE(bpf_map_lookup_elem(dropped_packet_map_fd, &key, &value) == EBPF_SUCCESS);
    REQUIRE(value == 0);

    // Create a normal (not 0-byte) UDP packet.
    auto packet10 = prepare_udp_packet(10, ETHERNET_TYPE_IPV4);
    xdp_md_header_t ctx10_header{{0}, {packet10.data(), packet10.data() + packet10.size(), 0, TEST_IFINDEX}};
    xdp_md_t* ctx10 = &ctx10_header.context;

    // Test that we don't drop the normal packet.
    REQUIRE(hook.fire(ctx10, &hook_result) == EBPF_SUCCESS);
    REQUIRE(hook_result == XDP_PASS);

    REQUIRE(bpf_map_lookup_elem(dropped_packet_map_fd, &key, &value) == EBPF_SUCCESS);
    REQUIRE(value == 0);

    // Reattach to all interfaces so we can test the ingress_ifindex field passed to the program.
    hook.detach_and_close_link(&link);
    if_index = 0;
    REQUIRE(hook.attach_link(program_fd, &if_index, sizeof(if_index), &link) == EBPF_SUCCESS);

    // Fire a 0-length UDP packet on the interface index in the map, which should be dropped.
    REQUIRE(hook.fire(ctx0, &hook_result) == EBPF_SUCCESS);
    REQUIRE(hook_result == XDP_DROP);
    REQUIRE(bpf_map_lookup_elem(dropped_packet_map_fd, &key, &value) == EBPF_SUCCESS);
    REQUIRE(value == 1);

    // Reset the count of dropped packets.
    REQUIRE(bpf_map_delete_elem(dropped_packet_map_fd, &key) == EBPF_SUCCESS);

    {
        // Negative test: State is too small.
        uint8_t state[sizeof(ebpf_execution_context_state_t) - 1] = {0};
        REQUIRE(hook.batch_begin(sizeof(state), state) == EBPF_INVALID_ARGUMENT);
    }

    // Fire a 0-length UDP packet on the interface index in the map, using batch mode, which should be dropped.
    uint8_t state[sizeof(ebpf_execution_context_state_t)] = {0};
    REQUIRE(hook.batch_begin(sizeof(state), state) == EBPF_SUCCESS);
    // Process 10 packets in batch mode.
    for (int i = 0; i < 10; i++) {
        REQUIRE(hook.batch_invoke(ctx0, &hook_result, state) == EBPF_SUCCESS);
        REQUIRE(hook_result == XDP_DROP);
    }
    REQUIRE(hook.batch_end(state) == EBPF_SUCCESS);
    REQUIRE(bpf_map_lookup_elem(dropped_packet_map_fd, &key, &value) == EBPF_SUCCESS);
    REQUIRE(value == 10);

    // Reset the count of dropped packets.
    REQUIRE(bpf_map_delete_elem(dropped_packet_map_fd, &key) == EBPF_SUCCESS);

    // Fire a 0-length packet on any interface that is not in the map, which should be allowed.
    xdp_md_header_t ctx4_header{{0}, {packet0.data(), packet0.data() + packet0.size(), 0, if_index + 1}};
    xdp_md_t* ctx4 = &ctx4_header.context;
    REQUIRE(hook.fire(ctx4, &hook_result) == EBPF_SUCCESS);
    REQUIRE(hook_result == XDP_PASS);
    REQUIRE(bpf_map_lookup_elem(dropped_packet_map_fd, &key, &value) == EBPF_SUCCESS);
    REQUIRE(value == 0);

    hook.detach_and_close_link(&link);

    bpf_object__close(unique_object.release());
}

// See also divide_by_zero_test_km in api_test.cpp for the kernel-mode equivalent.
void
divide_by_zero_test_um(ebpf_execution_type_t execution_type)
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();

    int result;
    const char* error_message = nullptr;
    bpf_object_ptr unique_object;
    fd_t program_fd;
    bpf_link_ptr link;

    single_instance_hook_t hook(EBPF_PROGRAM_TYPE_SAMPLE, EBPF_ATTACH_TYPE_SAMPLE);
    REQUIRE(hook.initialize() == EBPF_SUCCESS);
    program_info_provider_t sample_program_info;
    REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);

    const char* file_name = (execution_type == EBPF_EXECUTION_NATIVE ? "divide_by_zero_um.dll" : "divide_by_zero.o");
    result =
        ebpf_program_load(file_name, BPF_PROG_TYPE_UNSPEC, execution_type, &unique_object, &program_fd, &error_message);
    if (error_message) {
        printf("ebpf_program_load failed with %s\n", error_message);
        ebpf_free((void*)error_message);
    }
    REQUIRE(result == 0);

    REQUIRE(hook.attach_link(program_fd, nullptr, 0, &link) == EBPF_SUCCESS);

    auto packet = prepare_udp_packet(0, ETHERNET_TYPE_IPV4);

    // Empty context (not used by the eBPF program).
    INITIALIZE_SAMPLE_CONTEXT;

    uint32_t hook_result = 0;
    REQUIRE(hook.fire(ctx, &hook_result) == EBPF_SUCCESS);
    REQUIRE(hook_result == 0);

    hook.detach_and_close_link(&link);

    bpf_object__close(unique_object.release());
}

void
map_annotation_collision_native_test(ebpf_execution_type_t execution_type)
{
    UNREFERENCED_PARAMETER(execution_type);

    _test_helper_end_to_end test_helper;
    test_helper.initialize();

    int result;
    const char* error_message = nullptr;
    bpf_object_ptr unique_object;
    fd_t program_fd;
    bpf_link_ptr link;

    single_instance_hook_t hook(EBPF_PROGRAM_TYPE_SAMPLE, EBPF_ATTACH_TYPE_SAMPLE);
    REQUIRE(hook.initialize() == EBPF_SUCCESS);
    program_info_provider_t sample_program_info;
    REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);

    // This sample exercises bpf2c map-annotation scoping with bpf-to-bpf subprograms.
    // The main program does an array-map lookup (annotated/inlineable), while the
    // subprogram does a lookup on a different map.
    result = ebpf_program_load(
        "map_annotation_collision_um.dll",
        BPF_PROG_TYPE_UNSPEC,
        EBPF_EXECUTION_NATIVE,
        &unique_object,
        &program_fd,
        &error_message);
    if (error_message) {
        printf("ebpf_program_load failed with %s\n", error_message);
        ebpf_free((void*)error_message);
    }
    REQUIRE(result == 0);

    fd_t array_map_fd = bpf_object__find_map_fd_by_name(unique_object.get(), "array_map");
    REQUIRE(array_map_fd > 0);

    fd_t hash_map_fd = bpf_object__find_map_fd_by_name(unique_object.get(), "hash_map");
    REQUIRE(hash_map_fd > 0);

    uint32_t key = 0;
    uint64_t array_value = 10;
    uint64_t hash_value = 3;
    REQUIRE(bpf_map_update_elem(array_map_fd, &key, &array_value, EBPF_ANY) == EBPF_SUCCESS);
    REQUIRE(bpf_map_update_elem(hash_map_fd, &key, &hash_value, EBPF_ANY) == EBPF_SUCCESS);

    REQUIRE(hook.attach_link(program_fd, nullptr, 0, &link) == EBPF_SUCCESS);

    auto packet = prepare_udp_packet(0, ETHERNET_TYPE_IPV4);
    INITIALIZE_SAMPLE_CONTEXT;

    uint32_t hook_result = 0;
    REQUIRE(hook.fire(ctx, &hook_result) == EBPF_SUCCESS);
    REQUIRE(hook_result == (uint32_t)(array_value + hash_value));

    // Update only hash_map to validate the subprogram reads hash_map and not array_map.
    hash_value = 7;
    REQUIRE(bpf_map_update_elem(hash_map_fd, &key, &hash_value, EBPF_ANY) == EBPF_SUCCESS);
    REQUIRE(hook.fire(ctx, &hook_result) == EBPF_SUCCESS);
    REQUIRE(hook_result == (uint32_t)(array_value + hash_value));

    hook.detach_and_close_link(&link);
    bpf_object__close(unique_object.release());
}

void
map_sequential_lookup_inline_test(ebpf_execution_type_t execution_type)
{
    UNREFERENCED_PARAMETER(execution_type);

    _test_helper_end_to_end test_helper;
    test_helper.initialize();

    int result;
    const char* error_message = nullptr;
    bpf_object_ptr unique_object;
    fd_t program_fd;
    bpf_link_ptr link;

    single_instance_hook_t hook(EBPF_PROGRAM_TYPE_SAMPLE, EBPF_ATTACH_TYPE_SAMPLE);
    REQUIRE(hook.initialize() == EBPF_SUCCESS);
    program_info_provider_t sample_program_info;
    REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);

    // Load the native program that performs two sequential array-map lookups.
    // bpf2c inlines both lookups via the array_data optimization path.
    result = ebpf_program_load(
        "map_sequential_lookup_um.dll",
        BPF_PROG_TYPE_UNSPEC,
        EBPF_EXECUTION_NATIVE,
        &unique_object,
        &program_fd,
        &error_message);
    if (error_message) {
        printf("ebpf_program_load failed with %s\n", error_message);
        ebpf_free((void*)error_message);
    }
    REQUIRE(result == 0);

    fd_t stats_map_fd = bpf_object__find_map_fd_by_name(unique_object.get(), "stats_map");
    REQUIRE(stats_map_fd > 0);

    // Pre-populate the array map with known values.
    uint32_t key_0 = 0;
    uint32_t key_1 = 1;
    uint32_t value_0 = 42;
    uint32_t value_1 = 58;
    REQUIRE(bpf_map_update_elem(stats_map_fd, &key_0, &value_0, EBPF_ANY) == EBPF_SUCCESS);
    REQUIRE(bpf_map_update_elem(stats_map_fd, &key_1, &value_1, EBPF_ANY) == EBPF_SUCCESS);

    REQUIRE(hook.attach_link(program_fd, nullptr, 0, &link) == EBPF_SUCCESS);

    INITIALIZE_SAMPLE_CONTEXT;

    uint32_t hook_result = 0;
    REQUIRE(hook.fire(ctx, &hook_result) == EBPF_SUCCESS);
    // Program returns *val_0 + *val_1 = 42 + 58 = 100.
    REQUIRE(hook_result == 100);

    // Update values and re-run to confirm the inline path reads the correct addresses.
    value_0 = 7;
    value_1 = 13;
    REQUIRE(bpf_map_update_elem(stats_map_fd, &key_0, &value_0, EBPF_ANY) == EBPF_SUCCESS);
    REQUIRE(bpf_map_update_elem(stats_map_fd, &key_1, &value_1, EBPF_ANY) == EBPF_SUCCESS);
    REQUIRE(hook.fire(ctx, &hook_result) == EBPF_SUCCESS);
    REQUIRE(hook_result == 20);

    hook.detach_and_close_link(&link);
    bpf_object__close(unique_object.release());
}

void
bad_map_name_um(ebpf_execution_type_t execution_type)
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();

    int result;
    const char* error_message = nullptr;
    bpf_object_ptr unique_object;
    fd_t program_fd;

    single_instance_hook_t hook(EBPF_PROGRAM_TYPE_SAMPLE, EBPF_ATTACH_TYPE_SAMPLE);
    REQUIRE(hook.initialize() == EBPF_SUCCESS);
    program_info_provider_t sample_program_info;
    REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);

    const char* file_name = (execution_type == EBPF_EXECUTION_NATIVE ? "bad_map_name_um.dll" : "bad_map_name.o");

    result =
        ebpf_program_load(file_name, BPF_PROG_TYPE_UNSPEC, execution_type, &unique_object, &program_fd, &error_message);

    if (error_message) {
        printf("ebpf_program_load failed with %s\n", error_message);
        ebpf_free((void*)error_message);
    }
    REQUIRE(result == -EINVAL);

    bpf_object__close(unique_object.release());
}

static void
_bpf2bpf_loop_test(ebpf_execution_type_t execution_type)
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();

    single_instance_hook_t hook(EBPF_PROGRAM_TYPE_SAMPLE, EBPF_ATTACH_TYPE_SAMPLE);
    REQUIRE(hook.initialize() == EBPF_SUCCESS);

    program_info_provider_t sample_program_info;
    REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);

    const char* file_name = (execution_type == EBPF_EXECUTION_NATIVE ? "bpf2bpf_loop_um.dll" : "bpf2bpf_loop.o");
    program_load_attach_helper_t program_helper;
    program_helper.initialize(file_name, BPF_PROG_TYPE_SAMPLE, "caller_with_loop", execution_type, nullptr, 0, hook);

    INITIALIZE_SAMPLE_CONTEXT;

    uint32_t hook_result = 0;
    REQUIRE(hook.fire(ctx, &hook_result) == EBPF_SUCCESS);

    // The program returns the counter value (should be 10).
    REQUIRE(hook_result == 10);

    // Verify the map also contains 10 - proves the loop body ran 10 times.
    fd_t map_fd = bpf_object__find_map_fd_by_name(program_helper.get_object(), "bpf2bpf_loop_map");
    REQUIRE(map_fd > 0);
    uint32_t key = 0;
    uint32_t value = 0;
    REQUIRE(bpf_map_lookup_elem(map_fd, &key, &value) == 0);
    REQUIRE(value == 10);
}

static void
_callgraph_bpf2bpf_test(ebpf_execution_type_t execution_type)
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();

    single_instance_hook_t hook(EBPF_PROGRAM_TYPE_SAMPLE, EBPF_ATTACH_TYPE_SAMPLE);
    REQUIRE(hook.initialize() == EBPF_SUCCESS);

    program_info_provider_t sample_program_info;
    REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);

    const char* file_name =
        (execution_type == EBPF_EXECUTION_NATIVE ? "callgraph_bpf2bpf_um.dll" : "callgraph_bpf2bpf.o");

    // Test entry_program1: calls S1 and S4 (helper call graph scenario).
    // Expected return: RESULT_REDIRECT (2).
    {
        program_load_attach_helper_t program_helper;
        program_helper.initialize(file_name, BPF_PROG_TYPE_SAMPLE, "entry_program1", execution_type, nullptr, 0, hook);

        INITIALIZE_SAMPLE_CONTEXT;
        uint32_t hook_result = 0;
        REQUIRE(hook.fire(ctx, &hook_result) == EBPF_SUCCESS);
        REQUIRE(hook_result == 2);
    }

    // Test entry_program2: calls S2 (which calls S3) (helper call chain scenario).
    // Expected return: RESULT_PERMIT (1).
    {
        program_load_attach_helper_t program_helper;
        program_helper.initialize(file_name, BPF_PROG_TYPE_SAMPLE, "entry_program2", execution_type, nullptr, 0, hook);

        INITIALIZE_SAMPLE_CONTEXT;
        uint32_t hook_result = 0;
        REQUIRE(hook.fire(ctx, &hook_result) == EBPF_SUCCESS);
        REQUIRE(hook_result == 1);
    }

    // Test entry_program3: calls update_map subprogram (map operations scenario).
    {
        bpf_object_ptr unique_object;
        fd_t program_fd;

        struct bpf_object* object = bpf_object__open(file_name);
        REQUIRE(object != nullptr);
        REQUIRE(bpf_object__load(object) == 0);
        unique_object.reset(object);

        struct bpf_program* prog = bpf_object__find_program_by_name(unique_object.get(), "entry_program3");
        REQUIRE(prog != nullptr);
        program_fd = bpf_program__fd(prog);
        REQUIRE(program_fd > 0);

        fd_t call_count_map_fd = bpf_object__find_map_fd_by_name(unique_object.get(), "call_count_map");
        REQUIRE(call_count_map_fd > 0);

        bpf_link_ptr link;
        REQUIRE(hook.attach_link(program_fd, nullptr, 0, &link) == EBPF_SUCCESS);

        uint64_t fake_pid = 12345;

        // First invocation - should succeed and update map count to 1.
        {
            sample_program_context_header_t h{0};
            h.context.uint32_data = (uint32_t)fake_pid;
            uint32_t hook_result = 0;
            REQUIRE(hook.fire(&h.context, &hook_result) == EBPF_SUCCESS);
            REQUIRE(hook_result == 1);
        }

        uint64_t count = 0;
        REQUIRE(bpf_map_lookup_elem(call_count_map_fd, &fake_pid, &count) == 0);
        REQUIRE(count == 1);

        // Second invocation - should update map count to 2.
        {
            sample_program_context_header_t h{0};
            h.context.uint32_data = (uint32_t)fake_pid;
            uint32_t hook_result = 0;
            REQUIRE(hook.fire(&h.context, &hook_result) == EBPF_SUCCESS);
            REQUIRE(hook_result == 1);
        }

        REQUIRE(bpf_map_lookup_elem(call_count_map_fd, &fake_pid, &count) == 0);
        REQUIRE(count == 2);

        // Invocation with a different PID - should create a new entry.
        uint64_t fake_pid2 = 67890;
        {
            sample_program_context_header_t h{0};
            h.context.uint32_data = (uint32_t)fake_pid2;
            uint32_t hook_result = 0;
            REQUIRE(hook.fire(&h.context, &hook_result) == EBPF_SUCCESS);
            REQUIRE(hook_result == 1);
        }

        REQUIRE(bpf_map_lookup_elem(call_count_map_fd, &fake_pid2, &count) == 0);
        REQUIRE(count == 1);

        // Original PID count should still be 2.
        REQUIRE(bpf_map_lookup_elem(call_count_map_fd, &fake_pid, &count) == 0);
        REQUIRE(count == 2);

        hook.detach_and_close_link(&link);
        bpf_object__close(unique_object.release());
    }

    // Test stack_frame_test_entry: verifies that a subprogram does not corrupt the caller's stack.
    {
        const char* stack_frame_file_name =
            (execution_type == EBPF_EXECUTION_NATIVE ? "bpf2bpf_loop_um.dll" : "bpf2bpf_loop.o");
        program_load_attach_helper_t program_helper;
        program_helper.initialize(
            stack_frame_file_name, BPF_PROG_TYPE_SAMPLE, "stack_frame_test_entry", execution_type, nullptr, 0, hook);

        INITIALIZE_SAMPLE_CONTEXT;
        uint32_t hook_result = 0;
        REQUIRE(hook.fire(ctx, &hook_result) == EBPF_SUCCESS);
        REQUIRE(hook_result == 0);
    }
}

static void
sample_ring_buffer_test(ebpf_execution_type_t execution_type)
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();
    INITIALIZE_SAMPLE_CONTEXT
    single_instance_hook_t hook(EBPF_PROGRAM_TYPE_SAMPLE, EBPF_ATTACH_TYPE_SAMPLE);
    REQUIRE(hook.initialize() == EBPF_SUCCESS);
    program_info_provider_t sample_program_info;
    REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);
    const char* file_name =
        (execution_type == EBPF_EXECUTION_NATIVE ? "test_sample_ringbuf_um.dll" : "test_sample_ringbuf.o");

    // Create a list of fake app IDs and set it to event context.
    std::string fake_app_ids_prefix = "fake_app";
    std::vector<std::vector<char>> fake_app_ids;
    for (int i = 0; i < RING_BUFFER_TEST_EVENT_COUNT; i++) {
        std::string temp = fake_app_ids_prefix + std::to_string(i);
        std::vector<char> fake_app_id(temp.begin(), temp.end());
        fake_app_ids.push_back(fake_app_id);
    }

    bpf_object_ptr unique_object;
    int program_fd = -1;
    const char* error_message = nullptr;
    int result;

    result =
        ebpf_program_load(file_name, BPF_PROG_TYPE_UNSPEC, execution_type, &unique_object, &program_fd, &error_message);

    if (error_message) {
        printf("ebpf_program_load failed with %s\n", error_message);
        ebpf_free((void*)error_message);
    }
    REQUIRE(result == 0);

    fd_t test_map_fd = bpf_object__find_map_fd_by_name(unique_object.get(), "test_map");
    REQUIRE(test_map_fd > 0);

    bpf_link_ptr link;
    REQUIRE(hook.attach_link(program_fd, nullptr, 0, &link) == EBPF_SUCCESS);

    std::function<ebpf_result_t(void*, uint32_t*)> invoke =
        [&hook](_Inout_ void* context, _Out_ uint32_t* result) -> ebpf_result_t { return hook.fire(context, result); };

    // Test multiple subscriptions to the same ring buffer map, to ensure that the ring buffer map will continue
    // to provide notifications to the subscriber.
    for (int i = 0; i < 3; i++) {
        ring_buffer_api_test_helper(test_map_fd, fake_app_ids, [&](int i) {
            std::vector<char> fake_app_id = fake_app_ids[i];
            fake_app_id.push_back('\0');
            std::string app_id = fake_app_id.data();
            uint32_t invoke_result = MAXUINT32;
            ctx->data_start = (uint8_t*)app_id.c_str();
            ctx->data_end = (uint8_t*)(app_id.c_str()) + app_id.size();
            REQUIRE(invoke(reinterpret_cast<void*>(ctx), &invoke_result) == EBPF_SUCCESS);
            REQUIRE(invoke_result == 0);
        });
    }

    hook.detach_and_close_link(&link);
    bpf_object__close(unique_object.release());
}

void
negative_ring_buffer_test(ebpf_execution_type_t execution_type)
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();

    const char* error_message = nullptr;
    int result;
    bpf_object_ptr unique_object;
    fd_t program_fd;

    program_info_provider_t sample_program_info;
    REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);

    const char* file_name = (execution_type == EBPF_EXECUTION_NATIVE ? "bpf_call_um.dll" : "bpf_call.o");

    // Load eBPF program.
    result =
        ebpf_program_load(file_name, BPF_PROG_TYPE_UNSPEC, execution_type, &unique_object, &program_fd, &error_message);

    if (error_message) {
        printf("ebpf_program_load failed with %s\n", error_message);
        ebpf_free((void*)error_message);
    }
    REQUIRE(result == 0);

    fd_t map_fd = bpf_object__find_map_fd_by_name(unique_object.get(), "map");
    REQUIRE(map_fd > 0);

    // Calls to ring buffer APIs on this map (array_map) must fail.
    ebpf_ring_buffer_opts ring_opts{.sz = sizeof(ring_opts), .flags = EBPF_RINGBUF_FLAG_AUTO_CALLBACK};
#pragma warning(suppress : 4996) // deprecated
    REQUIRE(ebpf_ring_buffer__new(map_fd, [](void*, void*, size_t) { return 0; }, nullptr, &ring_opts) == nullptr);
    REQUIRE(libbpf_get_error(nullptr) == -EINVAL);
    uint8_t data = 0;
#pragma warning(suppress : 4996) // deprecated
    REQUIRE(ebpf_ring_buffer_map_write(map_fd, &data, sizeof(data)) == EBPF_INVALID_ARGUMENT);

    bpf_object__close(unique_object.release());
}

static void
_utility_helper_functions_test(ebpf_execution_type_t execution_type)
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();
    single_instance_hook_t hook(EBPF_PROGRAM_TYPE_SAMPLE, EBPF_ATTACH_TYPE_SAMPLE);
    REQUIRE(hook.initialize() == EBPF_SUCCESS);
    program_info_provider_t sample_program_info;
    REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);
    const char* file_name =
        (execution_type == EBPF_EXECUTION_NATIVE ? "test_utility_helpers_um.dll" : "test_utility_helpers.o");
    program_load_attach_helper_t program_helper;
    program_helper.initialize(
        file_name, BPF_PROG_TYPE_SAMPLE, "test_utility_helpers", execution_type, nullptr, 0, hook);
    bpf_object* object = program_helper.get_object();

    // Dummy context (not used by the eBPF program).
    INITIALIZE_SAMPLE_CONTEXT

    uint32_t hook_result = 0;
    REQUIRE(hook.fire(ctx, &hook_result) == EBPF_SUCCESS);
    REQUIRE(hook_result == 0);

    verify_utility_helper_results(object, true);
}

void
map_test(ebpf_execution_type_t execution_type)
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();

    int result;
    const char* error_message = nullptr;
    bpf_object_ptr unique_object;
    fd_t program_fd;
    bpf_link_ptr link;

    single_instance_hook_t hook(EBPF_PROGRAM_TYPE_SAMPLE, EBPF_ATTACH_TYPE_SAMPLE);
    REQUIRE(hook.initialize() == EBPF_SUCCESS);
    program_info_provider_t sample_program_info;
    REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);

    const char* file_name = (execution_type == EBPF_EXECUTION_NATIVE ? "map_um.dll" : "map.o");

    result =
        ebpf_program_load(file_name, BPF_PROG_TYPE_SAMPLE, execution_type, &unique_object, &program_fd, &error_message);

    if (error_message) {
        printf("ebpf_program_load failed with %s\n", error_message);
        ebpf_free((void*)error_message);
    }
    REQUIRE(result == 0);

    REQUIRE(hook.attach_link(program_fd, nullptr, 0, &link) == EBPF_SUCCESS);
    uint32_t hook_result = 0;
    INITIALIZE_SAMPLE_CONTEXT
    REQUIRE(hook.fire(ctx, &hook_result) == EBPF_SUCCESS);
    // Program should return 0 if all the map tests pass.
    REQUIRE(hook_result >= 0);

    hook.detach_and_close_link(&link);

    bpf_object__close(unique_object.release());
}

void
global_variable_test(ebpf_execution_type_t execution_type)
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();

    int result;
    const char* error_message = nullptr;
    bpf_object_ptr unique_object;
    fd_t program_fd;
    bpf_link_ptr link;

    if (execution_type != EBPF_EXECUTION_NATIVE) {
        // Skip this test in JIT-compiled and interpreted mode.
        return;
    }

    single_instance_hook_t hook(EBPF_PROGRAM_TYPE_SAMPLE, EBPF_ATTACH_TYPE_SAMPLE);
    REQUIRE(hook.initialize() == EBPF_SUCCESS);
    program_info_provider_t sample_program_info;
    REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);

    const char* file_name = (execution_type == EBPF_EXECUTION_NATIVE ? "global_vars_um.dll" : "global_vars.o");

    result =
        ebpf_program_load(file_name, BPF_PROG_TYPE_SAMPLE, execution_type, &unique_object, &program_fd, &error_message);

    if (error_message) {
        printf("ebpf_program_load failed with %s\n", error_message);
        ebpf_free((void*)error_message);
    }
    REQUIRE(result == 0);

    auto rodata = bpf_object__find_map_by_name(unique_object.get(), "global_.rodata");
    REQUIRE(rodata != nullptr);
    auto rodata_fd = bpf_map__fd(rodata);
    REQUIRE(rodata_fd > 0);

    auto data = bpf_object__find_map_by_name(unique_object.get(), "global_.data");
    REQUIRE(data != nullptr);
    auto data_fd = bpf_map__fd(data);
    REQUIRE(data_fd > 0);

    auto bss = bpf_object__find_map_by_name(unique_object.get(), "global_.bss");
    REQUIRE(bss != nullptr);
    auto bss_fd = bpf_map__fd(bss);
    REQUIRE(bss_fd > 0);

    uint32_t key = 0;
    uint32_t value[2] = {};
    REQUIRE(bpf_map_lookup_elem(bss_fd, &key, value) == EBPF_SUCCESS);
    REQUIRE(value[0] == 0);

    REQUIRE(bpf_map_lookup_elem(rodata_fd, &key, value) == EBPF_SUCCESS);
    REQUIRE(value[0] == 10);

    REQUIRE(bpf_map_lookup_elem(data_fd, &key, value) == EBPF_SUCCESS);
    REQUIRE(value[0] == 20);
    REQUIRE(value[1] == 40);

    REQUIRE(hook.attach_link(program_fd, nullptr, 0, &link) == EBPF_SUCCESS);
    uint32_t hook_result = 0;
    INITIALIZE_SAMPLE_CONTEXT
    REQUIRE(hook.fire(ctx, &hook_result) == EBPF_SUCCESS);
    // Program should return 0 if all the map tests pass.
    REQUIRE(hook_result >= 0);

    value[0] = 0;
    REQUIRE(bpf_map_lookup_elem(bss_fd, &key, &value) == EBPF_SUCCESS);
    REQUIRE(value[0] == 70);

    hook.detach_and_close_link(&link);

    bpf_object__close(unique_object.release());
}

/**
 * @brief State used to temporarily adjust the size of a native global variable section.
 */
typedef struct _global_variable_size_mutation
{
    int64_t size_adjustment;
    global_variable_section_info_t* section = nullptr;
    size_t original_size = 0;
    bool applied = false;
} global_variable_size_mutation_t;

/**
 * @brief Adjust the first native global variable section size for a negative load test.
 *
 * @param[in, out] table Native module metadata table.
 * @param[in, out] context Pointer to a global_variable_size_mutation_t, or NULL to make no change.
 */
static void
_mutate_global_variable_size(_Inout_ metadata_table_t* table, _Inout_opt_ void* context)
{
    auto mutation = reinterpret_cast<global_variable_size_mutation_t*>(context);
    if (mutation == nullptr) {
        return;
    }

    if (mutation->applied) {
        return;
    }

    global_variable_section_info_t* sections = nullptr;
    size_t section_count = 0;
    table->global_variable_sections(&sections, &section_count);
    if (section_count == 0 || sections == nullptr) {
        return;
    }

    mutation->section = sections;
    mutation->original_size = sections[0].size;
    sections[0].size = static_cast<size_t>(static_cast<int64_t>(sections[0].size) + mutation->size_adjustment);
    mutation->applied = true;
}

/**
 * @brief Restore a global variable section size changed by _mutate_global_variable_size.
 *
 * @param[in, out] context Pointer to a global_variable_size_mutation_t, or NULL if no restoration is needed.
 */
static void
_restore_global_variable_size(_Inout_opt_ void* context)
{
    auto mutation = reinterpret_cast<global_variable_size_mutation_t*>(context);
    if (mutation == nullptr) {
        return;
    }

    if (mutation->applied) {
        mutation->section->size = mutation->original_size;
    }
}

/**
 * @brief State used to temporarily replace a static map initializer target.
 */
typedef struct _map_initial_value_target_mutation
{
    const char** value = nullptr;
    const char* original_value = nullptr;
    bool applied = false;
} map_initial_value_target_mutation_t;

/**
 * @brief Replace the first outer_map initializer target with a nonexistent map name.
 *
 * @param[in, out] table Native module metadata table.
 * @param[in, out] context Pointer to a map_initial_value_target_mutation_t, or NULL to make no change.
 */
static void
_mutate_map_initial_value_target(_Inout_ metadata_table_t* table, _Inout_opt_ void* context)
{
    auto mutation = reinterpret_cast<map_initial_value_target_mutation_t*>(context);
    if (mutation == nullptr) {
        return;
    }

    if (mutation->applied) {
        return;
    }

    map_initial_values_t* initial_values = nullptr;
    size_t initial_value_count = 0;
    table->map_initial_values(&initial_values, &initial_value_count);
    if (initial_value_count == 0 || initial_values == nullptr) {
        return;
    }

    size_t map_initial_values_size = initial_values[0].header.total_size;
    for (size_t index = 0; index < initial_value_count; index++) {
        map_initial_values_t* current =
            (map_initial_values_t*)ARRAY_ELEMENT_INDEX(initial_values, index, map_initial_values_size);
        if (strcmp(current->name, "outer_map") == 0 && current->count > 0) {
            mutation->value = &current->values[0];
            mutation->original_value = *mutation->value;
            *mutation->value = "missing_map";
            mutation->applied = true;
            return;
        }
    }
}

/**
 * @brief Restore a static map initializer target changed by _mutate_map_initial_value_target.
 *
 * @param[in, out] context Pointer to a map_initial_value_target_mutation_t, or NULL if no restoration is needed.
 */
static void
_restore_map_initial_value_target(_Inout_opt_ void* context)
{
    auto mutation = reinterpret_cast<map_initial_value_target_mutation_t*>(context);
    if (mutation == nullptr) {
        return;
    }

    if (mutation->applied) {
        *mutation->value = mutation->original_value;
    }
}

/**
 * @brief Scoped registration of a native module metadata hook and its corresponding restoration callback.
 */
class scoped_native_module_metadata_hook
{
  public:
    /**
     * @brief Register a native module metadata hook for the lifetime of this object.
     *
     * @param[in] hook Metadata hook to register.
     * @param[in, out] context Context passed to the metadata and restoration callbacks.
     * @param[in] restore Callback that restores metadata changed by the hook.
     */
    scoped_native_module_metadata_hook(
        native_module_metadata_hook_t hook, _Inout_ void* context, void (*restore)(_Inout_opt_ void*))
        : _context(context), _restore(restore)
    {
        set_native_module_metadata_hook(hook, context);
    }

    /**
     * @brief Clear the metadata hook and restore the mutated metadata.
     */
    ~scoped_native_module_metadata_hook()
    {
        set_native_module_metadata_hook(nullptr, nullptr);
        _restore(_context);
    }

  private:
    void* _context;
    void (*_restore)(_Inout_opt_ void*);
};

/**
 * @brief Load a sample native program and return the libbpf result without retaining the loaded object.
 *
 * @param[in] file_name Native program file name.
 * @return Zero on success, or a negative errno-compatible error code.
 */
static int
_load_native_program_for_negative_test(_In_z_ const char* file_name)
{
    const char* error_message = nullptr;
    bpf_object_ptr object;
    fd_t program_fd;
    int result =
        ebpf_program_load(file_name, BPF_PROG_TYPE_SAMPLE, EBPF_EXECUTION_NATIVE, &object, &program_fd, &error_message);
    if (error_message != nullptr) {
        ebpf_free((void*)error_message);
    }
    return result;
}

// Verify that native global variable initialization rejects both oversized and undersized section metadata, then
// confirm that the unmodified module still loads successfully after each rejected load.
TEST_CASE("native global variables reject section size mismatch", "[end_to_end][native][negative]")
{
    if (cxplat_fault_injection_is_enabled()) {
        return;
    }

    _test_helper_end_to_end test_helper;
    test_helper.initialize();
    single_instance_hook_t hook(EBPF_PROGRAM_TYPE_SAMPLE, EBPF_ATTACH_TYPE_SAMPLE);
    REQUIRE(hook.initialize() == EBPF_SUCCESS);
    program_info_provider_t sample_program_info;
    REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);

    global_variable_size_mutation_t mutation = {};
    SECTION("oversized section") { mutation.size_adjustment = 1; }
    SECTION("undersized section") { mutation.size_adjustment = -1; }

    {
        scoped_native_module_metadata_hook metadata_hook(
            _mutate_global_variable_size, &mutation, _restore_global_variable_size);
        set_native_module_failures(true);
        int result = _load_native_program_for_negative_test("global_vars_um.dll");
        set_native_module_failures(false);

        REQUIRE(mutation.applied);
        REQUIRE(result == -EINVAL);
    }
    REQUIRE(_load_native_program_for_negative_test("global_vars_um.dll") == 0);
}

static void
_native_namespace_initializer_cleanup_test();

// Verify that a native map-in-map initializer referencing a nonexistent map is rejected, then confirm that the
// unmodified initializer succeeds and stores the expected inner map in the outer map.
TEST_CASE("native map initial values reject missing targets", "[end_to_end][native][negative]")
{
    if (cxplat_fault_injection_is_enabled()) {
        return;
    }

    _test_helper_end_to_end test_helper;
    test_helper.initialize();
    single_instance_hook_t hook(EBPF_PROGRAM_TYPE_SAMPLE, EBPF_ATTACH_TYPE_SAMPLE);
    REQUIRE(hook.initialize() == EBPF_SUCCESS);
    program_info_provider_t sample_program_info;
    REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);

    if (GENERATE(false, true)) {
        _native_namespace_initializer_cleanup_test();
        return;
    }

    map_initial_value_target_mutation_t mutation = {};
    {
        scoped_native_module_metadata_hook metadata_hook(
            _mutate_map_initial_value_target, &mutation, _restore_map_initial_value_target);
        set_native_module_failures(true);
        int result = _load_native_program_for_negative_test("map_in_map_initializer_um.dll");
        set_native_module_failures(false);

        REQUIRE(mutation.applied);
        REQUIRE(result == -EINVAL);
    }

    const char* error_message = nullptr;
    bpf_object_ptr object;
    fd_t program_fd;
    REQUIRE(
        ebpf_program_load(
            "map_in_map_initializer_um.dll",
            BPF_PROG_TYPE_SAMPLE,
            EBPF_EXECUTION_NATIVE,
            &object,
            &program_fd,
            &error_message) == 0);
    REQUIRE(error_message == nullptr);

    bpf_map* outer_map = bpf_object__find_map_by_name(object.get(), "outer_map");
    bpf_map* inner_map = bpf_object__find_map_by_name(object.get(), "inner_map");
    REQUIRE(outer_map != nullptr);
    REQUIRE(inner_map != nullptr);

    uint32_t key = 0;
    ebpf_id_t initialized_inner_map_id = 0;
    REQUIRE(bpf_map_lookup_elem(bpf_map__fd(outer_map), &key, &initialized_inner_map_id) == 0);

    bpf_map_info inner_map_info = {};
    uint32_t inner_map_info_size = sizeof(inner_map_info);
    REQUIRE(bpf_obj_get_info_by_fd(bpf_map__fd(inner_map), &inner_map_info, &inner_map_info_size) == 0);
    REQUIRE(initialized_inner_map_id == inner_map_info.id);
}

void
global_variable_and_map_test(ebpf_execution_type_t execution_type)
{
    typedef struct _some_config_struct
    {
        int some_config_field;
        int some_other_config_field;
        uint64_t some_config_field_64;
        uint64_t some_other_config_field_64;
    } some_config_struct_t;

    _test_helper_end_to_end test_helper;
    test_helper.initialize();

    int result;
    const char* error_message = nullptr;
    bpf_object_ptr unique_object;
    fd_t program_fd;
    bpf_link_ptr link;

    if (execution_type != EBPF_EXECUTION_NATIVE) {
        // Skip this test in JIT-compiled and interpreted mode.
        return;
    }

    single_instance_hook_t hook(EBPF_PROGRAM_TYPE_SAMPLE, EBPF_ATTACH_TYPE_SAMPLE);
    REQUIRE(hook.initialize() == EBPF_SUCCESS);
    program_info_provider_t sample_program_info;
    REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);

    const char* file_name =
        (execution_type == EBPF_EXECUTION_NATIVE ? "global_vars_and_map_um.dll" : "global_vars_and_map.o");

    result =
        ebpf_program_load(file_name, BPF_PROG_TYPE_SAMPLE, execution_type, &unique_object, &program_fd, &error_message);

    if (error_message) {
        printf("ebpf_program_load failed with %s\n", error_message);
        ebpf_free((void*)error_message);
    }
    REQUIRE(result == 0);

    auto bss = bpf_object__find_map_by_name(unique_object.get(), "global_.bss");
    REQUIRE(bss != nullptr);
    auto bss_fd = bpf_map__fd(bss);
    REQUIRE(bss_fd > 0);

    auto some_config_map = bpf_object__find_map_by_name(unique_object.get(), "some_config_map");
    REQUIRE(some_config_map != nullptr);
    auto some_config_map_fd = bpf_map__fd(some_config_map);
    REQUIRE(some_config_map_fd > 0);

    uint32_t key = 0;
    some_config_struct_t value{};
    REQUIRE(bpf_map_lookup_elem(bss_fd, &key, &value) == EBPF_SUCCESS);
    REQUIRE(value.some_config_field == 0);
    REQUIRE(value.some_other_config_field == 0);
    REQUIRE(value.some_config_field_64 == 0);
    REQUIRE(value.some_other_config_field_64 == 0);

    value.some_config_field = 10;
    value.some_other_config_field = 20;
    value.some_config_field_64 = 30;
    value.some_other_config_field_64 = 40;

    REQUIRE(bpf_map_update_elem(some_config_map_fd, &key, &value, EBPF_ANY) == EBPF_SUCCESS);

    REQUIRE(hook.attach_link(program_fd, nullptr, 0, &link) == EBPF_SUCCESS);
    uint32_t hook_result = 0;
    INITIALIZE_SAMPLE_CONTEXT
    REQUIRE(hook.fire(ctx, &hook_result) == EBPF_SUCCESS);
    // Program should return 0 if all the map tests pass.
    REQUIRE(hook_result >= 0);

    value = {};
    REQUIRE(bpf_map_lookup_elem(bss_fd, &key, &value) == EBPF_SUCCESS);

    REQUIRE(value.some_config_field == 10);
    REQUIRE(value.some_other_config_field == 20);
    REQUIRE(value.some_config_field_64 == 30);
    REQUIRE(value.some_other_config_field_64 == 40);

    hook.detach_and_close_link(&link);

    bpf_object__close(unique_object.release());
}

static void
_sample_tailcall_test(ebpf_execution_type_t execution_type)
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
    REQUIRE(bpf_object__load(object) == 0);

    // Find all three programs in the tail call chain: caller -> callee0 -> callee1.
    struct bpf_program* caller = bpf_object__find_program_by_name(object, "caller");
    REQUIRE(caller != nullptr);
    fd_t caller_fd = bpf_program__fd(caller);
    REQUIRE(caller_fd > 0);

    struct bpf_program* callee0 = bpf_object__find_program_by_name(object, "callee0");
    REQUIRE(callee0 != nullptr);
    fd_t callee0_fd = bpf_program__fd(callee0);
    REQUIRE(callee0_fd > 0);

    struct bpf_program* callee1 = bpf_object__find_program_by_name(object, "callee1");
    REQUIRE(callee1 != nullptr);
    fd_t callee1_fd = bpf_program__fd(callee1);
    REQUIRE(callee1_fd > 0);

    fd_t prog_map_fd = bpf_object__find_map_fd_by_name(object, "map");
    REQUIRE(prog_map_fd > 0);

    // Wire the tail call chain: caller tail-calls index 0 (callee0), callee0 tail-calls index 9 (callee1).
    uint32_t index = 0;
    REQUIRE(bpf_map_update_elem(prog_map_fd, &index, &callee0_fd, 0) == 0);
    index = 9;
    REQUIRE(bpf_map_update_elem(prog_map_fd, &index, &callee1_fd, 0) == 0);

    // Verify stored program IDs can be retrieved and are valid.
    ebpf_id_t prog_id;
    REQUIRE(bpf_map_lookup_elem(prog_map_fd, &index, &prog_id) == 0);
    fd_t retrieved_fd = bpf_prog_get_fd_by_id(prog_id);
    REQUIRE(retrieved_fd > 0);
    Platform::_close(retrieved_fd);

    index = 0;
    REQUIRE(bpf_map_lookup_elem(prog_map_fd, &index, &prog_id) == 0);
    retrieved_fd = bpf_prog_get_fd_by_id(prog_id);
    REQUIRE(retrieved_fd > 0);
    Platform::_close(retrieved_fd);

    // Attach the caller and fire the hook.
    bpf_link_ptr link;
    REQUIRE(hook.attach_link(caller_fd, nullptr, 0, &link) == EBPF_SUCCESS);

    INITIALIZE_SAMPLE_CONTEXT
    uint32_t hook_result = 0;
    REQUIRE(hook.fire(ctx, &hook_result) == EBPF_SUCCESS);
    // callee1 (end of chain) returns 3.
    REQUIRE(hook_result == 3);

    // Fire again to verify the tail call chain is stable across invocations.
    hook_result = 0;
    REQUIRE(hook.fire(ctx, &hook_result) == EBPF_SUCCESS);
    REQUIRE(hook_result == 3);

    // Remove callee1 from the prog array. Now callee0's tail call to index 9 will fail,
    // so callee0 should return its fall-through value (2).
    index = 9;
    REQUIRE(bpf_map_update_elem(prog_map_fd, &index, &ebpf_fd_invalid, 0) == 0);
    hook_result = 0;
    REQUIRE(hook.fire(ctx, &hook_result) == EBPF_SUCCESS);
    REQUIRE(hook_result == 2);

    // Remove callee0 from the prog array. Now caller's tail call to index 0 will fail,
    // so caller should return its fall-through value (1).
    index = 0;
    REQUIRE(bpf_map_update_elem(prog_map_fd, &index, &ebpf_fd_invalid, 0) == 0);
    hook_result = 0;
    REQUIRE(hook.fire(ctx, &hook_result) == EBPF_SUCCESS);
    REQUIRE(hook_result == 1);

    hook.detach_and_close_link(&link);

    bpf_object__close(object);
}

DECLARE_ALL_TEST_CASES("droppacket", "[end_to_end]", droppacket_test);
DECLARE_ALL_TEST_CASES("divide_by_zero", "[end_to_end]", divide_by_zero_test_um);
DECLARE_NATIVE_TEST("map-annotation-collision", "[end_to_end]", map_annotation_collision_native_test);
DECLARE_NATIVE_TEST("map-sequential-lookup-inline", "[end_to_end]", map_sequential_lookup_inline_test);
DECLARE_ALL_TEST_CASES("bpf2bpf-loop", "[end_to_end]", _bpf2bpf_loop_test);
DECLARE_ALL_TEST_CASES("callgraph-bpf2bpf", "[end_to_end]", _callgraph_bpf2bpf_test);

static void
_callgraph_bpf2bpf_extension_reload_test(ebpf_execution_type_t execution_type)
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();

    const char* file_name = "callgraph_bpf2bpf_um.dll";

    REQUIRE(execution_type == EBPF_EXECUTION_NATIVE);

    bpf_object_ptr unique_object;
    fd_t program_fd;
    const char* error_message = nullptr;
    int result;
    bpf_link_ptr link;

    // Load the program with the extension loaded.
    {
        single_instance_hook_t hook(EBPF_PROGRAM_TYPE_SAMPLE, EBPF_ATTACH_TYPE_SAMPLE);
        REQUIRE(hook.initialize() == EBPF_SUCCESS);
        program_info_provider_t sample_program_info;
        REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);

        result = ebpf_program_load(
            file_name, BPF_PROG_TYPE_UNSPEC, execution_type, &unique_object, &program_fd, &error_message);

        if (error_message) {
            printf("ebpf_program_load failed with %s\n", error_message);
            ebpf_free((void*)error_message);
        }
        REQUIRE(result == 0);

        // Find entry_program2 - it has sentinel + real helpers, making the
        // count mismatch most visible after reload.
        struct bpf_program* prog = bpf_object__find_program_by_name(unique_object.get(), "entry_program2");
        REQUIRE(prog != nullptr);
        program_fd = bpf_program__fd(prog);
        REQUIRE(program_fd > 0);

        REQUIRE(hook.attach_link(program_fd, nullptr, 0, &link) == EBPF_SUCCESS);

        // Program should run successfully. entry_program2 returns RESULT_PERMIT (1).
        INITIALIZE_SAMPLE_CONTEXT
        uint32_t hook_result = 0;
        REQUIRE(hook.fire(ctx, &hook_result) == EBPF_SUCCESS);
        REQUIRE(hook_result == 1);

        // Unload the extension (sample_program_info and hook will be destroyed).
    }

    // Reload the extension provider - this triggers _ebpf_native_helper_address_changed
    // for every loaded program. With sentinel helpers, the callback must correctly
    // map the address array back to the right helper_data[] slots.
    {
        single_instance_hook_t hook(EBPF_PROGRAM_TYPE_SAMPLE, EBPF_ATTACH_TYPE_SAMPLE);
        REQUIRE(hook.initialize() == EBPF_SUCCESS);
        program_info_provider_t sample_program_info;
        REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);

        // Re-fire and verify the program still works after the callback.
        INITIALIZE_SAMPLE_CONTEXT
        uint32_t hook_result = 0;
        REQUIRE(hook.fire(ctx, &hook_result) == EBPF_SUCCESS);
        REQUIRE(hook_result == 1);
    }
}
DECLARE_NATIVE_TEST("callgraph-bpf2bpf-extension-reload", "[end_to_end]", _callgraph_bpf2bpf_extension_reload_test);

DECLARE_ALL_TEST_CASES("sample-tailcall", "[end_to_end]", _sample_tailcall_test);

DECLARE_ALL_TEST_CASES("sample-ringbuf", "[end_to_end]", sample_ring_buffer_test);
DECLARE_ALL_TEST_CASES("negative_ring_buffer_test", "[end_to_end]", negative_ring_buffer_test);
DECLARE_ALL_TEST_CASES("utility-helpers", "[end_to_end]", _utility_helper_functions_test);
DECLARE_ALL_TEST_CASES("map", "[end_to_end]", map_test);
DECLARE_ALL_TEST_CASES("bad_map_name", "[end_to_end]", bad_map_name_um);
DECLARE_ALL_TEST_CASES("global_variable", "[end_to_end]", global_variable_test);
DECLARE_ALL_TEST_CASES("global_variable_and_map", "[end_to_end]", global_variable_and_map_test);

TEST_CASE("enum programs", "[end_to_end]")
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();

    const char* error_message = nullptr;
    ebpf_api_program_info_t* program_data = nullptr;
    uint32_t result;

    REQUIRE(
        (result = ebpf_enumerate_programs(SAMPLE_PATH "test_sample_ebpf.o", true, &program_data, &error_message),
         ebpf_free_string(error_message),
         error_message = nullptr,
         result == 0));
    for (auto current_program = program_data; current_program != nullptr; current_program = current_program->next) {
        ebpf_stat_t* stat = current_program->stats;
        REQUIRE(strcmp(stat->key, "Instructions") == 0);
        REQUIRE(stat->value == 40);
    }
    ebpf_free_programs(program_data);
    ebpf_free_string(error_message);
}

TEST_CASE("verify program", "[end_to_end]")
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();

    const char* error_message = nullptr;
    const char* report = nullptr;
    uint32_t result;
    program_info_provider_t sample_test_program_info;
    REQUIRE(sample_test_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);

    ebpf_api_verifier_stats_t stats;
    REQUIRE(
        (result = ebpf_api_elf_verify_program_from_file(
             SAMPLE_PATH "test_sample_ebpf.o",
             "sample_ext",
             "test_program_entry",
             nullptr,
             EBPF_VERIFICATION_VERBOSITY_NORMAL,
             &report,
             &error_message,
             &stats),
         ebpf_free_string(error_message),
         error_message = nullptr,
         result == 0));
    REQUIRE(report != nullptr);
    ebpf_free_string(report);
}

TEST_CASE("verify program with invalid program type", "[end_to_end]")
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();

    const char* error_message = nullptr;
    const char* report = nullptr;
    uint32_t result;
    program_info_provider_t sample_test_program_info;
    REQUIRE(sample_test_program_info.initialize(EBPF_PROGRAM_TYPE_BIND) == EBPF_SUCCESS);

    ebpf_api_verifier_stats_t stats;
    result = ebpf_api_elf_verify_program_from_file(
        SAMPLE_PATH "test_sample_ebpf.o",
        "sample_ext",
        "test_program_entry",
        &EBPF_PROGRAM_TYPE_UNSPECIFIED,
        EBPF_VERIFICATION_VERBOSITY_NORMAL,
        &report,
        &error_message,
        &stats);

    REQUIRE(result == 1);
    REQUIRE(error_message != nullptr);
    ebpf_free_string(error_message);
}

void
cgroup_load_test(
    _In_z_ const char* file,
    _In_z_ const char* name,
    ebpf_program_type_t& program_type,
    ebpf_attach_type_t& attach_type,
    ebpf_execution_type_t execution_type)
{
    int result;
    const char* error_message = nullptr;
    fd_t program_fd;

    _test_helper_end_to_end test_helper;
    test_helper.initialize();
    single_instance_hook_t hook(program_type, attach_type);
    REQUIRE(hook.initialize() == EBPF_SUCCESS);
    program_info_provider_t program_info;
    REQUIRE(program_info.initialize(program_type) == EBPF_SUCCESS);
    bpf_object_ptr unique_object;

    result = ebpf_program_load(file, BPF_PROG_TYPE_UNSPEC, execution_type, &unique_object, &program_fd, &error_message);

    if (error_message) {
        printf("ebpf_program_load failed with %s\n", error_message);
        ebpf_free((void*)error_message);
    }

    REQUIRE(result == 0);

    bpf_program* program = bpf_object__find_program_by_name(unique_object.get(), name);
    REQUIRE(program != nullptr);

    program_fd = bpf_program__fd(program);
    REQUIRE(program_fd > 0);

    uint32_t compartment_id = 0;
    REQUIRE(hook.attach(program, &compartment_id, sizeof(compartment_id)) == EBPF_SUCCESS);
    REQUIRE(hook.detach(program_fd, &compartment_id, sizeof(compartment_id)) == EBPF_SUCCESS);

    compartment_id = 1;
    REQUIRE(hook.attach(program, &compartment_id, sizeof(compartment_id)) == EBPF_SUCCESS);
    REQUIRE(hook.detach(program_fd, &compartment_id, sizeof(compartment_id)) == EBPF_SUCCESS);

    bpf_object__close(unique_object.release());
}

void
cgroup_sock_addr_load_test(
    _In_z_ const char* file,
    _In_z_ const char* name,
    ebpf_attach_type_t& attach_type,
    ebpf_execution_type_t execution_type)
{
    cgroup_load_test(file, name, EBPF_PROGRAM_TYPE_CGROUP_SOCK_ADDR, attach_type, execution_type);
}

static void
_cgroup_sockops_load_test(ebpf_execution_type_t execution_type)
{
    const char* file_name = (execution_type == EBPF_EXECUTION_NATIVE ? "sockops_um.dll" : "sockops.o");
    cgroup_load_test(
        file_name, "connection_monitor", EBPF_PROGRAM_TYPE_SOCK_OPS, EBPF_ATTACH_TYPE_CGROUP_SOCK_OPS, execution_type);
}

DECLARE_JIT_TEST_CASES("cgroup_sockops_load_test", "[cgroup_sockops]", _cgroup_sockops_load_test);

#define DECLARE_CGROUP_SOCK_ADDR_LOAD_NATIVE_TEST(file, name, attach_type) \
    DECLARE_CGROUP_SOCK_ADDR_LOAD_TEST2(file, name, attach_type, "native", "_um.dll", EBPF_EXECUTION_NATIVE)

#define DECLARE_CGROUP_SOCK_ADDR_LOAD_TEST(file, name, attach_type) \
    DECLARE_CGROUP_SOCK_ADDR_LOAD_JIT_TEST(file, name, attach_type) \
    DECLARE_CGROUP_SOCK_ADDR_LOAD_NATIVE_TEST(file, name, attach_type)

DECLARE_CGROUP_SOCK_ADDR_LOAD_TEST(
    SAMPLE_PATH "cgroup_sock_addr", "authorize_connect4", EBPF_ATTACH_TYPE_CGROUP_INET4_CONNECT);
DECLARE_CGROUP_SOCK_ADDR_LOAD_TEST(
    SAMPLE_PATH "cgroup_sock_addr", "authorize_connect6", EBPF_ATTACH_TYPE_CGROUP_INET6_CONNECT);
DECLARE_CGROUP_SOCK_ADDR_LOAD_TEST(
    SAMPLE_PATH "cgroup_sock_addr", "authorize_recv_accept4", EBPF_ATTACH_TYPE_CGROUP_INET4_RECV_ACCEPT);
DECLARE_CGROUP_SOCK_ADDR_LOAD_TEST(
    SAMPLE_PATH "cgroup_sock_addr", "authorize_recv_accept6", EBPF_ATTACH_TYPE_CGROUP_INET6_RECV_ACCEPT);

TEST_CASE("verify_test0", "[sample_extension]")
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();
    program_info_provider_t sample_extension_program_info;
    REQUIRE(sample_extension_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);

    const char* error_message = nullptr;
    const char* report = nullptr;
    uint32_t result;

    ebpf_api_verifier_stats_t stats;
    REQUIRE(
        (result = ebpf_api_elf_verify_program_from_file(
             SAMPLE_PATH "test_sample_ebpf.o",
             "sample_ext",
             "test_program_entry",
             nullptr,
             EBPF_VERIFICATION_VERBOSITY_NORMAL,
             &report,
             &error_message,
             &stats),
         ebpf_free_string(error_message),
         error_message = nullptr,
         result == 0));
    REQUIRE(report != nullptr);
    ebpf_free_string(report);
}

TEST_CASE("verify_test1", "[sample_extension]")
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();
    program_info_provider_t sample_extension_program_info;
    REQUIRE(sample_extension_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);

    const char* error_message = nullptr;
    const char* report = nullptr;
    uint32_t result;

    ebpf_api_verifier_stats_t stats;

    REQUIRE(
        (result = ebpf_api_elf_verify_program_from_file(
             SAMPLE_PATH "test_sample_ebpf.o",
             "sample_ext",
             nullptr,
             nullptr,
             EBPF_VERIFICATION_VERBOSITY_NORMAL,
             &report,
             &error_message,
             &stats),
         ebpf_free_string(error_message),
         error_message = nullptr,
         result == 0));
    REQUIRE(report != nullptr);
    ebpf_free_string(report);

    REQUIRE(result == 0);
}

static void
_map_pinning_test(ebpf_execution_type_t execution_type)
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();

    const char* error_message = nullptr;
    int result;
    bpf_object_ptr unique_object;
    fd_t program_fd;

    program_info_provider_t sample_program_info;
    REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);

    const char* file_name =
        (execution_type == EBPF_EXECUTION_NATIVE ? "test_sample_implicit_helpers_um.dll"
                                                 : "test_sample_implicit_helpers.o");
    result =
        ebpf_program_load(file_name, BPF_PROG_TYPE_UNSPEC, execution_type, &unique_object, &program_fd, &error_message);

    if (error_message) {
        printf("ebpf_program_load failed with %s\n", error_message);
        ebpf_free((void*)error_message);
    }
    REQUIRE(result == 0);

    single_instance_hook_t hook(EBPF_PROGRAM_TYPE_SAMPLE, EBPF_ATTACH_TYPE_SAMPLE);
    REQUIRE(hook.initialize() == EBPF_SUCCESS);

    std::string test_map_pin_name = "sample/test_map";
    std::string output_map_pin_name = "sample/output_map";

    REQUIRE(bpf_object__find_map_by_name(unique_object.get(), "test_map") != nullptr);
    REQUIRE(bpf_object__find_map_by_name(unique_object.get(), "output_map") != nullptr);
    REQUIRE(
        bpf_map__pin(bpf_object__find_map_by_name(unique_object.get(), "test_map"), test_map_pin_name.c_str()) ==
        EBPF_SUCCESS);
    REQUIRE(
        bpf_map__pin(bpf_object__find_map_by_name(unique_object.get(), "output_map"), output_map_pin_name.c_str()) ==
        EBPF_SUCCESS);

    fd_t fd = bpf_obj_get(test_map_pin_name.c_str());
    REQUIRE(fd != ebpf_fd_invalid);
    Platform::_close(fd);

    fd = bpf_obj_get(output_map_pin_name.c_str());
    REQUIRE(fd != ebpf_fd_invalid);
    Platform::_close(fd);

    REQUIRE(
        bpf_map__unpin(bpf_object__find_map_by_name(unique_object.get(), "test_map"), test_map_pin_name.c_str()) ==
        EBPF_SUCCESS);
    REQUIRE(
        bpf_map__unpin(bpf_object__find_map_by_name(unique_object.get(), "output_map"), output_map_pin_name.c_str()) ==
        EBPF_SUCCESS);

    REQUIRE(bpf_obj_get(output_map_pin_name.c_str()) == -ENOENT);

    REQUIRE(bpf_obj_get(test_map_pin_name.c_str()) == -ENOENT);

    bpf_object__close(unique_object.release());
}

DECLARE_ALL_TEST_CASES("map_pinning_test", "[end_to_end]", _map_pinning_test);

static const GUID _namespace_test_a = {0x34b032b1, 0x564a, 0x40e1, {1, 3, 5, 7, 2, 4, 6, 8}};
static const GUID _namespace_test_b = {0x34b032b2, 0x564a, 0x40e1, {1, 3, 5, 7, 2, 4, 6, 8}};

class _test_namespace_scope
{
  public:
    explicit _test_namespace_scope(const GUID& selected)
    {
        REQUIRE(ebpf_get_thread_namespace(&previous) == EBPF_SUCCESS);
        REQUIRE(ebpf_set_thread_namespace(&selected) == EBPF_SUCCESS);
    }
    ~_test_namespace_scope() { CHECK(ebpf_set_thread_namespace(&previous) == EBPF_SUCCESS); }

  private:
    GUID previous{};
};

class _test_namespace_fd
{
  public:
    explicit _test_namespace_fd(fd_t value) : value(value) {}
    ~_test_namespace_fd()
    {
        if (value >= 0) {
            CHECK(ebpf_close_fd(value) == EBPF_SUCCESS);
        }
    }
    _test_namespace_fd(const _test_namespace_fd&) = delete;
    _test_namespace_fd&
    operator=(const _test_namespace_fd&) = delete;
    fd_t value;
};

static uint32_t
_namespace_map_id(fd_t fd)
{
    bpf_map_info info{};
    uint32_t size = sizeof(info);
    REQUIRE(bpf_obj_get_info_by_fd(fd, &info, &size) == 0);
    return info.id;
}

TEST_CASE("pinned_map_enum", "[end_to_end]")
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();

    // Test with verifying literal pin path value.
    ebpf_test_pinned_map_enum(true);
}

TEST_CASE("pinned_map_enum2", "[end_to_end]")
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();

    // Test without verifying literal pin path value.
    // This test can be used in regression tests even if
    // the pin path syntax changes.
    ebpf_test_pinned_map_enum(false);
}

static void
_verify_canonical_path(int fd, _In_z_ const char* original_path, _In_z_ const char* canonical_path)
{
    char path[EBPF_MAX_PIN_PATH_LENGTH] = "";
    REQUIRE(ebpf_canonicalize_pin_path(path, sizeof(path), original_path) == EBPF_SUCCESS);
    REQUIRE(strcmp(path, canonical_path) == 0);

    // Pin the fd to the original path.
    REQUIRE(ebpf_object_pin(fd, original_path) == EBPF_SUCCESS);

    // Look up id for the fd.
    bpf_map_info info = {};
    uint32_t info_size = sizeof(info);
    int result = bpf_obj_get_info_by_fd(fd, &info, &info_size);
    REQUIRE(result == 0);
    ebpf_id_t id = info.id;

    REQUIRE(info.pinned_path_count == 1);

    // Look up the actual path pinned.
    ebpf_object_type_t object_type = EBPF_OBJECT_UNKNOWN;
    while (ebpf_get_next_pinned_object_path(path, path, sizeof(path), &object_type) == EBPF_SUCCESS) {
        int fd2 = bpf_obj_get(path);
        if (fd2 < 0) {
            continue;
        }
        if ((bpf_obj_get_info_by_fd(fd2, &info, &info_size) == 0) && (info.id == id)) {
            // Verify the path is what we expect.
            REQUIRE(strcmp(path, canonical_path) == 0);
        }
        Platform::_close(fd2);
    }

    // Verify we can unpin it by the original path.
    REQUIRE(ebpf_object_unpin(original_path) == EBPF_SUCCESS);
}

TEST_CASE("pin path canonicalization", "[end_to_end][pinning]")
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();

    fd_t map_fd = bpf_map_create(BPF_MAP_TYPE_ARRAY, "test_map", sizeof(uint32_t), sizeof(uint32_t), 1, nullptr);
    REQUIRE(map_fd > 0);

    // Verify pin path canonicalization.
    _verify_canonical_path(map_fd, "BPF:\\.\\my\\pin\\path", "BPF:\\my\\pin\\path");
    _verify_canonical_path(map_fd, "BPF:/./my/pin/path", "BPF:\\my\\pin\\path");

    // Try Linux-style absolute paths.
    _verify_canonical_path(map_fd, "/sys/fs/bpf/my/pin/path", "BPF:\\sys\\fs\\bpf\\my\\pin\\path");
    _verify_canonical_path(map_fd, "/sys/fs/bpf/My/Pin/Path", "BPF:\\sys\\fs\\bpf\\My\\Pin\\Path");

    // Try Linux-style relative paths.
    _verify_canonical_path(map_fd, "my/pin/path", "BPF:\\my\\pin\\path");
    _verify_canonical_path(map_fd, "my/pin/./path", "BPF:\\my\\pin\\path");
    _verify_canonical_path(map_fd, "my/pin//path", "BPF:\\my\\pin\\path");
    _verify_canonical_path(map_fd, "my/pin/./././path", "BPF:\\my\\pin\\path");
    _verify_canonical_path(map_fd, "my/pin/oops/../path", "BPF:\\my\\pin\\path");
    _verify_canonical_path(map_fd, "my/pin/oops/again/../../path", "BPF:\\my\\pin\\path");
    _verify_canonical_path(map_fd, "My/Pin/Path", "BPF:\\My\\Pin\\Path");

    // Try Windows-style relative paths.
    _verify_canonical_path(map_fd, "my\\pin\\path", "BPF:\\my\\pin\\path");
    _verify_canonical_path(map_fd, "my\\pin\\.\\path", "BPF:\\my\\pin\\path");
    _verify_canonical_path(map_fd, "my\\pin\\oops\\..\\path", "BPF:\\my\\pin\\path");
    _verify_canonical_path(map_fd, "my\\pin\\path\\oops\\..", "BPF:\\my\\pin\\path");

    // Try a Windows-style absolute path without the device.
    _verify_canonical_path(map_fd, "\\my\\pin\\path", "BPF:\\my\\pin\\path");
    _verify_canonical_path(map_fd, "\\sys\\fs\\bpf\\my\\pin\\path", "BPF:\\sys\\fs\\bpf\\my\\pin\\path");

    // Try a legacy eBPF-for-Windows path.
    _verify_canonical_path(map_fd, "/ebpf/global/my/pin/path", "BPF:\\my\\pin\\path");

    // Try a mix of slash and backslash.
    _verify_canonical_path(map_fd, "my\\pin/path", "BPF:\\my\\pin\\path");

    // Verify invalid paths fail.
    REQUIRE(ebpf_object_pin(map_fd, "..") == EBPF_INVALID_ARGUMENT);
    REQUIRE(ebpf_object_pin(map_fd, "/..") == EBPF_INVALID_ARGUMENT);
    REQUIRE(ebpf_object_pin(map_fd, "/mypinpath/../..") == EBPF_INVALID_ARGUMENT);
    REQUIRE(ebpf_object_pin(map_fd, "C:\\") == EBPF_INVALID_ARGUMENT);

    Platform::_close(map_fd);
}

TEST_CASE("ebpf_get_next_pinned_object_path", "[end_to_end][pinning]")
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();

    single_instance_hook_t hook(EBPF_PROGRAM_TYPE_SAMPLE, EBPF_ATTACH_TYPE_SAMPLE);
    REQUIRE(hook.initialize() == EBPF_SUCCESS);
    program_info_provider_t sample_program_info;
    REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);

    bpf_object_ptr unique_object;
    fd_t program_fd;
    const char* error_message = nullptr;

    int result = ebpf_program_load(
        SAMPLE_PATH "test_sample_ebpf_um.dll",
        BPF_PROG_TYPE_UNSPEC,
        EBPF_EXECUTION_NATIVE,
        &unique_object,
        &program_fd,
        &error_message);

    if (error_message) {
        printf("ebpf_program_load failed with %s\n", error_message);
        ebpf_free((void*)error_message);
    }
    REQUIRE(result == 0);
    REQUIRE(program_fd > 0);

    fd_t map_fd = bpf_map_create(BPF_MAP_TYPE_ARRAY, "test_map", sizeof(uint32_t), sizeof(uint32_t), 1, nullptr);
    REQUIRE(map_fd > 0);

    // Pin the program and map multiple times with a shared prefix.
    // We use canonical paths here so we can verify that what is
    // enumerated is identical to the paths we pinned.
    const char* prefix = "BPF:\\";
    const char* paths[] = {
        "BPF:\\map1",
        "BPF:\\map2",
        "BPF:\\program1",
        "BPF:\\program2",
    };
    const ebpf_object_type_t object_types[] = {
        EBPF_OBJECT_MAP,
        EBPF_OBJECT_MAP,
        EBPF_OBJECT_PROGRAM,
        EBPF_OBJECT_PROGRAM,
    };

    REQUIRE(bpf_obj_pin(map_fd, paths[0]) == 0);
    REQUIRE(bpf_obj_pin(map_fd, paths[1]) == 0);
    REQUIRE(bpf_obj_pin(program_fd, paths[2]) == 0);
    REQUIRE(bpf_obj_pin(program_fd, paths[3]) == 0);

    char path[EBPF_MAX_PIN_PATH_LENGTH];
    size_t expected_count = sizeof(paths) / sizeof(paths[0]);
    const char* start_path = prefix;
    size_t count = 0;

    // Enumerate all pinned objects.
    ebpf_object_type_t object_type = EBPF_OBJECT_UNKNOWN;
    while (ebpf_get_next_pinned_object_path(start_path, path, sizeof(path), &object_type) == EBPF_SUCCESS) {
        if (strncmp(path, prefix, strlen(prefix)) != 0) {
            break;
        }

        REQUIRE(object_type == object_types[count]);
        REQUIRE(count < expected_count);
        REQUIRE(strcmp(path, paths[count]) == 0);

        count++;
        start_path = path;
        object_type = EBPF_OBJECT_UNKNOWN;
    }

    REQUIRE(count == expected_count);

    // Only iterate over programs.
    start_path = prefix;
    count = 2;
    object_type = EBPF_OBJECT_PROGRAM;
    while (ebpf_get_next_pinned_object_path(start_path, path, sizeof(path), &object_type) == EBPF_SUCCESS) {
        if (strncmp(path, prefix, strlen(prefix)) != 0) {
            break;
        }

        REQUIRE(object_type == EBPF_OBJECT_PROGRAM);
        REQUIRE(count < expected_count);
        REQUIRE(strcmp(path, paths[count]) == 0);

        count++;
        start_path = path;
    }

    REQUIRE(count == expected_count);

    // Try some non-canonical paths.
    object_type = EBPF_OBJECT_UNKNOWN;
    REQUIRE(ebpf_get_next_pinned_object_path("/", path, sizeof(path), &object_type) == EBPF_SUCCESS);
    REQUIRE(strcmp(path, "BPF:\\map1") == 0);
    object_type = EBPF_OBJECT_UNKNOWN;
    REQUIRE(ebpf_get_next_pinned_object_path("/none", path, sizeof(path), &object_type) == EBPF_SUCCESS);
    REQUIRE(strcmp(path, "BPF:\\program1") == 0);
    object_type = EBPF_OBJECT_UNKNOWN;
    REQUIRE(ebpf_get_next_pinned_object_path("/foo/../ebpf", path, sizeof(path), &object_type) == EBPF_SUCCESS);
    REQUIRE(strcmp(path, "BPF:\\map1") == 0);
    object_type = EBPF_OBJECT_UNKNOWN;
    REQUIRE(ebpf_get_next_pinned_object_path("/foo/../zub", path, sizeof(path), &object_type) == EBPF_NO_MORE_KEYS);

    // Clean up.
    REQUIRE(ebpf_object_unpin(paths[0]) == EBPF_SUCCESS);
    REQUIRE(ebpf_object_unpin(paths[1]) == EBPF_SUCCESS);
    REQUIRE(ebpf_object_unpin(paths[2]) == EBPF_SUCCESS);
    REQUIRE(ebpf_object_unpin(paths[3]) == EBPF_SUCCESS);
    Platform::_close(map_fd);
    bpf_object__close(unique_object.release());
}

// This test uses ebpf_link_close() to test implicit detach.
static void
_implicit_detach_test(ebpf_execution_type_t execution_type)
{
    // This test case does the following:
    // 1. Close program handle. An implicit detach should not happen and program
    //    object should not be deleted.
    // 2. Close link handle. The link object should be deleted, the program should be
    //    detached and the program object should be deleted.

    _test_helper_end_to_end test_helper;
    test_helper.initialize();

    int result = 0;
    bpf_object_ptr unique_object;
    fd_t program_fd;
    const char* error_message = nullptr;
    bpf_link* link = nullptr;

    single_instance_hook_t hook(EBPF_PROGRAM_TYPE_SAMPLE, EBPF_ATTACH_TYPE_SAMPLE);
    REQUIRE(hook.initialize() == EBPF_SUCCESS);
    program_info_provider_t sample_program_info;
    REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);

    const char* file_name =
        (execution_type == EBPF_EXECUTION_NATIVE ? "test_sample_ebpf_um.dll" : "test_sample_ebpf.o");
    result =
        ebpf_program_load(file_name, BPF_PROG_TYPE_UNSPEC, execution_type, &unique_object, &program_fd, &error_message);

    if (error_message) {
        printf("ebpf_program_load failed with %s\n", error_message);
        ebpf_free((void*)error_message);
    }
    REQUIRE(result == 0);

    REQUIRE(hook.attach_link(program_fd, nullptr, 0, &link) == EBPF_SUCCESS);

    // Call bpf_object__close() which will close the program fd. That should not
    // detach the program from the hook and should not unload the program.
    bpf_object__close(unique_object.release());

    uint32_t program_id;
    REQUIRE(bpf_prog_get_next_id(0, &program_id) == 0);

    // Close link handle (without detaching). This should delete the link
    // object. ebpf_object_tracking_terminate() which is called when the test
    // exits checks if all the objects in EC have been deleted.
    hook.close_link(link);

    // Program should be unloaded after link is closed.
    REQUIRE(bpf_prog_get_next_id(0, &program_id) == -ENOENT);
}

DECLARE_JIT_TEST_CASES("implicit_detach", "[end_to_end]", _implicit_detach_test);

// This test uses bpf_link__disconnect() and bpf_link__destroy() to test
// implicit detach.
static void
_implicit_detach_2_test(ebpf_execution_type_t execution_type)
{
    // This test case does the following:
    // 1. Close program handle. An implicit detach should not happen and the
    // program object should not be deleted.
    // 2. Close link handle. The link object and the program object should be deleted.

    _test_helper_end_to_end test_helper;
    test_helper.initialize();

    int result = 0;
    bpf_object_ptr unique_object;
    fd_t program_fd;
    const char* error_message = nullptr;
    bpf_link_ptr link = nullptr;

    single_instance_hook_t hook(EBPF_PROGRAM_TYPE_SAMPLE, EBPF_ATTACH_TYPE_SAMPLE);
    REQUIRE(hook.initialize() == EBPF_SUCCESS);
    program_info_provider_t sample_program_info;
    REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);

    const char* file_name =
        (execution_type == EBPF_EXECUTION_NATIVE ? "test_sample_ebpf_um.dll" : "test_sample_ebpf.o");
    result =
        ebpf_program_load(file_name, BPF_PROG_TYPE_UNSPEC, execution_type, &unique_object, &program_fd, &error_message);

    if (error_message) {
        printf("ebpf_program_load failed with %s\n", error_message);
        ebpf_free((void*)error_message);
    }
    REQUIRE(result == 0);

    REQUIRE(hook.attach_link(program_fd, nullptr, 0, &link) == EBPF_SUCCESS);

    // Call bpf_object__close() which will close the program fd. That should not
    // detach the program from the hook and should not unload the program.
    bpf_object__close(unique_object.release());

    uint32_t program_id;
    REQUIRE(bpf_prog_get_next_id(0, &program_id) == 0);

    REQUIRE(bpf_link__pin(link.get(), "test_link") == 0);

    // Close link handle (without detaching).
    bpf_link__disconnect(link.get());
    link.reset();

    // Now the program should still be loaded because the link was pinned.
    REQUIRE(bpf_prog_get_next_id(0, &program_id) == 0);

    link.reset(bpf_link__open("test_link"));
    REQUIRE(link != nullptr);

    // Unpin and close the link. This should delete the link object and
    // the program object.
    REQUIRE(bpf_link__unpin(link.get()) == 0);

    link.reset();

    // Now the program should be unloaded.
    REQUIRE(bpf_prog_get_next_id(0, &program_id) == -ENOENT);
}

DECLARE_JIT_TEST_CASES("implicit_detach_2", "[end_to_end]", _implicit_detach_2_test);

static void
_explicit_detach_test(ebpf_execution_type_t execution_type)
{
    // This test case does the following:
    // 1. Call detach API and then close the link handle. The link object
    //    should be deleted.
    // 2. Close program handle. The program object should be deleted.

    _test_helper_end_to_end test_helper;
    test_helper.initialize();

    bpf_object_ptr unique_object;
    fd_t program_fd;
    bpf_link_ptr link;
    int result;
    const char* error_message = nullptr;

    single_instance_hook_t hook(EBPF_PROGRAM_TYPE_SAMPLE, EBPF_ATTACH_TYPE_SAMPLE);
    REQUIRE(hook.initialize() == EBPF_SUCCESS);
    program_info_provider_t sample_program_info;
    REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);

    const char* file_name =
        (execution_type == EBPF_EXECUTION_NATIVE ? "test_sample_ebpf_um.dll" : "test_sample_ebpf.o");
    result =
        ebpf_program_load(file_name, BPF_PROG_TYPE_UNSPEC, execution_type, &unique_object, &program_fd, &error_message);

    if (error_message) {
        printf("ebpf_program_load failed with %s\n", error_message);
        ebpf_free((void*)error_message);
    }
    REQUIRE(result == 0);

    REQUIRE(hook.attach_link(program_fd, nullptr, 0, &link) == EBPF_SUCCESS);

    // Detach and close link handle.
    // ebpf_object_tracking_terminate() which is called when the test
    // exits checks if all the objects in EC have been deleted.
    hook.detach_and_close_link(&link);

    // Program should still be loaded.
    uint32_t program_id;
    REQUIRE(bpf_prog_get_next_id(0, &program_id) == 0);

    // Close program handle.
    bpf_object__close(unique_object.release());
    REQUIRE(bpf_prog_get_next_id(0, &program_id) == -ENOENT);
}

DECLARE_ALL_TEST_CASES("explicit_detach", "[end_to_end]", _explicit_detach_test);

static void
_implicit_explicit_detach_test(ebpf_execution_type_t execution_type)
{
    // This test case does the following:
    // 1. Close the program handle so that an implicit detach happens.
    // 2. Explicitly call detach and then close the link handle. Explicit
    //    detach in this step should be a no-op.

    _test_helper_end_to_end test_helper;
    test_helper.initialize();

    bpf_object_ptr unique_object;
    fd_t program_fd;
    bpf_link_ptr link;
    int result;
    const char* error_message = nullptr;

    single_instance_hook_t hook(EBPF_PROGRAM_TYPE_SAMPLE, EBPF_ATTACH_TYPE_SAMPLE);
    REQUIRE(hook.initialize() == EBPF_SUCCESS);
    program_info_provider_t sample_program_info;
    REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);

    const char* file_name =
        (execution_type == EBPF_EXECUTION_NATIVE ? "test_sample_ebpf_um.dll" : "test_sample_ebpf.o");
    result =
        ebpf_program_load(file_name, BPF_PROG_TYPE_UNSPEC, execution_type, &unique_object, &program_fd, &error_message);

    if (error_message) {
        printf("ebpf_program_load failed with %s\n", error_message);
        ebpf_free((void*)error_message);
    }
    REQUIRE(result == 0);

    REQUIRE(hook.attach_link(program_fd, nullptr, 0, &link) == EBPF_SUCCESS);

    // Close program handle. That should not detach the program from the hook
    // and should not unload the program.
    bpf_object__close(unique_object.release());
    uint32_t program_id;
    REQUIRE(bpf_prog_get_next_id(0, &program_id) == 0);

    // Detach and close link handle.
    // ebpf_object_tracking_terminate() which is called when the test
    // exits checks if all the objects in EC have been deleted.
    hook.detach_and_close_link(&link);

    // Program should be unloaded.
    REQUIRE(bpf_prog_get_next_id(0, &program_id) == -ENOENT);
}

DECLARE_ALL_TEST_CASES("implicit_explicit_detach", "[end_to_end]", _implicit_explicit_detach_test);

TEST_CASE("create_map", "[end_to_end]")
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();

    fd_t map_fd;
    uint32_t key = 0;
    uint64_t value = 10;
    int element_count = 2;

    map_fd = bpf_map_create(BPF_MAP_TYPE_ARRAY, nullptr, sizeof(uint32_t), sizeof(uint64_t), 5, nullptr);
    REQUIRE(map_fd > 0);

    for (int i = 0; i < element_count; i++) {
        REQUIRE(bpf_map_update_elem(map_fd, &key, &value, EBPF_ANY) == EBPF_SUCCESS);
        key++;
        value++;
    }

    key = 0;
    value = 10;
    for (int i = 0; i < element_count; i++) {
        uint64_t read_value;
        REQUIRE(bpf_map_lookup_elem(map_fd, &key, &read_value) == EBPF_SUCCESS);
        REQUIRE(read_value == value);
        key++;
        value++;
    }

    Platform::_close(map_fd);
}

TEST_CASE("create_map_name", "[end_to_end]")
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();

    fd_t map_fd;
    uint32_t key = 0;
    uint64_t value = 10;
    int element_count = 2;
    const char* map_name = "array_map";

    map_fd = bpf_map_create(BPF_MAP_TYPE_ARRAY, map_name, sizeof(uint32_t), sizeof(uint64_t), 5, nullptr);
    REQUIRE(map_fd > 0);

    for (int i = 0; i < element_count; i++) {
        REQUIRE(bpf_map_update_elem(map_fd, &key, &value, EBPF_ANY) == EBPF_SUCCESS);
        key++;
        value++;
    }

    key = 0;
    value = 10;
    for (int i = 0; i < element_count; i++) {
        uint64_t read_value;
        REQUIRE(bpf_map_lookup_elem(map_fd, &key, &read_value) == EBPF_SUCCESS);
        REQUIRE(read_value == value);
        key++;
        value++;
    }

    Platform::_close(map_fd);
}

// Verify that array-type maps reject key_size != sizeof(uint32_t) at creation,
// since all array key operations use fixed 4-byte uint32_t accesses internally.
TEST_CASE("array_map_invalid_key_size", "[end_to_end]")
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();

    const uint32_t invalid_key_sizes[] = {1, 2, 3, 8};

    // Helper: attempt to create an array-type map with an invalid key_size.
    // If creation unexpectedly succeeds, close the fd to avoid handle leaks
    // before failing the test.
    auto expect_create_fails = [&](bpf_map_type type,
                                   const char* name,
                                   uint32_t key_size,
                                   uint32_t value_size,
                                   uint32_t max_entries,
                                   const bpf_map_create_opts* opts) {
        fd_t map_fd = bpf_map_create(type, name, key_size, value_size, max_entries, opts);
        if (map_fd >= 0) {
            Platform::_close(map_fd);
            FAIL("Map creation with key_size=" << key_size << " should have been rejected for " << name);
        }
        REQUIRE(map_fd < 0);
    };

    // Verify ARRAY, PERCPU_ARRAY, and PROG_ARRAY reject invalid key sizes.
    for (auto key_size : invalid_key_sizes) {
        expect_create_fails(BPF_MAP_TYPE_ARRAY, "bad_array", key_size, sizeof(uint32_t), 4, nullptr);
        expect_create_fails(BPF_MAP_TYPE_PERCPU_ARRAY, "bad_percpu", key_size, sizeof(uint32_t), 4, nullptr);
        expect_create_fails(BPF_MAP_TYPE_PROG_ARRAY, "bad_prog", key_size, sizeof(fd_t), 4, nullptr);
    }

    // Verify ARRAY_OF_MAPS rejects invalid key sizes (requires a valid inner map template).
    fd_t inner_map_template_fd =
        bpf_map_create(BPF_MAP_TYPE_ARRAY, "inner_map_template", sizeof(uint32_t), sizeof(uint32_t), 1, nullptr);
    REQUIRE(inner_map_template_fd >= 0);
    bpf_map_create_opts array_of_maps_opts = {.inner_map_fd = (uint32_t)inner_map_template_fd};

    for (auto key_size : invalid_key_sizes) {
        expect_create_fails(BPF_MAP_TYPE_ARRAY_OF_MAPS, "bad_aom", key_size, sizeof(uint32_t), 4, &array_of_maps_opts);
    }

    Platform::_close(inner_map_template_fd);
}

static void
test_array_map_invalid_key_size_program_load(ebpf_execution_type_t execution_type)
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();

    const char* program_names[] = {
        "invalid_array_map_key_size",
        "invalid_percpu_array_map_key_size",
        "invalid_program_array_map_key_size",
        "invalid_array_of_maps_key_size"};

    for (const auto& program_name : program_names) {
        std::string file_name = program_name + std::string(execution_type == EBPF_EXECUTION_NATIVE ? "_um.dll" : ".o");
        const char* error_message = nullptr;
        bpf_object_ptr object;
        fd_t program_fd;

        INFO("Loading " << file_name);
        int result = ebpf_program_load(
            file_name.c_str(), BPF_PROG_TYPE_UNSPEC, execution_type, &object, &program_fd, &error_message);
        if (error_message) {
            ebpf_free((void*)error_message);
        }
        REQUIRE(result == -EINVAL);
    }
}

DECLARE_ALL_TEST_CASES(
    "array map invalid key size program load", "[end_to_end]", test_array_map_invalid_key_size_program_load)

TEST_CASE("array_of_maps_large_index_test", "[end_to_end]")
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();

    // Create an inner map that we'll use as a template and values.
    int inner_map_fd = bpf_map_create(BPF_MAP_TYPE_ARRAY, "inner_map", sizeof(uint32_t), sizeof(uint32_t), 1, nullptr);
    REQUIRE(inner_map_fd > 0);

    // Create additional inner maps to use as values for testing.
    int inner_map_fd2 =
        bpf_map_create(BPF_MAP_TYPE_ARRAY, "inner_map2", sizeof(uint32_t), sizeof(uint32_t), 1, nullptr);
    REQUIRE(inner_map_fd2 > 0);

    int inner_map_fd3 =
        bpf_map_create(BPF_MAP_TYPE_ARRAY, "inner_map3", sizeof(uint32_t), sizeof(uint32_t), 1, nullptr);
    REQUIRE(inner_map_fd3 > 0);

    // Create an array-of-maps with 1000 entries to test indices > 255.
    bpf_map_create_opts opts = {.inner_map_fd = (uint32_t)inner_map_fd};
    int outer_map_fd =
        bpf_map_create(BPF_MAP_TYPE_ARRAY_OF_MAPS, "large_array_of_maps", sizeof(uint32_t), sizeof(fd_t), 1000, &opts);
    REQUIRE(outer_map_fd > 0);

    // Test updating at various indices including ones > 255.
    uint32_t test_indices[] = {0, 255, 256, 300, 500, 999};
    fd_t test_map_fds[] = {inner_map_fd, inner_map_fd2, inner_map_fd3, inner_map_fd, inner_map_fd2, inner_map_fd3};
    size_t test_count = sizeof(test_indices) / sizeof(test_indices[0]);

    // Update entries at test indices - this exercises _update_array_map_entry_with_handle.
    for (size_t i = 0; i < test_count; i++) {
        uint32_t key = test_indices[i];
        fd_t value_fd = test_map_fds[i];
        REQUIRE(bpf_map_update_elem(outer_map_fd, &key, &value_fd, 0) == 0);
    }

    // Verify entries were stored correctly.
    for (size_t i = 0; i < test_count; i++) {
        uint32_t key = test_indices[i];
        ebpf_id_t stored_map_id;
        REQUIRE(bpf_map_lookup_elem(outer_map_fd, &key, &stored_map_id) == 0);

        // Verify we can get the map FD from the stored ID.
        int retrieved_fd = bpf_map_get_fd_by_id(stored_map_id);
        REQUIRE(retrieved_fd > 0);
        Platform::_close(retrieved_fd);
    }

    Platform::_close(inner_map_fd);
    Platform::_close(inner_map_fd2);
    Platform::_close(inner_map_fd3);
    Platform::_close(outer_map_fd);
}

static void
_printk_test(ebpf_execution_type_t execution_type)
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();
    single_instance_hook_t hook(EBPF_PROGRAM_TYPE_SAMPLE, EBPF_ATTACH_TYPE_SAMPLE);
    REQUIRE(hook.initialize() == EBPF_SUCCESS);
    program_info_provider_t sample_program_info;
    REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);
    const char* file_name = (execution_type == EBPF_EXECUTION_NATIVE ? "printk_um.dll" : "printk.o");
    program_load_attach_helper_t program_helper;
    program_helper.initialize(file_name, BPF_PROG_TYPE_SAMPLE, "func", execution_type, nullptr, 0, hook);

    INITIALIZE_SAMPLE_CONTEXT
    ctx->uint32_data = 123;
    ctx->uint16_data = 45;
    ctx->helper_data_1 = 678;
    ctx->helper_data_2 = GetCurrentProcessId();

    capture_helper_t capture;
    std::vector<std::string> output;
    uint32_t hook_result = 0;
    errno_t error = capture.begin_capture();
    if (error == NO_ERROR) {
        usersim_trace_logging_set_enabled(true, EBPF_TRACELOG_LEVEL_INFO, EBPF_TRACELOG_KEYWORD_PRINTK);
#pragma warning(suppress : 28193) // hook_fire_result is examined
        ebpf_result_t hook_fire_result = hook.fire(ctx, &hook_result);
        usersim_trace_logging_set_enabled(false, 0, 0);

        output = capture.buffer_to_printk_vector(capture.get_stdout_contents());
        REQUIRE(hook_fire_result == EBPF_SUCCESS);
    }
    std::string pid = std::to_string(ctx->helper_data_2);
    std::vector<std::string> expected_output = {
        "Hello, world",
        "Hello, world",
        "PID: " + pid + " using %u",
        "PID: " + pid + " using %lu",
        "PID: " + pid + " using %llu",
        "DATA: " + std::to_string(ctx->uint32_data) + " VALUE: " + std::to_string(ctx->uint16_data),
        "DATA: " + std::to_string(ctx->uint32_data) + " VALUE: " + std::to_string(ctx->uint16_data) +
            " HELPER: " + std::to_string(ctx->helper_data_1),
        "100% done"};
    REQUIRE(output.size() == expected_output.size());
    size_t output_length = 0;
    for (int i = 0; i < output.size(); i++) {
        REQUIRE(output[i] == expected_output[i]);
        output_length += output[i].length();
    }

    // Six of the printf calls in the program should fail and return -1
    // so subtract 6 from the length to get the expected return value.
    REQUIRE(hook_result == output_length - 6);
}

DECLARE_ALL_TEST_CASES("printk", "[end_to_end]", _printk_test);

static void
_link_tests(ebpf_execution_type_t execution_type)
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();
    single_instance_hook_t hook(EBPF_PROGRAM_TYPE_SAMPLE, EBPF_ATTACH_TYPE_SAMPLE);
    REQUIRE(hook.initialize() == EBPF_SUCCESS);
    program_info_provider_t sample_program_info;
    REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);

    // bpf.c has no section annotation, so bpf2c bakes a bind program type into the native module and the program
    // type cannot be overridden the way it can be for an ELF file. Use a natively sample typed program instead;
    // this test is about link and attach semantics, which do not depend on the program itself.
    const char* file_name = (execution_type == EBPF_EXECUTION_NATIVE ? "test_sample_ebpf_um.dll" : "bpf.o");
    const char* program_name = (execution_type == EBPF_EXECUTION_NATIVE ? "test_program_entry" : "func");

    program_load_attach_helper_t program_helper;
    program_helper.initialize(file_name, BPF_PROG_TYPE_SAMPLE, program_name, execution_type, nullptr, 0, hook);

    // Dummy context (not used by the eBPF program).
    INITIALIZE_SAMPLE_CONTEXT
    uint32_t result;

    REQUIRE(hook.fire(ctx, &result) == EBPF_SUCCESS);
    bpf_program* program = bpf_object__find_program_by_name(program_helper.get_object(), program_name);
    REQUIRE(program != nullptr);

    // Test the case where the provider only permits a single program to be attached.
    REQUIRE(hook.attach(program) == EBPF_EXTENSION_FAILED_TO_LOAD);

    hook.detach();
}

DECLARE_ALL_TEST_CASES("link_tests", "[end_to_end]", _link_tests);

static void
_link_set_legacy_mode_idempotent(ebpf_execution_type_t execution_type)
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();
    single_instance_hook_t hook(EBPF_PROGRAM_TYPE_SAMPLE, EBPF_ATTACH_TYPE_SAMPLE);
    REQUIRE(hook.initialize() == EBPF_SUCCESS);
    program_info_provider_t sample_program_info;
    REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);

    const char* file_name =
        (execution_type == EBPF_EXECUTION_NATIVE ? "test_sample_ebpf_um.dll" : "test_sample_ebpf.o");

    struct bpf_object* object = bpf_object__open(file_name);
    REQUIRE(object != nullptr);
    bpf_object_ptr object_ptr(object);
    REQUIRE(ebpf_object_set_execution_type(object, execution_type) == EBPF_SUCCESS);
    REQUIRE(bpf_object__load(object) == 0);

    struct bpf_program* program = bpf_object__find_program_by_name(object, "test_program_entry");
    REQUIRE(program != nullptr);
    fd_t program_fd = bpf_program__fd(program);
    REQUIRE(program_fd > 0);

    // Attach and get a link back (non-legacy mode). Use bpf_link_ptr for RAII cleanup on assertion failure.
    bpf_link_ptr link;
    REQUIRE(hook.attach_link(program_fd, nullptr, 0, &link) == EBPF_SUCCESS);
    REQUIRE(link != nullptr);

    // Mark the link as legacy mode twice via IOCTL. The second call must be idempotent.
    for (int i = 0; i < 2; i++) {
        ebpf_operation_link_set_legacy_mode_request_t request{
            sizeof(request), ebpf_operation_id_t::EBPF_OPERATION_LINK_SET_LEGACY_MODE, link->handle};
        REQUIRE(invoke_ioctl(request) == ERROR_SUCCESS);
    }

    // Detach and destroy the link. If the second call leaked a reference, this would leave a
    // dangling kernel object whose refcount never reaches zero.
    hook.detach_and_close_link(&link);

    // Verify the link object has been fully cleaned up.
    uint32_t next_link_id;
    REQUIRE(bpf_link_get_next_id(0, &next_link_id) < 0);
    REQUIRE(errno == ENOENT);
}

DECLARE_ALL_TEST_CASES("link_set_legacy_mode_idempotent", "[end_to_end]", _link_set_legacy_mode_idempotent);

// Native counterpart of enumerate_and_query_programs-jit (end_to_end_jit.cpp), which loads the same file twice to
// distinguish the JIT and interpreted execution types. Native modules cannot be loaded twice, and there is only one
// native execution type, so this loads two different native modules and verifies that enumeration and query report
// each of them correctly.
TEST_CASE("enumerate_and_query_programs-native", "[end_to_end]")
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();

    uint32_t program_id = 0;
    uint32_t next_program_id;
    const char* error_message = nullptr;
    const char* file_name = nullptr;
    const char* section_name = nullptr;
    bpf_object_ptr unique_object[2];
    fd_t program_fds[2] = {0};

    program_info_provider_t sample_program_info;
    REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);

    // Two different sample extension modules so that the query results can be told apart.
    const char* module_names[2] = {"test_sample_ebpf_um.dll", "test_sample_implicit_helpers_um.dll"};
    const char* expected_section_names[2] = {"sample_ext", "sample_ext"};

    for (int i = 0; i < 2; i++) {
        int result = ebpf_program_load(
            module_names[i],
            BPF_PROG_TYPE_UNSPEC,
            EBPF_EXECUTION_NATIVE,
            &unique_object[i],
            &program_fds[i],
            &error_message);

        if (error_message) {
            printf("ebpf_program_load failed with %s\n", error_message);
            ebpf_free((void*)error_message);
            error_message = nullptr;
        }
        REQUIRE(result == 0);
    }

    for (int i = 0; i < 2; i++) {
        ebpf_execution_type_t type;
        REQUIRE(bpf_prog_get_next_id(program_id, &next_program_id) == 0);
        program_id = next_program_id;
        fd_t program_fd = bpf_prog_get_fd_by_id(program_id);
        REQUIRE(program_fd > 0);
        REQUIRE(ebpf_program_query_info(program_fd, &type, &file_name, &section_name) == EBPF_SUCCESS);
        Platform::_close(program_fd);
        REQUIRE(type == EBPF_EXECUTION_NATIVE);
        // Unlike the JIT case, no file name is recorded for a native program: the execution context loads the module
        // by service name and stores an empty file name (see _ebpf_native_load_programs).
        REQUIRE(strcmp(file_name, "") == 0);
        REQUIRE(strcmp(section_name, expected_section_names[i]) == 0);
        ebpf_free_string(file_name);
        ebpf_free_string(section_name);
        file_name = nullptr;
        section_name = nullptr;
    }

    REQUIRE(bpf_prog_get_next_id(program_id, &next_program_id) == -ENOENT);

    for (int i = 0; i < _countof(unique_object); i++) {
        bpf_object__close(unique_object[i].release());
    }
}

static void
_map_reuse_test(ebpf_execution_type_t execution_type)
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();
    single_instance_hook_t hook(EBPF_PROGRAM_TYPE_SAMPLE, EBPF_ATTACH_TYPE_SAMPLE);
    REQUIRE(hook.initialize() == EBPF_SUCCESS);
    program_info_provider_t sample_program_info;
    REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);

    const char* file_name = (execution_type == EBPF_EXECUTION_NATIVE ? "map_reuse_um.dll" : "map_reuse.o");

    // First create and pin the maps manually.
    int inner_map_fd = bpf_map_create(BPF_MAP_TYPE_ARRAY, nullptr, sizeof(__u32), sizeof(__u32), 1, nullptr);
    REQUIRE(inner_map_fd > 0);

    bpf_map_create_opts opts = {.inner_map_fd = (uint32_t)inner_map_fd};
    int outer_map_fd = bpf_map_create(BPF_MAP_TYPE_HASH_OF_MAPS, nullptr, sizeof(__u32), sizeof(fd_t), 1, &opts);
    REQUIRE(outer_map_fd > 0);

    // Verify we can insert the inner map into the outer map.
    __u32 outer_key = 0;
    int error = bpf_map_update_elem(outer_map_fd, &outer_key, &inner_map_fd, 0);
    REQUIRE(error == 0);

    // Pin the outer map.
    error = bpf_obj_pin(outer_map_fd, "/ebpf/global/outer_map");
    REQUIRE(error == 0);

    // The outer map name created above should not have a name.
    bpf_map_info info;
    uint32_t info_size = sizeof(info);
    REQUIRE(bpf_obj_get_info_by_fd(outer_map_fd, &info, &info_size) == 0);
    REQUIRE(info.name[0] == 0);

    int port_map_fd = bpf_map_create(BPF_MAP_TYPE_ARRAY, nullptr, sizeof(__u32), sizeof(__u32), 1, nullptr);
    REQUIRE(port_map_fd > 0);

    // Pin port map.
    error = bpf_obj_pin(port_map_fd, "/ebpf/global/port_map");
    REQUIRE(error == 0);

    // Add an entry in the inner map.
    __u32 key = 0;
    __u32 value = 200;
    error = bpf_map_update_elem(inner_map_fd, &key, &value, BPF_ANY);
    REQUIRE(error == 0);

    program_load_attach_helper_t program_helper;
    program_helper.initialize(file_name, BPF_PROG_TYPE_SAMPLE, "lookup_update", EBPF_EXECUTION_ANY, nullptr, 0, hook);

    // The outer map we created earlier should still not have a name even though there is a name in the file,
    // since the unnamed map was reused.
    REQUIRE(bpf_obj_get_info_by_fd(outer_map_fd, &info, &info_size) == 0);
    REQUIRE(info.name[0] == 0);

    INITIALIZE_SAMPLE_CONTEXT
    uint32_t hook_result = 0;

    REQUIRE(hook.fire(ctx, &hook_result) == EBPF_SUCCESS);
    REQUIRE(hook_result == 200);

    key = 0;
    __u32 port_map_value;
    REQUIRE(bpf_map_lookup_elem(port_map_fd, &key, &port_map_value) == EBPF_SUCCESS);
    REQUIRE(port_map_value == 200);

    REQUIRE(get_total_map_count() == 4);

    Platform::_close(outer_map_fd);
    Platform::_close(inner_map_fd);
    Platform::_close(port_map_fd);

    REQUIRE(ebpf_object_unpin("/ebpf/global/outer_map") == EBPF_SUCCESS);
    REQUIRE(ebpf_object_unpin("/ebpf/global/port_map") == EBPF_SUCCESS);
}

DECLARE_JIT_TEST_CASES("map_reuse", "[end_to_end]", _map_reuse_test);

// Try to reuse a map of the wrong type.
static void
_wrong_map_reuse_test(ebpf_execution_type_t execution_type)
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();
    single_instance_hook_t hook(EBPF_PROGRAM_TYPE_SAMPLE, EBPF_ATTACH_TYPE_SAMPLE);
    REQUIRE(hook.initialize() == EBPF_SUCCESS);
    program_info_provider_t sample_program_info;
    REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);

    const char* file_name = (execution_type == EBPF_EXECUTION_NATIVE ? "map_reuse_um.dll" : "map_reuse.o");

    // First create and pin the maps manually.
    int inner_map_fd = bpf_map_create(BPF_MAP_TYPE_ARRAY, nullptr, sizeof(__u32), sizeof(__u32), 1, nullptr);
    REQUIRE(inner_map_fd > 0);

    bpf_map_create_opts opts = {.inner_map_fd = (uint32_t)inner_map_fd};
    int outer_map_fd = bpf_map_create(BPF_MAP_TYPE_HASH_OF_MAPS, nullptr, sizeof(__u32), sizeof(fd_t), 1, &opts);
    REQUIRE(outer_map_fd > 0);

    // Pin the outer map and port map to the wrong paths so they won't match what is in the ebpf program.
    REQUIRE(bpf_obj_pin(outer_map_fd, "/ebpf/global/port_map") == 0);

    int port_map_fd = bpf_map_create(BPF_MAP_TYPE_ARRAY, nullptr, sizeof(__u32), sizeof(__u32), 1, nullptr);
    REQUIRE(port_map_fd > 0);

    // Pin port map.
    REQUIRE(bpf_obj_pin(port_map_fd, "/ebpf/global/outer_map") == 0);

    // Open eBPF program file.
    bpf_object_ptr object;
    {
        bpf_object* local_object = bpf_object__open(file_name);
        REQUIRE(local_object != nullptr);
        object.reset(local_object);
    }
    bpf_program* program = bpf_object__next_program(object.get(), nullptr);
    REQUIRE(program != nullptr);

    // Try to load the program.  This should fail because the maps can't be reused.
    REQUIRE(bpf_object__load(object.get()) == -EINVAL);

    Platform::_close(outer_map_fd);
    Platform::_close(inner_map_fd);
    Platform::_close(port_map_fd);

    REQUIRE(ebpf_object_unpin("/ebpf/global/outer_map") == EBPF_SUCCESS);
    REQUIRE(ebpf_object_unpin("/ebpf/global/port_map") == EBPF_SUCCESS);
}

DECLARE_JIT_TEST_CASES("wrong_map_reuse", "[end_to_end]", _wrong_map_reuse_test);

static void
_auto_pinned_maps_test(ebpf_execution_type_t execution_type)
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();
    single_instance_hook_t hook(EBPF_PROGRAM_TYPE_SAMPLE, EBPF_ATTACH_TYPE_SAMPLE);
    REQUIRE(hook.initialize() == EBPF_SUCCESS);
    program_info_provider_t sample_program_info;
    REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);

    const char* file_name = (execution_type == EBPF_EXECUTION_NATIVE ? "map_reuse_um.dll" : "map_reuse.o");

    program_load_attach_helper_t program_helper;
    program_helper.initialize(file_name, BPF_PROG_TYPE_SAMPLE, "lookup_update", EBPF_EXECUTION_ANY, nullptr, 0, hook);

    fd_t outer_map_fd = bpf_obj_get("/ebpf/global/outer_map");
    REQUIRE(outer_map_fd > 0);

    int inner_map_fd = bpf_map_create(BPF_MAP_TYPE_ARRAY, nullptr, sizeof(__u32), sizeof(__u32), 1, nullptr);
    REQUIRE(inner_map_fd > 0);

    __u32 outer_key = 0;
    int error = bpf_map_update_elem(outer_map_fd, &outer_key, &inner_map_fd, 0);
    REQUIRE(error == 0);

    // Add an entry in the inner map.
    __u32 key = 0;
    __u32 value = 200;
    error = bpf_map_update_elem(inner_map_fd, &key, &value, BPF_ANY);
    REQUIRE(error == 0);

    fd_t port_map_fd = bpf_obj_get("/ebpf/global/port_map");
    REQUIRE(port_map_fd > 0);

    INITIALIZE_SAMPLE_CONTEXT
    uint32_t hook_result = 0;

    REQUIRE(hook.fire(ctx, &hook_result) == EBPF_SUCCESS);
    REQUIRE(hook_result == 200);

    key = 0;
    __u32 port_map_value;
    REQUIRE(bpf_map_lookup_elem(port_map_fd, &key, &port_map_value) == EBPF_SUCCESS);
    REQUIRE(port_map_value == 200);

    Platform::_close(outer_map_fd);
    Platform::_close(inner_map_fd);
    Platform::_close(port_map_fd);

    REQUIRE(ebpf_object_unpin("/ebpf/global/outer_map") == EBPF_SUCCESS);
    REQUIRE(ebpf_object_unpin("/ebpf/global/port_map") == EBPF_SUCCESS);
}

DECLARE_JIT_TEST_CASES("auto_pinned_maps", "[end_to_end]", _auto_pinned_maps_test);

// This test validates that a custom pin_root_path supplied via bpf_object_open_opts is honored for
// both the JIT/interpret path (where ebpfapi performs the pinning) and the native path (where
// ebpfcore performs the pinning on behalf of the caller).
static void
_auto_pinned_maps_custom_path_test(ebpf_execution_type_t execution_type)
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();
    single_instance_hook_t hook(EBPF_PROGRAM_TYPE_SAMPLE, EBPF_ATTACH_TYPE_SAMPLE);
    REQUIRE(hook.initialize() == EBPF_SUCCESS);
    program_info_provider_t sample_program_info;
    REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);

    const char* file_name = (execution_type == EBPF_EXECUTION_NATIVE ? "map_reuse_um.dll" : "map_reuse.o");

    struct bpf_object_open_opts opts = {0};
    opts.pin_root_path = GENERATE("/custompath/global", "/custompath/global/", "/custompath/global\\");
    bpf_object_ptr object;
    {
        struct bpf_object* local_object = bpf_object__open_file(file_name, &opts);
        REQUIRE(local_object != nullptr);
        object.reset(local_object);
    }

    // Load the program.
    REQUIRE(ebpf_object_set_execution_type(object.get(), execution_type) == EBPF_SUCCESS);
    REQUIRE(bpf_object__load(object.get()) == 0);

    struct bpf_program* program = bpf_object__find_program_by_name(object.get(), "lookup_update");
    REQUIRE(program != nullptr);

    // Attach should now succeed.
    bpf_link_ptr link;
    {
        struct bpf_link* local_link = bpf_program__attach(program);
        REQUIRE(local_link != nullptr);
        link.reset(local_link);
    }

    fd_t outer_map_fd = bpf_obj_get("/custompath/global/outer_map");
    REQUIRE(outer_map_fd > 0);

    // The maps must not also be pinned under the default root path.
    REQUIRE(bpf_obj_get("/ebpf/global/outer_map") < 0);
    REQUIRE(bpf_obj_get("/ebpf/global/port_map") < 0);

    // The pinned state must be reflected on the map object.
    struct bpf_map* outer_map = bpf_object__find_map_by_name(object.get(), "outer_map");
    REQUIRE(outer_map != nullptr);
    REQUIRE(bpf_map__is_pinned(outer_map));

    int inner_map_fd = bpf_map_create(BPF_MAP_TYPE_ARRAY, nullptr, sizeof(__u32), sizeof(__u32), 1, nullptr);
    REQUIRE(inner_map_fd > 0);

    __u32 outer_key = 0;
    int error = bpf_map_update_elem(outer_map_fd, &outer_key, &inner_map_fd, 0);
    REQUIRE(error == 0);

    // Add an entry in the inner map.
    __u32 key = 0;
    __u32 value = 200;
    error = bpf_map_update_elem(inner_map_fd, &key, &value, BPF_ANY);
    REQUIRE(error == 0);

    fd_t port_map_fd = bpf_obj_get("/custompath/global/port_map");
    REQUIRE(port_map_fd > 0);

    INITIALIZE_SAMPLE_CONTEXT
    uint32_t hook_result = 0;

    REQUIRE(hook.fire(ctx, &hook_result) == EBPF_SUCCESS);
    REQUIRE(hook_result == 200);

    key = 0;
    __u32 port_map_value;
    REQUIRE(bpf_map_lookup_elem(port_map_fd, &key, &port_map_value) == EBPF_SUCCESS);
    REQUIRE(port_map_value == 200);

    REQUIRE(get_total_map_count() == 4);

    Platform::_close(outer_map_fd);
    Platform::_close(inner_map_fd);
    Platform::_close(port_map_fd);

    REQUIRE(ebpf_object_unpin("/custompath/global/outer_map") == EBPF_SUCCESS);
    REQUIRE(ebpf_object_unpin("/custompath/global/port_map") == EBPF_SUCCESS);
}

DECLARE_ALL_TEST_CASES("auto_pinned_maps_custom_path", "[end_to_end]", _auto_pinned_maps_custom_path_test);

// This test validates that two objects sharing a custom pin root path reuse the same pinned maps.
static void
_map_reuse_custom_path_test(ebpf_execution_type_t execution_type)
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();
    single_instance_hook_t hook(EBPF_PROGRAM_TYPE_SAMPLE, EBPF_ATTACH_TYPE_SAMPLE);
    REQUIRE(hook.initialize() == EBPF_SUCCESS);
    program_info_provider_t sample_program_info;
    REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);

    const char* file_name = (execution_type == EBPF_EXECUTION_NATIVE ? "map_reuse_um.dll" : "map_reuse.o");

    struct bpf_object_open_opts opts = {0};
    opts.pin_root_path = GENERATE("/custompath/global", "/custompath/global/", "/custompath/global\\");

    bpf_object_ptr object1;
    {
        struct bpf_object* local_object = bpf_object__open_file(file_name, &opts);
        REQUIRE(local_object != nullptr);
        object1.reset(local_object);
    }
    REQUIRE(ebpf_object_set_execution_type(object1.get(), execution_type) == EBPF_SUCCESS);
    REQUIRE(bpf_object__load(object1.get()) == 0);

    struct bpf_map* map1 = bpf_object__find_map_by_name(object1.get(), "port_map");
    REQUIRE(map1 != nullptr);
    struct bpf_map_info info1 = {0};
    uint32_t info1_size = sizeof(info1);
    REQUIRE(bpf_obj_get_info_by_fd(bpf_map__fd(map1), &info1, &info1_size) == 0);

    // A second object opened with the same custom root must reuse the already pinned map.
    opts.pin_root_path = "/custompath/global";
    bpf_object_ptr object2;
    {
        struct bpf_object* local_object = bpf_object__open_file(file_name, &opts);
        REQUIRE(local_object != nullptr);
        object2.reset(local_object);
    }
    REQUIRE(ebpf_object_set_execution_type(object2.get(), execution_type) == EBPF_SUCCESS);
    REQUIRE(bpf_object__load(object2.get()) == 0);

    struct bpf_map* map2 = bpf_object__find_map_by_name(object2.get(), "port_map");
    REQUIRE(map2 != nullptr);
    struct bpf_map_info info2 = {0};
    uint32_t info2_size = sizeof(info2);
    REQUIRE(bpf_obj_get_info_by_fd(bpf_map__fd(map2), &info2, &info2_size) == 0);

    REQUIRE(info1.id == info2.id);

    object1.reset();
    object2.reset();

    REQUIRE(ebpf_object_unpin("/custompath/global/outer_map") == EBPF_SUCCESS);
    REQUIRE(ebpf_object_unpin("/custompath/global/port_map") == EBPF_SUCCESS);
}

DECLARE_ALL_TEST_CASES("map_reuse_custom_path", "[end_to_end]", _map_reuse_custom_path_test);

static std::set<uint32_t>
_namespace_program_ids()
{
    std::set<uint32_t> ids;
    uint32_t id = 0;
    while (bpf_prog_get_next_id(id, &id) == 0) {
        ids.insert(id);
    }
    REQUIRE(errno == ENOENT);
    return ids;
}

static void
_native_namespace_initializer_cleanup_test()
{
    _test_namespace_scope scope(_namespace_test_a);
    const char* outer_path = "/custompath/kernel_ns_initializer/outer_map";
    const char* inner_path = "/custompath/kernel_ns_initializer/inner_map";
    bpf_object_open_opts options{};
    options.pin_root_path = "/custompath/kernel_ns_initializer";
    _test_namespace_fd existing(bpf_map_create(BPF_MAP_TYPE_HASH, "reuse_control", 4, 4, 1, nullptr));
    REQUIRE(existing.value > 0);
    REQUIRE(bpf_obj_pin(existing.value, inner_path) == 0);
    const auto inner_id = _namespace_map_id(existing.value);
    uint32_t key = 0, value = 0x1111;
    REQUIRE(bpf_map_update_elem(existing.value, &key, &value, 0) == 0);
    const auto initial_programs = _namespace_program_ids();
    REQUIRE(ebpf_set_thread_namespace(&_namespace_test_b) == EBPF_SUCCESS);
    _test_namespace_fd foreign(bpf_map_create(BPF_MAP_TYPE_ARRAY, "foreign", 4, 4, 1, nullptr));
    REQUIRE(foreign.value > 0);
    value = 0x2222;
    REQUIRE(bpf_map_update_elem(foreign.value, &key, &value, 0) == 0);
    for (auto path : {outer_path, inner_path}) {
        REQUIRE(bpf_obj_pin(foreign.value, path) == 0);
    }
    REQUIRE(ebpf_set_thread_namespace(&_namespace_test_a) == EBPF_SUCCESS);
    struct initializer_mutation
    {
        bool invalid_target;
        bool applied = false;
        map_initial_value_target_mutation_t target{};
        std::array<map_entry_t*, 2> maps{};
        std::array<ebpf_pin_type_t, 2> original_pinning{};
    };
    auto mutate = +[](metadata_table_t* table, void* context) {
        auto& mutation = *static_cast<initializer_mutation*>(context);
        if (mutation.applied) {
            return;
        }
        mutation.applied = true;
        if (mutation.invalid_target) {
            _mutate_map_initial_value_target(table, &mutation.target);
        }
        map_entry_t* maps = nullptr;
        size_t count = 0;
        table->maps(&maps, &count);
        if (maps == nullptr || count == 0) {
            return;
        }
        const auto entry_size = maps[0].header.total_size;
        for (size_t index = 0; index < count; index++) {
            auto* entry = reinterpret_cast<map_entry_t*>(reinterpret_cast<uint8_t*>(maps) + index * entry_size);
            for (size_t slot = 0; slot < 2; slot++) {
                if (strcmp(entry->name, slot == 0 ? "inner_map" : "outer_map") == 0) {
                    mutation.maps[slot] = entry;
                    mutation.original_pinning[slot] = entry->definition.pinning;
                    entry->definition.pinning = static_cast<ebpf_pin_type_t>(LIBBPF_PIN_BY_NAME);
                }
            }
        }
    };
    auto restore = +[](void* context) {
        auto& mutation = *static_cast<initializer_mutation*>(context);
        _restore_map_initial_value_target(&mutation.target);
        for (size_t slot = 0; slot < mutation.maps.size(); slot++) {
            if (mutation.maps[slot] != nullptr) {
                mutation.maps[slot]->definition.pinning = mutation.original_pinning[slot];
            }
        }
    };
    const char* file = "map_in_map_initializer_um.dll";
    initializer_mutation failure{true};
    {
        bpf_object_ptr failed(bpf_object__open_file(file, &options));
        REQUIRE(failed != nullptr);
        scoped_native_module_metadata_hook metadata_hook(mutate, &failure, restore);
        set_native_module_failures(true);
        const auto result = bpf_object__load(failed.get());
        set_native_module_failures(false);
        REQUIRE(result == -EINVAL);
        REQUIRE(failure.target.applied);
        REQUIRE(failure.maps[0] != nullptr);
        REQUIRE(failure.maps[1] != nullptr);
    }
    REQUIRE(_namespace_program_ids() == initial_programs);
    {
        _test_namespace_fd pinned(bpf_obj_get(inner_path));
        REQUIRE(pinned.value > 0);
        REQUIRE(_namespace_map_id(pinned.value) == inner_id);
        REQUIRE(bpf_map_lookup_elem(pinned.value, &key, &value) == 0);
        REQUIRE(value == 0x1111);
        _test_namespace_fd removed_pin(bpf_obj_get(outer_path));
        REQUIRE(removed_pin.value < 0);
    }
    auto verify_foreign_pins = [&]() {
        _test_namespace_scope foreign_scope(_namespace_test_b);
        for (auto path : {outer_path, inner_path}) {
            _test_namespace_fd pinned(bpf_obj_get(path));
            REQUIRE(pinned.value > 0);
            REQUIRE(_namespace_map_id(pinned.value) == _namespace_map_id(foreign.value));
            uint32_t foreign_value = 0;
            REQUIRE(bpf_map_lookup_elem(pinned.value, &key, &foreign_value) == 0);
            REQUIRE(foreign_value == 0x2222);
        }
    };
    verify_foreign_pins();
    {
        bpf_object_ptr retry(bpf_object__open_file(file, &options));
        REQUIRE(retry != nullptr);
        initializer_mutation valid{false};
        {
            scoped_native_module_metadata_hook metadata_hook(mutate, &valid, restore);
            REQUIRE(bpf_object__load(retry.get()) == 0);
            REQUIRE(valid.maps[0] != nullptr);
            REQUIRE(valid.maps[1] != nullptr);
        }
        bpf_program* program;
        bpf_object__for_each_program(program, retry.get())
        {
            bpf_prog_info info{};
            uint32_t size = sizeof(info);
            REQUIRE(bpf_obj_get_info_by_fd(bpf_program__fd(program), &info, &size) == 0);
            REQUIRE(ebpf_set_thread_namespace(&_namespace_test_b) == EBPF_SUCCESS);
            REQUIRE(bpf_prog_get_fd_by_id(info.id) < 0);
            REQUIRE(ebpf_set_thread_namespace(&_namespace_test_a) == EBPF_SUCCESS);
            _test_namespace_fd opened(bpf_prog_get_fd_by_id(info.id));
            REQUIRE(opened.value > 0);
        }
        auto* reused = bpf_object__find_map_by_name(retry.get(), "inner_map");
        REQUIRE(reused != nullptr);
        REQUIRE(_namespace_map_id(bpf_map__fd(reused)) == inner_id);
        auto* outer = bpf_object__find_map_by_name(retry.get(), "outer_map");
        REQUIRE(outer != nullptr);
        ebpf_id_t initialized_inner_id = 0;
        REQUIRE(bpf_map_lookup_elem(bpf_map__fd(outer), &key, &initialized_inner_id) == 0);
        REQUIRE(initialized_inner_id == inner_id);
    }
    {
        _test_namespace_fd pinned(bpf_obj_get(outer_path));
        if (pinned.value > 0) {
            REQUIRE(ebpf_object_unpin(outer_path) == EBPF_SUCCESS);
        }
    }
    REQUIRE(ebpf_object_unpin(inner_path) == EBPF_SUCCESS);
    verify_foreign_pins();
    REQUIRE(ebpf_set_thread_namespace(&_namespace_test_b) == EBPF_SUCCESS);
    for (auto path : {outer_path, inner_path}) {
        REQUIRE(ebpf_object_unpin(path) == EBPF_SUCCESS);
    }
}

TEST_CASE("native custom-root pin rollback", "[end_to_end][native]")
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();
    program_info_provider_t sample_program_info;
    REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);

    struct bpf_object_open_opts opts = {};
    opts.pin_root_path =
        GENERATE("/custompath/native_rollback", "/custompath/native_rollback/", "/custompath/native_rollback\\");
    const char* outer_path = "/custompath/native_rollback/outer_map";
    const char* port_path = "/custompath/native_rollback/port_map";

    bpf_object_ptr existing_object(bpf_object__open_file("map_reuse_um.dll", &opts));
    REQUIRE(existing_object != nullptr);
    REQUIRE(ebpf_object_set_execution_type(existing_object.get(), EBPF_EXECUTION_NATIVE) == EBPF_SUCCESS);
    REQUIRE(bpf_object__load(existing_object.get()) == 0);

    struct bpf_map* existing_outer = bpf_object__find_map_by_name(existing_object.get(), "outer_map");
    struct bpf_map* existing_port = bpf_object__find_map_by_name(existing_object.get(), "port_map");
    REQUIRE(existing_outer != nullptr);
    REQUIRE(existing_port != nullptr);
    struct bpf_map_info existing_info = {};
    uint32_t info_size = sizeof(existing_info);
    REQUIRE(bpf_obj_get_info_by_fd(bpf_map__fd(existing_port), &existing_info, &info_size) == 0);
    REQUIRE(bpf_map__unpin(existing_outer, nullptr) == 0);

    bpf_object_ptr object(bpf_object__open_file("map_reuse_um.dll", &opts));
    REQUIRE(object != nullptr);
    REQUIRE(ebpf_object_set_execution_type(object.get(), EBPF_EXECUTION_NATIVE) == EBPF_SUCCESS);
    struct bpf_map* inner_map = bpf_object__find_map_by_name(object.get(), "inner_map");
    REQUIRE(inner_map != nullptr);

    // Kernel loading creates outer_map and reuses port_map; explicit inner-map pinning then collides.
    REQUIRE(bpf_map__set_pin_path(inner_map, port_path) == 0);
    REQUIRE(bpf_object__load(object.get()) == -EEXIST);
    fd_t outer_fd = bpf_obj_get(outer_path);
    REQUIRE(outer_fd > 0);
    Platform::_close(outer_fd);
    REQUIRE(bpf_obj_get("/ebpf/global/outer_map") < 0);
    REQUIRE(bpf_obj_get("/ebpf/global/port_map") < 0);

    fd_t pinned_fd = bpf_obj_get(port_path);
    REQUIRE(pinned_fd > 0);
    struct bpf_map_info pinned_info = {};
    info_size = sizeof(pinned_info);
    REQUIRE(bpf_obj_get_info_by_fd(pinned_fd, &pinned_info, &info_size) == 0);
    REQUIRE(pinned_info.id == existing_info.id);
    Platform::_close(pinned_fd);
    REQUIRE(ebpf_object_unpin(outer_path) == EBPF_SUCCESS);
    REQUIRE(bpf_map__unpin(existing_port, nullptr) == 0);
}

static void
_auto_pinned_maps_path_length_limit_test(ebpf_execution_type_t execution_type)
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();
    single_instance_hook_t hook(EBPF_PROGRAM_TYPE_SAMPLE, EBPF_ATTACH_TYPE_SAMPLE);
    REQUIRE(hook.initialize() == EBPF_SUCCESS);
    program_info_provider_t sample_program_info;
    REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);

    const char* file_name = execution_type == EBPF_EXECUTION_NATIVE ? "map_reuse_um.dll" : "map_reuse.o";
    const size_t canonical_prefix_length = sizeof("BPF:") - 1;
    const size_t longest_map_name_length = sizeof("outer_map") - 1;
    std::string root(EBPF_MAX_PIN_PATH_LENGTH - canonical_prefix_length - longest_map_name_length - 1, 'a');
    root.front() = '/';
    root.back() = GENERATE('/', '\\');
    struct bpf_object_open_opts opts = {};
    opts.pin_root_path = root.c_str();
    bpf_object_ptr object(bpf_object__open_file(file_name, &opts));
    REQUIRE(object != nullptr);
    REQUIRE(ebpf_object_set_execution_type(object.get(), execution_type) == EBPF_SUCCESS);
    REQUIRE(bpf_object__load(object.get()) == 0);

    struct bpf_map* outer_map = bpf_object__find_map_by_name(object.get(), "outer_map");
    REQUIRE(outer_map != nullptr);
    REQUIRE(outer_map->pin_path == root + "outer_map");
    REQUIRE(bpf_map__is_pinned(outer_map));
    char canonical_path[EBPF_MAX_PIN_PATH_LENGTH];
    REQUIRE(ebpf_canonicalize_path(canonical_path, sizeof(canonical_path), outer_map->pin_path) == EBPF_SUCCESS);
    REQUIRE(strlen(canonical_path) == EBPF_MAX_PIN_PATH_LENGTH - 1);
    fd_t pinned_fd = bpf_obj_get(canonical_path);
    REQUIRE(pinned_fd > 0);
    Platform::_close(pinned_fd);
    REQUIRE(bpf_map__unpin(outer_map, nullptr) == 0);

    struct bpf_map* port_map = bpf_object__find_map_by_name(object.get(), "port_map");
    REQUIRE(port_map != nullptr);
    REQUIRE(bpf_map__unpin(port_map, nullptr) == 0);
}

DECLARE_ALL_TEST_CASES("auto_pinned_maps_path_length_limit", "[end_to_end]", _auto_pinned_maps_path_length_limit_test);

static void
_map_reuse_invalid_test(ebpf_execution_type_t execution_type)
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();
    single_instance_hook_t hook(EBPF_PROGRAM_TYPE_SAMPLE, EBPF_ATTACH_TYPE_SAMPLE);
    REQUIRE(hook.initialize() == EBPF_SUCCESS);
    program_info_provider_t sample_program_info;
    REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);

    // Create and pin a map with a different map type than in ELF file.
    int map_fd = bpf_map_create(BPF_MAP_TYPE_ARRAY, nullptr, sizeof(__u32), sizeof(__u32), 1, nullptr);
    REQUIRE(map_fd > 0);

    // Pin the map.
    int error = bpf_obj_pin(map_fd, "/ebpf/global/outer_map");
    REQUIRE(error == 0);

    int port_map_fd = bpf_map_create(BPF_MAP_TYPE_ARRAY, nullptr, sizeof(__u32), sizeof(__u32), 1, nullptr);
    REQUIRE(port_map_fd > 0);

    // Pin port map.
    error = bpf_obj_pin(port_map_fd, "/ebpf/global/port_map");
    REQUIRE(error == 0);

    // Load BPF object from ELF file. Loading the program should fail as the
    // map type for map pinned at "/ebpf/global/outer_map" does not match.
    bpf_object_ptr unique_object;
    fd_t program_fd;
    const char* file_name = (execution_type == EBPF_EXECUTION_NATIVE ? "map_reuse_um.dll" : "map_reuse.o");
    int result =
        ebpf_program_load(file_name, BPF_PROG_TYPE_SAMPLE, EBPF_EXECUTION_ANY, &unique_object, &program_fd, nullptr);

    REQUIRE(result == -EINVAL);

    Platform::_close(map_fd);
    Platform::_close(port_map_fd);

    REQUIRE(ebpf_object_unpin("/ebpf/global/outer_map") == EBPF_SUCCESS);
    REQUIRE(ebpf_object_unpin("/ebpf/global/port_map") == EBPF_SUCCESS);
}

DECLARE_JIT_TEST_CASES("map_reuse_invalid", "[end_to_end]", _map_reuse_invalid_test);

static void
_map_reuse_2_test(ebpf_execution_type_t execution_type)
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();
    single_instance_hook_t hook(EBPF_PROGRAM_TYPE_SAMPLE, EBPF_ATTACH_TYPE_SAMPLE);
    REQUIRE(hook.initialize() == EBPF_SUCCESS);
    program_info_provider_t sample_program_info;
    REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);

    const char* file_name = (execution_type == EBPF_EXECUTION_NATIVE ? "map_reuse_2_um.dll" : "map_reuse_2.o");

    // First create and pin the maps manually.
    int inner_map_fd = bpf_map_create(BPF_MAP_TYPE_ARRAY, nullptr, sizeof(__u32), sizeof(__u32), 1, nullptr);
    REQUIRE(inner_map_fd > 0);

    bpf_map_create_opts opts = {.inner_map_fd = (uint32_t)inner_map_fd, .map_flags = BPF_F_NO_MAX_ENTRIES};
    int outer_map_fd = bpf_map_create(BPF_MAP_TYPE_HASH_OF_MAPS, nullptr, sizeof(__u32), sizeof(fd_t), 1, &opts);
    REQUIRE(outer_map_fd > 0);

    // Verify we can insert the inner map into the outer map.
    __u32 outer_key = 0;
    int error = bpf_map_update_elem(outer_map_fd, &outer_key, &inner_map_fd, 0);
    REQUIRE(error == 0);

    // Pin the outer map.
    error = bpf_obj_pin(outer_map_fd, "/ebpf/global/outer_map");
    REQUIRE(error == 0);

    int port_map_fd = bpf_map_create(BPF_MAP_TYPE_ARRAY, nullptr, sizeof(__u32), sizeof(__u32), 1, nullptr);
    REQUIRE(outer_map_fd > 0);

    // Pin port map.
    error = bpf_obj_pin(port_map_fd, "/ebpf/global/port_map");
    REQUIRE(error == 0);

    // Add an entry in the inner map.
    __u32 key = 0;
    __u32 value = 200;
    error = bpf_map_update_elem(inner_map_fd, &key, &value, BPF_ANY);
    REQUIRE(error == 0);

    program_load_attach_helper_t program_helper;
    program_helper.initialize(file_name, BPF_PROG_TYPE_SAMPLE, "lookup_update", EBPF_EXECUTION_ANY, nullptr, 0, hook);

    INITIALIZE_SAMPLE_CONTEXT
    uint32_t hook_result = 0;

    REQUIRE(hook.fire(ctx, &hook_result) == EBPF_SUCCESS);
    REQUIRE(hook_result == 200);

    key = 0;
    __u32 port_map_value;
    REQUIRE(bpf_map_lookup_elem(port_map_fd, &key, &port_map_value) == EBPF_SUCCESS);
    REQUIRE(port_map_value == 200);

    REQUIRE(get_total_map_count() == 4);

    Platform::_close(outer_map_fd);
    Platform::_close(inner_map_fd);
    Platform::_close(port_map_fd);

    // The below two objects were pinned by this UM test.
    REQUIRE(ebpf_object_unpin("/ebpf/global/outer_map") == EBPF_SUCCESS);
    REQUIRE(ebpf_object_unpin("/ebpf/global/port_map") == EBPF_SUCCESS);

    // This object was auto-pinned while loading the program.
    REQUIRE(ebpf_object_unpin("/ebpf/global/inner_map") == EBPF_SUCCESS);
}

DECLARE_JIT_TEST_CASES("map_reuse_2", "[end_to_end]", _map_reuse_2_test);

static void
_map_reuse_map_flags_invalid_test(ebpf_execution_type_t execution_type)
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();
    program_info_provider_t sample_program_info;
    REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);

    int inner_map_fd = bpf_map_create(BPF_MAP_TYPE_ARRAY, nullptr, sizeof(__u32), sizeof(__u32), 1, nullptr);
    REQUIRE(inner_map_fd > 0);

    // The program's outer map has BPF_F_NO_MAX_ENTRIES, but this pinned map does not.
    bpf_map_create_opts opts = {.inner_map_fd = (uint32_t)inner_map_fd};
    int outer_map_fd = bpf_map_create(BPF_MAP_TYPE_HASH_OF_MAPS, nullptr, sizeof(__u32), sizeof(fd_t), 1, &opts);
    REQUIRE(outer_map_fd > 0);
    REQUIRE(bpf_obj_pin(outer_map_fd, "/ebpf/global/outer_map") == 0);

    int port_map_fd = bpf_map_create(BPF_MAP_TYPE_ARRAY, nullptr, sizeof(__u32), sizeof(__u32), 1, nullptr);
    REQUIRE(port_map_fd > 0);
    REQUIRE(bpf_obj_pin(port_map_fd, "/ebpf/global/port_map") == 0);

    bpf_object_ptr object;
    fd_t program_fd;
    const char* file_name = (execution_type == EBPF_EXECUTION_NATIVE ? "map_reuse_2_um.dll" : "map_reuse_2.o");
    REQUIRE(
        ebpf_program_load(file_name, BPF_PROG_TYPE_SAMPLE, execution_type, &object, &program_fd, nullptr) == -EINVAL);

    Platform::_close(outer_map_fd);
    Platform::_close(inner_map_fd);
    Platform::_close(port_map_fd);

    REQUIRE(ebpf_object_unpin("/ebpf/global/outer_map") == EBPF_SUCCESS);
    REQUIRE(ebpf_object_unpin("/ebpf/global/port_map") == EBPF_SUCCESS);
}

DECLARE_JIT_TEST_CASES("map_reuse_map_flags_invalid", "[end_to_end][map_reuse]", _map_reuse_map_flags_invalid_test);

static void
_map_reuse_3_test(ebpf_execution_type_t execution_type)
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();
    single_instance_hook_t hook(EBPF_PROGRAM_TYPE_SAMPLE, EBPF_ATTACH_TYPE_SAMPLE);
    REQUIRE(hook.initialize() == EBPF_SUCCESS);
    program_info_provider_t sample_program_info;
    REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);

    // First create and pin the maps manually.
    int inner_map_fd = bpf_map_create(BPF_MAP_TYPE_ARRAY, nullptr, sizeof(__u32), sizeof(__u32), 1, nullptr);
    REQUIRE(inner_map_fd > 0);

    bpf_map_create_opts opts = {.inner_map_fd = (uint32_t)inner_map_fd, .map_flags = BPF_F_NO_MAX_ENTRIES};
    int outer_map_fd = bpf_map_create(BPF_MAP_TYPE_HASH_OF_MAPS, nullptr, sizeof(__u32), sizeof(fd_t), 1, &opts);
    REQUIRE(outer_map_fd > 0);

    // Verify we can insert the inner map into the outer map.
    __u32 outer_key = 0;
    int error = bpf_map_update_elem(outer_map_fd, &outer_key, &inner_map_fd, 0);
    REQUIRE(error == 0);

    // Pin the outer map.
    error = bpf_obj_pin(outer_map_fd, "/ebpf/global/outer_map");
    REQUIRE(error == 0);

    // Pin the inner map.
    error = bpf_obj_pin(inner_map_fd, "/ebpf/global/inner_map");
    REQUIRE(error == 0);

    int port_map_fd = bpf_map_create(BPF_MAP_TYPE_ARRAY, nullptr, sizeof(__u32), sizeof(__u32), 1, nullptr);
    REQUIRE(outer_map_fd > 0);

    // Pin port map.
    error = bpf_obj_pin(port_map_fd, "/ebpf/global/port_map");
    REQUIRE(error == 0);

    // Add an entry in the inner map.
    __u32 key = 0;
    __u32 value = 200;
    error = bpf_map_update_elem(inner_map_fd, &key, &value, BPF_ANY);
    REQUIRE(error == 0);

    const char* file_name = (execution_type == EBPF_EXECUTION_NATIVE ? "map_reuse_2_um.dll" : "map_reuse_2.o");

    program_load_attach_helper_t program_helper;
    program_helper.initialize(file_name, BPF_PROG_TYPE_SAMPLE, "lookup_update", EBPF_EXECUTION_ANY, nullptr, 0, hook);

    INITIALIZE_SAMPLE_CONTEXT
    uint32_t hook_result = 0;

    REQUIRE(hook.fire(ctx, &hook_result) == EBPF_SUCCESS);
    REQUIRE(hook_result == 200);

    key = 0;
    __u32 port_map_value;
    REQUIRE(bpf_map_lookup_elem(port_map_fd, &key, &port_map_value) == EBPF_SUCCESS);
    REQUIRE(port_map_value == 200);

    REQUIRE(get_total_map_count() == 3);

    Platform::_close(outer_map_fd);
    Platform::_close(inner_map_fd);
    Platform::_close(port_map_fd);

    REQUIRE(ebpf_object_unpin("/ebpf/global/outer_map") == EBPF_SUCCESS);
    REQUIRE(ebpf_object_unpin("/ebpf/global/inner_map") == EBPF_SUCCESS);
    REQUIRE(ebpf_object_unpin("/ebpf/global/port_map") == EBPF_SUCCESS);
}

DECLARE_JIT_TEST_CASES("map_reuse_3", "[end_to_end]", _map_reuse_3_test);

static void
_create_service_helper(
    _In_z_ const wchar_t* file_name,
    _In_z_ const wchar_t* service_name,
    _In_ const GUID* provider_module_id,
    _Out_ SC_HANDLE* service_handle)
{
    std::wstring parameters_path(PARAMETERS_PATH_PREFIX);

    REQUIRE(Platform::_create_service(service_name, file_name, service_handle) == ERROR_SUCCESS);

    parameters_path = parameters_path + service_name + L"\\" + SERVICE_PARAMETERS;
    REQUIRE(Platform::_create_registry_key(HKEY_LOCAL_MACHINE, parameters_path.c_str()) == ERROR_SUCCESS);

    REQUIRE(
        Platform::_update_registry_value(
            HKEY_LOCAL_MACHINE, parameters_path.c_str(), REG_BINARY, NPI_MODULE_ID, provider_module_id, sizeof(GUID)) ==
        ERROR_SUCCESS);
}

// Load a native module with non-existing driver.
TEST_CASE("load_native_program_negative", "[end-to-end]")
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();

    GUID provider_module_id;
    SC_HANDLE service_handle = nullptr;
    std::wstring service_path(SERVICE_PATH_PREFIX);
    ebpf_handle_t module_handle = ebpf_handle_invalid;
    size_t count_of_maps = 0;
    size_t count_of_programs = 0;
    set_native_module_failures(true);

    REQUIRE(UuidCreate(&provider_module_id) == RPC_S_OK);

    // Creating valid service with non-existing driver.
    _create_service_helper(L"fake_program.dll", NATIVE_DRIVER_SERVICE_NAME, &provider_module_id, &service_handle);

    // Load native module. It should fail.
    service_path = service_path + NATIVE_DRIVER_SERVICE_NAME;
    REQUIRE(
        test_ioctl_load_native_module(
            service_path, &provider_module_id, &module_handle, &count_of_maps, &count_of_programs) ==
        ERROR_PATH_NOT_FOUND);
}

// Load native module by passing invalid service name to EC.
TEST_CASE("load_native_program_negative2", "[end-to-end]")
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();

    GUID provider_module_id;
    SC_HANDLE service_handle = nullptr;
    std::wstring service_path(L"");
    ebpf_handle_t module_handle = ebpf_handle_invalid;
    size_t count_of_maps = 0;
    size_t count_of_programs = 0;
    set_native_module_failures(true);

    REQUIRE(UuidCreate(&provider_module_id) == RPC_S_OK);

    _create_service_helper(
        L"test_sample_ebpf_um.dll", NATIVE_DRIVER_SERVICE_NAME, &provider_module_id, &service_handle);

    // Create invalid service path and pass to EC.
    service_path += NATIVE_DRIVER_SERVICE_NAME_2;

    // Load native module. It should fail.
    REQUIRE(
        test_ioctl_load_native_module(
            service_path, &provider_module_id, &module_handle, &count_of_maps, &count_of_programs) ==
        ERROR_PATH_NOT_FOUND);
}

static void
_native_namespace_concurrent_load_test()
{
    const auto first_thread = GENERATE(size_t{0}, size_t{1});
    _test_namespace_scope scope(_namespace_test_a);
    GUID module_id{};
    SC_HANDLE service_handle = nullptr;
    _test_handle_helper module_handle;
    size_t map_count = 0, program_count = 0;
    _create_service_helper(L"test_sample_ebpf_um.dll", NATIVE_DRIVER_SERVICE_NAME, &module_id, &service_handle);
    REQUIRE(ebpf_authorize_native_module_wrapper(&module_id, "test_sample_ebpf_um.dll") == EBPF_SUCCESS);
    std::wstring service_path = std::wstring(SERVICE_PATH_PREFIX) + NATIVE_DRIVER_SERVICE_NAME;
    REQUIRE(
        test_ioctl_load_native_module(
            service_path, &module_id, module_handle.get_handle_pointer(), &map_count, &program_count) == ERROR_SUCCESS);
    struct load_result
    {
        ebpf_result_t selection = EBPF_FAILED;
        uint32_t result = ERROR_INVALID_STATE;
        std::vector<ebpf_handle_t> maps;
        std::vector<ebpf_handle_t> programs;
        ~load_result()
        {
            auto close_handles = [](const std::vector<ebpf_handle_t>& handles) {
                for (auto handle : handles) {
                    if (handle != ebpf_handle_invalid) {
                        CHECK(ebpf_api_close_handle(handle) == EBPF_SUCCESS);
                    }
                }
            };
            close_handles(programs);
            close_handles(maps);
        }
    };
    std::array<load_result, 2> results;
    const std::array<GUID, 2> namespaces = {_namespace_test_a, _namespace_test_b};
    for (auto& result : results) {
        result.maps.resize(map_count, ebpf_handle_invalid);
        result.programs.resize(program_count, ebpf_handle_invalid);
    }
    std::barrier start(3);
    std::array<std::jthread, 2> workers;
    for (size_t offset = 0; offset < workers.size(); offset++) {
        const size_t index = (first_thread + offset) % workers.size();
        workers[index] = std::jthread([&, index]() {
            auto& result = results[index];
            result.selection = ebpf_set_thread_namespace(&namespaces[index]);
            start.arrive_and_wait();
            if (result.selection == EBPF_SUCCESS) {
                result.result = test_ioctl_load_native_programs(
                    &module_id, nullptr, map_count, result.maps.data(), program_count, result.programs.data());
            }
            ebpf_api_thread_local_cleanup();
        });
    }
    start.arrive_and_wait();
    for (auto& worker : workers) {
        worker.join();
    }
    CAPTURE(first_thread, results[0].result, results[1].result);
    REQUIRE(results[0].selection == EBPF_SUCCESS);
    REQUIRE(results[1].selection == EBPF_SUCCESS);
    const size_t winner = results[0].result == ERROR_SUCCESS ? 0 : 1;
    REQUIRE(results[winner].result == ERROR_SUCCESS);
    REQUIRE(results[1 - winner].result == ERROR_OBJECT_ALREADY_EXISTS);
    for (auto handle : results[1 - winner].maps) {
        REQUIRE(handle == ebpf_handle_invalid);
    }
    for (auto handle : results[1 - winner].programs) {
        REQUIRE(handle == ebpf_handle_invalid);
    }
    REQUIRE(ebpf_set_thread_namespace(&namespaces[winner]) == EBPF_SUCCESS);
    std::vector<uint32_t> map_ids;
    uint32_t id = 0;
    while (bpf_map_get_next_id(id, &id) == 0) {
        map_ids.push_back(id);
        _test_namespace_fd opened(bpf_map_get_fd_by_id(id));
        REQUIRE(opened.value > 0);
    }
    REQUIRE(errno == ENOENT);
    REQUIRE(map_ids.size() == map_count);
    const auto program_ids = _namespace_program_ids();
    REQUIRE(program_ids.size() == program_count);
    for (auto program_id : program_ids) {
        _test_namespace_fd opened(bpf_prog_get_fd_by_id(program_id));
        REQUIRE(opened.value > 0);
    }
    for (const auto& other : {namespaces[1 - winner], GUID_NULL}) {
        REQUIRE(ebpf_set_thread_namespace(&other) == EBPF_SUCCESS);
        REQUIRE(bpf_map_get_next_id(0, &id) < 0);
        REQUIRE(bpf_prog_get_next_id(0, &id) < 0);
        for (auto map_id : map_ids) {
            REQUIRE(bpf_map_get_fd_by_id(map_id) < 0);
        }
        for (auto program_id : program_ids) {
            REQUIRE(bpf_prog_get_fd_by_id(program_id) < 0);
        }
    }
    Platform::_delete_service(service_handle);
}

// Load native module and then try to reload the same module.
TEST_CASE("load_native_program_negative3", "[end-to-end]")
{
#define MAP_COUNT 2
#define PROGRAM_COUNT 1
    _test_helper_end_to_end test_helper;
    test_helper.initialize();

    GUID provider_module_id = GUID_NULL;
    std::wstring service_path(SERVICE_PATH_PREFIX);
    size_t count_of_maps = 0;
    size_t count_of_programs = 0;
    int error;
    const char* error_message = nullptr;
    bpf_object_ptr unique_object;
    fd_t program_fd;
    std::wstring file_path(L"test_sample_ebpf_um.dll");
    const wchar_t* service_name = nullptr;
    ebpf_handle_t module_handle = ebpf_handle_invalid;
    ebpf_handle_t map_handles[MAP_COUNT];
    ebpf_handle_t program_handles[PROGRAM_COUNT];

    program_info_provider_t sample_program_info;
    REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);

    if (GENERATE(false, true)) {
        if (cxplat_fault_injection_is_enabled()) {
            WARN("The existing duplicate-load scenario participates in the systematic fault campaign.");
            return;
        }
        _native_namespace_concurrent_load_test();
        return;
    }

    // Load a valid native module.
    error = ebpf_program_load(
        "test_sample_ebpf_um.dll",
        BPF_PROG_TYPE_UNSPEC,
        EBPF_EXECUTION_NATIVE,
        &unique_object,
        &program_fd,
        &error_message);
    if (error_message) {
        printf("ebpf_program_load failed with %s\n", error_message);
        ebpf_free((void*)error_message);
    }
    REQUIRE(error == 0);

    // Get the service name that was created.
    REQUIRE(get_service_details_for_file(file_path, &service_name, &provider_module_id) == EBPF_SUCCESS);

    set_native_module_failures(true);

    // Try to reload the same native module. It should fail.
    service_path = service_path + service_name;
    REQUIRE(
        test_ioctl_load_native_module(
            service_path, &provider_module_id, &module_handle, &count_of_maps, &count_of_programs) ==
        ERROR_OBJECT_ALREADY_EXISTS);

    // Try to load the programs from the same module again. It should fail.
    REQUIRE(
        test_ioctl_load_native_programs(
            &provider_module_id, nullptr, MAP_COUNT, map_handles, PROGRAM_COUNT, program_handles) ==
        ERROR_OBJECT_ALREADY_EXISTS);

    bpf_object__close(unique_object.release());

    // Now that we have closed the object, try to load programs from the same module again. This should
    // fail as the module should now be marked as "unloading".
    REQUIRE(
        test_ioctl_load_native_programs(
            &provider_module_id, nullptr, MAP_COUNT, map_handles, PROGRAM_COUNT, program_handles) != ERROR_SUCCESS);
}

TEST_CASE("load_native_program_reply_compatibility", "[end_to_end][native]")
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();
    program_info_provider_t xdp_program_info;
    REQUIRE(xdp_program_info.initialize(EBPF_PROGRAM_TYPE_XDP) == EBPF_SUCCESS);

    GUID provider_module_id = GUID_NULL;
    SC_HANDLE service_handle = nullptr;
    _test_handle_helper module_handle;
    size_t count_of_maps = 0;
    size_t count_of_programs = 0;
    REQUIRE(UuidCreate(&provider_module_id) == RPC_S_OK);
    _create_service_helper(L"droppacket_um.dll", NATIVE_DRIVER_SERVICE_NAME, &provider_module_id, &service_handle);
    REQUIRE(ebpf_authorize_native_module_wrapper(&provider_module_id, "droppacket_um.dll") == EBPF_SUCCESS);

    std::wstring service_path = std::wstring(SERVICE_PATH_PREFIX) + NATIVE_DRIVER_SERVICE_NAME;
    REQUIRE(
        test_ioctl_load_native_module(
            service_path,
            &provider_module_id,
            module_handle.get_handle_pointer(),
            &count_of_maps,
            &count_of_programs) == ERROR_SUCCESS);
    REQUIRE(count_of_maps == 2);
    REQUIRE(count_of_programs == 1);

    ebpf_protocol_buffer_t request_buffer(offsetof(ebpf_operation_load_native_programs_request_t, pin_root_path));
    auto* request = reinterpret_cast<ebpf_operation_load_native_programs_request_t*>(request_buffer.data());
    request->header.id = EBPF_OPERATION_LOAD_NATIVE_PROGRAMS;
    request->header.length = static_cast<uint16_t>(request_buffer.size());
    request->module_id = provider_module_id;

    const size_t handles_size = (count_of_maps + count_of_programs) * sizeof(ebpf_handle_t);
    const size_t legacy_reply_size = offsetof(ebpf_operation_load_native_programs_reply_t, data) + handles_size;
    const size_t extra_reply_bytes =
        GENERATE(size_t{0}, size_t{1}, size_t{2}, size_t{3}, size_t{5}, size_t{6}, size_t{7});
    const bool direct_dispatch = GENERATE(false, true);
    const size_t reply_length = legacy_reply_size + extra_reply_bytes;
    ebpf_protocol_buffer_t reply_buffer(reply_length + (direct_dispatch ? 1 : 0), 0xa5);
    if (direct_dispatch) {
        ebpf_request_context_t scope{};
        REQUIRE(
            ebpf_core_invoke_protocol_handler(
                &scope,
                EBPF_OPERATION_LOAD_NATIVE_PROGRAMS,
                request_buffer.data(),
                static_cast<uint16_t>(request_buffer.size()),
                reply_buffer.data(),
                static_cast<uint16_t>(reply_length),
                nullptr,
                nullptr) == EBPF_SUCCESS);
        REQUIRE(reply_buffer[reply_length] == 0xa5);
    } else {
        REQUIRE(invoke_ioctl(request_buffer, reply_buffer) == ERROR_SUCCESS);
    }
    auto* reply = reinterpret_cast<ebpf_operation_load_native_programs_reply_t*>(reply_buffer.data());
    REQUIRE(reply->map_handle_count == count_of_maps);
    REQUIRE(reply->program_handle_count == count_of_programs);

    for (size_t i = 0; i < count_of_maps; i++) {
        _test_handle_helper map_handle;
        memcpy(map_handle.get_handle_pointer(), reply->data + i * sizeof(ebpf_handle_t), sizeof(ebpf_handle_t));
        struct bpf_map_info info = {};
        uint32_t info_size = sizeof(info);
        REQUIRE(ebpf_object_get_info(*map_handle.get_handle_pointer(), &info, &info_size, nullptr) == EBPF_SUCCESS);
        REQUIRE(info.id != EBPF_ID_NONE);
    }
    _test_handle_helper program_handle;
    memcpy(
        program_handle.get_handle_pointer(),
        reply->data + count_of_maps * sizeof(ebpf_handle_t),
        sizeof(ebpf_handle_t));
    struct bpf_prog_info info = {};
    uint32_t info_size = sizeof(info);
    REQUIRE(ebpf_object_get_info(*program_handle.get_handle_pointer(), &info, &info_size, nullptr) == EBPF_SUCCESS);
    REQUIRE(info.id != EBPF_ID_NONE);

    const bool marker_present = extra_reply_bytes >= count_of_maps + sizeof(uint32_t);
    uint32_t marker = EBPF_NATIVE_MAP_REUSE_STATUS_PRESENT;
    const auto* marker_bytes = reinterpret_cast<const uint8_t*>(&marker);
    // Direct dispatch leaves unused bytes untouched; the buffered IOCTL zero-initializes them.
    for (size_t i = 0; i < extra_reply_bytes; i++) {
        uint8_t expected = (extra_reply_bytes >= count_of_maps && i < count_of_maps) || !direct_dispatch ? 0 : 0xa5;
        if (marker_present && i >= count_of_maps && i < count_of_maps + sizeof(marker)) {
            expected = marker_bytes[i - count_of_maps];
        }
        REQUIRE(reply_buffer[legacy_reply_size + i] == expected);
    }
    Platform::_delete_service(service_handle);
}

// Load native module and then try to load programs with incorrect params.
TEST_CASE("load_native_program_negative4", "[end-to-end]")
{
#define PROGRAM_COUNT 1
    _test_helper_end_to_end test_helper;
    test_helper.initialize();

    GUID provider_module_id = GUID_NULL;
    SC_HANDLE service_handle = nullptr;
    std::wstring service_path(SERVICE_PATH_PREFIX);
    size_t count_of_maps = 0;
    size_t count_of_programs = 0;
    std::wstring file_path(L"test_sample_ebpf_um.dll");
    _test_handle_helper module_handle;
    ebpf_handle_t program_handles[PROGRAM_COUNT];

    REQUIRE(UuidCreate(&provider_module_id) == RPC_S_OK);

    // First try to load native program without loading the native module.
    REQUIRE(
        test_ioctl_load_native_programs(&provider_module_id, nullptr, 0, nullptr, PROGRAM_COUNT, program_handles) ==
        ERROR_PATH_NOT_FOUND);

    // Creating valid service with valid driver.
    _create_service_helper(
        L"test_sample_ebpf_um.dll", NATIVE_DRIVER_SERVICE_NAME, &provider_module_id, &service_handle);

    REQUIRE(ebpf_authorize_native_module_wrapper(&provider_module_id, "test_sample_ebpf_um.dll") == EBPF_SUCCESS);

    // Load native module. It should succeed.
    service_path = service_path + NATIVE_DRIVER_SERVICE_NAME;
    REQUIRE(
        test_ioctl_load_native_module(
            service_path,
            &provider_module_id,
            module_handle.get_handle_pointer(),
            &count_of_maps,
            &count_of_programs) == ERROR_SUCCESS);

    // Try to load the programs by passing wrong map and program handles size. This should fail.
    REQUIRE(
        test_ioctl_load_native_programs(&provider_module_id, nullptr, 0, nullptr, PROGRAM_COUNT, program_handles) ==
        ERROR_INVALID_PARAMETER);

    // Delete the created service.
    Platform::_delete_service(service_handle);
}

TEST_CASE("test_ioctl_load_native_programs pin root path bounds", "[end_to_end][negative]")
{
    GUID module_id = {};
    ebpf_handle_t map_handle = ebpf_handle_invalid;
    ebpf_handle_t program_handle = ebpf_handle_invalid;

    SECTION("valid lengths reach the dispatcher")
    {
        _test_helper_end_to_end test_helper;
        test_helper.initialize();
        std::string root(GENERATE(size_t{0}, size_t{1}, size_t{EBPF_MAX_PIN_PATH_LENGTH - 1}), 'a');
        REQUIRE(
            test_ioctl_load_native_programs(&module_id, root.c_str(), 1, &map_handle, 1, &program_handle) ==
            ERROR_PATH_NOT_FOUND);
    }

    SECTION("overlong paths are rejected before device initialization")
    {
        std::string root(GENERATE(size_t{EBPF_MAX_PIN_PATH_LENGTH}, size_t{65536}), 'a');
        REQUIRE(
            test_ioctl_load_native_programs(&module_id, root.c_str(), 1, &map_handle, 1, &program_handle) ==
            ERROR_INVALID_PARAMETER);
    }

    REQUIRE(map_handle == ebpf_handle_invalid);
    REQUIRE(program_handle == ebpf_handle_invalid);
}

// Try to load a .sys in user mode.
TEST_CASE("load_native_program_negative5", "[end_to_end]")
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();

    int result;
    const char* error_message = nullptr;
    bpf_object_ptr unique_object;
    fd_t program_fd;

    single_instance_hook_t hook(EBPF_PROGRAM_TYPE_SAMPLE, EBPF_ATTACH_TYPE_SAMPLE);
    REQUIRE(hook.initialize() == EBPF_SUCCESS);
    program_info_provider_t sample_program_info;
    REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);

    set_native_module_failures(true);
    result = ebpf_program_load(
        "map.sys", BPF_PROG_TYPE_UNSPEC, EBPF_EXECUTION_ANY, &unique_object, &program_fd, &error_message);
    REQUIRE(result == -ENOENT);
}

// Load native module twice.
TEST_CASE("load_native_program_negative6", "[end-to-end]")
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();

    GUID provider_module_id;
    SC_HANDLE service_handle = nullptr;
    SC_HANDLE service_handle2 = nullptr;
    std::wstring service_path(SERVICE_PATH_PREFIX);
    std::wstring service_path2(SERVICE_PATH_PREFIX);
    _test_handle_helper module_handle;
    _test_handle_helper module_handle2;
    size_t count_of_maps = 0;
    size_t count_of_programs = 0;
    set_native_module_failures(true);

    REQUIRE(UuidCreate(&provider_module_id) == RPC_S_OK);

    // Create a valid service with valid driver.
    _create_service_helper(
        L"test_sample_ebpf_um.dll", NATIVE_DRIVER_SERVICE_NAME, &provider_module_id, &service_handle);

    REQUIRE(ebpf_authorize_native_module_wrapper(&provider_module_id, "test_sample_ebpf_um.dll") == EBPF_SUCCESS);

    // Load native module. It should succeed.
    service_path = service_path + NATIVE_DRIVER_SERVICE_NAME;
    REQUIRE(
        test_ioctl_load_native_module(
            service_path,
            &provider_module_id,
            module_handle.get_handle_pointer(),
            &count_of_maps,
            &count_of_programs) == ERROR_SUCCESS);

    // Create a new service with same driver and same module id.
    _create_service_helper(
        L"test_sample_ebpf_um.dll", NATIVE_DRIVER_SERVICE_NAME_2, &provider_module_id, &service_handle2);

    set_native_module_failures(true);

    // Re-authorize: the first load consumed the authorization entry, and this
    // test is about the duplicate module id, not authorization.
    REQUIRE(ebpf_authorize_native_module_wrapper(&provider_module_id, "test_sample_ebpf_um.dll") == EBPF_SUCCESS);

    // Load native module. It should fail.
    service_path2 = service_path2 + NATIVE_DRIVER_SERVICE_NAME_2;
    REQUIRE(
        test_ioctl_load_native_module(
            service_path2,
            &provider_module_id,
            module_handle2.get_handle_pointer(),
            &count_of_maps,
            &count_of_programs) == ERROR_OBJECT_ALREADY_EXISTS);
}

// From ebpf_native.h, which cannot be included here alongside the libbpf headers.
extern "C" bool
ebpf_native_authorization_entry_exists(_In_ const GUID* module_id);

// Poll until the cleanup timer removes the authorization entry for module_id.
// Returns false if the entry is still present after the timeout.
static bool
_wait_for_authorization_entry_removed(_In_ const GUID* module_id, std::chrono::seconds timeout)
{
    auto deadline = std::chrono::steady_clock::now() + timeout;
    while (ebpf_native_authorization_entry_exists(module_id)) {
        if (std::chrono::steady_clock::now() >= deadline) {
            return false;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    return true;
}

// Verify that a module authorization is consumed by a successful load.
// Regression test: the delete-on-attach used to key on a not-yet-assigned
// field (always GUID_NULL), leaving the entry behind forever - which both
// leaked pool and let a later same-id load ride a stale authorization.
TEST_CASE("load_native_program_authorization_consumed", "[end-to-end]")
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();

    GUID provider_module_id;
    SC_HANDLE service_handle = nullptr;
    std::wstring service_path(SERVICE_PATH_PREFIX);
    _test_handle_helper module_handle;
    size_t count_of_maps = 0;
    size_t count_of_programs = 0;
    set_native_module_failures(true);

    REQUIRE(UuidCreate(&provider_module_id) == RPC_S_OK);

    _create_service_helper(
        L"test_sample_ebpf_um.dll", NATIVE_DRIVER_SERVICE_NAME, &provider_module_id, &service_handle);

    REQUIRE(ebpf_authorize_native_module_wrapper(&provider_module_id, "test_sample_ebpf_um.dll") == EBPF_SUCCESS);
    REQUIRE(ebpf_native_authorization_entry_exists(&provider_module_id));

    service_path = service_path + NATIVE_DRIVER_SERVICE_NAME;
    REQUIRE(
        test_ioctl_load_native_module(
            service_path,
            &provider_module_id,
            module_handle.get_handle_pointer(),
            &count_of_maps,
            &count_of_programs) == ERROR_SUCCESS);

    // The attach must have deleted the entry keyed on this module id.
    REQUIRE(!ebpf_native_authorization_entry_exists(&provider_module_id));
}

// Verify that authorization entries added AFTER the cleanup timer has drained
// the table still expire. Regression test: the cleanup callback used to leave
// its scheduled flag set when it had nothing to reschedule, so the one-shot
// timer was never re-armed and every later entry leaked for the lifetime of
// the execution context.
TEST_CASE("load_native_program_authorization_expires_after_drain", "[end-to-end]")
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();

    GUID provider_module_id;
    SC_HANDLE service_handle = nullptr;
    std::wstring service_path(SERVICE_PATH_PREFIX);
    _test_handle_helper module_handle;
    size_t count_of_maps = 0;
    size_t count_of_programs = 0;
    set_native_module_failures(true);

    REQUIRE(UuidCreate(&provider_module_id) == RPC_S_OK);

    _create_service_helper(
        L"test_sample_ebpf_um.dll", NATIVE_DRIVER_SERVICE_NAME, &provider_module_id, &service_handle);

    // First authorization arms the timer. Wait until a cleanup pass has actually
    // removed it: that pass ran with the table lock held and left the table
    // empty, so with no further rescheduling the timer is now idle.
    REQUIRE(ebpf_authorize_native_module_wrapper(&provider_module_id, "test_sample_ebpf_um.dll") == EBPF_SUCCESS);
    REQUIRE(ebpf_native_authorization_entry_exists(&provider_module_id));
    REQUIRE(_wait_for_authorization_entry_removed(&provider_module_id, std::chrono::seconds(30)));

    // Second authorization lands in a drained table with no timer pending; it
    // only expires if the authorize path re-arms the timer.
    REQUIRE(ebpf_authorize_native_module_wrapper(&provider_module_id, "test_sample_ebpf_um.dll") == EBPF_SUCCESS);
    REQUIRE(ebpf_native_authorization_entry_exists(&provider_module_id));
    REQUIRE(_wait_for_authorization_entry_removed(&provider_module_id, std::chrono::seconds(30)));

    // The expired authorization must no longer permit a load.
    service_path = service_path + NATIVE_DRIVER_SERVICE_NAME;
    REQUIRE(
        test_ioctl_load_native_module(
            service_path,
            &provider_module_id,
            module_handle.get_handle_pointer(),
            &count_of_maps,
            &count_of_programs) != ERROR_SUCCESS);
}

// Verify that stale module entries are removed.
TEST_CASE("load_native_program_negative7", "[end-to-end]")
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();

    GUID provider_module_id;
    SC_HANDLE service_handle = nullptr;
    std::wstring service_path(SERVICE_PATH_PREFIX);
    std::wstring service_path2(SERVICE_PATH_PREFIX);
    _test_handle_helper module_handle;
    _test_handle_helper module_handle2;
    size_t count_of_maps = 0;
    size_t count_of_programs = 0;
    set_native_module_failures(true);

    REQUIRE(UuidCreate(&provider_module_id) == RPC_S_OK);

    // Create a valid service with valid driver.
    _create_service_helper(
        L"test_sample_ebpf_um.dll", NATIVE_DRIVER_SERVICE_NAME, &provider_module_id, &service_handle);

    REQUIRE(ebpf_authorize_native_module_wrapper(&provider_module_id, "test_sample_ebpf_um.dll") == EBPF_SUCCESS);

    // Wait for authorization to expire.
    std::this_thread::sleep_for(std::chrono::seconds(20));

    // Load native module. It should fail as the authorization has expired.
    service_path = service_path + NATIVE_DRIVER_SERVICE_NAME;
    REQUIRE(
        test_ioctl_load_native_module(
            service_path,
            &provider_module_id,
            module_handle.get_handle_pointer(),
            &count_of_maps,
            &count_of_programs) != ERROR_SUCCESS);
}

extern bool _ebpf_platform_code_integrity_test_signing_enabled;

// Wrong signature.
TEST_CASE("load_native_program_negative8", "[end-to-end]")
{
    _test_helper_end_to_end test_helper;
    GUID provider_module_id;
    _ebpf_platform_code_integrity_test_signing_enabled = false;
    test_helper.initialize();
    _ebpf_platform_code_integrity_test_signing_enabled = true;

    REQUIRE(UuidCreate(&provider_module_id) == RPC_S_OK);
    ebpf_result_t result = ebpf_authorize_native_module_wrapper(&provider_module_id, "test_sample_ebpf_um.dll");

    REQUIRE(result != EBPF_SUCCESS);
}

// Load native module and then use module handle for a different purpose.
TEST_CASE("native_module_handle_test_negative", "[end-to-end]")
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();

    GUID provider_module_id;
    SC_HANDLE service_handle = nullptr;
    std::wstring service_path(SERVICE_PATH_PREFIX);
    ebpf_handle_t module_handle = ebpf_handle_invalid;
    size_t count_of_maps = 0;
    size_t count_of_programs = 0;
    set_native_module_failures(true);

    REQUIRE(UuidCreate(&provider_module_id) == RPC_S_OK);

    // Create a valid service with valid driver.
    _create_service_helper(
        L"test_sample_ebpf_um.dll", NATIVE_DRIVER_SERVICE_NAME, &provider_module_id, &service_handle);

    REQUIRE(ebpf_authorize_native_module_wrapper(&provider_module_id, "test_sample_ebpf_um.dll") == EBPF_SUCCESS);

    // Load native module. It should succeed.
    service_path = service_path + NATIVE_DRIVER_SERVICE_NAME;
    REQUIRE(
        test_ioctl_load_native_module(
            service_path, &provider_module_id, &module_handle, &count_of_maps, &count_of_programs) == ERROR_SUCCESS);

    // Create an fd for the module handle.
    fd_t module_fd = Platform::_open_osfhandle(module_handle, 0);
    REQUIRE(module_fd != ebpf_fd_invalid);

    // Try to use the native module fd as a program or map fd.
    bpf_prog_info program_info = {};
    uint32_t program_info_size = sizeof(program_info);
    REQUIRE(bpf_obj_get_info_by_fd(module_fd, &program_info, &program_info_size) == -EINVAL);

    Platform::_close(module_fd);
}

TEST_CASE("ebpf_get_program_type_by_name invalid name", "[end-to-end]")
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();
    ebpf_program_type_t program_type;
    ebpf_attach_type_t attach_type;

    REQUIRE(ebpf_get_program_type_by_name("invalid_name", &program_type, &attach_type) == EBPF_KEY_NOT_FOUND);
}

TEST_CASE("ebpf_get_program_type_name invalid types", "[end-to-end]")
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();
    ebpf_program_type_t program_type = EBPF_PROGRAM_TYPE_UNSPECIFIED;

    // First try with EBPF_PROGRAM_TYPE_UNSPECIFIED.
    const char* name1 = ebpf_get_program_type_name(&program_type);
    REQUIRE(name1 == nullptr);

    // Try with a random program type GUID.
    REQUIRE(UuidCreate(&program_type) == RPC_S_OK);
    const char* name2 = ebpf_get_program_type_name(&program_type);
    REQUIRE(name2 == nullptr);
}

TEST_CASE("ebpf_get_ebpf_attach_type", "[end_to_end]")
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();

    // First test a valid input.
    ebpf_attach_type_t attach_type;
    REQUIRE(ebpf_get_ebpf_attach_type(BPF_ATTACH_TYPE_BIND, &attach_type) == EBPF_SUCCESS);

    REQUIRE(IsEqualGUID(attach_type, EBPF_ATTACH_TYPE_BIND) != 0);

    // Try with invalid bpf attach type.
    REQUIRE(
        ebpf_get_ebpf_attach_type((bpf_attach_type_t)BPF_ATTACH_TYPE_INVALID, &attach_type) == EBPF_INVALID_ARGUMENT);
}

TEST_CASE("ebpf_get_bpf_program_type", "[end_to_end]")
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();

    // First test a valid input.
    REQUIRE(ebpf_get_bpf_program_type(&EBPF_PROGRAM_TYPE_SAMPLE) == BPF_PROG_TYPE_SAMPLE);

    // Try with EBPF_PROGRAM_TYPE_UNSPECIFIED.
    REQUIRE(ebpf_get_bpf_program_type(&EBPF_PROGRAM_TYPE_UNSPECIFIED) == BPF_PROG_TYPE_UNSPEC);

    // Try with invalid program type.
    GUID invalid_program_type;
    REQUIRE(UuidCreate(&invalid_program_type) == RPC_S_OK);
    REQUIRE(ebpf_get_bpf_program_type(&invalid_program_type) == BPF_PROG_TYPE_UNSPEC);
}

TEST_CASE("ebpf_get_ebpf_program_type", "[end_to_end]")
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();

    // Try with BPF_PROG_TYPE_UNSPEC.
    const ebpf_program_type_t* program_type = ebpf_get_ebpf_program_type(BPF_PROG_TYPE_UNSPEC);
    REQUIRE(program_type != nullptr);
    REQUIRE(IsEqualGUID(EBPF_PROGRAM_TYPE_UNSPECIFIED, *program_type) != 0);

    // Try a valid bpf prog type.
    program_type = ebpf_get_ebpf_program_type(BPF_PROG_TYPE_SAMPLE);
    REQUIRE(program_type != nullptr);
    REQUIRE(IsEqualGUID(EBPF_PROGRAM_TYPE_SAMPLE, *program_type) != 0);

    // Try an invalid bpf prog type.
    program_type = ebpf_get_ebpf_program_type((bpf_prog_type_t)BPF_PROG_TYPE_INVALID);
    REQUIRE(program_type == nullptr);
}

TEST_CASE("ebpf_get_bpf_attach_type", "[end_to_end]")
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();

    // Try with EBPF_ATTACH_TYPE_SAMPLE.
    REQUIRE(ebpf_get_bpf_attach_type(&EBPF_ATTACH_TYPE_SAMPLE) == BPF_ATTACH_TYPE_SAMPLE);

    // Try with EBPF_ATTACH_TYPE_UNSPECIFIED.
    REQUIRE(ebpf_get_bpf_attach_type(&EBPF_ATTACH_TYPE_UNSPECIFIED) == BPF_ATTACH_TYPE_UNSPEC);

    // Try with invalid attach type.
    GUID invalid_attach_type;
    REQUIRE(UuidCreate(&invalid_attach_type) == RPC_S_OK);
    REQUIRE(ebpf_get_bpf_attach_type(&invalid_attach_type) == BPF_ATTACH_TYPE_UNSPEC);
}

TEST_CASE("test_ebpf_object_set_execution_type", "[end_to_end]")
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();

    // First open a .dll file
    bpf_object* native_object = bpf_object__open("test_sample_ebpf_um.dll");
    REQUIRE(native_object != nullptr);

    // Try to set incorrect execution type.
    REQUIRE(ebpf_object_set_execution_type(native_object, EBPF_EXECUTION_JIT) == EBPF_INVALID_ARGUMENT);
    REQUIRE(ebpf_object_set_execution_type(native_object, EBPF_EXECUTION_INTERPRET) == EBPF_INVALID_ARGUMENT);

    // The following should succeed.
    REQUIRE(ebpf_object_set_execution_type(native_object, EBPF_EXECUTION_ANY) == EBPF_SUCCESS);
    REQUIRE(ebpf_object_get_execution_type(native_object) == EBPF_EXECUTION_NATIVE);
    REQUIRE(ebpf_object_set_execution_type(native_object, EBPF_EXECUTION_NATIVE) == EBPF_SUCCESS);
    REQUIRE(ebpf_object_get_execution_type(native_object) == EBPF_EXECUTION_NATIVE);

    bpf_object__close(native_object);

    // Open a .o file
    bpf_object* jit_object = bpf_object__open("test_sample_ebpf.o");
    REQUIRE(jit_object != nullptr);

    // Try to set incorrect execution type.
    REQUIRE(ebpf_object_set_execution_type(jit_object, EBPF_EXECUTION_NATIVE) == EBPF_INVALID_ARGUMENT);

    // The following should succeed.
    REQUIRE(ebpf_object_set_execution_type(jit_object, EBPF_EXECUTION_ANY) == EBPF_SUCCESS);
    REQUIRE(ebpf_object_get_execution_type(jit_object) == EBPF_EXECUTION_JIT);
    REQUIRE(ebpf_object_set_execution_type(jit_object, EBPF_EXECUTION_JIT) == EBPF_SUCCESS);
    REQUIRE(ebpf_object_get_execution_type(jit_object) == EBPF_EXECUTION_JIT);
    REQUIRE(ebpf_object_set_execution_type(jit_object, EBPF_EXECUTION_INTERPRET) == EBPF_SUCCESS);
    REQUIRE(ebpf_object_get_execution_type(jit_object) == EBPF_EXECUTION_INTERPRET);

    bpf_object__close(jit_object);
}

static void
extension_reload_test_common(_In_ const char* file_name, ebpf_execution_type_t execution_type)
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();

    // Empty context (not used by the eBPF program).
    INITIALIZE_SAMPLE_CONTEXT

    // Try loading without the extension loaded.
    bpf_object_ptr unique_test_sample_ebpf_object;
    bpf_link_ptr link;
    int program_fd = -1;
    const char* error_message = nullptr;
    int result;

    // Should fail.
    REQUIRE(
        ebpf_program_load(
            file_name,
            BPF_PROG_TYPE_UNSPEC,
            execution_type,
            &unique_test_sample_ebpf_object,
            &program_fd,
            &error_message) != 0);

    ebpf_free((void*)error_message);

    // Load the program with the extension loaded.
    {
        single_instance_hook_t hook(EBPF_PROGRAM_TYPE_SAMPLE, EBPF_ATTACH_TYPE_SAMPLE);
        REQUIRE(hook.initialize() == EBPF_SUCCESS);
        program_info_provider_t sample_program_info;
        REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);

        result = ebpf_program_load(
            file_name,
            BPF_PROG_TYPE_UNSPEC,
            execution_type,
            &unique_test_sample_ebpf_object,
            &program_fd,
            &error_message);

        if (error_message) {
            printf("ebpf_program_load failed with %s\n", error_message);
            ebpf_free((void*)error_message);
        }
        REQUIRE(result == 0);

        bpf_link* raw_link = nullptr;
        // Attach only to the single interface being tested.
        REQUIRE(hook.attach_link(program_fd, nullptr, 0, &raw_link) == EBPF_SUCCESS);
        link.reset(raw_link);

        // Program should run.
        uint32_t hook_result = MAXUINT32;
        REQUIRE(hook.fire(ctx, &hook_result) == EBPF_SUCCESS);
        REQUIRE(hook_result == 42);

        // Unload the extension (sample_program_info and hook will be destroyed).
    }

    // Reload the extension provider with unchanged data.
    {
        single_instance_hook_t hook(EBPF_PROGRAM_TYPE_SAMPLE, EBPF_ATTACH_TYPE_SAMPLE);
        REQUIRE(hook.initialize() == EBPF_SUCCESS);
        program_info_provider_t sample_program_info;
        REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);

        // Program should re-attach to the hook.

        // Program should run.
        uint32_t hook_result = MAXUINT32;
        REQUIRE(hook.fire(ctx, &hook_result) == EBPF_SUCCESS);
        REQUIRE(hook_result == 42);
    }

    // Reload the extension provider with missing helper function.
    {
        ebpf_helper_function_addresses_t changed_helper_function_address_table = {
            .header = EBPF_HELPER_FUNCTION_ADDRESSES_HEADER,
            .helper_function_count = 0,
            .helper_function_address = nullptr};
        ebpf_program_data_t changed_program_data = _test_ebpf_sample_extension_program_data;
        changed_program_data.program_type_specific_helper_function_addresses = &changed_helper_function_address_table;

        single_instance_hook_t hook(EBPF_PROGRAM_TYPE_SAMPLE, EBPF_ATTACH_TYPE_SAMPLE);
        REQUIRE(hook.initialize() == EBPF_SUCCESS);
        program_info_provider_t sample_program_info;
        REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE, &changed_program_data) == EBPF_SUCCESS);

        // Program should re-attach to the hook.

        // Program should not run.
        uint32_t hook_result = MAXUINT32;
        REQUIRE(hook.fire(ctx, &hook_result) != EBPF_SUCCESS);
        REQUIRE(hook_result != 42);
    }

    // Reload the extension provider with changed helper function data.
    {
        ebpf_helper_function_prototype_t
            helper_function_prototypes[EBPF_COUNT_OF(_sample_ebpf_extension_helper_function_prototype)];
        std::copy(
            _sample_ebpf_extension_helper_function_prototype,
            _sample_ebpf_extension_helper_function_prototype +
                EBPF_COUNT_OF(_sample_ebpf_extension_helper_function_prototype),
            helper_function_prototypes);
        // Change the return type of the helper function from EBPF_RETURN_TYPE_INTEGER to
        // EBPF_RETURN_TYPE_PTR_TO_MAP_VALUE_OR_NULL.
        helper_function_prototypes[0].return_type = EBPF_RETURN_TYPE_PTR_TO_MAP_VALUE_OR_NULL;
        ebpf_program_info_t changed_program_info = _sample_ebpf_extension_program_info;
        changed_program_info.program_type_specific_helper_prototype = helper_function_prototypes;
        ebpf_program_data_t changed_program_data = _test_ebpf_sample_extension_program_data;
        changed_program_data.program_info = &changed_program_info;

        single_instance_hook_t hook(EBPF_PROGRAM_TYPE_SAMPLE, EBPF_ATTACH_TYPE_SAMPLE);
        REQUIRE(hook.initialize() == EBPF_SUCCESS);
        program_info_provider_t sample_program_info;
        REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE, &changed_program_data) == EBPF_SUCCESS);

        // Program should re-attach to the hook.

        // Program should not run.
        uint32_t hook_result = MAXUINT32;
        REQUIRE(hook.fire(ctx, &hook_result) != EBPF_SUCCESS);
        REQUIRE(hook_result != 42);
    }

    // Reload the extension again with original data.
    {
        ebpf_program_data_t changed_program_data = _test_ebpf_sample_extension_program_data;

        single_instance_hook_t hook(EBPF_PROGRAM_TYPE_SAMPLE, EBPF_ATTACH_TYPE_SAMPLE);
        REQUIRE(hook.initialize() == EBPF_SUCCESS);
        program_info_provider_t sample_program_info;
        REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE, &changed_program_data) == EBPF_SUCCESS);

        // Program should re-attach to the hook.

        // Program should run.
        uint32_t hook_result = MAXUINT32;
        REQUIRE(hook.fire(ctx, &hook_result) == EBPF_SUCCESS);
        REQUIRE(hook_result == 42);
    }

    // Reload the extension with non-zero reserved bits in capabilities.
    {
        ebpf_program_data_t changed_program_data = _test_ebpf_sample_extension_program_data;
        changed_program_data.capabilities.reserved = 1;

        single_instance_hook_t hook(EBPF_PROGRAM_TYPE_SAMPLE, EBPF_ATTACH_TYPE_SAMPLE);
        REQUIRE(hook.initialize() == EBPF_SUCCESS);
        program_info_provider_t sample_program_info;
        REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE, &changed_program_data) == EBPF_SUCCESS);

        // Program should re-attach to the hook.

        // Program should not run.
        uint32_t hook_result = MAXUINT32;
        REQUIRE(hook.fire(ctx, &hook_result) != EBPF_SUCCESS);
        REQUIRE(hook_result != 42);
    }

    // Reload the extension again with original data
    {
        ebpf_program_data_t changed_program_data = _test_ebpf_sample_extension_program_data;

        single_instance_hook_t hook(EBPF_PROGRAM_TYPE_SAMPLE, EBPF_ATTACH_TYPE_SAMPLE);
        REQUIRE(hook.initialize() == EBPF_SUCCESS);
        program_info_provider_t sample_program_info;
        REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE, &changed_program_data) == EBPF_SUCCESS);

        // Program should re-attach to the hook.

        // Program should run.
        uint32_t hook_result = MAXUINT32;
        REQUIRE(hook.fire(ctx, &hook_result) == EBPF_SUCCESS);
        REQUIRE(hook_result == 42);
    }
}

static void
extension_reload_test(ebpf_execution_type_t execution_type)
{
    const char* file_name = execution_type == EBPF_EXECUTION_NATIVE ? "test_sample_ebpf_um.dll" : "test_sample_ebpf.o";
    extension_reload_test_common(file_name, execution_type);
}

DECLARE_ALL_TEST_CASES("extension_reload_test", "[end_to_end]", extension_reload_test);

TEST_CASE("btf_resolved_native_load_fails_without_runtime_provider", "[end_to_end]")
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();
    single_instance_hook_t hook(EBPF_PROGRAM_TYPE_SAMPLE, EBPF_ATTACH_TYPE_SAMPLE);
    REQUIRE(hook.initialize() == EBPF_SUCCESS);
    program_info_provider_t sample_program_info;
    REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);

    REQUIRE(_clear_btf_store() == EBPF_SUCCESS);
    _publish_btf_test_provider();

    bpf_object_ptr object;
    fd_t program_fd = ebpf_fd_invalid;
    const char* error_message = nullptr;
    int result = ebpf_program_load(
        "btf_resolved_um.dll", BPF_PROG_TYPE_SAMPLE, EBPF_EXECUTION_NATIVE, &object, &program_fd, &error_message);

    if (error_message != nullptr) {
        printf("ebpf_program_load failed with %s\n", error_message);
        ebpf_free((void*)error_message);
    }

    REQUIRE(result != 0);
    REQUIRE(program_fd == ebpf_fd_invalid);
    REQUIRE(_clear_btf_store() == EBPF_SUCCESS);
}

TEST_CASE("btf_resolved_native_runtime_fails_after_provider_detach", "[end_to_end]")
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();
    single_instance_hook_t hook(EBPF_PROGRAM_TYPE_SAMPLE, EBPF_ATTACH_TYPE_SAMPLE);
    REQUIRE(hook.initialize() == EBPF_SUCCESS);
    program_info_provider_t sample_program_info;
    REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);

    REQUIRE(_clear_btf_store() == EBPF_SUCCESS);
    _publish_btf_test_provider();

    program_load_attach_helper_t program_helper;
    INITIALIZE_SAMPLE_CONTEXT
    ctx->uint32_data = 123;

    uint32_t hook_result = MAXUINT32;
    {
        btf_function_provider_t btf_provider;
        REQUIRE(btf_provider.initialize(_btf_test_module_guid, &_btf_test_provider_data) == EBPF_SUCCESS);
        program_helper.initialize(
            "btf_resolved_um.dll", BPF_PROG_TYPE_SAMPLE, "func", EBPF_EXECUTION_NATIVE, nullptr, 0, hook);
        REQUIRE(hook.fire(ctx, &hook_result) == EBPF_SUCCESS);
        REQUIRE(hook_result == ctx->uint32_data + sizeof(uint64_t));
    }

    REQUIRE(hook.fire(ctx, &hook_result) != EBPF_SUCCESS);

    REQUIRE(_clear_btf_store() == EBPF_SUCCESS);
}

static void
_extension_reload_test_implicit_context(ebpf_execution_type_t execution_type)
{
    const char* file_name = execution_type == EBPF_EXECUTION_NATIVE ? "test_sample_implicit_helpers_um.dll"
                                                                    : "test_sample_implicit_helpers.o";
    extension_reload_test_common(file_name, execution_type);
}

DECLARE_ALL_TEST_CASES(
    "extension_reload_test_implicit_context", "[end_to_end]", _extension_reload_test_implicit_context);

// This test tests resource reclamation and clean-up after a premature/abnormal user mode application exit.
TEST_CASE("close_unload_test", "[close_cleanup]")
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();

    const char* error_message = nullptr;
    int result;
    bpf_object_ptr unique_object;
    bpf_link_ptr link;
    fd_t program_fd;

    program_info_provider_t sample_program_info;
    REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);

    const char* file_name = "tail_call_multiple_um.dll";
    result = ebpf_program_load(
        file_name, BPF_PROG_TYPE_UNSPEC, EBPF_EXECUTION_NATIVE, &unique_object, &program_fd, &error_message);

    if (error_message) {
        printf("ebpf_program_load failed with %s\n", error_message);
        free((void*)error_message);
    }
    REQUIRE(result == 0);

    // Set up tail calls.
    struct bpf_program* callee0 = bpf_object__find_program_by_name(unique_object.get(), "callee0");
    REQUIRE(callee0 != nullptr);
    fd_t callee0_fd = bpf_program__fd(callee0);
    REQUIRE(callee0_fd > 0);

    struct bpf_program* callee1 = bpf_object__find_program_by_name(unique_object.get(), "callee1");
    REQUIRE(callee1 != nullptr);
    fd_t callee1_fd = bpf_program__fd(callee1);
    REQUIRE(callee1_fd > 0);

    fd_t prog_map_fd = bpf_object__find_map_fd_by_name(unique_object.get(), "map");
    REQUIRE(prog_map_fd > 0);

    uint32_t index = 0;
    REQUIRE(bpf_map_update_elem(prog_map_fd, &index, &callee0_fd, 0) == 0);
    index = 1;
    REQUIRE(bpf_map_update_elem(prog_map_fd, &index, &callee1_fd, 0) == 0);

    single_instance_hook_t hook(EBPF_PROGRAM_TYPE_SAMPLE, EBPF_ATTACH_TYPE_SAMPLE);
    REQUIRE(hook.initialize() == EBPF_SUCCESS);
    uint32_t ifindex = 0;
    REQUIRE(hook.attach_link(program_fd, &ifindex, sizeof(ifindex), &link) == EBPF_SUCCESS);

    // These are needed to prevent the memory leak detector from flagging a memory leak.
    hook.detach_and_close_link(&link);

    // The block of commented code after this comment is for documentation purposes only.
    //
    // A well-behaved user mode application _should_ call these calls to correctly free the allocated objects. In case
    // of careless applications that do not do so (or even well behaved applications, when they crash or terminate for
    // some reason before getting to this point), the 'premature application close' event handling _should_ take care
    // of reclaiming and free'ing such objects.
    //
    // In a user-mode unit test case such as this one, the 'premature application close' event is simulated/handled in
    // the context of the bpf_object__close() api, so a call to that api is mandatory for such tests.  All unit tests
    // belonging to the '[close_cleanup]' unit-test class will show this behavior.
    //
    // For an identical test meant for execution on the native (kernel mode ebpf-for-windows driver), this event will
    // be handled by the kernel mode driver on test application termination.  Such a test application _should_ _not_
    // call bpf_object__close() api either.
    //

    /*
       --- DO NOT REMOVE OR UN-COMMENT ---
    //
    // index = 0;
    // REQUIRE(bpf_map_update_elem(prog_map_fd, &index, &ebpf_fd_invalid, 0) == 0);
    //
    // index = 1;
    // REQUIRE(bpf_map_update_elem(prog_map_fd, &index, &ebpf_fd_invalid, 0) == 0);
    */

    bpf_object__close(unique_object.release());
}

// This test tests the case where a program is inserted multiple times with different keys into the same map.
TEST_CASE("multiple_map_insert", "[close_cleanup]")
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();

    const char* error_message = nullptr;
    int result;
    bpf_object_ptr unique_object;
    bpf_link_ptr link;
    fd_t program_fd;

    program_info_provider_t sample_program_info;
    REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);

    const char* file_name = "tail_call_multiple_um.dll";
    result = ebpf_program_load(
        file_name, BPF_PROG_TYPE_UNSPEC, EBPF_EXECUTION_NATIVE, &unique_object, &program_fd, &error_message);

    if (error_message) {
        printf("ebpf_program_load failed with %s\n", error_message);
        free((void*)error_message);
    }
    REQUIRE(result == 0);

    // Set up tail calls.
    struct bpf_program* callee0 = bpf_object__find_program_by_name(unique_object.get(), "callee0");
    REQUIRE(callee0 != nullptr);
    fd_t callee0_fd = bpf_program__fd(callee0);
    REQUIRE(callee0_fd > 0);

    struct bpf_program* callee1 = bpf_object__find_program_by_name(unique_object.get(), "callee1");
    REQUIRE(callee1 != nullptr);
    fd_t callee1_fd = bpf_program__fd(callee1);
    REQUIRE(callee1_fd > 0);

    fd_t prog_map_fd = bpf_object__find_map_fd_by_name(unique_object.get(), "map");
    REQUIRE(prog_map_fd > 0);

    uint32_t index = 0;
    REQUIRE(bpf_map_update_elem(prog_map_fd, &index, &callee0_fd, 0) == 0);

    index = 1;
    REQUIRE(bpf_map_update_elem(prog_map_fd, &index, &callee1_fd, 0) == 0);

    // Insert the same program for multiple keys in the same map.
    index = 2;
    REQUIRE(bpf_map_update_elem(prog_map_fd, &index, &callee1_fd, 0) == 0);

    index = 4;
    REQUIRE(bpf_map_update_elem(prog_map_fd, &index, &callee1_fd, 0) == 0);

    index = 7;
    REQUIRE(bpf_map_update_elem(prog_map_fd, &index, &callee1_fd, 0) == 0);

    single_instance_hook_t hook(EBPF_PROGRAM_TYPE_SAMPLE, EBPF_ATTACH_TYPE_SAMPLE);
    REQUIRE(hook.initialize() == EBPF_SUCCESS);
    uint32_t ifindex = 0;
    REQUIRE(hook.attach_link(program_fd, &ifindex, sizeof(ifindex), &link) == EBPF_SUCCESS);

    // These are needed to prevent the memory leak detector from flagging a memory leak.
    hook.detach_and_close_link(&link);

    /*
       --- DO NOT REMOVE OR UN-COMMENT ---
    // Please refer to the detailed comment in the 'close_unload_test' test for explanation.
    //
    // index = 0;
    // REQUIRE(bpf_map_update_elem(prog_map_fd, &index, &ebpf_fd_invalid, 0) == 0);
    //
    // index = 1;
    // REQUIRE(bpf_map_update_elem(prog_map_fd, &index, &ebpf_fd_invalid, 0) == 0);
    */

    bpf_object__close(unique_object.release());
}

void
test_map_entries_limit(ebpf_map_type_t type, bool no_max_entries)
{
    CAPTURE(type, no_max_entries);
    uint32_t max_entries = 2;
    fd_t inner_map_fd = ebpf_fd_invalid;
    fd_t map_fd = ebpf_fd_invalid;
    void* value = nullptr;
    uint32_t key_size = 0;
    uint32_t value_size = 0;
    void* key = nullptr;

#define IS_LRU_MAP(type) ((type) == BPF_MAP_TYPE_LRU_HASH || (type) == BPF_MAP_TYPE_LRU_PERCPU_HASH)
#define IS_PERCPU_MAP(type) ((type) == BPF_MAP_TYPE_PERCPU_HASH || (type) == BPF_MAP_TYPE_LRU_PERCPU_HASH)
#define IS_LPM_MAP(type) ((type) == BPF_MAP_TYPE_LPM_TRIE)
#define IS_NESTED_MAP(type) ((type) == BPF_MAP_TYPE_HASH_OF_MAPS)

    typedef struct _lpm_trie_key
    {
        uint32_t prefix_length;
        uint32_t value;
    } lpm_trie_key_t;

    lpm_trie_key_t trie_key = {0};
    bpf_map_create_opts opts = {sizeof(opts)};
    opts.map_flags = no_max_entries ? BPF_F_NO_MAX_ENTRIES : 0;

    if (IS_NESTED_MAP(type)) {
        // First create and pin the maps manually.
        inner_map_fd = bpf_map_create(BPF_MAP_TYPE_ARRAY, nullptr, sizeof(int32_t), sizeof(int32_t), 1, nullptr);
        REQUIRE(inner_map_fd > 0);

        opts.inner_map_fd = (uint32_t)inner_map_fd;
        key_size = sizeof(int32_t);
        value_size = sizeof(fd_t);
        map_fd = bpf_map_create(BPF_MAP_TYPE_HASH_OF_MAPS, nullptr, key_size, value_size, max_entries, &opts);
        REQUIRE(map_fd > 0);
    } else {
        key_size = IS_LPM_MAP(type) ? sizeof(lpm_trie_key_t) : sizeof(int32_t);
        value_size = sizeof(int32_t);
        map_fd = bpf_map_create(type, nullptr, key_size, value_size, max_entries, &opts);
        REQUIRE(map_fd > 0);
    }

    bpf_map_info map_info{};
    uint32_t map_info_size = sizeof(map_info);
    REQUIRE(bpf_obj_get_info_by_fd(map_fd, &map_info, &map_info_size) == 0);
    REQUIRE(map_info.map_flags == opts.map_flags);

    // Update value_size for percpu maps for read / update operations.
    if (IS_PERCPU_MAP(type)) {
        value_size = EBPF_PAD_8(value_size) * static_cast<size_t>(libbpf_num_possible_cpus());
    }
    std::vector<uint8_t> per_cpu_value(value_size);

    auto compute_key = [&](uint32_t* i) -> void* {
        if (IS_LPM_MAP(type)) {
            trie_key.prefix_length = 32;
            trie_key.value = *i;
            return &trie_key;
        } else {
            return i;
        }
    };

    // Add `max_entries` entries to the map.
    for (uint32_t i = 0; i < max_entries; i++) {
        key = compute_key(&i);
        if (IS_PERCPU_MAP(type)) {
            value = per_cpu_value.data();
        } else {
            value = IS_NESTED_MAP(type) ? &inner_map_fd : (int32_t*)&i;
        }
        REQUIRE(bpf_map_update_elem(map_fd, key, value, 0) == 0);
    }

    // Add one more entry to the map.
    if (IS_PERCPU_MAP(type)) {
        value = per_cpu_value.data();
    } else {
        value = IS_NESTED_MAP(type) ? &inner_map_fd : (int32_t*)&max_entries;
    }

    // In case of LRU_HASH, the insert will succeed, but the oldest entry will be removed.
    int expected_error = (no_max_entries || IS_LRU_MAP(type)) ? 0 : -ENOSPC;
    key = compute_key(&max_entries);
    REQUIRE(bpf_map_update_elem(map_fd, key, value, 0) == expected_error);

    std::vector<uint8_t> lookup_value(value_size);
    int lookup_result = bpf_map_lookup_elem(map_fd, key, lookup_value.data());
    REQUIRE((lookup_result == 0) == (expected_error == 0));

    // In case of LRU_HASH, check that the number of entries is still `max_entries`.
    if (IS_LRU_MAP(type)) {
        uint32_t entries_count = 0;
        lpm_trie_key_t local_key = {0};
        void* old_key = nullptr;
        void* next_key = &local_key;

        while (bpf_map_get_next_key(map_fd, old_key, next_key) == 0) {
            old_key = next_key;
            entries_count++;
        }
        REQUIRE(entries_count == max_entries);
    }
}

// This test case tests the map limits of various hash table based map types.
TEST_CASE("test_map_entries_limit", "[end_to_end]")
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();

    for (auto type : {BPF_MAP_TYPE_HASH, BPF_MAP_TYPE_PERCPU_HASH, BPF_MAP_TYPE_HASH_OF_MAPS, BPF_MAP_TYPE_LPM_TRIE}) {
        test_map_entries_limit(type, false);
        test_map_entries_limit(type, true);
    }

    test_map_entries_limit(BPF_MAP_TYPE_LRU_HASH, false);
    test_map_entries_limit(BPF_MAP_TYPE_LRU_PERCPU_HASH, false);
}

static void
_implicit_context_helpers_test(ebpf_execution_type_t execution_type)
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();
    INITIALIZE_SAMPLE_CONTEXT
    single_instance_hook_t hook(EBPF_PROGRAM_TYPE_SAMPLE, EBPF_ATTACH_TYPE_SAMPLE);
    REQUIRE(hook.initialize() == EBPF_SUCCESS);
    program_info_provider_t sample_program_info;
    REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);
    uint32_t data1 = 1;
    uint32_t data2 = 2;

    const char* file_name = (execution_type == EBPF_EXECUTION_NATIVE) ? "test_sample_implicit_helpers_um.dll"
                                                                      : "test_sample_implicit_helpers.o";

    ctx->helper_data_1 = data1;
    ctx->helper_data_2 = data2;

    // Try loading without the extension loaded.
    bpf_object_ptr unique_test_sample_ebpf_object;
    bpf_link_ptr link;
    int program_fd = -1;
    const char* error_message = nullptr;
    int result;

    result = ebpf_program_load(
        file_name, BPF_PROG_TYPE_UNSPEC, execution_type, &unique_test_sample_ebpf_object, &program_fd, &error_message);

    if (error_message) {
        printf("ebpf_program_load failed with %s\n", error_message);
        ebpf_free((void*)error_message);
    }
    REQUIRE(result == 0);

    // Attach only to the single interface being tested.
    REQUIRE(hook.attach_link(program_fd, nullptr, 0, &link) == EBPF_SUCCESS);

    // Program should run.
    uint32_t hook_result = MAXUINT32;
    REQUIRE(hook.fire(ctx, &hook_result) == EBPF_SUCCESS);
    REQUIRE(hook_result == 42);

    // Read the output_map and check the values.
    fd_t output_map_fd = bpf_object__find_map_fd_by_name(unique_test_sample_ebpf_object.get(), "output_map");
    REQUIRE(output_map_fd > 0);
    helper_values_t data = {0};
    uint32_t key = 0;
    REQUIRE(bpf_map_lookup_elem(output_map_fd, &key, &data) == 0);
    REQUIRE(data.value_1 == data1);
    REQUIRE(data.value_2 == data2 + 10);
}

DECLARE_ALL_TEST_CASES("implicit_context_helpers_test", "[end_to_end]", _implicit_context_helpers_test);

void
negative_perf_buffer_test(ebpf_execution_type_t execution_type)
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();

    const char* error_message = nullptr;
    int result;
    bpf_object_ptr unique_object;
    fd_t program_fd;

    program_info_provider_t sample_program_info;
    REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);

    const char* file_name = (execution_type == EBPF_EXECUTION_NATIVE ? "bpf_call_um.dll" : "bpf_call.o");

    // Load eBPF program.
    result =
        ebpf_program_load(file_name, BPF_PROG_TYPE_UNSPEC, execution_type, &unique_object, &program_fd, &error_message);

    if (error_message) {
        printf("ebpf_program_load failed with %s\n", error_message);
        ebpf_free((void*)error_message);
    }
    REQUIRE(result == 0);

    fd_t map_fd = bpf_object__find_map_fd_by_name(unique_object.get(), "map");
    REQUIRE(map_fd > 0);

    // Calls to perf buffer APIs on this map (array_map) must fail.
    ebpf_perf_buffer_opts perf_opts{.sz = sizeof(perf_opts), .flags = EBPF_PERFBUF_FLAG_AUTO_CALLBACK};
#pragma warning(push)
#pragma warning(disable : 4996) // deprecated
    REQUIRE(
        ebpf_perf_buffer__new(
            map_fd,
            0,
            [](void*, int, void*, uint32_t) { return; },
            [](void*, int, uint64_t) { return; },
            nullptr,
            &perf_opts) == nullptr);
    REQUIRE(libbpf_get_error(nullptr) == -EINVAL);
    uint8_t data = 0;
    REQUIRE(ebpf_perf_event_array_map_write(map_fd, &data, sizeof(data)) == EBPF_INVALID_ARGUMENT);
#pragma warning(pop)
    bpf_object__close(unique_object.release());
}

static void
test_sample_perf_buffer_test(ebpf_execution_type_t execution_type)
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();
    INITIALIZE_SAMPLE_CONTEXT
    single_instance_hook_t hook(EBPF_PROGRAM_TYPE_SAMPLE, EBPF_ATTACH_TYPE_SAMPLE);
    REQUIRE(hook.initialize() == EBPF_SUCCESS);
    program_info_provider_t sample_program_info;
    REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);
    const char* file_name = (execution_type == EBPF_EXECUTION_NATIVE) ? "test_sample_perf_event_array_um.dll"
                                                                      : "test_sample_perf_event_array.o";

    // Create a list of fake app IDs and set it to event context.
    std::string fake_app_ids_prefix = "fake_app";
    std::vector<std::vector<char>> fake_app_ids;
    for (int i = 0; i < PERF_BUFFER_TEST_EVENT_COUNT; i++) {
        std::string temp = fake_app_ids_prefix + std::to_string(i);
        std::vector<char> fake_app_id(temp.begin(), temp.end());
        fake_app_ids.push_back(fake_app_id);
    }

    // Try loading without the extension loaded.
    bpf_object_ptr unique_test_sample_ebpf_object;
    int program_fd = -1;
    const char* error_message = nullptr;
    int result;

    result = ebpf_program_load(
        file_name, BPF_PROG_TYPE_UNSPEC, execution_type, &unique_test_sample_ebpf_object, &program_fd, &error_message);

    if (error_message) {
        printf("ebpf_program_load failed with %s\n", error_message);
        ebpf_free((void*)error_message);
    }
    REQUIRE(result == 0);

    fd_t test_map_fd = bpf_object__find_map_fd_by_name(unique_test_sample_ebpf_object.get(), "test_map");
    REQUIRE(test_map_fd > 0);

    bpf_link_ptr link;
    // Attach only to the single interface being tested.
    REQUIRE(hook.attach_link(program_fd, nullptr, 0, &link) == EBPF_SUCCESS);
    // Program should run.

    std::function<ebpf_result_t(void*, uint32_t*)> invoke =
        [&hook](_Inout_ void* context, _Out_ uint32_t* result) -> ebpf_result_t { return hook.fire(context, result); };

    // Test multiple subscriptions to the same perf buffer, to ensure that the perf buffer map will continue
    // to provide notifications to the subscriber.
    for (int i = 0; i < 3; i++) {
        perf_buffer_api_test_helper(
            test_map_fd,
            fake_app_ids,
            [&](int i) {
                std::vector<char> fake_app_id = fake_app_ids[i];
                fake_app_id.push_back('\0');
                std::string app_id = fake_app_id.data();
                uint32_t invoke_result = MAXUINT32;
                ctx->data_start = (uint8_t*)app_id.c_str();
                ctx->data_end = (uint8_t*)(app_id.c_str()) + app_id.size();
                REQUIRE(invoke(reinterpret_cast<void*>(ctx), &invoke_result) == EBPF_SUCCESS);
                REQUIRE(invoke_result == 0);
            },
            true);
    }

    hook.detach_and_close_link(&link);
    bpf_object__close(unique_test_sample_ebpf_object.release());
}

DECLARE_ALL_TEST_CASES("test-sample-perfbuffer", "[end_to_end]", test_sample_perf_buffer_test);
DECLARE_ALL_TEST_CASES("negative_perf_buffer_test", "[end_to_end]", negative_perf_buffer_test);

TEST_CASE("signature_checking", "[end_to_end]")
{
    _test_helper_end_to_end test_helper;
    _ebpf_platform_code_integrity_test_signing_enabled = false;
    test_helper.initialize();
    _ebpf_platform_code_integrity_test_signing_enabled = true;

    const char* eku_list[] = {
        EBPF_CODE_SIGNING_EKU,
        EBPF_WINDOWS_COMPONENT_EKU,
    };
    // Thumbprint for "Microsoft Flighting Root 2014" certificate.
    const char* test_signed_root_certificate_thumbprint = "f8db7e1c16f1ffd4aaad4aad8dff0f2445184aeb";
    // Thumbprint for "Microsoft Root Certificate Authority 2010" certificate.
    const char* production_signed_root_certificate_thumbprint = "3b1efd3a66ea28b16697394703a72ca340a05bd5";
    const char* issuer = "US, Washington, Redmond, Microsoft Corporation, Microsoft Windows";

    std::wstring test_file = L"%windir%\\system32\\drivers\\tcpip.sys";

    // Expand environment variables in the file name.
    wchar_t expanded_path[MAX_PATH];
    REQUIRE(ExpandEnvironmentStringsW(test_file.c_str(), expanded_path, MAX_PATH) > 0);

    ebpf_result result = ebpf_verify_sys_file_signature(
        expanded_path, issuer, production_signed_root_certificate_thumbprint, 0, eku_list);
    if (result != EBPF_SUCCESS) {
        result =
            ebpf_verify_sys_file_signature(expanded_path, issuer, test_signed_root_certificate_thumbprint, 0, eku_list);
    }
    REQUIRE(result == EBPF_SUCCESS);
}

TEST_CASE("signature_checking_negative", "[end_to_end]")
{
    _test_helper_end_to_end test_helper;
    _ebpf_platform_code_integrity_test_signing_enabled = false;
    test_helper.initialize();
    _ebpf_platform_code_integrity_test_signing_enabled = true;

    const char* eku_list[] = {
        EBPF_CODE_SIGNING_EKU,
        EBPF_VERIFICATION_EKU,
    };
    const char* subject = EBPF_REQUIRED_SUBJECT;
    const char* root_thumbprint = EBPF_REQUIRED_ROOT_CERTIFICATE_THUMBPRINT;

    std::wstring test_file = L"%windir%\\system32\\drivers\\tcpip.sys";

    // Expand environment variables in the file name.
    wchar_t expanded_path[MAX_PATH];
    REQUIRE(ExpandEnvironmentStringsW(test_file.c_str(), expanded_path, MAX_PATH) > 0);

    REQUIRE(ebpf_verify_sys_file_signature(expanded_path, subject, root_thumbprint, 0, eku_list) != EBPF_SUCCESS);
}

/**
 * @brief This test validates a pattern of synchronized updates to a map. There are two maps:
 * map_1 and map_2. map_1 is a hash map that points to a value in map_2, creating a dependency between the two maps.
 * Removing entries from map_2 requires that all programs that may be using the old value in map_1
 * have completed before the entry in map_2 can be safely removed, which is ensured by the ebpf_program_synchronize API.
 *
 * @param[in] execution_type The execution type for the eBPF program (JIT, Interpreter, or Native).
 */
static void
test_map_synchronized_update(ebpf_execution_type_t execution_type)
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();

    const char* error_message = nullptr;
    int result;
    bpf_object_ptr unique_object;
    fd_t program_fd;

    program_info_provider_t sample_program_info;
    REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);

    const char* file_name =
        (execution_type == EBPF_EXECUTION_NATIVE ? "map_synchronized_update_um.dll" : "map_synchronized_update.o");

    // Load eBPF program.
    result =
        ebpf_program_load(file_name, BPF_PROG_TYPE_UNSPEC, execution_type, &unique_object, &program_fd, &error_message);

    if (error_message) {
        printf("ebpf_program_load failed with %s\n", error_message);
        ebpf_free((void*)error_message);
    }
    REQUIRE(result == 0);

    fd_t map_1_fd = bpf_object__find_map_fd_by_name(unique_object.get(), "map_1");
    REQUIRE(map_1_fd > 0);

    fd_t map_2_fd = bpf_object__find_map_fd_by_name(unique_object.get(), "map_2");
    REQUIRE(map_2_fd > 0);

    fd_t failure_stats_fd = bpf_object__find_map_fd_by_name(unique_object.get(), "failure_stats");
    REQUIRE(failure_stats_fd > 0);

    // Initialize the maps.
    uint32_t zero_key = 0;
    uint32_t value_1 = 0;
    uint32_t value_2 = 1;

    // Insert the initial values into the maps.
    REQUIRE(bpf_map_update_elem(map_1_fd, &zero_key, &value_1, 0) == 0);
    REQUIRE(bpf_map_update_elem(map_2_fd, &value_1, &value_2, 0) == 0);

    int bpf_prog_test_run_opt_return_value = 0;
    std::jthread prog_test_run_thread([&]() {
        bpf_test_run_opts opts = {};
        sample_program_context_t ctx = {};
        opts.batch_size = 64;
        opts.repeat = 1000000;
        opts.ctx_in = &ctx;
        opts.ctx_size_in = sizeof(sample_program_context_t);
        opts.ctx_out = &ctx;
        opts.ctx_size_out = sizeof(sample_program_context_t);
        bpf_prog_test_run_opt_return_value = bpf_prog_test_run_opts(program_fd, &opts);
    });

    // Replace entry in map_2 with a new value.
    for (uint32_t i = 0; i < 10000; i++) {
        uint32_t old_value1 = i;
        uint32_t new_value_1 = i + 1;
        uint32_t new_value_2 = i + 2;

        // Insert the new values into map_2.
        REQUIRE(bpf_map_update_elem(map_2_fd, &new_value_1, &new_value_2, 0) == 0);

        // Update the value in map_1 to point to the new value.
        REQUIRE(bpf_map_update_elem(map_1_fd, &zero_key, &new_value_1, 0) == 0);

        // Wait for any already executing programs to finish.
        REQUIRE(ebpf_program_synchronize() == EBPF_SUCCESS);

        // Remove the old value from map_2.
        // If any programs are still running on the old value, this will increment the failure stats counter.
        REQUIRE(bpf_map_delete_elem(map_2_fd, &old_value1) == 0);
    }

    prog_test_run_thread.join();

    // Check the failure stats.
    uint32_t failure_count = 0;
    REQUIRE(bpf_map_lookup_elem(failure_stats_fd, &zero_key, &failure_count) == 0);
    REQUIRE(failure_count == 0);

    bpf_object__close(unique_object.release());
}

DECLARE_ALL_TEST_CASES("test_map_synchronized_update", "[end_to_end]", test_map_synchronized_update);

/**
 * @brief This test verifies that reference from outer map to inner map is maintained
 * even when the inner map FD is closed. Also, when the outer map FD is closed, the inner
 * map reference is released.
 */
TEMPLATE_TEST_CASE("map_of_maps_user_reference", "[libbpf]", MAP_OF_MAPS_TYPES)
{
    constexpr bpf_map_type map_type = TestType::value;
    _test_helper_end_to_end test_helper;
    test_helper.initialize();
    const int num_inner_maps = 5;
    fd_t inner_map_fds[num_inner_maps];
    uint32_t map_id = 0;

    for (int i = 0; i < num_inner_maps; ++i) {
        std::string name = "inner_map" + std::to_string(i + 1);
        inner_map_fds[i] =
            bpf_map_create(BPF_MAP_TYPE_ARRAY, name.c_str(), sizeof(uint32_t), sizeof(uint32_t), 1, nullptr);
        REQUIRE(inner_map_fds[i] > 0);
    }

    // Create outer map with the inner map handle in options.
    bpf_map_create_opts opts = {.inner_map_fd = (uint32_t)inner_map_fds[0]};
    fd_t outer_map_fd =
        bpf_map_create(map_type, "outer_map", sizeof(uint32_t), sizeof(fd_t), 2 * num_inner_maps, &opts);
    REQUIRE(outer_map_fd > 0);

    // Close outer map FD so that it is deleted. Validates that empty outer map is deleted.
    Platform::_close(outer_map_fd);

    // Create outer map again with the inner map handle in options.
    opts = {.inner_map_fd = (uint32_t)inner_map_fds[0]};
    outer_map_fd = bpf_map_create(map_type, "outer_map", sizeof(uint32_t), sizeof(fd_t), 2 * num_inner_maps, &opts);
    REQUIRE(outer_map_fd > 0);

    // Insert all inner maps in outer map.
    for (int i = 0; i < num_inner_maps; ++i) {
        uint32_t key = i;
        uint32_t result = bpf_map_update_elem(outer_map_fd, &key, &inner_map_fds[i], 0);
        REQUIRE(result == ERROR_SUCCESS);
    }

    // For each inner map, add a value to it.
    for (int i = 0; i < num_inner_maps; ++i) {
        uint32_t key = 0;
        uint32_t value = 100 + i;
        uint32_t result = bpf_map_update_elem(inner_map_fds[i], &key, &value, 0);
        REQUIRE(result == ERROR_SUCCESS);
    }

    // Close FDs for the inner maps. The maps should still exist and can be queried from the outer map.
    for (int i = 0; i < num_inner_maps; ++i) {
        Platform::_close(inner_map_fds[i]);
    }

    // For each inner map, get the inner map ID from outer map and query the value from it.
    for (int i = 0; i < num_inner_maps; ++i) {
        uint32_t key = i;
        uint32_t inner_map_id = 0;
        uint32_t result = bpf_map_lookup_elem(outer_map_fd, &key, &inner_map_id);
        REQUIRE(result == 0);
        REQUIRE(inner_map_id > 0);
        fd_t inner_map_fd = bpf_map_get_fd_by_id(inner_map_id);
        REQUIRE(inner_map_fd > 0);
        // Query value from inner_map
        key = 0;
        uint32_t value = 0;
        result = bpf_map_lookup_elem(inner_map_fd, &key, &value);
        REQUIRE(result == ERROR_SUCCESS);
        REQUIRE(value == static_cast<uint32_t>(100 + i));
        Platform::_close(inner_map_fd);
    }

    Platform::_close(outer_map_fd);

    // Now all the maps should be closed.
    REQUIRE(bpf_map_get_next_id(0, &map_id) < 0);
}

/**
 * @brief This function tests that reference from prog array map to programs is maintained
 * even when the program FD is closed. Also, when the outer map FD is closed, the program
 * references are also released.
 *
 * @param execution_type The type of execution for the eBPF programs.
 */
void
_test_prog_array_map_user_reference(ebpf_execution_type_t execution_type)
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();

    const char* error_message = nullptr;
    int result;
    bpf_object_ptr unique_object;
    bpf_link_ptr link;
    fd_t program_fd;

    program_info_provider_t sample_program_info;
    REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);

    const char* file_name =
        (execution_type == EBPF_EXECUTION_NATIVE ? "tail_call_multiple_um.dll" : "tail_call_multiple.o");
    result =
        ebpf_program_load(file_name, BPF_PROG_TYPE_UNSPEC, execution_type, &unique_object, &program_fd, &error_message);

    if (error_message) {
        printf("ebpf_program_load failed with %s\n", error_message);
        ebpf_free((void*)error_message);
    }
    REQUIRE(result == 0);

    // Create a new prog_array_map with 3 entries.
    fd_t prog_array_map_fd =
        bpf_map_create(BPF_MAP_TYPE_PROG_ARRAY, "prog_array_map", sizeof(uint32_t), sizeof(fd_t), 3, nullptr);
    REQUIRE(prog_array_map_fd > 0);

    // Get FDs for the three programs.
    fd_t program0_fd = bpf_program__fd(bpf_object__find_program_by_name(unique_object.get(), "caller"));
    REQUIRE(program0_fd > 0);

    fd_t program1_fd = bpf_program__fd(bpf_object__find_program_by_name(unique_object.get(), "callee0"));
    REQUIRE(program1_fd > 0);

    fd_t program2_fd = bpf_program__fd(bpf_object__find_program_by_name(unique_object.get(), "callee1"));
    REQUIRE(program2_fd > 0);

    // Insert the program FDs into the prog_array_map.
    uint32_t index = 0;
    REQUIRE(bpf_map_update_elem(prog_array_map_fd, &index, &program0_fd, 0) == 0);
    index = 1;
    REQUIRE(bpf_map_update_elem(prog_array_map_fd, &index, &program1_fd, 0) == 0);
    index = 2;
    REQUIRE(bpf_map_update_elem(prog_array_map_fd, &index, &program2_fd, 0) == 0);

    // Close the program FDs. The programs should still exist and can be queried from the prog_array_map.
    bpf_object__close(unique_object.release());

    // Create an array of program FDs and get the program FDs from the prog_array_map in a loop.
    fd_t program_fds[3];
    for (uint32_t i = 0; i < 3; i++) {
        uint32_t program_id = 0;
        result = bpf_map_lookup_elem(prog_array_map_fd, &i, &program_id);

        REQUIRE(result == 0);
        REQUIRE(program_id > 0);
        program_fds[i] = bpf_prog_get_fd_by_id(program_id);
        REQUIRE(program_fds[i] > 0);
    }

    // Query object info for each program.
    for (uint32_t i = 0; i < 3; i++) {
        bpf_prog_info program_info = {};
        uint32_t program_info_size = sizeof(program_info);
        REQUIRE(bpf_obj_get_info_by_fd(program_fds[i], &program_info, &program_info_size) == 0);
    }

    // Close the program FDs, followed by the prog_array_map FD.
    for (uint32_t i = 0; i < 3; i++) {
        Platform::_close(program_fds[i]);
    }
    Platform::_close(prog_array_map_fd);

    // All programs and maps should be closed now.
    uint32_t start_id = 0;
    REQUIRE(bpf_map_get_next_id(0, &start_id) < 0);
    REQUIRE(bpf_prog_get_next_id(0, &start_id) < 0);
}

TEST_CASE("ebpf_api_get_data_section", "[end_to_end]")
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();

    // Test with PE files that exist (from the build output).
    const char* pe_file_path = "map.sys";
    std::vector<uint8_t> data;
    size_t data_size = 0;
    ebpf_result_t result;

    // Test 1: Valid PE file with existing section (should return EBPF_SUCCESS with the size > 0).
    result = ebpf_api_get_data_section(pe_file_path, "hash", nullptr, &data_size);
    REQUIRE(result == EBPF_SUCCESS);
    REQUIRE(data_size > 0);

    // Allocate buffer and get the data.
    data.resize(data_size);
    size_t buffer_size = data_size;
    result = ebpf_api_get_data_section(pe_file_path, "hash", data.data(), &buffer_size);
    REQUIRE(result == EBPF_SUCCESS);
    REQUIRE(buffer_size == data_size);

    // Test 2: Invalid file path (should return EBPF_INVALID_OBJECT).
    result = ebpf_api_get_data_section("nonexistent_file.sys", "hash", nullptr, &data_size);
    REQUIRE(result == EBPF_INVALID_OBJECT);

    // Test 3: Try another PE file with nonexistent section.
    const char* pe_file_path2 = "ebpfcore.sys";
    result = ebpf_api_get_data_section(pe_file_path2, "hash", nullptr, &data_size);
    REQUIRE(result == EBPF_OBJECT_NOT_FOUND);

    // Test 4: Valid ELF file with valid section.
    const char* elf_file_path = "map.o";
    result = ebpf_api_get_data_section(elf_file_path, "maps", nullptr, &data_size);
    REQUIRE(result == EBPF_SUCCESS);

    // Allocate buffer and get the data.
    data.resize(data_size);
    buffer_size = data_size;
    result = ebpf_api_get_data_section(elf_file_path, "maps", data.data(), &buffer_size);
    REQUIRE(result == EBPF_SUCCESS);
    REQUIRE(buffer_size == data_size);

    // Test 5: Valid ELF file with nonexistent section.
    result = ebpf_api_get_data_section(elf_file_path, "nonexistent_section", nullptr, &data_size);
    REQUIRE(result == EBPF_OBJECT_NOT_FOUND);

    // Test 6: Invalid ELF file path.
    result = ebpf_api_get_data_section("nonexistent_file.o", "maps", nullptr, &data_size);
    REQUIRE(result == EBPF_INVALID_OBJECT);

    // Test 7: Input buffer too small (ELF).
    result = ebpf_api_get_data_section(elf_file_path, "maps", nullptr, &data_size);
    REQUIRE(result == EBPF_SUCCESS);

    data.resize(data_size - 1); // Intentionally make buffer smaller.
    buffer_size = data_size - 1;
    result = ebpf_api_get_data_section(elf_file_path, "maps", data.data(), &buffer_size);
    REQUIRE(result == EBPF_INSUFFICIENT_BUFFER);

    // Test 8: Input buffer too small (PE).
    result = ebpf_api_get_data_section(pe_file_path, "hash", nullptr, &data_size);
    REQUIRE(result == EBPF_SUCCESS);
    data.resize(data_size - 1); // Intentionally make buffer smaller.
    buffer_size = data_size - 1;
    result = ebpf_api_get_data_section(pe_file_path, "hash", data.data(), &buffer_size);
    REQUIRE(result == EBPF_INSUFFICIENT_BUFFER);
}

DECLARE_JIT_TEST_CASES(
    "prog_array_map_user_reference", "[end_to_end][user_reference]", _test_prog_array_map_user_reference);

// This test validates custom map user APIs.
void
_test_custom_maps_user_apis(
    ebpf_map_type_t map_type, bool object_map, bool register_crud_apis, bool use_postprocess_delete)
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();
    uint32_t map_size = 10;
    int result;

    REQUIRE(map_type == BPF_MAP_TYPE_SAMPLE_HASH_MAP);

    single_instance_hook_t hook(EBPF_PROGRAM_TYPE_SAMPLE, EBPF_ATTACH_TYPE_SAMPLE);
    REQUIRE(hook.initialize() == EBPF_SUCCESS);
    program_info_provider_t sample_program_info;

    {
        // Try to create custom map without initializing the map provider.
        // This should fail.
        fd_t invalid_map_fd =
            bpf_map_create(map_type, "invalid_map", sizeof(uint32_t), sizeof(uint32_t), map_size, nullptr);
        REQUIRE(invalid_map_fd < 0);
    }

    // Create a map with invalid map types. This should fail.
    fd_t invalid_map_fd =
        bpf_map_create(BPF_MAP_TYPE_MAX, "invalid_map", sizeof(uint32_t), sizeof(uint32_t), map_size, nullptr);
    REQUIRE(invalid_map_fd < 0);

    REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);
    test_sample_map_provider_t sample_map_provider;
    REQUIRE(
        sample_map_provider.initialize(map_type, object_map, register_crud_apis, use_postprocess_delete) ==
        EBPF_SUCCESS);

    fd_t custom_map_fd = bpf_map_create(map_type, "custom_map", sizeof(uint32_t), sizeof(uint32_t), map_size, nullptr);
    if (object_map && !register_crud_apis) {
        // If it's an object map without CRUD APIs, the map creation should fail.
        REQUIRE(custom_map_fd < 0);
        return;
    } else {
        REQUIRE(custom_map_fd > 0);
    }

    auto require_and_close = [](bool condition, fd_t fd) {
        if (condition == false) {
            Platform::_close(fd);
        }
        REQUIRE(condition);
    };

    // Add entries up to the map size.
    for (uint32_t i = 0; i < map_size; i++) {
        uint32_t key = i;
        uint32_t value = i + 100;
        result = bpf_map_update_elem(custom_map_fd, &key, &value, 0);
        require_and_close((result == 0), custom_map_fd);
    }
    // Try updating an element beyond the current map size.
    {
        uint32_t key = map_size + 10;
        uint32_t value = 999;
        result = bpf_map_update_elem(custom_map_fd, &key, &value, 0);
        require_and_close((result != 0), custom_map_fd);
    }

    // Look up elements and validate values.
    for (uint32_t i = 0; i < map_size; i++) {
        uint32_t key = i;
        uint32_t value = 0;
        result = bpf_map_lookup_elem(custom_map_fd, &key, &value);
        require_and_close((result == 0), custom_map_fd);
        require_and_close((value == i + 100), custom_map_fd);
    }

    // Look up an invalid key.
    {
        uint32_t key = map_size + 20;
        uint32_t value = 0;
        result = bpf_map_lookup_elem(custom_map_fd, &key, &value);
        require_and_close((result != 0), custom_map_fd);
    }

    // Update elements and validate updated values.
    for (uint32_t i = 0; i < map_size; i++) {
        uint32_t key = i;
        uint32_t value = i + 200;
        result = bpf_map_update_elem(custom_map_fd, &key, &value, 0);
        require_and_close((result == 0), custom_map_fd);
    }
    for (uint32_t i = 0; i < map_size; i++) {
        uint32_t key = i;
        uint32_t value = 0;
        result = bpf_map_lookup_elem(custom_map_fd, &key, &value);
        require_and_close((result == 0), custom_map_fd);
        require_and_close((value == i + 200), custom_map_fd);
    }

    // Delete all elements.
    for (uint32_t i = 0; i < map_size; i++) {
        uint32_t key = i;
        result = bpf_map_delete_elem(custom_map_fd, &key);
        require_and_close((result == 0), custom_map_fd);
    }

    // Validate deleted elements are no longer present.
    for (uint32_t i = 0; i < map_size; i++) {
        uint32_t key = i;
        uint32_t value = 0;
        result = bpf_map_lookup_elem(custom_map_fd, &key, &value);
        require_and_close((result != 0), custom_map_fd);
    }

    // Re-insert the elements.
    for (uint32_t i = 0; i < map_size; i++) {
        uint32_t key = i;
        uint32_t value = i + 100;
        result = bpf_map_update_elem(custom_map_fd, &key, &value, 0);
        require_and_close((result == 0), custom_map_fd);
    }

    // Look up and delete elements using bpf_map_lookup_and_delete_elem, and validate values.
    for (uint32_t i = 0; i < map_size; i++) {
        uint32_t key = i;
        uint32_t value = 0;
        result = bpf_map_lookup_and_delete_elem(custom_map_fd, &key, &value);
        require_and_close((result == 0), custom_map_fd);
        require_and_close((value == i + 100), custom_map_fd);
    }

    // Re-insert the elements again for next tests.
    for (uint32_t i = 0; i < map_size; i++) {
        uint32_t key = i;
        uint32_t value = i + 100;
        result = bpf_map_update_elem(custom_map_fd, &key, &value, 0);
        require_and_close((result == 0), custom_map_fd);
    }

    // Test bpf_map_get_next_key on custom map.
    uint32_t next_key = 0;
    uint32_t count = 0;
    uint32_t* prev_key = nullptr;

    // Iterate through all keys in the map.
    prev_key = nullptr;
    count = 0;
    while (bpf_map_get_next_key(custom_map_fd, prev_key, &next_key) == 0) {
        count++;
        prev_key = &next_key;
    }
    // Should have iterated through all map_size entries.
    require_and_close((count == map_size), custom_map_fd);

    // Test bpf_map_update_batch on custom map.
    {
        // Clear the map first for batch testing.
        for (uint32_t i = 0; i < map_size; i++) {
            uint32_t key = i;
            result = bpf_map_delete_elem(custom_map_fd, &key);
            require_and_close((result == 0), custom_map_fd);
        }

        // Prepare batch data.
        std::vector<uint32_t> batch_keys(map_size);
        std::vector<uint32_t> batch_values(map_size);
        for (uint32_t i = 0; i < map_size; i++) {
            batch_keys[i] = i;
            batch_values[i] = i + 500; // Different values to distinguish from previous tests
        }

        // Test batch update.
        bpf_map_batch_opts opts = {};
        uint32_t batch_count = map_size;
        result = bpf_map_update_batch(custom_map_fd, batch_keys.data(), batch_values.data(), &batch_count, &opts);
        require_and_close((result == 0), custom_map_fd);
        require_and_close((batch_count == map_size), custom_map_fd);

        // Validate batch updated values.
        for (uint32_t i = 0; i < map_size; i++) {
            uint32_t key = i;
            uint32_t value = 0;
            result = bpf_map_lookup_elem(custom_map_fd, &key, &value);
            require_and_close((result == 0), custom_map_fd);
            require_and_close((value == i + 500), custom_map_fd);
        }

        // Test batch update with BPF_NOEXIST flag on existing keys (should fail).
        opts.elem_flags = BPF_NOEXIST;
        batch_count = map_size;
        for (uint32_t i = 0; i < map_size; i++) {
            batch_values[i] = i + 600; // New values
        }
        result = bpf_map_update_batch(custom_map_fd, batch_keys.data(), batch_values.data(), &batch_count, &opts);
        require_and_close((result != 0), custom_map_fd); // Should fail due to existing keys

        // Test batch update with BPF_EXIST flag on existing keys (should succeed).
        opts.elem_flags = BPF_EXIST;
        batch_count = map_size;
        result = bpf_map_update_batch(custom_map_fd, batch_keys.data(), batch_values.data(), &batch_count, &opts);
        require_and_close((result == 0), custom_map_fd);
        require_and_close((batch_count == map_size), custom_map_fd);

        // Validate updated values.
        for (uint32_t i = 0; i < map_size; i++) {
            uint32_t key = i;
            uint32_t value = 0;
            result = bpf_map_lookup_elem(custom_map_fd, &key, &value);
            require_and_close((result == 0), custom_map_fd);
            require_and_close((value == i + 600), custom_map_fd);
        }
    }

    // Test bpf_map_delete_batch on custom map.
    {
        // Prepare data for delete batch test (map should still have data from previous test).
        std::vector<uint32_t> delete_keys(map_size / 2); // Delete half the entries.
        for (uint32_t i = 0; i < map_size / 2; i++) {
            delete_keys[i] = i;
        }

        // Test batch delete.
        bpf_map_batch_opts delete_opts = {};
        uint32_t delete_count = map_size / 2;
        result = bpf_map_delete_batch(custom_map_fd, delete_keys.data(), &delete_count, &delete_opts);
        require_and_close((result == 0), custom_map_fd);
        require_and_close((delete_count == map_size / 2), custom_map_fd);

        // Validate that deleted keys are no longer present, but remaining keys still exist.
        for (uint32_t i = 0; i < map_size; i++) {
            uint32_t key = i;
            uint32_t value = 0;
            result = bpf_map_lookup_elem(custom_map_fd, &key, &value);
            if (i < map_size / 2) {
                // For hash maps, lookup fails after deletion.
                require_and_close((result != 0), custom_map_fd);
            } else {
                // Remaining keys should still exist with their values.
                require_and_close((result == 0), custom_map_fd);
                require_and_close((value == i + 600), custom_map_fd);
            }
        }
    }

    // Test bpf_map_lookup_and_delete_batch on custom map.
    {
        // Re-populate the map with fresh data for lookup_and_delete test.
        for (uint32_t i = 0; i < map_size; i++) {
            uint32_t key = i;
            uint32_t value = i + 700; // New values to distinguish from previous tests.
            result = bpf_map_update_elem(custom_map_fd, &key, &value, 0);
            require_and_close((result == 0), custom_map_fd);
        }

        // Prepare data for lookup and delete batch.
        std::vector<uint32_t> lookup_delete_keys(map_size);
        std::vector<uint32_t> lookup_delete_values(map_size);
        void* in_batch = nullptr;  // Start from beginning
        void* out_batch = nullptr; // Not used for iteration

        // Test batch lookup and delete.
        bpf_map_batch_opts lookup_delete_opts = {};
        uint32_t lookup_delete_count = map_size;
        result = bpf_map_lookup_and_delete_batch(
            custom_map_fd,
            in_batch,
            out_batch,
            lookup_delete_keys.data(),
            lookup_delete_values.data(),
            &lookup_delete_count,
            &lookup_delete_opts);

        // bpf_map_lookup_and_delete_batch is not supported on custom maps.
        // This should fail with EBPF_NOT_SUPPORTED.
        require_and_close((result != 0), custom_map_fd);
    }

    // Clean up.
    Platform::_close(custom_map_fd);
}

TEST_CASE("custom_maps_user_apis", "[custom_maps]")
{
    // object_map = true, register_crud_apis = true, use_postprocess_delete = true
    _test_custom_maps_user_apis(BPF_MAP_TYPE_SAMPLE_HASH_MAP, true, true, true);
    // object_map = true, register_crud_apis = true, use_postprocess_delete = false
    _test_custom_maps_user_apis(BPF_MAP_TYPE_SAMPLE_HASH_MAP, true, true, false);
    // object_map = true, register_crud_apis = false, use_postprocess_delete = true
    _test_custom_maps_user_apis(BPF_MAP_TYPE_SAMPLE_HASH_MAP, true, false, true);
    // object_map = true, register_crud_apis = false, use_postprocess_delete = false
    _test_custom_maps_user_apis(BPF_MAP_TYPE_SAMPLE_HASH_MAP, true, false, false);
    // object_map = false, register_crud_apis = true, use_postprocess_delete = true
    _test_custom_maps_user_apis(BPF_MAP_TYPE_SAMPLE_HASH_MAP, false, true, true);
    // object_map = false, register_crud_apis = true, use_postprocess_delete = false
    _test_custom_maps_user_apis(BPF_MAP_TYPE_SAMPLE_HASH_MAP, false, true, false);
    // object_map = false, register_crud_apis = false, use_postprocess_delete = true
    _test_custom_maps_user_apis(BPF_MAP_TYPE_SAMPLE_HASH_MAP, false, false, true);
    // object_map = false, register_crud_apis = false, use_postprocess_delete = false
    _test_custom_maps_user_apis(BPF_MAP_TYPE_SAMPLE_HASH_MAP, false, false, false);
}

TEST_CASE("custom_maps_invalid_map_type", "[custom_maps]")
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();

    program_info_provider_t sample_program_info;
    REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);

    test_sample_map_provider_t sample_map_provider_unregistered;
    REQUIRE(
        sample_map_provider_unregistered.initialize(BPF_MAP_TYPE_SAMPLE_HASH_MAP_UNREGISTERED, false) == EBPF_SUCCESS);

    // Try to create map of unregistered custom map type. This should fail.
    fd_t invalid_map_fd = bpf_map_create(
        (enum bpf_map_type)BPF_MAP_TYPE_SAMPLE_HASH_MAP_UNREGISTERED,
        "invalid_map",
        sizeof(uint32_t),
        sizeof(uint32_t),
        10,
        nullptr);
    REQUIRE(invalid_map_fd < 0);
}

static void
_test_custom_maps_user_apis_negative(bool use_postprocess_delete)
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();
    ebpf_result result;

    program_info_provider_t sample_program_info;
    REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);

    test_sample_map_provider_t sample_map_provider;
    REQUIRE(
        sample_map_provider.initialize(BPF_MAP_TYPE_SAMPLE_HASH_MAP, false, true, use_postprocess_delete) ==
        EBPF_SUCCESS);

    // 1. Create a custom map.
    fd_t custom_map_fd =
        bpf_map_create(BPF_MAP_TYPE_SAMPLE_HASH_MAP, "custom_map", sizeof(uint32_t), sizeof(uint32_t), 10, nullptr);
    REQUIRE(custom_map_fd > 0);

    // 2. Invoke test_ioctl_map_write for the map. This should fail.
    ebpf_handle_t map_handle = (ebpf_handle_t)Platform::_get_osfhandle(custom_map_fd);
    uint32_t data = 42;
    REQUIRE(test_ioctl_map_write(map_handle, &data, sizeof(data)) != EBPF_SUCCESS);

    // Test ebpf_map_set_wait_handle API. This should fail.
    {
        // Create wait handle for notifications.
        HANDLE wait_handle = CreateEvent(nullptr, false, false, nullptr);
        REQUIRE(wait_handle != NULL);

        // Set map wait handle. This should fail.
        result = ebpf_map_set_wait_handle(custom_map_fd, 0, (ebpf_handle_t)wait_handle);
        REQUIRE(result != EBPF_SUCCESS);

        CloseHandle(wait_handle);
    }

    // Test ebpf_map_update_element_with_handle API. This should fail for custom maps.
    {
        // Create a new array map.
        fd_t array_map_fd =
            bpf_map_create(BPF_MAP_TYPE_ARRAY, "test_array", sizeof(uint32_t), sizeof(uint32_t), 1, nullptr);
        REQUIRE(array_map_fd > 0);

        // Get the handle from the array map fd.
        ebpf_handle_t array_map_handle = (ebpf_handle_t)Platform::_get_osfhandle(array_map_fd);

        // Try to update the custom map with the array map handle. This should fail.
        uint32_t key = 0;
        REQUIRE(
            test_ioctl_map_update_element_with_handle(map_handle, sizeof(key), (uint8_t*)&key, array_map_handle) !=
            EBPF_SUCCESS);

        Platform::_close(array_map_fd);
    }

    Platform::_close(custom_map_fd);
}

TEST_CASE("custom_maps_user_apis_negative_postprocess", "[custom_maps]") { _test_custom_maps_user_apis_negative(true); }

TEST_CASE("custom_maps_user_apis_negative_preprocess", "[custom_maps]") { _test_custom_maps_user_apis_negative(false); }

#define OPERATION_SUCCESS 1
#define OPERATION_FAILURE 0

void
_test_custom_maps_program_load_common(
    ebpf_map_type_t type, bool object_map, ebpf_execution_type_t execution_type, bool use_postprocess_delete)
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();
    bpf_object_ptr unique_object;
    int result;
    const char* error_message = nullptr;
    fd_t program_fd;
    bpf_link_ptr link;
    int iteration = 10;
    UNREFERENCED_PARAMETER(type);

    program_info_provider_t sample_program_info;
    REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);

    const char* file_name =
        (execution_type == EBPF_EXECUTION_NATIVE) ? "custom_map_basic_um.dll" : "custom_map_basic.o";

    // Try to load the program without initializing the map provider. This should fail.
    result =
        ebpf_program_load(file_name, BPF_PROG_TYPE_UNSPEC, execution_type, &unique_object, &program_fd, &error_message);
    REQUIRE(result != 0);

    // Initialize provider for SAMPLE_HASH_MAP.
    test_sample_map_provider_t sample_hash_map_provider;
    REQUIRE(
        sample_hash_map_provider.initialize(BPF_MAP_TYPE_SAMPLE_HASH_MAP, object_map, true, use_postprocess_delete) ==
        EBPF_SUCCESS);

    auto require_and_close_object = [&](bool condition) {
        if (!condition) {
            bpf_object__close(unique_object.release());
        }
        REQUIRE(condition);
    };

    // Load eBPF program.
    result =
        ebpf_program_load(file_name, BPF_PROG_TYPE_UNSPEC, execution_type, &unique_object, &program_fd, &error_message);
    if (error_message) {
        printf("ebpf_program_load failed with %s\n", error_message);
        ebpf_free((void*)error_message);
    }
    REQUIRE(result == 0);

    const char* map_name = "sample_hash_map";
    fd_t result_map_fd = bpf_object__find_map_fd_by_name(unique_object.get(), "result_map");
    require_and_close_object(result_map_fd > 0);

    fd_t result_value_map_fd = bpf_object__find_map_fd_by_name(unique_object.get(), "result_value_map");
    require_and_close_object(result_value_map_fd > 0);

    fd_t sample_map_fd = bpf_object__find_map_fd_by_name(unique_object.get(), map_name);
    require_and_close_object(sample_map_fd > 0);

    auto validate_result_map = [&](uint32_t expected_value) {
        uint32_t key = 0;
        uint32_t result_value = 0;
        require_and_close_object(bpf_map_lookup_elem(result_map_fd, &key, &result_value) == 0);
        require_and_close_object(result_value == expected_value);
    };

    auto validate_result_value_map = [&](uint32_t expected_value) {
        uint32_t key = 0;
        uint32_t result_value = 0;
        require_and_close_object(bpf_map_lookup_elem(result_value_map_fd, &key, &result_value) == 0);
        require_and_close_object(result_value == expected_value);
    };

    auto validate_sample_map_value = [&](uint32_t expected_value, bool expect_lookup_to_fail = false) {
        uint32_t key = 0;
        uint32_t map_value = 0;
        if (expect_lookup_to_fail) {
            require_and_close_object(bpf_map_lookup_elem(sample_map_fd, &key, &map_value) != 0);
            return;
        } else {
            require_and_close_object(bpf_map_lookup_elem(sample_map_fd, &key, &map_value) == 0);
            require_and_close_object(map_value == expected_value);
        }
    };

    // Set config map.
    fd_t config_map_fd = bpf_object__find_map_fd_by_name(unique_object.get(), "config_map");
    require_and_close_object(config_map_fd > 0);
    uint32_t config_key = 0;
    uint32_t config_value = 2;
    require_and_close_object((bpf_map_update_elem(config_map_fd, &config_key, &config_value, 0) == 0));

    // Set initial value in the map.
    uint32_t key = 0;
    uint32_t value = 1234;
    require_and_close_object((bpf_map_update_elem(sample_map_fd, &key, &value, 0) == 0));

    // First invoke "test_map_read_increment" program. If it is not an object map, the map value should be incremented
    // by 1 by the program for each iteration.
    bpf_test_run_opts opts = {};
    sample_program_context_t ctx = {};
    opts.batch_size = 1;
    opts.repeat = iteration;
    opts.ctx_in = &ctx;
    opts.ctx_size_in = sizeof(sample_program_context_t);
    opts.ctx_out = &ctx;
    opts.ctx_size_out = sizeof(sample_program_context_t);

    program_fd = bpf_program__fd(bpf_object__find_program_by_name(unique_object.get(), "test_map_read_increment"));
    require_and_close_object(program_fd > 0);
    result = bpf_prog_test_run_opts(program_fd, &opts);
    require_and_close_object(result == 0);

    // If it is an object map, update from BPF program is not allowed. Lookup the sample map value and validate the
    // result.
    if (object_map) {
        validate_sample_map_value(1234);
        validate_result_map(OPERATION_FAILURE);
    } else {
        validate_sample_map_value(value + iteration);
        validate_result_map(OPERATION_SUCCESS);
        value += iteration;
    }

    // Now invoke "test_map_read_helper_increment" program.
    // The map value should be incremented by 1 by the program for each iteration.
    program_fd =
        bpf_program__fd(bpf_object__find_program_by_name(unique_object.get(), "test_map_read_helper_increment"));
    require_and_close_object(program_fd > 0);
    result = bpf_prog_test_run_opts(program_fd, &opts);
    require_and_close_object(result == 0);

    // Lookup the sample map value and validate it is updated.
    if (object_map) {
        validate_sample_map_value(1234);
        validate_result_map(OPERATION_FAILURE);
    } else {
        validate_sample_map_value(value + iteration);
        validate_result_map(OPERATION_SUCCESS);
        value += iteration;
    }

    // Set iteration to 1 for the remaining tests.
    opts.repeat = 1;

    // Now invoke "test_map_read_helper_value" program, and validate the map value.
    program_fd = bpf_program__fd(bpf_object__find_program_by_name(unique_object.get(), "test_map_read_helper_value"));
    require_and_close_object(program_fd > 0);
    result = bpf_prog_test_run_opts(program_fd, &opts);
    require_and_close_object(result == 0);

    uint32_t expected_value = object_map ? 1234 : value;
    validate_result_map(OPERATION_SUCCESS);
    validate_result_value_map(expected_value);

    // Now invoke "test_map_read_helper_increment_invalid" program. Map lookup should fail in this case.
    program_fd = bpf_program__fd(
        bpf_object__find_program_by_name(unique_object.get(), "test_map_read_helper_increment_invalid"));
    require_and_close_object(program_fd > 0);
    result = bpf_prog_test_run_opts(program_fd, &opts);
    require_and_close_object(result == 0);

    // Validate that the program failed by checking the result map.
    validate_result_map(OPERATION_FAILURE);

    // Now invoke "test_map_update_element" program. The value should be set to 42.
    program_fd = bpf_program__fd(bpf_object__find_program_by_name(unique_object.get(), "test_map_update_element"));
    require_and_close_object(program_fd > 0);
    result = bpf_prog_test_run_opts(program_fd, &opts);
    require_and_close_object(result == 0);

    // Lookup the sample map value and validate it is set to 42.
    if (object_map) {
        // Update is not supported for object maps, so value should remain unchanged.
        validate_sample_map_value(1234);
        validate_result_map(OPERATION_FAILURE);
    } else {
        validate_sample_map_value(42);
        validate_result_map(OPERATION_SUCCESS);
    }

    // Now invoke "test_map_delete_element" program. The value should be deleted and set to 0.
    program_fd = bpf_program__fd(bpf_object__find_program_by_name(unique_object.get(), "test_map_delete_element"));
    require_and_close_object(program_fd > 0);
    result = bpf_prog_test_run_opts(program_fd, &opts);
    require_and_close_object(result == 0);

    // Lookup the sample map value and validate it is set to 0.
    if (object_map) {
        // Delete is not supported for object maps, so value should remain unchanged.
        validate_sample_map_value(1234);
        validate_result_map(OPERATION_FAILURE);
    } else {
        validate_sample_map_value(0, true);
        validate_result_map(OPERATION_SUCCESS);
    }

    // Set map value to 200.
    value = 200;
    require_and_close_object((bpf_map_update_elem(sample_map_fd, &key, &value, 0) == 0));

    // Invoke "test_map_find_and_delete_element" program.
    program_fd =
        bpf_program__fd(bpf_object__find_program_by_name(unique_object.get(), "test_map_find_and_delete_element"));
    require_and_close_object(program_fd > 0);
    result = bpf_prog_test_run_opts(program_fd, &opts);
    require_and_close_object(result == 0);

    // find_and_delete is supported for hash maps, validate that the value is deleted.
    if (object_map) {
        validate_sample_map_value(200);
        validate_result_map(OPERATION_FAILURE);
    } else {
        validate_sample_map_value(0, true);
        validate_result_map(OPERATION_SUCCESS);
    }

    // Invoke "test_map_push_elem" program.
    program_fd = bpf_program__fd(bpf_object__find_program_by_name(unique_object.get(), "test_map_push_elem"));
    require_and_close_object(program_fd > 0);
    result = bpf_prog_test_run_opts(program_fd, &opts);
    require_and_close_object(result == 0);

    // push_elem is not supported for hash maps, validate that the call failed.
    validate_result_map(0);

    // Invoke "test_map_pop_elem" program.
    program_fd = bpf_program__fd(bpf_object__find_program_by_name(unique_object.get(), "test_map_pop_elem"));
    require_and_close_object(program_fd > 0);
    result = bpf_prog_test_run_opts(program_fd, &opts);
    require_and_close_object(result == 0);

    // pop_elem is not supported for hash maps, validate that the call failed.
    validate_result_map(0);

    // Invoke "test_map_peek_elem" program.
    program_fd = bpf_program__fd(bpf_object__find_program_by_name(unique_object.get(), "test_map_peek_elem"));
    require_and_close_object(program_fd > 0);
    result = bpf_prog_test_run_opts(program_fd, &opts);
    require_and_close_object(result == 0);

    // peek_elem is not supported for hash maps, validate that the call failed.
    validate_result_map(0);

    bpf_object__close(unique_object.release());
}

void
_test_custom_maps_program_load(ebpf_execution_type_t execution_type)
{
    // Test all combinations of object_map and use_postprocess_delete.
    _test_custom_maps_program_load_common(BPF_MAP_TYPE_SAMPLE_HASH_MAP, true, execution_type, true);
    _test_custom_maps_program_load_common(BPF_MAP_TYPE_SAMPLE_HASH_MAP, true, execution_type, false);
    _test_custom_maps_program_load_common(BPF_MAP_TYPE_SAMPLE_HASH_MAP, false, execution_type, true);
    _test_custom_maps_program_load_common(BPF_MAP_TYPE_SAMPLE_HASH_MAP, false, execution_type, false);
}

DECLARE_ALL_TEST_CASES("custom_maps_program_load", "[end_to_end][custom_maps]", _test_custom_maps_program_load);

static void
_test_custom_maps_invalid_common(ebpf_execution_type_t execution_type, bool use_postprocess_delete)
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();
    bpf_object_ptr unique_object;
    int result;
    const char* error_message = nullptr;
    fd_t program_fd;

    program_info_provider_t sock_addr_program_info;
    REQUIRE(sock_addr_program_info.initialize(EBPF_PROGRAM_TYPE_CGROUP_SOCK_ADDR) == EBPF_SUCCESS);

    const char* file_name =
        (execution_type == EBPF_EXECUTION_NATIVE) ? "custom_map_invalid_um.dll" : "custom_map_invalid.o";

    test_sample_map_provider_t sample_map_provider;
    REQUIRE(
        sample_map_provider.initialize(BPF_MAP_TYPE_SAMPLE_HASH_MAP, true, true, use_postprocess_delete) ==
        EBPF_SUCCESS);

    // Try to load the program with invalid custom map usage.
    result =
        ebpf_program_load(file_name, BPF_PROG_TYPE_UNSPEC, execution_type, &unique_object, &program_fd, &error_message);
    if (error_message) {
        printf("ebpf_program_load failed with %s\n", error_message);
        ebpf_free((void*)error_message);
    }
    REQUIRE(result != 0);

    bpf_object__close(unique_object.release());
}

static void
_test_custom_maps_invalid(ebpf_execution_type_t execution_type)
{
    _test_custom_maps_invalid_common(execution_type, true);
    _test_custom_maps_invalid_common(execution_type, false);
}

DECLARE_ALL_TEST_CASES("custom_maps_invalid", "[end_to_end][custom_maps][!mayfail]", _test_custom_maps_invalid);

static void
_test_custom_maps_concurrent_update_and_query(bool use_postprocess_delete)
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();

    program_info_provider_t sample_program_info;
    REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);

    // Use object map (object_map = true) so the provider manages value ownership
    // (allocating/freeing heap objects on update/delete), exercising the provider callback paths.
    test_sample_map_provider_t sample_map_provider;
    REQUIRE(
        sample_map_provider.initialize(BPF_MAP_TYPE_SAMPLE_HASH_MAP, true, true, use_postprocess_delete) ==
        EBPF_SUCCESS);

    // 1. Create a custom map.
    const uint32_t map_size = 10;
    fd_t custom_map_fd = bpf_map_create(
        BPF_MAP_TYPE_SAMPLE_HASH_MAP, "concurrent_map", sizeof(uint32_t), sizeof(uint32_t), map_size, nullptr);
    REQUIRE(custom_map_fd > 0);

    // Close the map fd before REQUIRE to prevent a hang during stack unwinding.
    auto require_and_close = [](bool condition, fd_t& fd) {
        if (!condition) {
            Platform::_close(fd);
            fd = ebpf_fd_invalid;
        }
        REQUIRE(condition);
    };

    // 2. Insert entries with keys 1 and 2.
    uint32_t key1 = 1;
    uint32_t key2 = 2;
    uint32_t initial_value1 = 100;
    uint32_t initial_value2 = 200;
    require_and_close(bpf_map_update_elem(custom_map_fd, &key1, &initial_value1, 0) == 0, custom_map_fd);
    require_and_close(bpf_map_update_elem(custom_map_fd, &key2, &initial_value2, 0) == 0, custom_map_fd);

    const auto test_duration = std::chrono::seconds(10);
    const uint32_t value_range = 1000;
    std::atomic<bool> stop{false};
    std::atomic<uint32_t> errors{0};

    auto update_key1_fn = [&](uint32_t thread_id) {
        uint32_t i = 0;
        while (!stop.load(std::memory_order_relaxed)) {
            uint32_t value = 1000 + thread_id * value_range + (i % value_range);
            if (bpf_map_update_elem(custom_map_fd, &key1, &value, 0) != 0) {
                errors++;
            }
            i++;
        }
    };

    auto update_key2_fn = [&](uint32_t thread_id) {
        uint32_t i = 0;
        while (!stop.load(std::memory_order_relaxed)) {
            uint32_t value = 2000 + thread_id * value_range + (i % value_range);
            if (bpf_map_update_elem(custom_map_fd, &key2, &value, 0) != 0) {
                errors++;
            }
            i++;
        }
    };

    auto query_fn = [&]() {
        while (!stop.load(std::memory_order_relaxed)) {
            uint32_t value = 0;
            int result = bpf_map_lookup_elem(custom_map_fd, &key1, &value);
            if (result != 0) {
                errors++;
            } else if (value != initial_value1 && (value < 1000 || value >= 1000 + 2 * value_range)) {
                errors++;
            }
            result = bpf_map_lookup_elem(custom_map_fd, &key2, &value);
            if (result != 0) {
                errors++;
            } else if (value != initial_value2 && (value < 2000 || value >= 2000 + 2 * value_range)) {
                errors++;
            }
        }
    };

    std::jthread t1(update_key1_fn, 0);
    std::jthread t2(update_key1_fn, 1);
    std::jthread t3(update_key2_fn, 0);
    std::jthread t4(update_key2_fn, 1);
    std::jthread t5(query_fn);
    std::jthread t6(query_fn);

    std::this_thread::sleep_for(test_duration);
    stop.store(true);
    t1.join();
    t2.join();
    t3.join();
    t4.join();
    t5.join();
    t6.join();

    require_and_close(errors.load() == 0, custom_map_fd);

    uint32_t final_value1 = 0;
    uint32_t final_value2 = 0;
    require_and_close(bpf_map_lookup_elem(custom_map_fd, &key1, &final_value1) == 0, custom_map_fd);
    require_and_close(bpf_map_lookup_elem(custom_map_fd, &key2, &final_value2) == 0, custom_map_fd);

    Platform::_close(custom_map_fd);

    REQUIRE(final_value1 >= 1000);
    REQUIRE(final_value1 < 1000 + 2 * value_range);
    REQUIRE(final_value2 >= 2000);
    REQUIRE(final_value2 < 2000 + 2 * value_range);
}

TEST_CASE("custom_maps_concurrent_update_and_query_postprocess", "[custom_maps]")
{
    _test_custom_maps_concurrent_update_and_query(true);
}

TEST_CASE("custom_maps_concurrent_update_and_query_preprocess", "[custom_maps]")
{
    _test_custom_maps_concurrent_update_and_query(false);
}

static void
_test_custom_maps_concurrent_insert_delete_and_query(bool use_postprocess_delete)
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();

    program_info_provider_t sample_program_info;
    REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);

    auto require_and_close = [](bool condition, fd_t& fd) {
        if (!condition) {
            Platform::_close(fd);
            fd = ebpf_fd_invalid;
        }
        REQUIRE(condition);
    };

    // Use object map (object_map = true) so the provider manages value ownership.
    test_sample_map_provider_t sample_map_provider;
    REQUIRE(
        sample_map_provider.initialize(BPF_MAP_TYPE_SAMPLE_HASH_MAP, true, true, use_postprocess_delete) ==
        EBPF_SUCCESS);

    const uint32_t map_size = 512;
    const uint32_t shared_key_count = 64;
    fd_t custom_map_fd = bpf_map_create(
        BPF_MAP_TYPE_SAMPLE_HASH_MAP, "concurrent_del_map", sizeof(uint32_t), sizeof(uint32_t), map_size, nullptr);
    REQUIRE(custom_map_fd > 0);

    const auto test_duration = std::chrono::seconds(10);
    std::atomic<bool> stop{false};

    auto insert_delete_fn = [&](uint32_t thread_id) {
        uint32_t i = thread_id;
        while (!stop.load(std::memory_order_relaxed)) {
            uint32_t key = i % shared_key_count;
            uint32_t value = (thread_id << 16) | (i & 0xFFFF);
            if (bpf_map_update_elem(custom_map_fd, &key, &value, 0) == 0) {
                uint32_t lookup_value = 0;
                bpf_map_lookup_elem(custom_map_fd, &key, &lookup_value);
                bpf_map_delete_elem(custom_map_fd, &key);
            }
            i++;
        }
    };

    auto inserter_fn = [&](uint32_t thread_id) {
        uint32_t i = thread_id;
        while (!stop.load(std::memory_order_relaxed)) {
            uint32_t key = i % shared_key_count;
            uint32_t value = (thread_id << 16) | (i & 0xFFFF);
            bpf_map_update_elem(custom_map_fd, &key, &value, 0);
            i++;
        }
    };

    auto deleter_fn = [&](uint32_t thread_id) {
        uint32_t i = thread_id;
        while (!stop.load(std::memory_order_relaxed)) {
            uint32_t key = i % shared_key_count;
            bpf_map_delete_elem(custom_map_fd, &key);
            i++;
        }
    };

    auto query_fn = [&]() {
        while (!stop.load(std::memory_order_relaxed)) {
            uint32_t next_key = 0;
            uint32_t value = 0;
            int result = bpf_map_get_next_key(custom_map_fd, nullptr, &next_key);
            while (result == 0 && !stop.load(std::memory_order_relaxed)) {
                uint32_t key = next_key;
                bpf_map_lookup_elem(custom_map_fd, &key, &value);
                result = bpf_map_get_next_key(custom_map_fd, &key, &next_key);
            }
        }
    };

    std::jthread t1(insert_delete_fn, 0);
    std::jthread t2(insert_delete_fn, 1);
    std::jthread t3(insert_delete_fn, 2);
    std::jthread t4(insert_delete_fn, 3);
    std::jthread t5(inserter_fn, 0);
    std::jthread t6(inserter_fn, 1);
    std::jthread t7(deleter_fn, 0);
    std::jthread t8(deleter_fn, 1);
    std::jthread t9(query_fn);
    std::jthread t10(query_fn);

    std::this_thread::sleep_for(test_duration);
    stop.store(true);
    t1.join();
    t2.join();
    t3.join();
    t4.join();
    t5.join();
    t6.join();
    t7.join();
    t8.join();
    t9.join();
    t10.join();

    for (uint32_t k = 0; k < shared_key_count; k++) {
        bpf_map_delete_elem(custom_map_fd, &k);
    }

    uint32_t next_key = 0;
    int next_key_result = bpf_map_get_next_key(custom_map_fd, nullptr, &next_key);
    require_and_close(next_key_result < 0, custom_map_fd);

    Platform::_close(custom_map_fd);
}

TEST_CASE("custom_maps_concurrent_insert_delete_and_query_postprocess", "[custom_maps]")
{
    _test_custom_maps_concurrent_insert_delete_and_query(true);
}

TEST_CASE("custom_maps_concurrent_insert_delete_and_query_preprocess", "[custom_maps]")
{
    _test_custom_maps_concurrent_insert_delete_and_query(false);
}

TEST_CASE("multi_attach_sample_extension", "[sample_ext]")
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();

    // Create a hook provider for the sample extension.
    single_instance_hook_t hook(EBPF_PROGRAM_TYPE_SAMPLE, EBPF_ATTACH_TYPE_SAMPLE);
    REQUIRE(hook.initialize() == EBPF_SUCCESS);
    program_info_provider_t sample_program_info;
    REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);

    // Native programs must be loaded from distinct binaries.
    // Create a copy of the DLL for the second instance.
    const char* file_name1 = "test_sample_ebpf_um.dll";
    const char* file_name2 = "test_sample_ebpf_um_2.dll";
    REQUIRE(CopyFileA(file_name1, file_name2, FALSE) != 0);

    const char* error_message = nullptr;
    bpf_object_ptr object1;
    bpf_object_ptr object2;
    fd_t program_fd1;
    fd_t program_fd2;

    int result = ebpf_program_load(
        file_name1, BPF_PROG_TYPE_UNSPEC, EBPF_EXECUTION_NATIVE, &object1, &program_fd1, &error_message);
    if (error_message) {
        printf("ebpf_program_load failed with %s\n", error_message);
        ebpf_free((void*)error_message);
        error_message = nullptr;
    }
    REQUIRE(result == 0);

    result = ebpf_program_load(
        file_name2, BPF_PROG_TYPE_UNSPEC, EBPF_EXECUTION_NATIVE, &object2, &program_fd2, &error_message);
    if (error_message) {
        printf("ebpf_program_load failed with %s\n", error_message);
        ebpf_free((void*)error_message);
        error_message = nullptr;
    }
    REQUIRE(result == 0);

    // Populate test_map for program 1: key 0 = "rainy", key 1 = "sunny".
    const int VALUE_SIZE = 32;
    fd_t map_fd1 = bpf_object__find_map_fd_by_name(object1.get(), "test_map");
    REQUIRE(map_fd1 > 0);
    uint8_t value_buf[VALUE_SIZE] = {};
    uint32_t key = 0;
    memcpy(value_buf, "rainy", 5);
    REQUIRE(bpf_map_update_elem(map_fd1, &key, value_buf, EBPF_ANY) == EBPF_SUCCESS);
    key = 1;
    memset(value_buf, 0, VALUE_SIZE);
    memcpy(value_buf, "sunny", 5);
    REQUIRE(bpf_map_update_elem(map_fd1, &key, value_buf, EBPF_ANY) == EBPF_SUCCESS);

    // Populate test_map for program 2: key 0 = "frowny", key 1 = "smiley".
    fd_t map_fd2 = bpf_object__find_map_fd_by_name(object2.get(), "test_map");
    REQUIRE(map_fd2 > 0);
    key = 0;
    memset(value_buf, 0, VALUE_SIZE);
    memcpy(value_buf, "frowny", 6);
    REQUIRE(bpf_map_update_elem(map_fd2, &key, value_buf, EBPF_ANY) == EBPF_SUCCESS);
    key = 1;
    memset(value_buf, 0, VALUE_SIZE);
    memcpy(value_buf, "smiley", 6);
    REQUIRE(bpf_map_update_elem(map_fd2, &key, value_buf, EBPF_ANY) == EBPF_SUCCESS);

    // Attach program 1 with attach_data 0.
    uint8_t attach_data0 = 0;
    bpf_program* prog1 = bpf_object__find_program_by_name(object1.get(), "test_program_entry");
    REQUIRE(prog1 != nullptr);
    REQUIRE(hook.attach(prog1, &attach_data0, sizeof(attach_data0)) == EBPF_SUCCESS);

    // Attach program 2 with attach_data 1.
    uint8_t attach_data1 = 1;
    bpf_program* prog2 = bpf_object__find_program_by_name(object2.get(), "test_program_entry");
    REQUIRE(prog2 != nullptr);
    REQUIRE(hook.attach(prog2, &attach_data1, sizeof(attach_data1)) == EBPF_SUCCESS);

    // Fire program 1 — context data contains "rainy", expect replaced with "sunny".
    uint8_t context_data1[VALUE_SIZE] = {};
    memcpy(context_data1, "rainy", 5);
    sample_program_context_header_t header1{};
    sample_program_context_t* ctx1 = &header1.context;
    ctx1->data_start = context_data1;
    ctx1->data_end = context_data1 + VALUE_SIZE;
    uint32_t hook_result = 0;
    REQUIRE(hook.fire(&attach_data0, sizeof(attach_data0), ctx1, &hook_result) == EBPF_SUCCESS);
    REQUIRE(hook_result == 42);
    REQUIRE(memcmp(context_data1, "sunny", 5) == 0);

    // Fire program 2 — context data contains "frowny", expect replaced with "smiley".
    uint8_t context_data2[VALUE_SIZE] = {};
    memcpy(context_data2, "frowny", 6);
    sample_program_context_header_t header2{};
    sample_program_context_t* ctx2 = &header2.context;
    ctx2->data_start = context_data2;
    ctx2->data_end = context_data2 + VALUE_SIZE;
    hook_result = 0;
    REQUIRE(hook.fire(&attach_data1, sizeof(attach_data1), ctx2, &hook_result) == EBPF_SUCCESS);
    REQUIRE(hook_result == 42);
    REQUIRE(memcmp(context_data2, "smiley", 6) == 0);

    // Verify that an unoccupied attach_data fails.
    uint8_t attach_data2 = 2;
    REQUIRE(hook.fire(&attach_data2, sizeof(attach_data2), ctx1, &hook_result) == EBPF_KEY_NOT_FOUND);

    // Detach and close.
    (void)hook.detach(program_fd1, &attach_data0, sizeof(attach_data0));
    (void)hook.detach(program_fd2, &attach_data1, sizeof(attach_data1));

    bpf_object__close(object1.release());
    bpf_object__close(object2.release());

    // Clean up the copy.
    DeleteFileA(file_name2);
}

TEST_CASE("multi_attach_fire_detach_race", "[sample_ext]")
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();

    single_instance_hook_t hook(EBPF_PROGRAM_TYPE_SAMPLE, EBPF_ATTACH_TYPE_SAMPLE);
    REQUIRE(hook.initialize() == EBPF_SUCCESS);
    program_info_provider_t sample_program_info;
    REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);

    const char* file_name = "test_sample_ebpf_um.dll";
    const char* error_message = nullptr;
    bpf_object_ptr object;
    fd_t program_fd;

    int result =
        ebpf_program_load(file_name, BPF_PROG_TYPE_UNSPEC, EBPF_EXECUTION_NATIVE, &object, &program_fd, &error_message);
    if (error_message) {
        printf("ebpf_program_load failed with %s\n", error_message);
        ebpf_free((void*)error_message);
        error_message = nullptr;
    }
    REQUIRE(result == 0);

    // Populate test_map: key 0 = "rainy", key 1 = "sunny".
    const int VALUE_SIZE = 32;
    fd_t map_fd = bpf_object__find_map_fd_by_name(object.get(), "test_map");
    REQUIRE(map_fd > 0);
    uint8_t value_buf[VALUE_SIZE] = {};
    uint32_t key = 0;
    memcpy(value_buf, "rainy", 5);
    REQUIRE(bpf_map_update_elem(map_fd, &key, value_buf, EBPF_ANY) == EBPF_SUCCESS);
    key = 1;
    memset(value_buf, 0, VALUE_SIZE);
    memcpy(value_buf, "sunny", 5);
    REQUIRE(bpf_map_update_elem(map_fd, &key, value_buf, EBPF_ANY) == EBPF_SUCCESS);

    // Get bpf_program for attach calls.
    bpf_program* prog = bpf_object__find_program_by_name(object.get(), "test_program_entry");
    REQUIRE(prog != nullptr);

    // Initial attach.
    uint8_t attach_data = 0;
    REQUIRE(hook.attach(prog, &attach_data, sizeof(attach_data)) == EBPF_SUCCESS);

    std::atomic<bool> stop{false};

    // Thread 1: fire in a tight loop.
    std::thread fire_thread([&] {
        while (!stop) {
            uint8_t context_data[VALUE_SIZE] = {};
            memcpy(context_data, "rainy", 5);
            sample_program_context_header_t hdr{};
            sample_program_context_t* ctx = &hdr.context;
            ctx->data_start = context_data;
            ctx->data_end = context_data + VALUE_SIZE;
            uint32_t fire_result = 0;
            // Ignore failures — detach may have raced.
            (void)hook.fire(&attach_data, sizeof(attach_data), ctx, &fire_result);
        }
    });

    // Thread 2: detach/reattach in a tight loop.
    std::thread detach_thread([&] {
        while (!stop) {
            (void)hook.detach(program_fd, &attach_data, sizeof(attach_data));
            (void)hook.attach(prog, &attach_data, sizeof(attach_data));
        }
    });

    // Run for 1 second.
    Sleep(1000);
    stop = true;
    fire_thread.join();
    detach_thread.join();

    // Clean up — detach whatever is attached.
    (void)hook.detach(program_fd, &attach_data, sizeof(attach_data));
    bpf_object__close(object.release());
}

// Positive test for bpf_redirect_map in the sample extension. This test verifies that loading
// a sample program that uses bpf_redirect_map succeeds, because the sample extension provides
// an implementation of the global virtual bpf_redirect_map helper.
void
test_sample_redirect_map_load(ebpf_execution_type_t execution_type)
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();

    int result;
    const char* error_message = nullptr;
    bpf_object_ptr unique_object;
    fd_t program_fd;

    program_info_provider_t sample_program_info;
    REQUIRE(sample_program_info.initialize(EBPF_PROGRAM_TYPE_SAMPLE) == EBPF_SUCCESS);

    const char* file_name =
        (execution_type == EBPF_EXECUTION_NATIVE ? "test_sample_redirect_map_um.dll" : "test_sample_redirect_map.o");
    result =
        ebpf_program_load(file_name, BPF_PROG_TYPE_UNSPEC, execution_type, &unique_object, &program_fd, &error_message);

    if (error_message) {
        printf("ebpf_program_load failed with %s\n", error_message);
        ebpf_free((void*)error_message);
    }
    REQUIRE(result == 0);

    bpf_object__close(unique_object.release());
}

DECLARE_ALL_TEST_CASES("test_sample_redirect_map_load", "[end_to_end]", test_sample_redirect_map_load);

// Negative test for bpf_redirect_map. This test verifies that loading a program that uses
// the global virtual bpf_redirect_map helper fails for a program type that does not implement
// it. The bind program type does not provide an implementation, so program load should fail
// for all execution types.
void
test_invalid_bpf_redirect_map(ebpf_execution_type_t execution_type)
{
    _test_helper_end_to_end test_helper;
    test_helper.initialize();

    int result;
    const char* error_message = nullptr;
    bpf_object_ptr unique_object;
    fd_t program_fd;

    program_info_provider_t bind_program_info;
    REQUIRE(bind_program_info.initialize(EBPF_PROGRAM_TYPE_BIND) == EBPF_SUCCESS);

    const char* file_name =
        (execution_type == EBPF_EXECUTION_NATIVE ? "test_invalid_redirect_map_um.dll" : "test_invalid_redirect_map.o");
    result =
        ebpf_program_load(file_name, BPF_PROG_TYPE_UNSPEC, execution_type, &unique_object, &program_fd, &error_message);

    if (error_message) {
        printf("ebpf_program_load failed with %s\n", error_message);
        ebpf_free((void*)error_message);
    }
    REQUIRE(result == -EINVAL);
}

DECLARE_ALL_TEST_CASES("invalid_bpf_redirect_map", "[end_to_end]", test_invalid_bpf_redirect_map);
