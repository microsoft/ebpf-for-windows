// Copyright (c) eBPF for Windows contributors
// SPDX-License-Identifier: MIT

#include "bpf/bpf.h"
#pragma warning(push)
#pragma warning(disable : 4200)
#include "bpf/libbpf.h"
#pragma warning(pop)
#include "catch_wrapper.hpp"
#include "common_tests.h"
#include "ebpf_nethooks.h"
#include "ebpf_structs.h"
#include "misc_helper.h"
#include "native_helper.hpp"
#include "socket_helper.h"
#include "socket_tests_common.h"
#include "socket_tests_process_exit.h"

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <future>
#include <memory>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

using namespace std::chrono_literals;

extern thread_local bool _is_main_thread;

uint32_t socket_process_exit_iterations = 100;
static constexpr DWORD _process_exit_timeout_ms = 30000;

class sock_addr_proess_exit_test_helper
{
  private:
    static constexpr std::array<const char*, 2> program_names = {"authorize_connect4", "authorize_connect6"};
    native_module_helper_t native_module;
    unique_handle process;
    std::vector<uint32_t> program_ids;

    // Poll a condition on a worker until it succeeds or the cleanup/startup timeout expires.
    template <typename Predicate>
    static void
    wait_until(const char* description, Predicate predicate)
    {
        INFO(description);
        try {
            auto completion = std::async(std::launch::async, [predicate]() {
                auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(_process_exit_timeout_ms);
                do {
                    if (predicate()) {
                        return true;
                    }
                    std::this_thread::sleep_for(10ms);
                } while (std::chrono::steady_clock::now() < deadline);
                return false;
            });
            bool completed = completion.get();
            REQUIRE(completed);
        } catch (const test_failure& error) {
            FAIL(error.message);
        }
    }

    // Find a test program by name, returning zero if absent and failing if more than one matches.
    static uint32_t
    find_auth_connect_program(std::string_view program_name)
    {
        uint32_t found_id = 0;
        uint32_t id = 0;
        while (bpf_prog_get_next_id(id, &id) == 0) {
            unique_fd program_fd(bpf_prog_get_fd_by_id(id));
            SAFE_REQUIRE(program_fd);
            bpf_prog_info info{};
            uint32_t info_size = sizeof(info);
            SAFE_REQUIRE(bpf_obj_get_info_by_fd(program_fd.get(), &info, &info_size) == 0);
            if (std::string_view(info.name) == program_name) {
                SAFE_REQUIRE(found_id == 0);
                found_id = id;
            }
        }
        SAFE_REQUIRE(errno == ENOENT);
        return found_id;
    }

    // Check only the child's recorded program IDs without opening handles that could delay cleanup.
    bool
    test_programs_gone() const
    {
        uint32_t id = 0;
        while (bpf_prog_get_next_id(id, &id) == 0) {
            if (std::find(program_ids.begin(), program_ids.end(), id) != program_ids.end()) {
                return false;
            }
        }
        SAFE_REQUIRE(errno == ENOENT);
        return true;
    }

    // Return an owning descriptor for the named map, or an empty descriptor if it is not present yet.
    static unique_fd
    find_map(std::string_view map_name)
    {
        uint32_t id = 0;
        while (bpf_map_get_next_id(id, &id) == 0) {
            unique_fd map_fd(bpf_map_get_fd_by_id(id));
            SAFE_REQUIRE(map_fd);
            bpf_map_info info{};
            uint32_t info_size = sizeof(info);
            SAFE_REQUIRE(bpf_obj_get_info_by_fd(map_fd.get(), &info, &info_size) == 0);
            if (std::string_view(info.name) == map_name) {
                return map_fd;
            }
        }
        SAFE_REQUIRE(errno == ENOENT);
        return {};
    }

    // Check once for a cookie-map entry, failing if the child exits or a query fails.
    bool
    conn_tuple_entry_exists(const connection_tuple_t& key)
    {
        DWORD exit_code = 0;
        SAFE_REQUIRE(GetExitCodeProcess(process.get(), &exit_code) != FALSE);
        SAFE_REQUIRE(exit_code == STILL_ACTIVE);
        // Assume socket_cookie_map is created and used only by the child's authorize_connect4/6 programs
        // in this test environment. We check that those programs are absent before startup and after exit.
        unique_fd map_fd = find_map("socket_cookie_map");
        if (!map_fd) {
            return false;
        }
        uint64_t cookie = 0;
        if (bpf_map_lookup_elem(map_fd.get(), &key, &cookie) == 0) {
            return true;
        }
        SAFE_REQUIRE(errno == ENOENT);
        return false;
    }

  public:
    ~sock_addr_proess_exit_test_helper()
    {
        if (process) {
            DWORD wait_result = WaitForSingleObject(process.get(), 0);
            if (wait_result == WAIT_TIMEOUT) {
                if (!TerminateProcess(process.get(), ERROR_PROCESS_ABORTED)) {
                    fprintf(stderr, "Failed to terminate sock_addr child: %lu\n", GetLastError());
                }
                wait_result = WaitForSingleObject(process.get(), _process_exit_timeout_ms);
            }
            if (wait_result != WAIT_OBJECT_0) {
                fprintf(stderr, "Failed to wait for sock_addr child: result=%lu\n", wait_result);
            }
        }
    }

    // Detach existing links, matching the other socket tests, then require that neither auth-connect
    // test program remains loaded. Detaching does not unload programs held by other handles or pins.
    static void
    pre_test_cleanup()
    {
        uint32_t id = 0;
        while (bpf_link_get_next_id(id, &id) == 0) {
            unique_fd link_fd(bpf_link_get_fd_by_id(id));
            REQUIRE(link_fd);
            REQUIRE(bpf_link_detach(link_fd.get()) == 0);
        }
        REQUIRE(errno == ENOENT);

        for (auto program_name : program_names) {
            REQUIRE(find_auth_connect_program(program_name) == 0);
        }
    }

    // Start the loader child and wait for its marker, which is written after both attachments complete.
    void
    start()
    {
        // Isolate this load from asynchronous driver unloads without detaching links between iterations.
        native_module.initialize(
            "cgroup_sock_addr", ebpf_execution_type_t::EBPF_EXECUTION_NATIVE, _is_main_thread, false);

        std::string executable(32768, '\0');
        DWORD length = GetModuleFileNameA(nullptr, executable.data(), static_cast<DWORD>(executable.size()));
        REQUIRE(length > 0);
        REQUIRE(length < executable.size());
        executable.resize(length);

        std::string command_line =
            "\"" + executable + "\" --sock-addr-process-exit-child \"" + native_module.get_file_name() + "\"";
        STARTUPINFOA startup_info{};
        startup_info.cb = sizeof(startup_info);
        PROCESS_INFORMATION process_info{};
        REQUIRE(
            CreateProcessA(
                executable.c_str(),
                command_line.data(),
                nullptr,
                nullptr,
                FALSE,
                0,
                nullptr,
                nullptr,
                &startup_info,
                &process_info) != FALSE);
        process.reset(process_info.hProcess);
        unique_handle thread(process_info.hThread);

        connection_tuple_t ready_key{};
        wait_until("Waiting for the child's attachment marker", [this, ready_key]() {
            return conn_tuple_entry_exists(ready_key);
        });

        // The native object may load other programs; track exactly the two attached test programs.
        for (auto program_name : program_names) {
            uint32_t id = find_auth_connect_program(program_name);
            REQUIRE(id != 0);
            program_ids.push_back(id);
        }
        REQUIRE(program_ids.size() == program_names.size());
    }

    // Verify a loopback connection, close both ends, and optionally wait for its cookie-map entry.
    void
    connect_and_verify(
        stream_server_socket_t& server,
        sockaddr_storage& address,
        socket_family_t family,
        const connection_tuple_t* tuple = nullptr)
    {
        if (tuple != nullptr) {
            unique_fd policy_map_fd = find_map("egress_connection_policy_map");
            REQUIRE(policy_map_fd);
            uint32_t verdict = BPF_SOCK_ADDR_VERDICT_PROCEED_SOFT;
            REQUIRE(bpf_map_update_elem(policy_map_fd.get(), tuple, &verdict, BPF_ANY) == 0);
        }

        auto connect_to_loopback = [&]() {
            stream_client_socket_t client(SOCK_STREAM, IPPROTO_TCP, 0, family);
            server.post_async_receive();
            client.send_message_to_remote_host(CLIENT_MESSAGE, address, SOCKET_TEST_PORT);
            client.complete_async_send(1000);
            client.close();
            server.complete_async_receive(1000);
            server.close();
        };

        connect_to_loopback();
        if (tuple != nullptr) {
            wait_until("Waiting for the connection's cookie-map entry", [this, tuple]() {
                return conn_tuple_entry_exists(*tuple);
            });
        }
    }

    // Force the child to exit, then wait for its recorded programs to disappear.
    void
    terminate_and_wait_for_programs_gone()
    {
        REQUIRE(TerminateProcess(process.get(), ERROR_PROCESS_ABORTED) != FALSE);
        REQUIRE(WaitForSingleObject(process.get(), _process_exit_timeout_ms) == WAIT_OBJECT_0);
        DWORD exit_code = 0;
        REQUIRE(GetExitCodeProcess(process.get(), &exit_code) != FALSE);
        REQUIRE(exit_code == ERROR_PROCESS_ABORTED);
        wait_until("Waiting for the child's programs to disappear", [this]() { return test_programs_gone(); });
    }

    static void
    load_programs(_In_z_ const char* file_name)
    {
        bpf_object_ptr object(bpf_object__open(file_name));
        SAFE_REQUIRE(object != nullptr);
        SAFE_REQUIRE(bpf_object__load(object.get()) == 0);

        std::vector<std::unique_ptr<bpf_link, decltype(&ebpf_link_close)>> links;
        links.reserve(program_names.size());
        for (auto program_name : program_names) {
            bpf_program* program = bpf_object__find_program_by_name(object.get(), program_name);
            SAFE_REQUIRE(program != nullptr);

            // Retain an unpinned link handle so forced process termination initiates detach.
            bpf_link* link = nullptr;
            SAFE_REQUIRE(ebpf_program_attach(program, nullptr, nullptr, 0, &link) == EBPF_SUCCESS);
            links.emplace_back(link, ebpf_link_close);
        }

        // Add this special entry to the map to tell the test harness that the programs are attached
        // and ready for connections.
        bpf_map* cookie_map = bpf_object__find_map_by_name(object.get(), "socket_cookie_map");
        SAFE_REQUIRE(cookie_map != nullptr);
        connection_tuple_t ready_key{};
        uint64_t ready_value = 0;
        SAFE_REQUIRE(bpf_map_update_elem(bpf_map__fd(cookie_map), &ready_key, &ready_value, BPF_ANY) == 0);

        Sleep(INFINITE);
    }
};

static void
_sock_addr_process_exit_test(stream_server_socket_t& server, sockaddr_storage& address, ADDRESS_FAMILY address_family)
{
    connection_tuple_t tuple{};
    tuple.remote_port = htons(SOCKET_TEST_PORT);
    tuple.protocol = IPPROTO_TCP;
    socket_family_t family = address_family == AF_INET ? IPv4 : IPv6;
    if (address_family == AF_INET) {
        tuple.remote_ip.ipv4 = in4addr_loopback.s_addr;
    } else {
        memcpy(tuple.remote_ip.ipv6, &in6addr_loopback, sizeof(tuple.remote_ip.ipv6));
    }

    // Step 1: Start the child and wait for its attachment-completion marker.
    sock_addr_proess_exit_test_helper child;
    child.start();

    // Step 2: Connect to loopback and wait for the matching cookie-map entry.
    child.connect_and_verify(server, address, family, &tuple);

    // Step 3: Terminate the child and wait for process exit and removal of its programs.
    child.terminate_and_wait_for_programs_gone();

    // Step 4: Verify that a fresh loopback connection succeeds after cleanup.
    child.connect_and_verify(server, address, family);
}

TEST_CASE("sock_addr_process_exit_ipv4", "[sock_addr_tests][process_exit_tests]")
{
    REQUIRE(socket_process_exit_iterations > 0);
    sockaddr_storage address{};
    IN4ADDR_SETLOOPBACK(reinterpret_cast<sockaddr_in*>(&address));
    stream_server_socket_t server(SOCK_STREAM, IPPROTO_TCP, SOCKET_TEST_PORT, address, 0, 0, IPv4);

    // Detach existing links and verify neither auth-connect test program remains loaded.
    sock_addr_proess_exit_test_helper::pre_test_cleanup();

    for (uint32_t iteration = 0; iteration < socket_process_exit_iterations; iteration++) {
        CAPTURE(iteration);
        _sock_addr_process_exit_test(server, address, AF_INET);
    }
}

TEST_CASE("sock_addr_process_exit_ipv6", "[sock_addr_tests][process_exit_tests]")
{
    REQUIRE(socket_process_exit_iterations > 0);
    sockaddr_storage address{};
    IN6ADDR_SETLOOPBACK(reinterpret_cast<sockaddr_in6*>(&address));
    stream_server_socket_t server(SOCK_STREAM, IPPROTO_TCP, SOCKET_TEST_PORT, address, 0, 0, IPv6);

    // Detach existing links and verify neither auth-connect test program remains loaded.
    sock_addr_proess_exit_test_helper::pre_test_cleanup();

    for (uint32_t iteration = 0; iteration < socket_process_exit_iterations; iteration++) {
        CAPTURE(iteration);
        _sock_addr_process_exit_test(server, address, AF_INET6);
    }
}

std::optional<int>
try_run_socket_process_exit_child(int argc, char* argv[])
{
    if (argc <= 1 || std::string_view(argv[1]) != "--sock-addr-process-exit-child") {
        return std::nullopt;
    }
    if (argc != 3) {
        fprintf(stderr, "Expected a native driver filename for sock_addr child\n");
        return 1;
    }
    try {
        sock_addr_proess_exit_test_helper::load_programs(argv[2]);
    } catch (const test_failure& error) {
        fprintf(
            stderr, "sock_addr child: %s (Win32 error=%lu, errno=%d)\n", error.message.c_str(), GetLastError(), errno);
        return 1;
    }
    return 1;
}
