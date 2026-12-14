// Copyright (c) eBPF for Windows contributors
// SPDX-License-Identifier: MIT
#pragma once

#include <cstdint>
#include <optional>

extern uint32_t socket_process_exit_iterations;

std::optional<int>
try_run_socket_process_exit_child(int argc, char* argv[]);
