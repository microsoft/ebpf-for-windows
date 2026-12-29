// Copyright (c) eBPF for Windows contributors
// SPDX-License-Identifier: MIT

#define CATCH_CONFIG_MAIN

#include "bpf2c.h"
#include "bpf_code_generator.h"
#include "catch_wrapper.hpp"
#include "test_helpers.h"
#include "watchdog.h"

extern "C"
{
#include "ubpf.h"
}

// Note: The bpf_assembler.h file is not included here because it has a conflicting definition of
// the bpf_insn struct.
std::vector<ebpf_inst>
bpf_assembler(std::istream& input);

#define SEPARATOR "\\"

#define UBPF_CODE_SIZE 8192

CATCH_REGISTER_LISTENER(_watchdog)

std::string
env_or_default(const char* environment_variable, const char* default_value)
{
    std::string return_value = default_value;
    char* buffer = nullptr;
    size_t buffer_size = 0;
    if (_dupenv_s(&buffer, &buffer_size, environment_variable) == 0) {
        if (buffer != nullptr) {
            return_value = buffer;
        }
        free(buffer);
    }

    return return_value;
}

std::tuple<std::string, std::string, std::string, std::vector<ebpf_inst>>
parse_test_file(const std::string& data_file)
{
    enum class _state
    {
        state_ignore,
        state_assembly,
        state_raw,
        state_result,
        state_memory,
    } state = _state::state_ignore;
    std::string prefix = data_file.substr(data_file.find_last_of(SEPARATOR) + 1);

    std::stringstream data_out;
    std::ifstream data_in(data_file);

    std::string result;
    std::string mem;
    std::string line;
    while (std::getline(data_in, line)) {
        if (line.find("#") != std::string::npos) {
            line = line.substr(0, line.find("#"));
        }

        if (line.find("--") != std::string::npos) {
            if (line.find("asm") != std::string::npos) {
                state = _state::state_assembly;
                continue;
            } else if (line.find("result") != std::string::npos) {
                state = _state::state_result;
                continue;
            } else if (line.find("mem") != std::string::npos) {
                state = _state::state_memory;
                continue;
            } else if (line.find("raw") != std::string::npos) {
                state = _state::state_ignore;
                continue;
            } else if (line.find("result") != std::string::npos) {
                state = _state::state_result;
                continue;
            } else if (line.find("no register offset") != std::string::npos) {
                state = _state::state_ignore;
                continue;
            } else if (line.find(" c") != std::string::npos) {
                state = _state::state_ignore;
                continue;
            } else {
                std::cout << "Unknown directive " << line << std::endl;
                state = _state::state_ignore;
                continue;
            }
        }
        if (line.empty()) {
            continue;
        }

        switch (state) {
        case _state::state_assembly:
            data_out << line << std::endl;
            break;
        case _state::state_result:
            result = line;
            break;
        case _state::state_memory:
            mem += std::string(" ") + line;
            break;
        default:
            continue;
        }
    }

    if (result.find("0x") != std::string::npos) {
        result = result.substr(result.find("0x") + 2);
    }
    data_out.seekg(0);
    auto instructions = bpf_assembler(data_out);
    return {prefix, mem, result, instructions};
}

#if !defined(CONFIG_BPF_JIT_DISABLED) || !defined(CONFIG_BPF_INTERPRETER_DISABLED)
ubpf_vm*
prepare_ubpf_vm(const std::vector<ebpf_inst> instructions)
{
    auto vm = ubpf_create();
    char* error = nullptr;
    REQUIRE(vm != nullptr);

    // Disable read-only bytecode feature as it uses mmap which is not implemented in the Windows shim.
    ubpf_toggle_readonly_bytecode(vm, false);

    for (auto& [key, value] : helper_functions) {
        REQUIRE(ubpf_register(vm, key, "unnamed", value) == 0);
    }
    REQUIRE(ubpf_set_unwind_function_index(vm, 5) == 0);

    REQUIRE(
        ubpf_load(vm, instructions.data(), static_cast<uint32_t>(instructions.size() * sizeof(ebpf_inst)), &error) ==
        0);
    return vm;
}

void
run_ubpf_jit_test(const std::string& data_file)
{
    auto [prefix, mem, result, instructions] = parse_test_file(data_file);
    char* error = nullptr;
    ubpf_vm* vm = prepare_ubpf_vm(instructions);
    size_t code_size = UBPF_CODE_SIZE;
    uint8_t* code = reinterpret_cast<uint8_t*>(VirtualAlloc2(
        GetCurrentProcess(), nullptr, code_size, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE, nullptr, 0));
    REQUIRE(code != nullptr);

    REQUIRE(ubpf_translate(vm, code, &code_size, &error) == 0);

    ubpf_jit_fn jit = reinterpret_cast<ubpf_jit_fn>(code);

    std::vector<uint8_t> input_buffer;

    if (!mem.empty()) {
        std::stringstream ss(mem);
        uint32_t value;
        while (ss >> std::hex >> value) {
            input_buffer.push_back(static_cast<uint8_t>(value));
        }
    }

    uint64_t expected_result = std::stoull(result, nullptr, 16);

    uint64_t actual_result = jit(input_buffer.data(), input_buffer.size());

    REQUIRE(actual_result == expected_result);

    ubpf_destroy(vm);
    VirtualFree(jit, 0, MEM_RELEASE);
}

void
run_ubpf_interpret_test(const std::string& data_file)
{
    auto [prefix, mem, result, instructions] = parse_test_file(data_file);
    ubpf_vm* vm = prepare_ubpf_vm(instructions);

    std::vector<uint8_t> input_buffer;

    if (!mem.empty()) {
        std::stringstream ss(mem);
        uint32_t value;
        while (ss >> std::hex >> value) {
            input_buffer.push_back(static_cast<uint8_t>(value));
        }
    }

    uint64_t expected_result = std::stoull(result, nullptr, 16);

    uint64_t actual_result;
    REQUIRE(ubpf_exec(vm, input_buffer.data(), input_buffer.size(), &actual_result) == 0);

    REQUIRE(actual_result == expected_result);

    ubpf_destroy(vm);
}
#endif

void
run_bpf_code_generator_test(const std::string& data_file)
{
    std::string cc = env_or_default("CC", "cl.exe");
    std::string cxxflags = env_or_default("CXXFLAGS", "/EHsc /nologo");

    auto [prefix, mem, result, instructions] = parse_test_file(data_file);

    std::ofstream c_file(std::string(prefix) + std::string(".c"));
    c_file << "#define WIN32_LEAN_AND_MEAN // Exclude rarely-used stuff from Windows headers" << std::endl;
    c_file << "#include <windows.h>" << std::endl;
    try {
        bpf_code_generator code("test", instructions);
        code.emit_c_code(c_file);
    } catch (std::runtime_error& err) {
        REQUIRE(err.what() == NULL);
    }
    c_file.flush();
    c_file.close();

    std::string compile_command = cc + std::string(" ") + cxxflags +
                                  std::string(" -I.." SEPARATOR ".." SEPARATOR "include ") +
                                  std::string(" -I.." SEPARATOR ".." SEPARATOR "undocked" SEPARATOR "tests" SEPARATOR
                                              "sample" SEPARATOR "ext" SEPARATOR "inc ") +
                                  std::string("/Zi /FS ") + std::string(prefix) + std::string(".c ") +
                                  std::string(" bpf_test.cpp >") + std::string(prefix) + std::string(".log 2>&1");
    REQUIRE(system(compile_command.c_str()) == 0);
    std::string test_command = std::string("." SEPARATOR) + std::string(prefix) + std::string(" ") +
                               std::string(result) + std::string(" \"") + std::string(mem) + std::string("\"");
    REQUIRE(system(test_command.c_str()) == 0);
}

// Path to ubpf tests directory (tests that remain in ubpf/tests/)
#define UBPF_TEST_PATH ".." SEPARATOR ".." SEPARATOR "external" SEPARATOR "ubpf" SEPARATOR "tests" SEPARATOR

#define UBPF_EXTENSION_TEST_PATH UBPF_TEST_PATH "extensions" SEPARATOR

// Path to bpf_conformance tests directory (tests moved to ubpf/external/bpf_conformance/tests/)
#define CONFORMANCE_TEST_PATH                                                                \
    ".." SEPARATOR ".." SEPARATOR "external" SEPARATOR "ubpf" SEPARATOR "external" SEPARATOR \
    "bpf_conformance" SEPARATOR "tests" SEPARATOR

#define DECLARE_NATIVE_TEST_PATH(FILE, PATH) \
    TEST_CASE(FILE "_native", "[bpf_code_generator]") { run_bpf_code_generator_test(PATH "" FILE ".data"); }

#if !defined(CONFIG_BPF_JIT_DISABLED)
#define DECLARE_JIT_TEST_PATH(FILE, PATH) \
    TEST_CASE(FILE "_jit", "[ubpf_jit]") { run_ubpf_jit_test(PATH "" FILE ".data"); }
#else
#define DECLARE_JIT_TEST_PATH(FILE, PATH)
#endif

#if !defined(CONFIG_BPF_INTERPRETER_DISABLED)
#define DECLARE_INTERPRET_TEST_PATH(FILE, PATH) \
    TEST_CASE(FILE "_interpret", "[ubpf_interpret]") { run_ubpf_interpret_test(PATH "" FILE ".data"); }
#else
#define DECLARE_INTERPRET_TEST_PATH(FILE, PATH)
#endif

#define DECLARE_TEST_PATH(FILE, PATH)    \
    DECLARE_NATIVE_TEST_PATH(FILE, PATH) \
    DECLARE_JIT_TEST_PATH(FILE, PATH)    \
    DECLARE_INTERPRET_TEST_PATH(FILE, PATH)

// Tests in external/ubpf/tests/
#define DECLARE_UBPF_TEST(FILE) DECLARE_TEST_PATH(FILE, UBPF_TEST_PATH)

// Tests in external/ubpf/tests/extensions/
#define DECLARE_UBPF_EXTENSION_TEST(FILE) DECLARE_TEST_PATH(FILE, UBPF_EXTENSION_TEST_PATH)

// Tests in external/ubpf/external/bpf_conformance/tests/
#define DECLARE_TEST(FILE) DECLARE_TEST_PATH(FILE, CONFORMANCE_TEST_PATH)

// Tests are dependent on the collateral from the https://github.com/iovisor/ubpf project.
// Most uBPF tests are declared as a block of assembly, an expected result and a block of memory
// to be passed to the test, but some of the uBPF tests are not currently usable due to the
// following reasons:
// 1) They do not declare an expected result block.
// 2) They assume certain validations on malformed code are performed by bpf2c.
// 3) They assume non-standard eBPF ISA behavior (r2 == length of memory as an example).
// 4) They use directives that don't make sense in this context.
// These tests are included for completeness, but commented out as they are not supported.
// Note on 2:
// The intended flow has bpf2c execute after the BPF byte code has been verified by PREVAIL.
// As such, these would be redundant. In addition, the tests look for specific text error messages
// from the uBPF JIT compiler which would not match.
DECLARE_TEST("add")
DECLARE_TEST("alu-arith")
DECLARE_TEST("alu-bit")
// Test doesn't declare expected result.
// DECLARE_TEST("alu")
DECLARE_TEST("alu64-arith")
DECLARE_TEST("alu64-bit")
// Test doesn't declare expected result.
// DECLARE_TEST("alu64")
DECLARE_UBPF_TEST("arsh-reg")
DECLARE_UBPF_TEST("arsh")
DECLARE_UBPF_TEST("arsh32-high-shift")
DECLARE_UBPF_TEST("arsh64")
DECLARE_TEST("be16-high")
DECLARE_TEST("be16")
DECLARE_TEST("be32-high")
DECLARE_TEST("be32")
DECLARE_TEST("be64")
// Test removed in ubpf update (consolidated with bpf_conformance).
// DECLARE_TEST("call-memfrob")
// DECLARE_TEST("call-save")
// DECLARE_TEST("call")
// DECLARE_TEST("call_unwind")
DECLARE_TEST("call_unwind_fail")
DECLARE_UBPF_EXTENSION_TEST("call_local_use_stack")
DECLARE_TEST("div32-high-divisor")
DECLARE_TEST("div32-imm")
DECLARE_TEST("div32-reg")
DECLARE_TEST("div64-imm")
DECLARE_TEST("div64-reg")
DECLARE_UBPF_TEST("div-by-zero-imm")
DECLARE_UBPF_TEST("div-by-zero-reg")
DECLARE_TEST("div64-by-zero-reg")
DECLARE_UBPF_TEST("div64-by-zero-imm")
DECLARE_UBPF_TEST("early-exit")
// Malformed byte code tests - Verifier rejects prior to bpf2c.
// DECLARE_TEST("err-call-bad-imm")
// DECLARE_TEST("err-call-unreg")
// DECLARE_TEST("err-endian-size")
// DECLARE_TEST("err-incomplete-lddw")
// DECLARE_TEST("err-incomplete-lddw2")
// DECLARE_TEST("err-infinite-loop")
// DECLARE_TEST("err-invalid-reg-dst")
// DECLARE_TEST("err-invalid-reg-src")
// DECLARE_TEST("err-jmp-lddw")
// DECLARE_TEST("err-jmp-out")
// DECLARE_TEST("err-stack-oob")
// DECLARE_TEST("err-too-many-instructions")
// DECLARE_TEST("err-unknown-opcode")
DECLARE_TEST("exit-not-last")
DECLARE_TEST("exit")
// Test removed in ubpf update (consolidated with bpf_conformance).
// DECLARE_TEST("ja")
DECLARE_TEST("jeq-imm")
DECLARE_TEST("jeq-reg")
DECLARE_TEST("jge-imm")
DECLARE_TEST("jgt-imm")
DECLARE_TEST("jgt-reg")
DECLARE_TEST("jit-bounce")
DECLARE_TEST("jle-imm")
DECLARE_TEST("jle-reg")
DECLARE_TEST("jlt-imm")
DECLARE_TEST("jlt-reg")
// Test doesn't declare expected result.
// DECLARE_TEST("jmp")
DECLARE_TEST("jne-reg")
DECLARE_TEST("jset-imm")
DECLARE_TEST("jset-reg")
DECLARE_TEST("jsge-imm")
DECLARE_TEST("jsge-reg")
DECLARE_TEST("jsgt-imm")
DECLARE_TEST("jsgt-reg")
DECLARE_TEST("jsle-imm")
DECLARE_TEST("jsle-reg")
DECLARE_TEST("jslt-imm")
DECLARE_TEST("jslt-reg")
DECLARE_TEST("lddw")
DECLARE_TEST("lddw2")
// Test doesn't declare expected result.
// DECLARE_TEST("ldx")
DECLARE_TEST("ldxb-all")
DECLARE_TEST("ldxb")
DECLARE_TEST("ldxdw")
DECLARE_TEST("ldxh-all")
DECLARE_TEST("ldxh-all2")
DECLARE_TEST("ldxh-same-reg")
DECLARE_TEST("ldxh")
DECLARE_TEST("ldxw-all")
DECLARE_TEST("ldxw")
DECLARE_TEST("le16")
DECLARE_TEST("le32")
DECLARE_TEST("le64")
// Test removed in ubpf update (consolidated with bpf_conformance).
// DECLARE_TEST("lsh-reg")
// bpf2c generated code doesn't pass length as r2.
// DECLARE_TEST("mem-len")
DECLARE_TEST("mod")
DECLARE_TEST("mod32")
DECLARE_TEST("mod64")
DECLARE_UBPF_TEST("mod-by-zero-imm")
DECLARE_TEST("mod-by-zero-reg")
DECLARE_UBPF_TEST("mod64-by-zero-imm")
DECLARE_TEST("mod64-by-zero-reg")
DECLARE_TEST("mov")
DECLARE_UBPF_TEST("mul-loop")
DECLARE_TEST("mul32-imm")
DECLARE_TEST("mul32-reg-overflow")
DECLARE_TEST("mul32-reg")
DECLARE_TEST("mul64-imm")
DECLARE_TEST("mul64-reg")
DECLARE_TEST("neg")
DECLARE_TEST("neg64")
DECLARE_TEST("prime")
// Test doesn't support reload directive.
// DECLARE_TEST("reload")
DECLARE_UBPF_TEST("rsh-reg")
// Test removed in ubpf update (consolidated with bpf_conformance).
// DECLARE_TEST("rsh32")
// Test doesn't declare expected result.
// DECLARE_TEST("st")
DECLARE_TEST("stack")
DECLARE_UBPF_TEST("stack2")
DECLARE_TEST("stb")
DECLARE_TEST("stdw")
DECLARE_TEST("sth")
DECLARE_UBPF_TEST("string-stack")
DECLARE_TEST("stw")
// Test doesn't declare expected result.
// DECLARE_TEST("stx")
DECLARE_TEST("stxb-all")
DECLARE_TEST("stxb-all2")
DECLARE_TEST("stxb-chain")
DECLARE_TEST("stxb")
DECLARE_TEST("stxdw")
DECLARE_TEST("stxh")
DECLARE_TEST("stxw")
DECLARE_TEST("subnet")
// Test doesn't support unload directive.
// DECLARE_TEST("unload_reload")

TEST_CASE("SDK version macros", "[raw_bpf_code_gen]")
{
    bpf_code_generator code("test", {{EBPF_OP_MOV64_IMM, 0, 0, 0, 0}, {EBPF_OP_EXIT, 0, 0, 0, 0}});
    std::ostringstream output;
    code.emit_c_code(output);
    const auto generated_code = output.str();

    REQUIRE(generated_code.find("#include \"ebpf_version.h\"") != std::string::npos);
    REQUIRE(generated_code.find("version->major = EBPF_VERSION_MAJOR;") != std::string::npos);
    REQUIRE(generated_code.find("version->minor = EBPF_VERSION_MINOR;") != std::string::npos);
    REQUIRE(generated_code.find("version->revision = EBPF_VERSION_REVISION;") != std::string::npos);
}

void
verify_invalid_opcode_sequence(const std::vector<ebpf_inst>& instructions, const std::string& error)
{
    try {
        bpf_code_generator code("test", instructions);
        FAIL("bpf_code_generator permitted invalid sequence");
    } catch (const std::runtime_error& ex) {
        REQUIRE(ex.what() == error);
    }
}

TEST_CASE("BE/LE", "[raw_bpf_code_gen][negative]")
{
    // EBPF_OP_LE/EBPF_OP_BE only supports imm == {16,32,64}
    verify_invalid_opcode_sequence({{EBPF_OP_LE, 0, 0, 0, 15}}, "invalid operand at offset 0");
    verify_invalid_opcode_sequence({{EBPF_OP_BE, 0, 0, 0, 15}}, "invalid operand at offset 0");
}

TEST_CASE("unknown EBPF_CLS_ALU operation", "[raw_bpf_code_gen][negative]")
{
    // EBPF_CLS_ALU + operations 0xe0 doesn't exist
    verify_invalid_opcode_sequence({{(EBPF_CLS_ALU | EBPF_SRC_IMM | 0xe0), 0, 0, 0, 0}}, "invalid operand at offset 0");
}

TEST_CASE("unknown EBPF_CLS_ALU64 operation", "[raw_bpf_code_gen][negative]")
{
    // EBPF_CLS_ALU64 + operations 0xe0 doesn't exist
    verify_invalid_opcode_sequence(
        {{(EBPF_CLS_ALU64 | EBPF_SRC_IMM | 0xe0), 0, 0, 0, 0}}, "invalid operand at offset 0");
}

TEST_CASE("unknown EBPF_CLS_LD operation", "[raw_bpf_code_gen][negative]")
{
    // EBPF_CLS_LD is only valid with immediate and size _DW
    verify_invalid_opcode_sequence(
        {{(EBPF_CLS_LD | EBPF_MODE_MEM | EBPF_SIZE_DW), 0, 0, 0, 0}}, "invalid operand at offset 0");
    verify_invalid_opcode_sequence(
        {{(EBPF_CLS_LD | EBPF_MODE_IMM | EBPF_SIZE_W), 0, 0, 0, 0}}, "invalid operand at offset 0");
}

TEST_CASE("malformed EBPF_CLS_LD operation", "[raw_bpf_code_gen][negative]")
{
    // EBPF_CLS_LD is always 2 instructions wide
    verify_invalid_opcode_sequence(
        {{(EBPF_CLS_LD | EBPF_MODE_IMM | EBPF_SIZE_DW), 0, 0, 0, 0}}, "invalid operand at offset 0");
}

TEST_CASE("EBPF_CLS_JMP invalid target", "[raw_bpf_code_gen][negative]")
{
    // Offset > end of program
    verify_invalid_opcode_sequence({{EBPF_OP_JA, 0, 0, 1, 0}}, "invalid jump target at offset 0");
}

TEST_CASE("EBPF_CLS_JMP invalid operation", "[raw_bpf_code_gen][negative]")
{
    // 0xf0 is an invalid jump operation
    verify_invalid_opcode_sequence(
        {{(EBPF_CLS_JMP | 0xf0), 0, 0, 0, 0}, {EBPF_OP_EXIT, 0, 0, 0, 0}}, "invalid operand at offset 0");
}

TEST_CASE("invalid register", "[raw_bpf_code_gen][negative]")
{
    // 14 and 15 aren't valid registers.
    verify_invalid_opcode_sequence({{EBPF_OP_DIV_REG, 15, 14, 0, 0}}, "invalid register id");
}

TEST_CASE("invalid ELF stream", "[raw_bpf_code_gen][negative]")
{
    // An empty stream is not valid
    std::string str;
    std::stringstream stream(str);
    try {
        bpf_code_generator code(stream, "test");
        FAIL("bpf_code_generator failed to detect error");
    } catch (const std::runtime_error& ex) {
        REQUIRE(ex.what() == std::string("can't process ELF file test"));
    }
}

TEST_CASE("READ_ONCE and WRITE_ONCE handle unaligned addresses without UB", "[raw_bpf_code_gen]")
{
    // Verify unaligned 16-, 32-, and 64-bit loads (unsigned and sign-extending) matching F01/F03/F05/F16/F18.
    alignas(8) uint8_t buffer[16] = {
        0x56, 0x8d, 0x87, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
    uint64_t reg = 0;

    // F01: unaligned 16-bit load at offset +1 -> 0x878d
    READ_ONCE_16(reg, reinterpret_cast<uintptr_t>(buffer), OFFSET(1));
    REQUIRE(reg == 0x878dULL);

    // F03: unaligned 32-bit load at offset +2 -> 0x1d3edfb1
    const uint8_t f03_bytes[6] = {0x94, 0x9d, 0xb1, 0xdf, 0x3e, 0x1d};
    for (size_t i = 0; i < sizeof(f03_bytes); i++) {
        buffer[i] = f03_bytes[i];
    }
    READ_ONCE_32(reg, reinterpret_cast<uintptr_t>(buffer), OFFSET(2));
    REQUIRE(reg == 0x1d3edfb1ULL);

    // F05: unaligned 64-bit load at offset +1 -> 0x040ac701102a2285
    const uint8_t f05_bytes[9] = {0x71, 0x85, 0x22, 0x2a, 0x10, 0x01, 0xc7, 0x0a, 0x04};
    for (size_t i = 0; i < sizeof(f05_bytes); i++) {
        buffer[i] = f05_bytes[i];
    }
    READ_ONCE_64(reg, reinterpret_cast<uintptr_t>(buffer), OFFSET(1));
    REQUIRE(reg == 0x040ac701102a2285ULL);

    // F16: unaligned sign-extending 16-bit load (LDXSH) at offset +1 -> 0x3488
    const uint8_t f16_bytes[3] = {0x48, 0x88, 0x34};
    for (size_t i = 0; i < sizeof(f16_bytes); i++) {
        buffer[i] = f16_bytes[i];
    }
    READ_ONCE_S16(reg, reinterpret_cast<uintptr_t>(buffer), OFFSET(1));
    REQUIRE(reg == 0x3488ULL);

    // F18: unaligned sign-extending 32-bit load (LDXSW) at offset +1 -> 0xfffffffffe0dbe79
    const uint8_t f18_bytes[5] = {0x46, 0x79, 0xbe, 0x0d, 0xfe};
    for (size_t i = 0; i < sizeof(f18_bytes); i++) {
        buffer[i] = f18_bytes[i];
    }
    READ_ONCE_S32(reg, reinterpret_cast<uintptr_t>(buffer), OFFSET(1));
    REQUIRE(reg == 0xfffffffffe0dbe79ULL);

    // Verify unaligned 16-, 32-, and 64-bit stores and round-trip reads at odd/2-byte offsets.
    alignas(8) uint8_t store_buf[16] = {};
    const uintptr_t base = reinterpret_cast<uintptr_t>(store_buf);

    WRITE_ONCE_16(base, static_cast<uint16_t>(0xbeefU), OFFSET(1));
    READ_ONCE_16(reg, base, OFFSET(1));
    REQUIRE(reg == 0xbeefULL);

    WRITE_ONCE_32(base, static_cast<uint32_t>(0x80000000U), OFFSET(3));
    READ_ONCE_32(reg, base, OFFSET(3));
    REQUIRE(reg == 0x80000000ULL);
    REQUIRE(store_buf[3] == 0x00U);
    REQUIRE(store_buf[6] == 0x80U);

    WRITE_ONCE_64(base, 0x0123456789abcdefULL, OFFSET(6));
    READ_ONCE_64(reg, base, OFFSET(6));
    REQUIRE(reg == 0x0123456789abcdefULL);
}

TEST_CASE("Unaligned memory codegen emits READ_ONCE and WRITE_ONCE macros", "[raw_bpf_code_gen]")
{
    const std::vector<ebpf_inst> instructions = {
        {EBPF_OP_STW, BPF_REG_10, 0, -13, static_cast<int32_t>(0x80000000U)},
        {EBPF_OP_LDXWSX, BPF_REG_0, BPF_REG_1, 1, 0},
        {EBPF_OP_EXIT, 0, 0, 0, 0},
    };

    bpf_code_generator code("unaligned_mem_codegen", instructions);
    std::ostringstream output;
    code.emit_c_code(output);
    const std::string generated_code = output.str();

    REQUIRE(
        generated_code.find("WRITE_ONCE_32(r10, (uint32_t)IMMEDIATE(-2147483648), OFFSET(-13));") !=
        std::string::npos);
    REQUIRE(generated_code.find("READ_ONCE_S32(r0, r1, OFFSET(1));") != std::string::npos);
}
