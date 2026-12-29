// Copyright (c) eBPF for Windows contributors
// SPDX-License-Identifier: MIT

// Whenever bpf code generate output changes, bpf2c_tests will fail unless the
// expected files in tests\bpf2c_tests\expected are updated. The following
// script can be used to regenerate the expected files:
//     generate_expected_bpf2c_output.ps1
//
// Usage:
// .\scripts\generate_expected_bpf2c_output.ps1 <build_output_path>
// Example:
// .\scripts\generate_expected_bpf2c_output.ps1 .\x64\Debug\

#include "bpf2c.h"
#include "bpf_code_generator.h"
#include "ebpf_api.h"
#include "ebpf_store_helper.h"
#pragma warning(push)
#pragma warning(disable : 26495) // Always initialize a member variable
#define ebpf_inst ebpf_inst_btf
#include "libbtf/btf_map.h"
#include "libbtf/btf_parse.h"
#include "libbtf/btf_type_data.h"
#include "src/spec/type_descriptors.hpp"
#include "src/spec/vm_isa.hpp"
#undef ebpf_inst
#pragma warning(pop)

#include <windows.h>
#include <algorithm>
#include <cassert>
#include <format>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <type_traits>
#include <vector>
#undef max

// Pulling in the prevail namespace to get the definitions in ebpf_vm_isa.h.
// See: https://github.com/vbpf/prevail/issues/876
using namespace prevail;

#define MAXIMUM_GLOBAL_VARIABLE_SECTION_SIZE 1024 * 1024

#if !defined(_countof)
#define _countof(array) (sizeof(array) / sizeof(array[0]))
#endif

#define INDENT "    "
#define LINE_BREAK_WIDTH 120

#define EBPF_MODE_ATOMIC 0xc0

// Sign-extending load opcodes (RFC 9669)
#define EBPF_OP_LDXSW (INST_CLS_LDX | INST_MODE_MEMSX | INST_SIZE_W)
#define EBPF_OP_LDXSH (INST_CLS_LDX | INST_MODE_MEMSX | INST_SIZE_H)
#define EBPF_OP_LDXSB (INST_CLS_LDX | INST_MODE_MEMSX | INST_SIZE_B)

#define EBPF_ATOMIC_FETCH 0x01
#define EBPF_ATOMIC_ADD 0x00
#define EBPF_ATOMIC_ADD_FETCH (0x00 | EBPF_ATOMIC_FETCH)
#define EBPF_ATOMIC_OR 0x40
#define EBPF_ATOMIC_OR_FETCH (0x40 | EBPF_ATOMIC_FETCH)
#define EBPF_ATOMIC_AND 0x50
#define EBPF_ATOMIC_AND_FETCH (0x50 | EBPF_ATOMIC_FETCH)
#define EBPF_ATOMIC_XOR 0xa0
#define EBPF_ATOMIC_XOR_FETCH (0xa0 | EBPF_ATOMIC_FETCH)
#define EBPF_ATOMIC_XCHG (0xe0 | EBPF_ATOMIC_FETCH)
#define EBPF_ATOMIC_CMPXCHG (0xf0 | EBPF_ATOMIC_FETCH)

#define EBPF_OP_ATOMIC64 (INST_CLS_STX | EBPF_MODE_ATOMIC | INST_SIZE_DW)
#define EBPF_OP_ATOMIC (INST_CLS_STX | EBPF_MODE_ATOMIC | INST_SIZE_W)
static const std::string _register_names[11] = {
    "r0",
    "r1",
    "r2",
    "r3",
    "r4",
    "r5",
    "r6",
    "r7",
    "r8",
    "r9",
    "r10",
};

static const std::set<std::string> _callee_register_args = {
    "r1",
    "r2",
    "r3",
    "r4",
    "r5",
    "r10",
};

static bool
_guid_less(const GUID& left, const GUID& right)
{
    return memcmp(&left, &right, sizeof(GUID)) < 0;
}

static std::string
_btf_resolved_function_key(const GUID& module_guid, const std::string& name)
{
    std::string key(sizeof(GUID), '\0');
    memcpy(key.data(), &module_guid, sizeof(GUID));
    key.append(name);
    return key;
}

static const GUID _guid_null = {0, 0, 0, {0, 0, 0, 0, 0, 0, 0, 0}};

enum class AluOperations
{
    Add,
    Sub,
    Mul,
    Div,
    Or,
    And,
    Lsh,
    Rsh,
    Neg,
    Mod,
    Xor,
    Mov,
    Arsh,
    ByteOrder,
};

static const std::string _predicate_format_string[] = {
    "",             // JA
    "{}{} == {}{}", // JEQ
    "{}{} > {}{}",  // JGT
    "{}{} >= {}{}", // JGE
    "{}{} & {}{}",  // JSET
    "{}{} != {}{}", // JNE
    "{}{} > {}{}",  // JSGT
    "{}{} >= {}{}", // JSGE
    "",             // CALL
    "",             // EXIT
    "{}{} < {}{}",  // JLT
    "{}{} <= {}{}", // JLE
    "{}{} < {}{}",  // JSLT
    "{}{} <= {}{}", // JSLE
};

#define ADD_OPCODE(X) {static_cast<uint8_t>(X), std::string(#X)}

// Remove EBPF_ATOMIC_ prefix.
#define ADD_ATOMIC_OPCODE(X) {static_cast<int32_t>(X), std::string(#X).substr(12)}

static std::map<int32_t, std::string> _atomic_opcode_name_strings = {
    ADD_ATOMIC_OPCODE(EBPF_ATOMIC_ADD),
    ADD_ATOMIC_OPCODE(EBPF_ATOMIC_ADD_FETCH),
    ADD_ATOMIC_OPCODE(EBPF_ATOMIC_OR),
    ADD_ATOMIC_OPCODE(EBPF_ATOMIC_OR_FETCH),
    ADD_ATOMIC_OPCODE(EBPF_ATOMIC_AND),
    ADD_ATOMIC_OPCODE(EBPF_ATOMIC_AND_FETCH),
    ADD_ATOMIC_OPCODE(EBPF_ATOMIC_XOR),
    ADD_ATOMIC_OPCODE(EBPF_ATOMIC_XOR_FETCH),
    ADD_ATOMIC_OPCODE(EBPF_ATOMIC_XCHG),
    ADD_ATOMIC_OPCODE(EBPF_ATOMIC_CMPXCHG)};

static std::map<uint8_t, std::string> _opcode_name_strings = {
    ADD_OPCODE(EBPF_OP_ADD_IMM),    ADD_OPCODE(EBPF_OP_ADD_REG),   ADD_OPCODE(EBPF_OP_SUB_IMM),
    ADD_OPCODE(EBPF_OP_SUB_REG),    ADD_OPCODE(EBPF_OP_MUL_IMM),   ADD_OPCODE(EBPF_OP_MUL_REG),
    ADD_OPCODE(EBPF_OP_DIV_IMM),    ADD_OPCODE(EBPF_OP_DIV_REG),   ADD_OPCODE(EBPF_OP_OR_IMM),
    ADD_OPCODE(EBPF_OP_OR_REG),     ADD_OPCODE(EBPF_OP_AND_IMM),   ADD_OPCODE(EBPF_OP_AND_REG),
    ADD_OPCODE(EBPF_OP_LSH_IMM),    ADD_OPCODE(EBPF_OP_LSH_REG),   ADD_OPCODE(EBPF_OP_RSH_IMM),
    ADD_OPCODE(EBPF_OP_RSH_REG),    ADD_OPCODE(EBPF_OP_NEG),       ADD_OPCODE(EBPF_OP_MOD_IMM),
    ADD_OPCODE(EBPF_OP_MOD_REG),    ADD_OPCODE(EBPF_OP_XOR_IMM),   ADD_OPCODE(EBPF_OP_XOR_REG),
    ADD_OPCODE(EBPF_OP_MOV_IMM),    ADD_OPCODE(EBPF_OP_MOV_REG),   ADD_OPCODE(EBPF_OP_ARSH_IMM),
    ADD_OPCODE(EBPF_OP_ARSH_REG),   ADD_OPCODE(EBPF_OP_LE),        ADD_OPCODE(EBPF_OP_BE),
    ADD_OPCODE(EBPF_OP_ADD64_IMM),  ADD_OPCODE(EBPF_OP_ADD64_REG), ADD_OPCODE(EBPF_OP_SUB64_IMM),
    ADD_OPCODE(EBPF_OP_SUB64_REG),  ADD_OPCODE(EBPF_OP_MUL64_IMM), ADD_OPCODE(EBPF_OP_MUL64_REG),
    ADD_OPCODE(EBPF_OP_DIV64_IMM),  ADD_OPCODE(EBPF_OP_DIV64_REG), ADD_OPCODE(EBPF_OP_OR64_IMM),
    ADD_OPCODE(EBPF_OP_OR64_REG),   ADD_OPCODE(EBPF_OP_AND64_IMM), ADD_OPCODE(EBPF_OP_AND64_REG),
    ADD_OPCODE(EBPF_OP_LSH64_IMM),  ADD_OPCODE(EBPF_OP_LSH64_REG), ADD_OPCODE(EBPF_OP_RSH64_IMM),
    ADD_OPCODE(EBPF_OP_RSH64_REG),  ADD_OPCODE(EBPF_OP_NEG64),     ADD_OPCODE(EBPF_OP_MOD64_IMM),
    ADD_OPCODE(EBPF_OP_MOD64_REG),  ADD_OPCODE(EBPF_OP_XOR64_IMM), ADD_OPCODE(EBPF_OP_XOR64_REG),
    ADD_OPCODE(EBPF_OP_MOV64_IMM),  ADD_OPCODE(EBPF_OP_MOV64_REG), ADD_OPCODE(EBPF_OP_ARSH64_IMM),
    ADD_OPCODE(EBPF_OP_ARSH64_REG), ADD_OPCODE(EBPF_OP_LDXW),      ADD_OPCODE(EBPF_OP_LDXH),
    ADD_OPCODE(EBPF_OP_LDXB),       ADD_OPCODE(EBPF_OP_LDXDW),     ADD_OPCODE(EBPF_OP_LDXSW),
    ADD_OPCODE(EBPF_OP_LDXSH),      ADD_OPCODE(EBPF_OP_LDXSB),     ADD_OPCODE(EBPF_OP_STW),
    ADD_OPCODE(EBPF_OP_STH),        ADD_OPCODE(EBPF_OP_STB),       ADD_OPCODE(EBPF_OP_STDW),
    ADD_OPCODE(EBPF_OP_STXW),       ADD_OPCODE(EBPF_OP_STXH),      ADD_OPCODE(EBPF_OP_STXB),
    ADD_OPCODE(EBPF_OP_STXDW),      ADD_OPCODE(EBPF_OP_LDDW),      ADD_OPCODE(EBPF_OP_JA),
    ADD_OPCODE(EBPF_OP_JEQ_IMM),    ADD_OPCODE(EBPF_OP_JEQ_REG),   ADD_OPCODE(EBPF_OP_JGT_IMM),
    ADD_OPCODE(EBPF_OP_JGT_REG),    ADD_OPCODE(EBPF_OP_JGE_IMM),   ADD_OPCODE(EBPF_OP_JGE_REG),
    ADD_OPCODE(EBPF_OP_JSET_REG),   ADD_OPCODE(EBPF_OP_JSET_IMM),  ADD_OPCODE(EBPF_OP_JNE_IMM),
    ADD_OPCODE(EBPF_OP_JNE_REG),    ADD_OPCODE(EBPF_OP_JSGT_IMM),  ADD_OPCODE(EBPF_OP_JSGT_REG),
    ADD_OPCODE(EBPF_OP_JSGE_IMM),   ADD_OPCODE(EBPF_OP_JSGE_REG),  ADD_OPCODE(EBPF_OP_CALL),
    ADD_OPCODE(EBPF_OP_EXIT),       ADD_OPCODE(EBPF_OP_JLT_IMM),   ADD_OPCODE(EBPF_OP_JLT_REG),
    ADD_OPCODE(EBPF_OP_JLE_IMM),    ADD_OPCODE(EBPF_OP_JLE_REG),   ADD_OPCODE(EBPF_OP_JSLT_IMM),
    ADD_OPCODE(EBPF_OP_JSLT_REG),   ADD_OPCODE(EBPF_OP_JSLE_IMM),  ADD_OPCODE(EBPF_OP_JSLE_REG),
    ADD_OPCODE(EBPF_OP_ATOMIC64),   ADD_OPCODE(EBPF_OP_ATOMIC)};

#define IS_ATOMIC_OPCODE(_opcode) \
    (((_opcode) & INST_CLS_MASK) == INST_CLS_STX && ((_opcode) & INST_MODE_MASK) == EBPF_MODE_ATOMIC)

#define IS_JMP_CLASS_OPCODE(_opcode) \
    (((_opcode) & INST_CLS_MASK) == INST_CLS_JMP || ((_opcode) & INST_CLS_MASK) == INST_CLS_JMP32)

#define IS_JMP32_CLASS_OPCODE(_opcode) (((_opcode) & INST_CLS_MASK) == INST_CLS_JMP32)

#define IS_SIGNED_CMP_OPCODE(_opcode)                                                          \
    (((_opcode) >> 4) == (EBPF_MODE_JSGT >> 4) || ((_opcode) >> 4) == (EBPF_MODE_JSGE >> 4) || \
     ((_opcode) >> 4) == (EBPF_MODE_JSLT >> 4) || ((_opcode) >> 4) == (EBPF_MODE_JSLE >> 4))

/**
 * @brief Global operator to permit concatenating a safe and unsafe string.
 *
 * @param[in] lhs Safe string.
 * @param[in] rhs Unsafe string.
 * @return Unsafe string containing safe string + unsafe string.
 */
bpf_code_generator::unsafe_string
operator+(const std::string& lhs, const bpf_code_generator::unsafe_string& rhs)
{
    return bpf_code_generator::unsafe_string(lhs) + rhs;
}

std::string
bpf_code_generator::bpf_code_generator_program::get_register_name(uint8_t id)
{
    if (id >= _countof(_register_names)) {
        throw bpf_code_generator::bpf_code_generator_exception("invalid register id");
    } else {
        referenced_registers.insert(_register_names[id]);
        return _register_names[id];
    }
}

ELFIO::section*
bpf_code_generator::get_required_section(const bpf_code_generator::unsafe_string& name) const
{
    auto section = get_optional_section(name);
    if (!section) {
        throw bpf_code_generator_exception("ELF file has missing or invalid section " + name);
    }
    return section;
}

ELFIO::section*
bpf_code_generator::get_optional_section(const bpf_code_generator::unsafe_string& name) const
{
    auto section = reader.sections[name.raw()];
    if (!is_section_valid(section)) {
        return nullptr;
    }
    return section;
}

bool
bpf_code_generator::is_section_valid(const ELFIO::section* section) const
{
    if (!section) {
        return false;
    }
    if (section->get_data() == nullptr) {
        return false;
    }
    if (section->get_size() == 0) {
        return false;
    }
    return true;
}

bpf_code_generator::unsafe_string
bpf_code_generator::get_section_name_by_index(ELFIO::Elf_Half index) const
{
    if (index >= reader.sections.size()) {
        throw bpf_code_generator_exception("invalid section index");
    }
    return reader.sections[index]->get_name();
}

// This constructor is called when we are starting from an ELF file,
// and so have function names we can use when generating code.
bpf_code_generator::bpf_code_generator(
    std::istream& stream,
    const bpf_code_generator::unsafe_string& file_name,
    const std::optional<std::vector<uint8_t>>& elf_file_hash)
    : c_name(file_name), path(path), elf_file_hash(elf_file_hash)
{
    if (!reader.load(stream)) {
        throw bpf_code_generator_exception("can't process ELF file " + file_name);
    }

    extract_btf_information();
}

// This constructor is called when we just have raw byte code, rather than an ELF file,
// and so have no function names or symbols. We manufacture function names for
// code generation purposes.
bpf_code_generator::bpf_code_generator(
    const bpf_code_generator::unsafe_string& c_name, const std::vector<ebpf_inst>& instructions)
    : c_name(c_name)
{
    bpf_code_generator_program* current_program = add_program(c_name, c_name, 0);
    uint32_t offset = 0;
    for (const auto& instruction : instructions) {
        std::string unsafe_name = "local_subprogram" + std::to_string(offset);
        if (programs.contains(unsafe_name)) {
            // This instruction is the start of a subprogram, so generate the
            // one we just finished and start a new one.
            generate(current_program->program_name);
            current_program = &programs[unsafe_name];
        }
        current_program->output_instructions.push_back({instruction, offset++});
        if (instruction.opcode == INST_OP_CALL && instruction.src == INST_CALL_LOCAL) {
            // Local function call, so we need a subprogram that starts at the indicated offset.
            size_t subprogram_offset = ((size_t)offset) + instruction.imm;
            unsafe_name = "local_subprogram" + std::to_string(subprogram_offset);
            unsafe_string name(unsafe_name);
            add_program(name, ".text", subprogram_offset);
            current_program->output_instructions.back().relocation = name;
        }
    }
    generate(current_program->program_name);

    // Preserve historical behavior for raw-bytecode construction: validate
    // instructions eagerly so malformed instruction streams throw from ctor.
    build_global_helper_index();
}

std::vector<bpf_code_generator::unsafe_string>
bpf_code_generator::program_sections() const
{
    std::vector<bpf_code_generator::unsafe_string> section_names;
    for (const auto& section : reader.sections) {
        if (!is_section_valid(section.get())) {
            continue;
        }
        bpf_code_generator::unsafe_string name = section->get_name();
        if (name.empty() || (section->get_size() == 0) || name == ".text") {
            continue;
        }
        if ((section->get_type() == 1) && (section->get_flags() == 6)) {
            section_names.push_back(section->get_name());
        }
    }
    if (section_names.empty()) {
        auto text_section = get_optional_section(".text");
        if (text_section) {
            section_names.push_back(".text");
        }
    }
    return section_names;
}

void
bpf_code_generator::parse(
    _In_ const ebpf_api_program_info_t* program,
    _In_ const ebpf_program_info_t* program_info,
    const GUID& program_type,
    const GUID& attach_type,
    const std::string& program_info_hash_type,
    _In_ const ebpf_api_program_info_t* infos)
{
    bpf_code_generator_program& current_program = programs[program->program_name];

    current_program.program_info = program_info;
    current_program.elf_section_name = program->section_name;
    current_program.program_name = program->program_name;
    current_program.offset_in_section = program->offset_in_section;
    set_pe_section_name(current_program, program->section_name);
    current_program.set_program_and_attach_type_and_hash_type(program_type, attach_type, program_info_hash_type);
    extract_program(program, infos);
}

void
bpf_code_generator::bpf_code_generator_program::set_program_and_attach_type_and_hash_type(
    const GUID& ptype, const GUID& attach_type, const std::string& hash_type)
{
    memcpy(&this->program_type, &ptype, sizeof(GUID));
    memcpy(&this->expected_attach_type, &attach_type, sizeof(GUID));
    this->program_info_hash_type = hash_type;
}

void
bpf_code_generator::set_program_hash_info(
    const unsafe_string& program_name, const std::optional<std::vector<uint8_t>>& program_info_hash)
{
    bpf_code_generator_program& program = programs[program_name];

    program.program_info_hash = program_info_hash;
}

void
bpf_code_generator::set_map_annotations(
    const unsafe_string& program_name, _In_reads_opt_(count) const ebpf_verifier_map_info_t* annotations, size_t count)
{
    auto& entry = _program_map_annotations[program_name];
    auto& map_name_storage = _program_map_annotation_names[program_name];
    entry.clear();
    map_name_storage.clear();
    if (annotations != nullptr) {
        for (size_t i = 0; i < count; i++) {
            ebpf_verifier_map_info_t annotation_copy = annotations[i];
            if (annotations[i].map_name != nullptr) {
                map_name_storage.emplace_back(annotations[i].map_name);
                annotation_copy.map_name = map_name_storage.back().c_str();
            }
            entry[annotations[i].instruction_offset] = annotation_copy;
        }
    }
}

void
bpf_code_generator::generate(const bpf_code_generator::unsafe_string& program_name)
{
    bpf_code_generator_program& program = programs[program_name];

    program.generate_labels();
    program.build_function_table();
    // Note: encode_instructions() is deferred to build_global_helper_index()
    // so that helper function indices can be remapped to a global index first.
}

std::vector<int32_t>
bpf_code_generator::get_helper_ids(const bpf_code_generator::unsafe_string& program_name)
{
    std::set<int32_t> helper_id_set;

    // Add this program's own helpers.
    bpf_code_generator_program& program = programs[program_name];
    for (const auto& [name, helper] : program.helper_functions) {
        helper_id_set.insert(helper.id);
    }

    // Add helpers from all transitively reachable subprograms.
    auto reachable = get_reachable_subprograms(program_name);
    for (const auto& sub_name : reachable) {
        auto it = programs.find(sub_name);
        if (it != programs.end()) {
            for (const auto& [name, helper] : it->second.helper_functions) {
                helper_id_set.insert(helper.id);
            }
        }
    }

    return std::vector<int32_t>(helper_id_set.begin(), helper_id_set.end());
}

std::vector<bpf_code_generator::btf_resolved_function_dependency_t>
bpf_code_generator::get_btf_resolved_function_dependencies(const bpf_code_generator::unsafe_string& program_name)
{
    std::map<std::string, btf_resolved_function_dependency_t> dependency_map;

    auto append_dependencies = [&dependency_map](const bpf_code_generator_program& program) {
        for (const auto& [btf_id, function] : program.btf_resolved_functions) {
            btf_resolved_function_dependency_t dependency{function.name.raw(), function.module_guid, btf_id};
            dependency_map.try_emplace(_btf_resolved_function_key(function.module_guid, dependency.name), dependency);
        }
    };

    append_dependencies(programs[program_name]);

    auto reachable = get_reachable_subprograms(program_name);
    for (const auto& sub_name : reachable) {
        auto it = programs.find(sub_name);
        if (it != programs.end()) {
            append_dependencies(it->second);
        }
    }

    std::vector<btf_resolved_function_dependency_t> dependencies;
    dependencies.reserve(dependency_map.size());
    for (const auto& [_, dependency] : dependency_map) {
        dependencies.push_back(dependency);
    }

    std::sort(dependencies.begin(), dependencies.end(), [](const auto& left, const auto& right) {
        if (_guid_less(left.module_guid, right.module_guid)) {
            return true;
        }
        if (_guid_less(right.module_guid, left.module_guid)) {
            return false;
        }
        return left.name < right.name;
    });

    return dependencies;
}

void
bpf_code_generator::extract_program(
    const ebpf_api_program_info_t* program_info, _In_ const ebpf_api_program_info_t* infos)
{
    std::vector<ebpf_inst> instructions{
        reinterpret_cast<const ebpf_inst*>(program_info->raw_data),
        reinterpret_cast<const ebpf_inst*>(program_info->raw_data + program_info->raw_data_size)};

    bpf_code_generator_program& program = programs[program_info->program_name];

    // A subprogram can be discovered from multiple entry points. Parse each
    // program exactly once so output_instructions/function tables are not
    // duplicated.
    if (!program.output_instructions.empty()) {
        return;
    }

    uint32_t offset = 0;
    size_t end_index = instructions.size();
    for (size_t index = 0; index < end_index; index++) {
        const auto& instruction = instructions[index];

        // At this point, instructions will contain all subprograms appended by the loader.
        // However, we want only the main program instructions under the main program
        // function, and subprograms to be under their own function.  Note that there may
        // have been multiple subprograms in the same .text section.
        if (instruction.opcode == INST_OP_CALL && instruction.src == INST_CALL_LOCAL) {
            size_t callee_index = index + 1 + instruction.imm;
            if (end_index > callee_index) {
                end_index = callee_index;
            }
            size_t callee_offset = callee_index * sizeof(ebpf_inst);

            // Add subprogram to the list to be parsed.  First we have to find what
            // the original function name was.  We do this by looking through all other
            // programs to see which one matches the content at that offset, modulo relocations.
            // That is, besides having its own entry in the infos list, a subprogram's
            // byte code will have been appended by the loader to the end of the caller's
            // byte code and so will also appear there.  Thus we can detect a subprogram
            // by seeing if another entry's byte code is identical to what appears starting
            // at the current index.  If so, we can get the symbol name from the matching
            // info.
            for (const ebpf_api_program_info_t* info = infos; info; info = info->next) {
                if (program_info->raw_data_size < callee_offset + info->raw_data_size) {
                    continue;
                }
                if (memcmp(program_info->raw_data + callee_offset, info->raw_data, info->raw_data_size) == 0) {
                    add_program(info->program_name, info->section_name, info->offset_in_section);
                    extract_program(info, infos);
                }
            }
        }
        program.output_instructions.push_back({instruction, offset++});
    }

    extract_relocations_and_maps(program_info);
    generate(program_info->program_name);
}

// BTF maps sections are identified as any section called ".maps".
// PREVAIL does not support multiple BTF map sections.
static bool
_is_btf_map_section(const std::string& name)
{
    return name == ".maps";
}

static bool
_is_btf_global_variable_section(const std::string& name)
{
    return name == ".data" || name == ".rodata" || name == ".bss";
}

// Legacy (non-BTF) maps sections are identified as any section called "maps", or matching "maps/<map-name>".
static bool
_is_legacy_map_section(const std::string& name)
{
    std::string maps_prefix = "maps/";
    return name == "maps" || (name.length() > 5 && name.compare(0, maps_prefix.length(), maps_prefix) == 0);
}

void
bpf_code_generator::visit_symbols(symbol_visitor_t visitor, const unsafe_string& section_name)
{
    ELFIO::const_symbol_section_accessor symbols{reader, get_required_section(".symtab")};
    auto target_section = get_required_section(section_name);

    for (ELFIO::Elf_Xword index = 0; index < symbols.get_symbols_num(); index++) {
        std::string unsafe_name{};
        ELFIO::Elf64_Addr value{};
        ELFIO::Elf_Xword size{};
        unsigned char bind{};
        unsigned char symbol_type{};
        ELFIO::Elf_Half section_index{};
        unsigned char other{};
        symbols.get_symbol(index, unsafe_name, value, size, bind, symbol_type, section_index, other);
        if (section_index != target_section->get_index()) {
            continue;
        }
        if (unsafe_name.empty()) {
            continue;
        }
        unsafe_string name(unsafe_name);
        if (value > target_section->get_size()) {
            throw bpf_code_generator_exception("invalid symbol value");
        }

        // Check for overflow of value + size.
        if ((value + size) < value) {
            throw bpf_code_generator_exception("invalid symbol value");
        }

        if ((value + size) > target_section->get_size()) {
            throw bpf_code_generator_exception("invalid symbol value");
        }

        if (section_index == target_section->get_index()) {
            visitor(name, value, bind, symbol_type, size);
        }
    }
}

template <typename T>
static std::vector<T>
vector_of(const ELFIO::section& sec)
{
    auto data = sec.get_data();
    auto size = sec.get_size();
    if ((size % sizeof(T) != 0) || size > UINT32_MAX || !data) {
        throw std::runtime_error("Invalid argument to vector_of");
    }
    return {(T*)data, (T*)(data + size)};
}

static uint32_t
get_uint_value_for_btf_map(
    const libbtf::btf_type_data& btf_data, libbtf::btf_type_id id, const char* member_name, uint32_t default_value)
{
    auto map_struct = btf_data.get_kind_type<libbtf::btf_kind_struct>(id);
    for (const auto& member : map_struct.members) {
        if (member.name == member_name) {
            // This should use value_from_BTF__uint from btf_parser.cpp, but it's static.
            auto value_type_id = btf_data.dereference_pointer(member.type);
            return btf_data.get_kind_type<libbtf::btf_kind_array>(value_type_id).count_of_elements;
        }
    }
    return default_value;
}

// Parse a BTF maps section.
void
bpf_code_generator::parse_btf_maps_section(const unsafe_string& name)
{
    auto map_section = get_optional_section(name);
    if (map_section) {
        auto btf_section = get_required_section(".BTF");
        std::optional<libbtf::btf_type_data> btf_data = vector_of<std::byte>(*btf_section);
        std::vector<prevail::EbpfMapDescriptor> map_descriptors;

        auto map_data = libbtf::parse_btf_map_section(btf_data.value());
        std::map<std::string, size_t> map_offsets;
        size_t anonymous_map_count = 0;
        for (auto& map : map_data) {
            if (map.name.empty()) {
                map.name = "__anonymous_" + std::to_string(++anonymous_map_count);
            }
            // Skip the global variable maps as they are handled separately.
            if (map.name == ".bss" || map.name == ".data" || map.name == ".rodata") {
                continue;
            }
            map_offsets.insert({map.name, map_descriptors.size()});
            map_descriptors.push_back({
                .original_fd = static_cast<int>(map.type_id),
                .type = map.map_type,
                .key_size = map.key_size,
                .value_size = map.value_size,
                .max_entries = map.max_entries,
                .inner_map_fd = static_cast<int>(map.inner_map_type_id != 0 ? map.inner_map_type_id : -1),
            });
        }
        auto map_name_to_index = map_offsets;

        std::map<std::pair<size_t, size_t>, unsafe_string> map_names_by_offset;
        std::map<unsafe_string, size_t> map_names_to_values_offset;

        // Emit map definitions in the same order as the maps in the .maps section.
        visit_symbols(
            [&](const unsafe_string& unsafe_symbol_name,
                uint64_t symbol_value,
                unsigned char bind,
                unsigned char symbol_type,
                uint64_t symbol_size) {
                UNREFERENCED_PARAMETER(bind);
                UNREFERENCED_PARAMETER(symbol_type);
                UNREFERENCED_PARAMETER(symbol_size);
                auto range = std::make_pair(symbol_value, symbol_value + symbol_size);
                if (map_names_by_offset.find(range) == map_names_by_offset.end()) {
                    map_names_by_offset[range] = unsafe_symbol_name;
                }
            },
            name);

        // Add anonymous maps to the end of the map list.
        size_t last_map_offset = map_names_by_offset.size() != 0 ? map_names_by_offset.rbegin()->first.second : 1;
        for (auto& map : map_data) {
            if (!map.name.starts_with("__anonymous")) {
                continue;
            }
            map_names_by_offset[std::make_pair(last_map_offset, last_map_offset)] = map.name;
            last_map_offset++;
        }

        for (const auto& [range, unsafe_symbol_name] : map_names_by_offset) {
            if (map_name_to_index.find(unsafe_symbol_name.raw()) == map_name_to_index.end()) {
                throw bpf_code_generator_exception("map symbol not found in map section");
            }
            ebpf_map_definition_in_file_t map_definition{};
            prevail::EbpfMapDescriptor map_descriptor = map_descriptors[map_name_to_index[unsafe_symbol_name.raw()]];

            map_definition.type = static_cast<ebpf_map_type_t>(map_descriptor.type);
            map_definition.key_size = map_descriptor.key_size;
            map_definition.value_size = map_descriptor.value_size;
            map_definition.max_entries = map_descriptor.max_entries;
            map_definition.id = map_descriptor.original_fd;
            map_definition.inner_id = map_descriptor.inner_map_fd != -1 ? map_descriptor.inner_map_fd : 0;
            map_definition.map_flags =
                get_uint_value_for_btf_map(btf_data.value(), map_descriptor.original_fd, "map_flags", 0);
            map_definition.pinning = static_cast<ebpf_pin_type_t>(
                get_uint_value_for_btf_map(btf_data.value(), map_descriptor.original_fd, "pinning", LIBBPF_PIN_NONE));

            auto map_struct = btf_data->get_kind_type<libbtf::btf_kind_struct>(map_descriptor.original_fd);
            for (const auto& member : map_struct.members) {
                // "values" is a variable length array of pointers to values.
                // Compute the offset of the values array and resize the vector
                // to hold the initial values.
                if (member.name == "values") {
                    map_names_to_values_offset[unsafe_symbol_name] = member.offset_from_start_in_bits / 8;
                    if (map_names_to_values_offset[unsafe_symbol_name] > (range.second - range.first)) {
                        throw bpf_code_generator_exception("map values offset is outside of map range");
                    }

                    // Compute the number of initial values and resize the vector.
                    // Size is the number of bytes in the range minus the offset of the values array divided by the
                    // size of a pointer.
                    size_t value_count =
                        ((range.second - range.first) - map_names_to_values_offset[unsafe_symbol_name]) /
                        sizeof(uintptr_t);
                    if (value_count > 0) {
                        // If the map is statically initialized, then the keys must be uint32_t.
                        if (map_definition.key_size != sizeof(uint32_t)) {
                            throw bpf_code_generator_exception("map keys must be uint32_t for static initialization");
                        }
                        map_initial_values[unsafe_symbol_name].resize(value_count);
                    }
                }
            }
            map_definitions[unsafe_symbol_name] = {map_definition, map_definitions.size()};
        }

        // Extract any initial values for maps.
        // Maps are stored in the .maps section. The symbols for the .maps section gives the starting and ending offset
        // of each map. The relocations for the .maps section give the offset of the initial values for each map.
        // Each relocation record is a pair of (offset, symbol) where the symbol is the map value to insert.
        // To convert offset to index in the "values" field, the first step is to determine which map the offset is
        // for. This is done by finding the map whose range contains the offset. Then the offset is converted to an
        // index by subtracting the offset of the values array and dividing by the size of a pointer.
        // Finally the value is inserted into the map's initial values vector at the computed index.
        auto map_relocation_section = get_optional_section(".rel.maps");
        if (map_relocation_section) {
            ELFIO::const_symbol_section_accessor symbols{reader, get_required_section(".symtab")};
            ELFIO::const_relocation_section_accessor relocation_reader{reader, map_relocation_section};
            ELFIO::Elf_Xword relocation_count = relocation_reader.get_entries_num();
            for (ELFIO::Elf_Xword relocation_index = 0; relocation_index < relocation_count; relocation_index++) {
                ELFIO::Elf64_Addr offset{};
                ELFIO::Elf_Word symbol{};
                unsigned int type{};
                ELFIO::Elf_Sxword addend{};
                relocation_reader.get_entry(relocation_index, offset, symbol, type, addend);
                {
                    std::string unsafe_name{};
                    ELFIO::Elf64_Addr value{};
                    ELFIO::Elf_Xword size{};
                    unsigned char bind{};
                    unsigned char symbol_type{};
                    ELFIO::Elf_Half section_index{};
                    unsigned char other{};
                    if (!symbols.get_symbol(
                            symbol, unsafe_name, value, size, bind, symbol_type, section_index, other)) {
                        throw bpf_code_generator_exception("Can't perform relocation at offset ", offset);
                    }

                    // Determine which map this offset is in.
                    // The map_names_by_offset map is sorted by start and end offset of the map.
                    // The lower_bound function returns the first entry where the (start, end) offset is >=
                    // (offset, 0). Because this range has an invalid end offset, it will never be an exact match
                    // and will always return the first map that starts after the offset.
                    auto iter = map_names_by_offset.lower_bound(std::make_pair(offset, 0));

                    // Boundary conditions are:
                    // 1. The offset is before the first map -> iter == map_names_by_offset.begin()
                    // 2. The offset is after the last map -> iter == map_names_by_offset.end()

                    // map_names_by_offset cannot be empty because there is at least one map.

                    // Select the previous map if it exists.
                    if (iter != map_names_by_offset.begin()) {
                        iter--;
                    } else {
                        // If there is no previous map, then the offset is before the first map.
                        throw bpf_code_generator_exception("Can't perform relocation at offset ", offset);
                    }

                    // Sanity check that the offset is within the map range.
                    if (offset < iter->first.first || offset > iter->first.second) {
                        throw bpf_code_generator_exception("Can't perform relocation at offset ", offset);
                    }

                    auto map_name = iter->second;
                    // Convert the relocation offset into an index in the initial value array.
                    // iter->first.first is the start of map data in the .maps section.
                    // map_names_to_values_offset[map_name] is the offset of the values array in the map data.
                    // offset is from the start of the .maps section where the relocation is performed.
                    // The index is the offset from the start of the values array divided by the size of a pointer.
                    size_t value_array_start = iter->first.first + map_names_to_values_offset[map_name];
                    size_t value_array_index = (offset - value_array_start) / sizeof(uintptr_t);
                    if (value_array_index >= map_initial_values[map_name].size()) {
                        throw bpf_code_generator_exception("Can't perform relocation at offset ", offset);
                    }
                    map_initial_values[map_name][value_array_index] = unsafe_name;
                }
            }
        }
    }
}

/**
 * @brief Given the file name and the section name, generate a libbpf compatible map name for the global variable map.
 *
 * @param[in] c_file_name The name of the EBPF program as a c style name.
 * @param[in] section_name The section name.
 * @return The libbpf compatible map name.
 */
static std::string
_get_btf_global_var_map_name(
    const bpf_code_generator::unsafe_string& c_file_name, const bpf_code_generator::unsafe_string& section_name)
{
    std::string c_file_name_str = c_file_name.raw();
    // Truncate the name to at most 7 characters to match how libbpf handles map names for global variables.
    // See: https://github.com/libbpf/libbpf/blob/444f3c0e7a0fbfeeac4b3809a184c6640ce10306/src/libbpf.c#L1839C1-L1871C5
    // The truncated name may result in a collision, but this is the behavior on which libbpf consumers rely.
    c_file_name_str.resize(min(c_file_name_str.size(), (size_t)7));
    return c_file_name_str + section_name.raw();
}

void
bpf_code_generator::parse_btf_global_variable_section(const unsafe_string& name)
{
    auto btf_section = get_required_section(".BTF");
    std::optional<libbtf::btf_type_data> btf_data = vector_of<std::byte>(*btf_section);
    std::vector<prevail::EbpfMapDescriptor> map_descriptors;

    auto map_data = libbtf::parse_btf_map_section(btf_data.value());
    uint32_t global_variable_map_value_size = 0;

    bool section_has_map = false;

    for (const auto& map : map_data) {
        if (map.name != name.raw()) {
            continue;
        }
        section_has_map = true;
        ebpf_map_definition_in_file_t map_definition{};
        map_definition.type = BPF_MAP_TYPE_ARRAY;
        map_definition.key_size = map.key_size;
        map_definition.value_size = map.value_size;
        map_definition.max_entries = map.max_entries;
        map_definition.id = map.type_id;
        global_variable_map_value_size = map.value_size;

        map_definitions[_get_btf_global_var_map_name(c_name, name)] = {map_definition, map_definitions.size()};
    }

    if (!section_has_map) {
        return;
    }

    // Extract any initial values for global variables.
    auto section = reader.sections[name.raw()];
    std::vector<std::uint8_t> data;
    auto section_size = section->get_size();
    if (section_size > MAXIMUM_GLOBAL_VARIABLE_SECTION_SIZE) {
        throw bpf_code_generator_exception("global variable section is too large");
    }

    // If the section_size (from the ELF file) and the map value size (from BTF) don't match,
    // then something is wrong. Prevent this from proceeding as it will likely result in
    // generating invalid code that corrupts memory.
    if (section_size != global_variable_map_value_size) {
        throw bpf_code_generator_exception("The global variable section size does not match the map value size");
    }

    data.resize(section_size);
    if (section->get_data()) {
        memcpy(data.data(), section->get_data(), section->get_size());
    }

    // Save the data for the global variable section.
    global_variable_sections.insert(
        {_get_btf_global_var_map_name(c_name, name), {global_variable_sections.size(), data}});
}

// Parse global data (currently map information) in the eBPF file.
void
bpf_code_generator::parse_global_data()
{
    for (auto& section : reader.sections) {
        std::string name = section->get_name();
        if (_is_btf_map_section(name)) {
            parse_btf_maps_section(name);
        } else if (_is_btf_global_variable_section(name)) {
            parse_btf_global_variable_section(name);
        } else if (_is_legacy_map_section(name)) {
            parse_legacy_maps_section(name);
        }
    }
}

static std::tuple<std::string, ELFIO::Elf_Half>
_get_symbol_name_and_section_index(ELFIO::const_symbol_section_accessor& symbols, ELFIO::Elf_Xword index)
{
    std::string symbol_name;
    ELFIO::Elf64_Addr value{};
    ELFIO::Elf_Xword size{};
    unsigned char bind{};
    unsigned char type{};
    ELFIO::Elf_Half section_index{};
    unsigned char other{};
    symbols.get_symbol(index, symbol_name, value, size, bind, type, section_index, other);
    return {symbol_name, section_index};
}

// We should consider refactoring the code that parses ELF files into a form that can be used by both ebpf-verifier and
// bpf2c.
void
bpf_code_generator::parse_legacy_maps_section(const unsafe_string& name)
{
    auto map_section = get_optional_section(name);
    if (!map_section) {
        return;
    }

    // Count the number of symbols that point into this maps section.
    ELFIO::const_symbol_section_accessor symbols{reader, get_required_section(".symtab")};
    int map_count = 0;
    for (ELFIO::Elf_Xword index = 0; index < symbols.get_symbols_num(); index++) {
        auto [symbol_name, section_index] = _get_symbol_name_and_section_index(symbols, index);
        if ((section_index == map_section->get_index()) && !symbol_name.empty()) {
            map_count++;
        }
    }
    if (map_count == 0) {
        return;
    }

    size_t data_size = map_section->get_size();
    size_t map_record_size = data_size / map_count;
    if (map_record_size == 0) {
        return;
    }

    if (data_size % map_record_size != 0) {
        throw bpf_code_generator_exception(
            "bad maps section size, must be a multiple of " + std::to_string(map_record_size));
    }

    size_t old_map_count = map_definitions.size();
    for (ELFIO::Elf_Xword i = 0; i < symbols.get_symbols_num(); i++) {
        std::string unsafe_symbol_name;
        ELFIO::Elf64_Addr symbol_value{};
        unsigned char symbol_bind{};
        unsigned char symbol_type{};
        ELFIO::Elf_Half symbol_section_index{};
        unsigned char symbol_other{};
        ELFIO::Elf_Xword symbol_size{};

        symbols.get_symbol(
            i,
            unsafe_symbol_name,
            symbol_value,
            symbol_size,
            symbol_bind,
            symbol_type,
            symbol_section_index,
            symbol_other);

        if (symbol_section_index == map_section->get_index()) {
            if (symbol_size != map_record_size) {
                throw bpf_code_generator_exception("invalid map size");
            }
            if (symbol_value > map_section->get_size()) {
                throw bpf_code_generator_exception("invalid symbol value");
            }
            if ((symbol_value + symbol_size) > map_section->get_size()) {
                throw bpf_code_generator_exception("invalid symbol value");
            }

            // Copy the data from the record into an ebpf_map_definition_in_file_t structure,
            // zero-padding any extra, and being careful not to overflow the buffer.
            map_definitions[unsafe_symbol_name].definition = {};
            memcpy(
                &map_definitions[unsafe_symbol_name].definition,
                map_section->get_data() + symbol_value,
                min(sizeof(map_definitions[unsafe_symbol_name].definition), map_record_size));

            map_definitions[unsafe_symbol_name].index = old_map_count + (symbol_value / map_record_size);
        }
    }

    if (map_definitions.size() != old_map_count + map_count) {
        throw bpf_code_generator_exception("bad maps section, map must have associated symbol");
    }
}

bpf_code_generator::bpf_code_generator_program*
bpf_code_generator::add_program(
    const unsafe_string& program_name, const unsafe_string& elf_section_name, size_t offset_in_section)
{
    bpf_code_generator::bpf_code_generator_program* program = &programs[program_name];
    program->program_name = program_name;
    program->elf_section_name = elf_section_name;
    program->offset_in_section = offset_in_section;
    set_pe_section_name(*program, elf_section_name);
    return program;
}

bool
bpf_code_generator::is_subprogram(const bpf_code_generator_program& program) const
{
    return (programs.size() > 1 && program.elf_section_name == ".text");
}

std::set<bpf_code_generator::unsafe_string>
bpf_code_generator::get_reachable_subprograms(const unsafe_string& entry_name) const
{
    std::set<unsafe_string> reachable;
    std::vector<unsafe_string> worklist;
    worklist.push_back(entry_name);
    while (!worklist.empty()) {
        auto current = worklist.back();
        worklist.pop_back();
        auto it = programs.find(current);
        if (it == programs.end()) {
            continue;
        }
        for (const auto& inst : it->second.output_instructions) {
            if (inst.instruction.opcode == INST_OP_CALL && inst.instruction.src == INST_CALL_LOCAL &&
                !inst.relocation.empty() && reachable.find(inst.relocation) == reachable.end()) {
                reachable.insert(inst.relocation);
                worklist.push_back(inst.relocation);
            }
        }
    }
    return reachable;
}

size_t
bpf_code_generator::get_maximum_call_depth(const unsafe_string& entry_name) const
{
    std::map<unsafe_string, size_t> maximum_depths;
    std::set<unsafe_string> active_calls;
    std::function<size_t(const unsafe_string&)> calculate_depth = [&](const unsafe_string& program_name) {
        if (const auto it = maximum_depths.find(program_name); it != maximum_depths.end()) {
            return it->second;
        }
        if (!active_calls.insert(program_name).second) {
            throw bpf_code_generator_exception("recursive local function call: " + program_name.raw());
        }

        const auto program = programs.find(program_name);
        if (program == programs.end()) {
            throw bpf_code_generator_exception("local function call target not found: " + program_name.raw());
        }

        size_t maximum_depth = 1;
        for (const auto& instruction : program->second.output_instructions) {
            if (instruction.instruction.opcode == INST_OP_CALL && instruction.instruction.src == INST_CALL_LOCAL) {
                if (instruction.relocation.empty()) {
                    throw bpf_code_generator_exception("local function call target not found: " + program_name.raw());
                }
                maximum_depth = std::max(maximum_depth, 1 + calculate_depth(instruction.relocation));
            }
        }

        active_calls.erase(program_name);
        maximum_depths.emplace(program_name, maximum_depth);
        return maximum_depth;
    };

    return calculate_depth(entry_name);
}

void
bpf_code_generator::build_global_helper_index()
{
    // Only apply map annotations to the program they were generated for.
    // Subprogram local offsets restart at 0 and could collide with main program offsets.
    static const std::unordered_map<uint32_t, ebpf_verifier_map_info_t> empty_annotations;

    // Assign collision-free C identifiers for all programs and resolve local-call targets.
    std::set<std::string> used_program_c_names;
    for (auto& [prog_key, program] : programs) {
        auto effective_name = !program.program_name.empty() ? program.program_name : prog_key;
        std::string base = effective_name.c_identifier();
        std::string candidate = base;
        size_t suffix = 1;
        while (!used_program_c_names.insert(candidate).second) {
            candidate = base + "_" + std::to_string(suffix++);
        }
        program.sanitized_program_name = candidate;
    }
    for (auto& [_, program] : programs) {
        for (auto& inst : program.output_instructions) {
            if (inst.instruction.opcode == INST_OP_CALL && inst.instruction.src == INST_CALL_LOCAL &&
                !inst.relocation.empty()) {
                auto target_it = programs.find(inst.relocation);
                if (target_it != programs.end() && !target_it->second.sanitized_program_name.empty()) {
                    inst.call_target_c_name = target_it->second.sanitized_program_name;
                }
            }
        }
    }

    // Check if the module has any subprograms (.text section functions).
    bool has_subprograms = false;
    for (const auto& [_, program] : programs) {
        if (is_subprogram(program)) {
            has_subprograms = true;
            break;
        }
    }

    if (!has_subprograms) {
        // No subprograms — encode instructions with original per-program ordering.
        global_helpers_ordered.clear();
        global_btf_resolved_functions_ordered.clear();
        for (auto& [prog_name, program] : programs) {
            if (program.output_instructions.size() > 0) {
                auto ann_it = _program_map_annotations.find(prog_name);
                const auto& annotations =
                    (ann_it != _program_map_annotations.end()) ? ann_it->second : empty_annotations;
                program.encode_instructions(map_definitions, global_variable_sections, annotations);
            }
        }
        return;
    }

    // Module has subprograms. Build a global helper index so that entry programs
    // and their reachable subprograms share consistent helper_data[] indices.
    // Collect all unique helpers across all programs (entry + sub), keyed by helper_id.
    // Using std::map<int32_t, ...> gives us sorted-by-id order for deterministic output.
    std::map<int32_t, unsafe_string> all_helpers;
    for (const auto& [prog_name, program] : programs) {
        for (const auto& [name, helper] : program.helper_functions) {
            if (all_helpers.find(helper.id) == all_helpers.end()) {
                all_helpers[helper.id] = name;
            }
        }
    }

    // Build ordered list: position in vector = global index.
    global_helpers_ordered.clear();
    std::map<int32_t, size_t> id_to_global_index;
    size_t index = 0;
    for (const auto& [id, name] : all_helpers) {
        global_helpers_ordered.push_back({name, id});
        id_to_global_index[id] = index++;
    }

    std::vector<btf_resolved_function_t> all_btf_resolved_functions;
    std::map<std::string, size_t> btf_key_to_global_index;
    for (const auto& [program_name, program] : programs) {
        UNREFERENCED_PARAMETER(program_name);
        for (const auto& [btf_id, function] : program.btf_resolved_functions) {
            UNREFERENCED_PARAMETER(btf_id);
            auto key = _btf_resolved_function_key(function.module_guid, function.name.raw());
            if (btf_key_to_global_index.find(key) == btf_key_to_global_index.end()) {
                btf_key_to_global_index[key] = all_btf_resolved_functions.size();
                all_btf_resolved_functions.push_back(function);
            }
        }
    }

    std::sort(
        all_btf_resolved_functions.begin(), all_btf_resolved_functions.end(), [](const auto& left, const auto& right) {
            if (_guid_less(left.module_guid, right.module_guid)) {
                return true;
            }
            if (_guid_less(right.module_guid, left.module_guid)) {
                return false;
            }
            return left.name.raw() < right.name.raw();
        });

    global_btf_resolved_functions_ordered.clear();
    global_btf_resolved_functions_ordered.reserve(all_btf_resolved_functions.size());
    btf_key_to_global_index.clear();
    for (size_t function_index = 0; function_index < all_btf_resolved_functions.size(); function_index++) {
        all_btf_resolved_functions[function_index].index = function_index;
        global_btf_resolved_functions_ordered.push_back(all_btf_resolved_functions[function_index]);
        btf_key_to_global_index[_btf_resolved_function_key(
            all_btf_resolved_functions[function_index].module_guid,
            all_btf_resolved_functions[function_index].name.raw())] = function_index;
    }

    // Remap each program's helper_functions to use global indices.
    for (auto& [prog_name, program] : programs) {
        for (auto& [name, helper] : program.helper_functions) {
            helper.index = id_to_global_index[helper.id];
        }
        for (auto& [_, function] : program.btf_resolved_functions) {
            function.index =
                btf_key_to_global_index[_btf_resolved_function_key(function.module_guid, function.name.raw())];
        }
    }

    // Now encode instructions for all programs (deferred from generate()).
    for (auto& [prog_name, program] : programs) {
        if (program.output_instructions.size() > 0) {
            auto ann_it = _program_map_annotations.find(prog_name);
            const auto& annotations = (ann_it != _program_map_annotations.end()) ? ann_it->second : empty_annotations;
            program.encode_instructions(map_definitions, global_variable_sections, annotations);
        }
    }

    // Propagate map references from reachable subprograms to entry programs.
    for (auto& [prog_name, program] : programs) {
        if (program.output_instructions.size() == 0 || is_subprogram(program)) {
            continue;
        }
        auto reachable = get_reachable_subprograms(prog_name);
        for (const auto& sub_name : reachable) {
            auto it = programs.find(sub_name);
            if (it != programs.end()) {
                program.referenced_map_indices.insert(
                    it->second.referenced_map_indices.begin(), it->second.referenced_map_indices.end());
            }
        }
    }
}

void
bpf_code_generator::extract_relocations_and_maps(_In_ const struct _ebpf_api_program_info* program)
{
    bpf_code_generator_program* current_program = &programs[program->program_name];

    auto map_section = get_optional_section("maps");
    if (map_section == nullptr) {
        map_section = get_optional_section(".maps");
    }
    ELFIO::const_symbol_section_accessor symbols{reader, get_required_section(".symtab")};
    std::set<unsafe_string> global_variable_section_names{".data", ".rodata", ".bss"};

    unsafe_string section_name(program->section_name);
    auto relocations = get_optional_section(".rel" + section_name);
    if (!relocations) {
        relocations = get_optional_section(".rela" + section_name);
    }

    if (relocations) {
        ELFIO::const_relocation_section_accessor relocation_reader{reader, relocations};
        ELFIO::Elf_Xword relocation_count = relocation_reader.get_entries_num();
        for (ELFIO::Elf_Xword index = 0; index < relocation_count; index++) {
            ELFIO::Elf64_Addr offset{};
            ELFIO::Elf_Word symbol{};
            unsigned int type{};
            ELFIO::Elf_Sxword addend{};
            relocation_reader.get_entry(index, offset, symbol, type, addend);
            {
                std::string unsafe_name{};
                ELFIO::Elf64_Addr value{};
                ELFIO::Elf_Xword size{};
                unsigned char bind{};
                unsigned char symbol_type{};
                ELFIO::Elf_Half section_index{};
                unsigned char other{};
                if (!symbols.get_symbol(symbol, unsafe_name, value, size, bind, symbol_type, section_index, other)) {
                    throw bpf_code_generator_exception("Can't perform relocation at offset ", offset);
                }
                if (offset < current_program->offset_in_section ||
                    offset >= current_program->offset_in_section +
                                  current_program->output_instructions.size() * sizeof(ebpf_inst)) {
                    // Relocation is for a different program.
                    continue;
                }
                current_program->output_instructions[(offset - current_program->offset_in_section) / sizeof(ebpf_inst)]
                    .relocation = unsafe_name;

                auto relocation_section_name = get_section_name_by_index(section_index);

                if (map_section && section_index == map_section->get_index()) {
                    // Check that the map exists in the list of map definitions.
                    if (map_definitions.find(unsafe_name) == map_definitions.end()) {
                        throw bpf_code_generator_exception("map not found in map definitions: " + unsafe_name);
                    }
                } else if (
                    global_variable_section_names.find(relocation_section_name) !=
                    global_variable_section_names.end()) {
                    if (!unsafe_name.empty()) {
                        throw bpf_code_generator_exception("Global variables must be static");
                    }
                    current_program
                        ->output_instructions[(offset - current_program->offset_in_section) / sizeof(ebpf_inst)]
                        .relocation = _get_btf_global_var_map_name(c_name, relocation_section_name);
                }
            }
        }
    }
}

void
bpf_code_generator::extract_btf_information()
{
    auto btf = get_optional_section(".BTF");
    auto btf_ext = get_optional_section(".BTF.ext");

    if (!btf || !btf_ext) {
        return;
    }

    std::vector<std::byte> btf_data(
        reinterpret_cast<const std::byte*>(btf->get_data()),
        reinterpret_cast<const std::byte*>(btf->get_data()) + btf->get_size());
    std::vector<std::byte> btf_ext_data(
        reinterpret_cast<const std::byte*>(btf_ext->get_data()),
        reinterpret_cast<const std::byte*>(btf_ext->get_data()) + btf_ext->get_size());

    libbtf::btf_parse_line_information(
        btf_data,
        btf_ext_data,
        [&section_line_info = this->section_line_info](
            const std::string& section,
            uint32_t instruction_offset,
            const std::string& file_name,
            const std::string& source,
            uint32_t line_number,
            uint32_t column_number) {
            line_info_t info{file_name, source, line_number, column_number};
            section_line_info[section].emplace(instruction_offset / sizeof(ebpf_inst), info);
        });
}

void
bpf_code_generator::bpf_code_generator_program::generate_labels()
{
    std::vector<output_instruction_t>& program_output = output_instructions;

    // Tag jump targets.
    for (size_t i = 0; i < program_output.size(); i++) {
        auto& output_instruction = program_output[i];
        if (!IS_JMP_CLASS_OPCODE(output_instruction.instruction.opcode)) {
            continue;
        }
        if (output_instruction.instruction.opcode == INST_OP_CALL) {
            continue;
        }
        if (output_instruction.instruction.opcode == INST_OP_EXIT) {
            continue;
        }
        int32_t offset =
            ((output_instruction.instruction.opcode == INST_OP_JA32) ? output_instruction.instruction.imm
                                                                     : output_instruction.instruction.offset);
        if ((i + offset + 1) >= program_output.size()) {
            throw bpf_code_generator_exception("invalid jump target", i);
        }
        program_output[i + offset + 1].jump_target = true;
    }

    // Add labels to instructions that are targets of jumps.
    size_t label_index = 1;
    for (auto& output_instruction : program_output) {
        if (!output_instruction.jump_target) {
            continue;
        }
        output_instruction.label = "label_" + std::to_string(label_index++);
    }
}

void
bpf_code_generator::bpf_code_generator_program::build_function_table()
{
    std::vector<output_instruction_t>& program_output = output_instructions;

    // Gather helper_functions.
    size_t index = 0;
    std::map<int32_t, size_t> id_to_index;
    for (auto& output : program_output) {
        if (output.instruction.opcode != INST_OP_CALL) {
            continue;
        }

        if (output.instruction.src == INST_CALL_STATIC_HELPER) {
            int32_t helper_id = output.instruction.imm;
            size_t helper_index;
            auto existing_index = id_to_index.find(helper_id);
            if (existing_index == id_to_index.end()) {
                helper_index = index++;
                id_to_index[helper_id] = helper_index;
            } else {
                helper_index = existing_index->second;
            }

            // Always maintain a canonical helper_id_<imm> entry.
            bpf_code_generator::unsafe_string canonical_name = "helper_id_";
            canonical_name += std::to_string(helper_id);
            helper_functions[canonical_name] = {helper_id, helper_index};

            // Also keep the relocation alias (if any) mapped to the same index.
            if (!output.relocation.empty()) {
                helper_functions[output.relocation] = {helper_id, helper_index};
            }
        } else if (output.instruction.src == INST_CALL_BTF_HELPER) {
            const ebpf_btf_resolved_function_info_t* function_info = nullptr;
            int32_t btf_id = output.instruction.imm;
            auto result = ebpf_get_btf_resolved_function_info_from_verifier(btf_id, &function_info);
            if (result != EBPF_SUCCESS || function_info == nullptr || function_info->prototype.name == nullptr) {
                throw bpf_code_generator_exception("Failed to get BTF-resolved function information");
            }

            btf_resolved_function_t function{function_info->prototype.name, function_info->module_guid, 0};
            btf_resolved_functions[btf_id] = function;
        } else {
            // Non-BTF calls are handled elsewhere and do not add BTF-resolved dependencies.
        }
    }

    std::vector<std::pair<int32_t, btf_resolved_function_t*>> ordered_functions;
    ordered_functions.reserve(btf_resolved_functions.size());
    for (auto& [btf_id, function] : btf_resolved_functions) {
        ordered_functions.push_back({btf_id, &function});
    }

    std::sort(ordered_functions.begin(), ordered_functions.end(), [](const auto& left, const auto& right) {
        if (_guid_less(left.second->module_guid, right.second->module_guid)) {
            return true;
        }
        if (_guid_less(right.second->module_guid, left.second->module_guid)) {
            return false;
        }
        return left.second->name.raw() < right.second->name.raw();
    });

    for (size_t function_index = 0; function_index < ordered_functions.size(); function_index++) {
        ordered_functions[function_index].second->index = function_index;
    }
}

static bool
is_optimized_array_lookup(const ebpf_verifier_map_info_t& ann)
{
    return ann.helper_id == BPF_FUNC_map_lookup_elem && ann.map_name != nullptr && ann.map_type == BPF_MAP_TYPE_ARRAY &&
           !ann.is_inner_map_template;
}

void
bpf_code_generator::bpf_code_generator_program::encode_instructions(
    std::map<unsafe_string, map_info_t>& map_definitions,
    std::map<unsafe_string, global_variable_section_t>& global_variable_sections,
    const std::unordered_map<uint32_t, ebpf_verifier_map_info_t>& map_annotations)
{
    if (instructions_encoded) {
        // Instructions have already been encoded for this program, so skip re-encoding.
        return;
    }

    std::vector<output_instruction_t>& program_output = output_instructions;
    auto effective_program_name = !program_name.empty() ? program_name : elf_section_name;
    auto helper_array_prefix = "runtime_context->helper_data[{}]";
    auto btf_resolved_function_array_prefix = "runtime_context->btf_resolved_function_data[{}]";

    // Encode instructions.
    for (size_t i = 0; i < program_output.size(); i++) {
        auto& output = program_output[i];
        auto& inst = output.instruction;

        switch (inst.opcode & INST_CLS_MASK) {
        case INST_CLS_ALU:
        case INST_CLS_ALU64: {
            std::string destination = get_register_name(inst.dst);
            std::string source;
            if (inst.opcode & INST_SRC_REG) {
                source = get_register_name(inst.src);
            } else {
                source = "IMMEDIATE(" + std::to_string(inst.imm) + ")";
            }
            bool is64bit = (inst.opcode & INST_CLS_MASK) == INST_CLS_ALU64;
            int bits = is64bit ? 64 : 32;
            AluOperations operation = static_cast<AluOperations>(inst.opcode >> 4);
            std::string swap_function;
            std::string type;
            switch (operation) {
            case AluOperations::Add:
                output.lines.push_back(std::format("{} += {};", destination, source));
                break;
            case AluOperations::Sub:
                output.lines.push_back(std::format("{} -= {};", destination, source));
                break;
            case AluOperations::Mul:
                output.lines.push_back(std::format("{} *= {};", destination, source));
                break;
            case AluOperations::Div:
                type = (is64bit) ? "" : "(uint32_t)";
                if (inst.offset == 1) {
                    // Signed division.
                    output.lines.push_back(std::format(
                        "if (!((int{}_t){} == INT{}_MIN && (int{}_t){} == -1)) {{",
                        bits,
                        destination,
                        bits,
                        bits,
                        source));
                    output.lines.push_back(std::format(
                        INDENT "{} = {}{} ? ((int{}_t){} / (int{}_t){}) : 0;",
                        destination,
                        type,
                        source,
                        bits,
                        destination,
                        bits,
                        source));
                    output.lines.push_back("}");
                } else {
                    // Unsigned division.
                    output.lines.push_back(std::format(
                        "{} = {}{} ? ({}{} / {}{}) : 0;", destination, type, source, type, destination, type, source));
                }
                break;
            case AluOperations::Or:
                output.lines.push_back(std::format("{} |= {};", destination, source));
                break;
            case AluOperations::And:
                output.lines.push_back(std::format("{} &= {};", destination, source));
                break;
            case AluOperations::Lsh:
                if (is64bit) {

                    // Shifts of >= 64 bits on 64-bit values result in undefined behavior so mask off the msb of the
                    // shift size, i.e., the 'source' in this case.
                    // Note: The 'duplication' of the following two lines for the 32-bit variant is deliberate as this
                    // allows the use of the (applicable) native size for the shift_mask variable, thus doing away with
                    // 'casting' that would otherwise be required. This also makes the code more readable.
                    uint64_t shift_mask = 0x3F;
                    output.lines.push_back(std::format("{} <<= ({} & {});", destination, source, shift_mask));
                } else {

                    // Shifts of >= 32 bits on 32-bit values result in undefined behavior so mask off the msb of the
                    // shift size, i.e., the 'source' in this case.
                    uint32_t shift_mask = 0x1F;
                    output.lines.push_back(std::format("{} <<= ({} & {});", destination, source, shift_mask));
                }
                break;
            case AluOperations::Rsh:
                if (is64bit) {

                    // Shifts of >= 64 bits on 64-bit values result in undefined behavior so mask off the msb of the
                    // shift size, i.e., the 'source' in this case.
                    // Note: The 'duplication' of the following two lines for the 32-bit variant is deliberate as this
                    // allows the use of the (applicable) native size for the shift_mask variable, thus doing away with
                    // 'casting' that would otherwise be required. This also makes the code more readable.
                    uint64_t shift_mask = 0x3F;
                    output.lines.push_back(std::format("{} >>= ({} & {});", destination, source, shift_mask));
                } else {

                    // Shifts of >= 32 bits on 32-bit values result in undefined behavior so mask off the msb of the
                    // shift size, i.e., the 'source' in this case.
                    // The one 'uint32_t' cast here is required to truncate the destination register's initial value to
                    // 32 bits prior to using it, given that this is a 32-bit rsh operation.
                    uint32_t shift_mask = 0x1F;
                    output.lines.push_back(std::format("{} = (uint32_t){};", destination, destination));
                    output.lines.push_back(std::format("{} >>= ({} & {});", destination, source, shift_mask));
                }
                break;
            case AluOperations::Neg:
                output.lines.push_back(std::format("{} = -(int64_t){};", destination, destination));
                break;
            case AluOperations::Mod:
                type = (is64bit) ? "" : "(uint32_t)";
                if (inst.offset == 1) {
                    // Signed modulo.
                    output.lines.push_back(std::format(
                        "if ((int{}_t){} == INT{}_MIN && (int{}_t){} == -1) {{",
                        bits,
                        destination,
                        bits,
                        bits,
                        source));
                    output.lines.push_back(std::format(INDENT "{} = 0;", destination));
                    output.lines.push_back("} else {");
                    output.lines.push_back(std::format(
                        INDENT "{} = {}{} ? ((int{}_t){} % (int{}_t){}) : (int{}_t){};",
                        destination,
                        type,
                        source,
                        bits,
                        destination,
                        bits,
                        source,
                        bits,
                        destination));
                    output.lines.push_back("}");
                } else {
                    // Unsigned modulo.
                    output.lines.push_back(std::format(
                        "{} = {}{} ? ({}{} % {}{}) : {}{};",
                        destination,
                        type,
                        source,
                        type,
                        destination,
                        type,
                        source,
                        type,
                        destination));
                }
                break;
            case AluOperations::Xor:
                output.lines.push_back(std::format("{} ^= {};", destination, source));
                break;
            case AluOperations::Mov:
                type = (is64bit) ? "(uint64_t)(int64_t)" : "(uint32_t)(int32_t)";
                switch (inst.offset) {
                case 0:
                    output.lines.push_back(std::format("{} = {};", destination, source));
                    break;
                case 8:
                    output.lines.push_back(std::format("{} = {}(int8_t){};", destination, type, source));
                    break;
                case 16:
                    output.lines.push_back(std::format("{} = {}(int16_t){};", destination, type, source));
                    break;
                case 32:
                    output.lines.push_back(std::format("{} = {}(int32_t){};", destination, type, source));
                    break;
                default:
                    throw bpf_code_generator_exception("invalid operand", output.instruction_offset);
                }
                break;
            case AluOperations::Arsh:
                if (is64bit) {
                    uint64_t shift_mask = 0x3F;
                    output.lines.push_back(std::format(
                        "{} = (int64_t){} >> (uint32_t)({} & {});", destination, destination, source, shift_mask));
                } else {
                    uint32_t shift_mask = 0x1F;
                    output.lines.push_back(std::format("{} = (int32_t){};", destination, destination));
                    output.lines.push_back(std::format(
                        "{} = (int32_t){} >> (uint32_t)({} & {});", destination, destination, source, shift_mask));
                }
                break;
            case AluOperations::ByteOrder: {
                std::string size_type = "";
                if ((inst.opcode & INST_CLS_MASK) == INST_CLS_ALU64) {
                    if (output.instruction.opcode & INST_END_BE) {
                        throw bpf_code_generator_exception("invalid operand", output.instruction_offset);
                    } else {
                        switch (inst.imm) {
                        case 16:
                            swap_function = "swap16";
                            size_type = "uint16_t";
                            break;
                        case 32:
                            swap_function = "swap32";
                            size_type = "uint32_t";
                            break;
                        case 64:
                            is64bit = true;
                            swap_function = "swap64";
                            size_type = "uint64_t";
                            break;
                        default:
                            throw bpf_code_generator_exception("invalid operand", output.instruction_offset);
                        }
                    }
                } else if (output.instruction.opcode & INST_END_BE) {
                    switch (inst.imm) {
                    case 16:
                        swap_function = "htobe16";
                        size_type = "uint16_t";
                        break;
                    case 32:
                        swap_function = "htobe32";
                        size_type = "uint32_t";
                        break;
                    case 64:
                        is64bit = true;
                        swap_function = "htobe64";
                        size_type = "uint64_t";
                        break;
                    default:
                        throw bpf_code_generator_exception("invalid operand", output.instruction_offset);
                    }
                } else {
                    switch (inst.imm) {
                    case 16:
                        swap_function = "htole16";
                        size_type = "uint16_t";
                        break;
                    case 32:
                        swap_function = "htole32";
                        size_type = "uint32_t";
                        break;
                    case 64:
                        is64bit = true;
                        swap_function = "htole64";
                        size_type = "uint64_t";
                        break;
                    default:
                        throw bpf_code_generator_exception("invalid operand", output.instruction_offset);
                    }
                }
                output.lines.push_back(
                    std::format("{} = {}(({}){});", destination, swap_function, size_type, destination));
            } break;
            default:
                throw bpf_code_generator_exception("invalid operand", output.instruction_offset);
            }
            if (!is64bit) {
                output.lines.push_back(std::format("{} &= UINT32_MAX;", destination));
            }

        } break;
        case INST_CLS_LD: {
            i++;
            if (inst.opcode != INST_OP_LDDW_IMM) {
                throw bpf_code_generator_exception("invalid operand", output.instruction_offset);
            }
            if (i >= program_output.size()) {
                throw bpf_code_generator_exception("invalid operand", output.instruction_offset);
            }
            std::string destination = get_register_name(inst.dst);
            if (inst.src == INST_LD_MODE_IMM) {
                uint64_t imm = static_cast<uint32_t>(program_output[i].instruction.imm);
                imm <<= 32;
                imm |= static_cast<uint32_t>(output.instruction.imm);
                std::string source;
                source = "(uint64_t)" + std::to_string(imm);
                output.lines.push_back(std::format("{} = {};", destination, source));
            } else if (inst.src == INST_LD_MODE_MAP_FD) {
                std::string source;
                auto map_definition = map_definitions.find(output.relocation);
                if (map_definition == map_definitions.end()) {
                    throw bpf_code_generator_exception(
                        "Map " + output.relocation + " doesn't exist", output.instruction_offset);
                }
                source =
                    std::format("runtime_context->map_data[{}].address", std::to_string(map_definition->second.index));
                output.lines.push_back(std::format("{} = POINTER({});", destination, source));
                referenced_map_indices.insert(map_definitions[output.relocation].index);
            } else if (inst.src == INST_LD_MODE_MAP_VALUE) {
                std::string source;
                uint64_t imm = static_cast<uint32_t>(program_output[i].instruction.imm);
                auto global_section = global_variable_sections.find(output.relocation);
                if (global_section == global_variable_sections.end()) {
                    throw bpf_code_generator_exception(
                        "Map " + output.relocation + " doesn't exist", output.instruction_offset);
                }
                source = std::format(
                    "runtime_context->global_variable_section_data[{}].address_of_map_value + {}",
                    std::to_string(global_section->second.index),
                    std::to_string(imm));
                // As an example, this produces the following line:
                // r0 = POINTER(_global_variable_sections[1].address_of_map_value + 4);
                output.lines.push_back(std::format("{} = POINTER({});", destination, source));
                referenced_map_indices.insert(map_definitions[output.relocation].index);
            }
        } break;
        case INST_CLS_LDX: {
            std::string size_num;
            std::string destination = get_register_name(inst.dst);
            std::string source = get_register_name(inst.src);
            std::string offset = "OFFSET(" + std::to_string(inst.offset) + ")";
            bool is_sign_extend = (inst.opcode & INST_MODE_MASK) == INST_MODE_MEMSX;
            switch (inst.opcode & INST_SIZE_DW) {
            case INST_SIZE_B:
                size_num = "8";
                break;
            case INST_SIZE_H:
                size_num = "16";
                break;
            case INST_SIZE_W:
                size_num = "32";
                break;
            case INST_SIZE_DW:
                size_num = "64";
                // Sign-extending a 64-bit value is a no-op, treat as regular load.
                is_sign_extend = false;
                break;
            default:
                throw bpf_code_generator_exception("invalid operand", output.instruction_offset);
            }
            if (is_sign_extend) {
                // Sign-extending load (RFC 9669): read the value and sign-extend to 64 bits.
                output.lines.push_back(
                    std::format("READ_ONCE_S{}({}, {}, {});", size_num, destination, source, offset));
            } else {
                output.lines.push_back(std::format("READ_ONCE_{}({}, {}, {});", size_num, destination, source, offset));
            }
        } break;
        case INST_CLS_ST:
        case INST_CLS_STX: {
            std::string size_type;
            std::string lock_type;
            std::string size_num;
            std::string size_64_or_blank;
            std::string destination = get_register_name(inst.dst);
            std::string source;
            std::string raw_source;
            bool is_complex = false;
            if ((inst.opcode & INST_CLS_MASK) == INST_CLS_ST) {
                source = "IMMEDIATE(" + std::to_string(inst.imm) + ")";
            } else {
                source = get_register_name(inst.src);
            }
            std::string offset = "OFFSET(" + std::to_string(inst.offset) + ")";
            switch (inst.opcode & INST_SIZE_DW) {
            case INST_SIZE_B:
                size_num = "8";
                size_type = "uint8_t";
                break;
            case INST_SIZE_H:
                size_num = "16";
                size_type = "uint16_t";
                break;
            case INST_SIZE_W:
                size_num = "32";
                size_type = "uint32_t";
                lock_type = "volatile long";
                break;
            case INST_SIZE_DW:
                size_num = "64";
                size_64_or_blank = "64";
                size_type = "uint64_t";
                lock_type = "volatile int64_t";
                break;
            default:
                throw bpf_code_generator_exception("invalid operand", output.instruction_offset);
            }
            raw_source = source;
            source = "(" + size_type + ")" + source;
            if ((inst.opcode & INST_MODE_MASK) == EBPF_MODE_ATOMIC) {
                auto line = std::string("");
                switch (inst.imm) {
                case EBPF_ATOMIC_ADD:
                case EBPF_ATOMIC_ADD_FETCH:
                    line = std::format(
                        "InterlockedExchangeAdd{}(({}*)(uintptr_t)({} + {}), {});",
                        size_64_or_blank,
                        lock_type,
                        destination,
                        offset,
                        source);
                    break;
                case EBPF_ATOMIC_OR:
                case EBPF_ATOMIC_OR_FETCH:
                    line = std::format(
                        "InterlockedOr{}(({}*)(uintptr_t)({} + {}), {});",
                        size_64_or_blank,
                        lock_type,
                        destination,
                        offset,
                        source);
                    break;
                case EBPF_ATOMIC_AND:
                case EBPF_ATOMIC_AND_FETCH:
                    line = std::format(
                        "InterlockedAnd{}(({}*)(uintptr_t)({} + {}), {});",
                        size_64_or_blank,
                        lock_type,
                        destination,
                        offset,
                        source);
                    break;
                case EBPF_ATOMIC_XOR:
                case EBPF_ATOMIC_XOR_FETCH:
                    line = std::format(
                        "InterlockedXor{}(({}*)(uintptr_t)({} + {}), {});",
                        size_64_or_blank,
                        lock_type,
                        destination,
                        offset,
                        source);
                    break;
                case EBPF_ATOMIC_XCHG:
                    is_complex = true;
                    line = std::format(
                        "{} = InterlockedExchange{}(({}*)(uintptr_t)({} + {}), {});",
                        raw_source,
                        size_64_or_blank,
                        lock_type,
                        destination,
                        offset,
                        source);
                    break;
                case EBPF_ATOMIC_CMPXCHG:
                    is_complex = true;
                    line = std::format(
                        "r0 = ({})InterlockedCompareExchange{}(({}*)(uintptr_t)({} + {}), {}, r0);",
                        size_type,
                        size_64_or_blank,
                        lock_type,
                        destination,
                        offset,
                        source);
                    break;
                default:
                    throw bpf_code_generator_exception("invalid atomic operation", inst.imm);
                }
                if ((inst.imm & EBPF_ATOMIC_FETCH) && (!is_complex)) {
                    output.lines.push_back(std::format("{} = ({}){}", raw_source, size_type, line));
                } else {
                    output.lines.push_back(line);
                }
            } else if ((inst.opcode & INST_MODE_MASK) == EBPF_MODE_MEM) {
                output.lines.push_back(
                    std::format("WRITE_ONCE_{}({}, {}, {});", size_num, destination, source, offset));
            } else {
                throw bpf_code_generator_exception("invalid atomic mode", inst.opcode & INST_MODE_MASK);
            }
        } break;
        case INST_CLS_JMP:
        case INST_CLS_JMP32: {
            std::string destination = get_register_name(inst.dst);
            std::string destination_cast;
            if (IS_JMP32_CLASS_OPCODE(inst.opcode)) {
                destination_cast = IS_SIGNED_CMP_OPCODE(inst.opcode) ? "(int32_t)" : "(uint32_t)";
            } else {
                destination_cast = IS_SIGNED_CMP_OPCODE(inst.opcode) ? "(int64_t)" : "";
            }

            std::string source;
            std::string source_cast;
            if (inst.opcode & INST_SRC_REG) {
                source = get_register_name(inst.src);
                if (IS_JMP32_CLASS_OPCODE(inst.opcode)) {
                    source_cast = IS_SIGNED_CMP_OPCODE(inst.opcode) ? "(int32_t)" : "(uint32_t)";
                } else {
                    source_cast = IS_SIGNED_CMP_OPCODE(inst.opcode) ? "(int64_t)" : "";
                }
            } else {
                source = "IMMEDIATE(" + std::to_string(inst.imm) + ")";
            }
            if ((inst.opcode >> 4) >= _countof(_predicate_format_string)) {
                throw bpf_code_generator_exception("invalid operand", output.instruction_offset);
            }

            auto& format = _predicate_format_string[inst.opcode >> 4];
            if (inst.opcode == INST_OP_JA16) {
                std::string target = program_output[i + inst.offset + 1].label;
                output.lines.push_back("goto " + target + ";");
            } else if (inst.opcode == INST_OP_JA32) {
                std::string target = program_output[i + inst.imm + 1].label;
                output.lines.push_back("goto " + target + ";");
            } else if (inst.opcode == INST_OP_CALL && inst.src == INST_CALL_STATIC_HELPER) {
                std::string function_name;
                int32_t helper_id;
                auto helper_function = helper_functions.find("helper_id_" + std::to_string(output.instruction.imm));
                if (helper_function == helper_functions.end() && !output.relocation.empty()) {
                    helper_function = helper_functions.find(output.relocation);
                }
                assert(helper_function != helper_functions.end());
                auto str = std::to_string(helper_function->second.index);
                function_name = std::vformat(helper_array_prefix, make_format_args(str));
                helper_id = helper_function->second.id;

                // For BPF_FUNC_map_lookup_elem on BPF_MAP_TYPE_ARRAY maps, emit
                // an inline array lookup instead of an indirect helper call.
                // Uses verifier-provided annotations that prove which map r1
                // holds at this call site (via abstract domain singleton check).
                bool inlined = false;
                if (helper_id == BPF_FUNC_map_lookup_elem) {
                    auto ann_it = map_annotations.find(output.instruction_offset);
                    if (ann_it != map_annotations.end() && is_optimized_array_lookup(ann_it->second)) {
                        // Look up the map in bpf2c's own map_definitions by name
                        // to get the correct runtime map_data index.
                        auto map_it = map_definitions.find(ann_it->second.map_name);
                        if (map_it != map_definitions.end()) {
                            const auto& ann = ann_it->second;
                            output.lines.push_back("{");
                            output.lines.push_back(
                                INDENT "uint32_t _array_key = *(uint32_t*)(uintptr_t)" + get_register_name(2) + ";");
                            output.lines.push_back(std::format(INDENT "if (_array_key < {}) {{", ann.max_entries));
                            output.lines.push_back(std::format(
                                INDENT INDENT "{} = (uint64_t)(uintptr_t)"
                                              "(runtime_context->map_data[{}].array_data + "
                                              "(uint64_t)_array_key * {});",
                                get_register_name(0),
                                map_it->second.index,
                                ann.value_size));
                            output.lines.push_back(INDENT "} else {");
                            output.lines.push_back(INDENT INDENT + get_register_name(0) + " = 0;");
                            output.lines.push_back(INDENT "}");
                            output.lines.push_back("}");
                            inlined = true;
                        }
                    }
                }

                if (!inlined) {
                    output.lines.push_back(
                        get_register_name(0) + " = " + function_name + ".address(" + get_register_name(1) + ", " +
                        get_register_name(2) + ", " + get_register_name(3) + ", " + get_register_name(4) + ", " +
                        get_register_name(5) + ", context);");
                }

                // BPF_FUNC_tail_call (helper ID 5). Emit a static return-on-success
                // check only for tail call helpers, instead of a runtime tail_call
                // flag check.
                if (helper_id == BPF_FUNC_tail_call) {
                    output.lines.push_back(std::format("if ({} == 0) {{", get_register_name(0)));
                    output.lines.push_back(INDENT "return 0;");
                    output.lines.push_back("}");
                }

                // Emit prefetch for the next map operation's data structure.
                // Scan forward to find the next LDDW that loads a map address,
                // and emit a prefetch hint so the CPU can begin fetching the map
                // data into cache while the current eBPF instructions execute.
                for (size_t j = i + 1; j < program_output.size(); j++) {
                    auto& future_inst = program_output[j].instruction;
                    if (future_inst.opcode == INST_OP_LDDW_IMM && future_inst.src == INST_LD_MODE_MAP_FD &&
                        !program_output[j].relocation.empty()) {
                        auto future_map = map_definitions.find(program_output[j].relocation);
                        if (future_map != map_definitions.end()) {
                            // Determine if the next map operation will be an optimized
                            // array lookup by scanning forward from the LDDW to find
                            // the associated CALL and checking its annotation.
                            bool future_is_optimized_array = false;
                            for (size_t k = j + 1; k < program_output.size(); k++) {
                                auto& k_inst = program_output[k].instruction;
                                if (k_inst.opcode == INST_OP_CALL && k_inst.src == INST_CALL_STATIC_HELPER) {
                                    auto future_ann = map_annotations.find(program_output[k].instruction_offset);
                                    if (future_ann != map_annotations.end() &&
                                        is_optimized_array_lookup(future_ann->second)) {
                                        future_is_optimized_array = true;
                                    }
                                    break;
                                }
                                if (program_output[k].jump_target || (k_inst.opcode & INST_CLS_MASK) == INST_CLS_JMP ||
                                    (k_inst.opcode & INST_CLS_MASK) == INST_CLS_JMP32) {
                                    break;
                                }
                            }
                            if (future_is_optimized_array) {
                                output.lines.push_back(std::format(
                                    "PreFetchCacheLine(PF_TEMPORAL_LEVEL_1, "
                                    "runtime_context->map_data[{}].array_data);",
                                    future_map->second.index));
                            } else {
                                output.lines.push_back(std::format(
                                    "PreFetchCacheLine(PF_TEMPORAL_LEVEL_1, "
                                    "runtime_context->map_data[{}].address);",
                                    future_map->second.index));
                            }
                        }
                        break;
                    }
                    // Stop scanning if we hit a jump target, branch, or another call,
                    // as the prefetch may not be on the executed path.
                    if (program_output[j].jump_target || (future_inst.opcode & INST_CLS_MASK) == INST_CLS_JMP ||
                        (future_inst.opcode & INST_CLS_MASK) == INST_CLS_JMP32) {
                        break;
                    }
                }
            } else if (inst.opcode == INST_OP_CALL && inst.src == INST_CALL_BTF_HELPER) {
                auto function = btf_resolved_functions.find(inst.imm);
                if (function == btf_resolved_functions.end()) {
                    throw bpf_code_generator_exception("invalid BTF-resolved function", output.instruction_offset);
                }
                auto function_index = std::to_string(function->second.index);
                auto function_name = std::vformat(btf_resolved_function_array_prefix, make_format_args(function_index));
                output.lines.push_back(
                    get_register_name(0) + " = ((helper_function_t)" + function_name + ".address)(" +
                    get_register_name(1) + ", " + get_register_name(2) + ", " + get_register_name(3) + ", " +
                    get_register_name(4) + ", " + get_register_name(5) + ", context);");
            } else if (inst.opcode == INST_OP_CALL && inst.src == INST_CALL_LOCAL) {
                std::string function_name =
                    !output.call_target_c_name.empty() ? output.call_target_c_name : output.relocation.c_identifier();
                output.lines.push_back(
                    get_register_name(0) + " = " + function_name + "(" + get_register_name(1) + ", " +
                    get_register_name(2) + ", " + get_register_name(3) + ", " + get_register_name(4) + ", " +
                    get_register_name(5) + ", " + get_register_name(10) +
                    " - UBPF_STACK_SIZE, context, "
                    "runtime_context);");
            } else if (inst.opcode == INST_OP_EXIT) {
                output.lines.push_back("return " + get_register_name(0) + ";");
            } else {
                std::string target = program_output[i + inst.offset + 1].label;
                if (target.empty()) {
                    throw bpf_code_generator_exception("invalid jump target", output.instruction_offset);
                }

                std::string predicate =
                    vformat(format, make_format_args(destination_cast, destination, source_cast, source));
                output.lines.push_back(vformat("if ({}) {{", make_format_args(predicate)));
                output.lines.push_back(vformat(INDENT "goto {};", make_format_args(target)));
                output.lines.push_back("}");
            }
        } break;

        default:
            throw bpf_code_generator_exception("invalid operand", output.instruction_offset);
        }
    }

    instructions_encoded = true;
}

void
bpf_code_generator::emit_subprogram(std::ostream& output_stream, const bpf_code_generator_program& subprogram)
{
    std::string prolog_line_info;

    // Emit entry point.
    const std::string sub_c_id = !subprogram.sanitized_program_name.empty() ? subprogram.sanitized_program_name
                                                                            : subprogram.program_name.c_identifier();
    output_stream << prolog_line_info << "static uint64_t\n"
                  << sub_c_id
                  << "(uint64_t r1, uint64_t r2, uint64_t r3, uint64_t r4, uint64_t r5, uint64_t r10, void* context, "
                     "const program_runtime_context_t* runtime_context)"
                  << std::endl;
    output_stream << prolog_line_info << "{" << std::endl;

    // Emit prologue.
    for (const auto& r : _register_names) {
        // Skip args.
        if (_callee_register_args.find(r) != _callee_register_args.end()) {
            if (subprogram.referenced_registers.find(r) == subprogram.referenced_registers.end()) {
                output_stream << prolog_line_info << INDENT "(void)" << r.c_str() << ";" << std::endl;
            }
            continue;
        }

        // Skip unused registers.
        if (subprogram.referenced_registers.find(r) == subprogram.referenced_registers.end()) {
            continue;
        }
        output_stream << prolog_line_info << INDENT "register uint64_t " << r.c_str() << " = 0;" << std::endl;
    }
    if (subprogram.helper_functions.size() == 0 && subprogram.btf_resolved_functions.size() == 0) {
        // Avoid unused parameter warning.
        output_stream << prolog_line_info << INDENT "(void)context;" << std::endl;
    }
    if (subprogram.referenced_map_indices.size() == 0 && subprogram.helper_functions.size() == 0 &&
        subprogram.btf_resolved_functions.size() == 0) {
        output_stream << prolog_line_info << INDENT "UNREFERENCED_PARAMETER(runtime_context);" << std::endl;
    }
    output_stream << std::endl;

    auto& line_info = section_line_info[subprogram.elf_section_name];
    subprogram.emit_instructions(output_stream, line_info);

    // Emit epilogue.
    output_stream << prolog_line_info << "}" << std::endl;
}

void
bpf_code_generator::bpf_code_generator_program::emit_instructions(
    std::ostream& output_stream, std::map<size_t, line_info_t>& line_info) const
{
    std::string prolog_line_info;

    for (const auto& output : output_instructions) {
        if (output.lines.empty()) {
            continue;
        }
        if (!output.label.empty()) {
            output_stream << output.label << ":" << std::endl;
        }
        auto current_line = line_info.find(output.instruction_offset);
        if (current_line != line_info.end() && !current_line->second.file_name.empty() &&
            current_line->second.line_number != 0) {
            prolog_line_info = std::format(
                "#line {} {}\n",
                std::to_string(current_line->second.line_number),
                current_line->second.file_name.quoted_filename());
        }
#if defined(_DEBUG) || defined(BPF2C_VERBOSE)
        output_stream << INDENT "// " << _opcode_name_strings[output.instruction.opcode];
        if (IS_ATOMIC_OPCODE(output.instruction.opcode)) {
            output_stream << "_" << _atomic_opcode_name_strings[output.instruction.imm];
        }
        output_stream << " pc=" << output.instruction_offset << " dst=r" << std::to_string(output.instruction.dst)
                      << " src=r" << std::to_string(output.instruction.src)
                      << " offset=" << std::to_string(output.instruction.offset)
                      << " imm=" << std::to_string(output.instruction.imm) << std::endl;

#endif
        for (const auto& line : output.lines) {
            output_stream << prolog_line_info << INDENT "" << line << std::endl;
        }
    }
}

void
bpf_code_generator::emit_c_code(std::ostream& output_stream)
{
    // Emit C file.
    output_stream << "#include \"bpf2c.h\"" << std::endl << "#include \"ebpf_version.h\"" << std::endl << std::endl;

    // Emit hash data in its own section.
    if (elf_file_hash.has_value()) {
        output_stream << "#pragma const_seg(push, \"hash\")" << std::endl;
        output_stream << "const uint8_t _elf_hash[] = {" << std::endl;
        for (size_t i = 0; i < elf_file_hash.value().size(); i++) {
            if (i % 16 == 0) {
                output_stream << INDENT "";
            }
            output_stream << std::to_string(elf_file_hash.value().at(i)) << ", ";
            if (i % 16 == 15) {
                output_stream << std::endl;
            }
        }
        output_stream << "};" << std::endl;
        output_stream << "#pragma const_seg(pop)" << std::endl;
        output_stream << "#pragma comment(linker, \"/INCLUDE:_elf_hash\")" << std::endl;
        output_stream << std::endl;
    }

    output_stream << "static void" << std::endl
                  << "_get_hash(_Outptr_result_buffer_maybenull_(*size) const uint8_t** hash, _Out_ size_t* size)"
                  << std::endl;
    output_stream << "{" << std::endl;
    if (elf_file_hash.has_value()) {
        output_stream << INDENT "*hash = _elf_hash;" << std::endl;
        output_stream << INDENT "*size = sizeof(_elf_hash);" << std::endl;
    } else {
        output_stream << INDENT "*hash = NULL;" << std::endl;
        output_stream << INDENT "*size = 0;" << std::endl;
    }
    output_stream << "}" << std::endl;
    output_stream << std::endl;

    // Emit import tables.
    if (map_definitions.size() > 0) {
        output_stream << "#pragma data_seg(push, \"maps\")" << std::endl;
        output_stream << "static map_entry_t _maps[] = {" << std::endl;
        size_t map_size = map_definitions.size();

        // Sort maps by index.
        std::vector<std::tuple<bpf_code_generator::unsafe_string, map_info_t>> maps_by_index(map_size);
        for (const auto& pair : map_definitions) {
            if (pair.second.index >= maps_by_index.size()) {
                throw bpf_code_generator_exception("Invalid map section");
            }
            maps_by_index[pair.second.index] = pair;
        }

        // Emit maps by index.
        for (const auto& [name, entry] : maps_by_index) {
            std::string map_type;
            std::string map_pinning;
            if (entry.definition.type < _countof(_ebpf_map_type_names)) {
                map_type = _ebpf_map_type_names[entry.definition.type];
            } else {
                map_type = std::to_string(entry.definition.type);
            }
            if (entry.definition.pinning < _countof(_ebpf_pin_type_names)) {
                map_pinning = _ebpf_pin_type_names[entry.definition.pinning];
            } else {
                map_pinning = std::to_string(entry.definition.pinning);
            }
            double width = 0;
            width = std::max(width, (double)map_type.size() - 1);
            width = std::max(width, std::log10((size_t)entry.definition.key_size));
            width = std::max(width, std::log10((size_t)entry.definition.value_size));
            width = std::max(width, std::log10((size_t)entry.definition.max_entries));
            width = std::max(width, std::log10((size_t)entry.definition.inner_map_idx));
            width = std::max(width, (double)map_pinning.size() - 1);
            width = std::max(width, std::log10((size_t)entry.definition.id));

            width = std::max(width, std::log10((size_t)entry.definition.inner_id));
            width = std::max(width, (double)name.quoted().size());
            width = std::max(width, std::log10((size_t)entry.definition.map_flags));
            auto stream_width = static_cast<std::streamsize>(std::floor(width) + 1);
            stream_width += 2; // Add space for the trailing ", "

            output_stream << INDENT "{" << std::endl;
            output_stream << INDENT " {0, 0}," << std::endl;
            output_stream << INDENT " {" << std::endl;
            output_stream << INDENT INDENT " " << std::left << std::setw(stream_width)
                          << std::to_string(EBPF_NATIVE_MAP_ENTRY_CURRENT_VERSION) + "," << "// Current Version."
                          << std::endl;
            output_stream << INDENT INDENT " " << std::left << std::setw(stream_width)
                          << std::to_string(EBPF_NATIVE_MAP_ENTRY_CURRENT_VERSION_SIZE) + ","
                          << "// Struct size up to the last field." << std::endl;
            output_stream << INDENT INDENT " " << std::left << std::setw(stream_width)
                          << std::to_string(EBPF_NATIVE_MAP_ENTRY_CURRENT_VERSION_TOTAL_SIZE) + ","
                          << "// Total struct size including padding." << std::endl;
            output_stream << INDENT " }," << std::endl;
            output_stream << INDENT " {" << std::endl;
            output_stream << INDENT INDENT " " << std::left << std::setw(stream_width) << map_type + ","
                          << "// Type of map." << std::endl;
            output_stream << INDENT INDENT " " << std::left << std::setw(stream_width)
                          << std::to_string(entry.definition.key_size) + "," << "// Size in bytes of a map key."
                          << std::endl;
            output_stream << INDENT INDENT " " << std::left << std::setw(stream_width)
                          << std::to_string(entry.definition.value_size) + "," << "// Size in bytes of a map value."
                          << std::endl;
            output_stream << INDENT INDENT " " << std::left << std::setw(stream_width)
                          << std::to_string(entry.definition.max_entries) + ","
                          << "// Maximum number of entries allowed in the map." << std::endl;
            output_stream << INDENT INDENT " " << std::left << std::setw(stream_width)
                          << std::to_string(entry.definition.inner_map_idx) + "," << "// Inner map index." << std::endl;
            output_stream << INDENT INDENT " " << std::left << std::setw(stream_width) << map_pinning + ","
                          << "// Pinning type for the map." << std::endl;
            output_stream << INDENT INDENT " " << std::left << std::setw(stream_width)
                          << std::to_string(entry.definition.id) + "," << "// Identifier for a map template."
                          << std::endl;
            output_stream << INDENT INDENT " " << std::left << std::setw(stream_width)
                          << std::to_string(entry.definition.inner_id) + "," << "// The id of the inner map template."
                          << std::endl;
            output_stream << INDENT " }," << std::endl;
            output_stream << INDENT " " << std::left << std::setw(stream_width) << name.quoted() + "," << "// Map name."
                          << std::endl;
            output_stream << INDENT " " << std::left << std::setw(stream_width)
                          << std::to_string(entry.definition.map_flags) + "," << "// Map creation flags." << std::endl;
            output_stream << INDENT "}," << std::endl;
        }
        output_stream << "};" << std::endl;
        output_stream << "#pragma data_seg(pop)" << std::endl;
        output_stream << std::endl;
        output_stream << "static void" << std::endl
                      << "_get_maps(_Outptr_result_buffer_maybenull_(*count) map_entry_t** maps, _Out_ size_t* count)"
                      << std::endl;
        output_stream << "{" << std::endl;
        output_stream << INDENT "*maps = _maps;" << std::endl;
        output_stream << INDENT "*count = " << std::to_string(map_definitions.size()) << ";" << std::endl;
        output_stream << "}" << std::endl;
        output_stream << std::endl;
    } else {
        output_stream << "static void" << std::endl
                      << "_get_maps(_Outptr_result_buffer_maybenull_(*count) map_entry_t** maps, _Out_ size_t* count)"
                      << std::endl;
        output_stream << "{" << std::endl;
        output_stream << INDENT "*maps = NULL;" << std::endl;
        output_stream << INDENT "*count = 0;" << std::endl;
        output_stream << "}" << std::endl;
        output_stream << std::endl;
    }

    // Emit global variable sections.
    if (global_variable_sections.size() > 0) {
        size_t global_variable_section_size = global_variable_sections.size();
        // Sort global variable sections by index.
        std::vector<std::tuple<bpf_code_generator::unsafe_string, global_variable_section_t>>
            global_variable_sections_by_index(global_variable_section_size);
        for (const auto& pair : global_variable_sections) {
            if (pair.second.index >= global_variable_sections_by_index.size()) {
                throw bpf_code_generator_exception("Invalid global variable section");
            }
            global_variable_sections_by_index[pair.second.index] = pair;
        }

        for (const auto& [name, entry] : global_variable_sections_by_index) {
            output_stream << "const char " << name.c_identifier() << "_initial_data[] = {";
            for (size_t i = 0; i < entry.initial_data.size(); i++) {
                output_stream << std::to_string(entry.initial_data.at(i));
                if (i < entry.initial_data.size() - 1) {
                    output_stream << ", ";
                }
            }
            output_stream << "};" << std::endl << std::endl;
        }

        output_stream << "#pragma data_seg(push, \"global_variables\")" << std::endl;
        output_stream << "static global_variable_section_info_t _global_variable_sections[] = {" << std::endl;

        for (const auto& [name, entry] : global_variable_sections_by_index) {
            output_stream << INDENT "{" << std::endl;
            output_stream << INDENT INDENT ".header = {" << EBPF_NATIVE_GLOBAL_VARIABLE_SECTION_INFO_CURRENT_VERSION
                          << ", " << EBPF_NATIVE_GLOBAL_VARIABLE_SECTION_INFO_CURRENT_VERSION_SIZE << ", "
                          << EBPF_NATIVE_GLOBAL_VARIABLE_SECTION_INFO_CURRENT_VERSION_TOTAL_SIZE << "}," << std::endl;
            output_stream << INDENT INDENT ".name = " << name.quoted() << "," << std::endl;
            output_stream << INDENT INDENT ".size = " << std::to_string(entry.initial_data.size()) << "," << std::endl;
            output_stream << INDENT INDENT ".initial_data = &" << name.c_identifier() + "_initial_data," << std::endl;
            output_stream << INDENT "}," << std::endl;
        }
        output_stream << "};" << std::endl;
        output_stream << "#pragma data_seg(pop)" << std::endl;
        output_stream << std::endl;
        output_stream << "static void" << std::endl << "_get_global_variable_sections(" << std::endl;
        output_stream << INDENT "_Outptr_result_buffer_maybenull_(*count) global_variable_section_info_t** "
                                "global_variable_sections,"
                      << std::endl;
        output_stream << INDENT "_Out_ size_t* count)" << std::endl;
        output_stream << "{" << std::endl;
        output_stream << INDENT "*global_variable_sections = _global_variable_sections;" << std::endl;
        output_stream << INDENT "*count = " << std::to_string(global_variable_sections.size()) << ";" << std::endl;
        output_stream << "}" << std::endl;
        output_stream << std::endl;
    } else {
        output_stream << "static void" << std::endl << "_get_global_variable_sections(" << std::endl;
        output_stream << INDENT "_Outptr_result_buffer_maybenull_(*count) global_variable_section_info_t** "
                                "global_variable_sections,"
                      << std::endl;
        output_stream << INDENT "_Out_ size_t* count)" << std::endl;
        output_stream << "{" << std::endl;
        output_stream << INDENT "*global_variable_sections = NULL;" << std::endl;
        output_stream << INDENT "*count = 0;" << std::endl;
        output_stream << "}" << std::endl;
        output_stream << std::endl;
    }

    // Get count of programs not including subprograms.
    size_t program_count = 0;
    bool subprograms_emitted = false;
    for (auto& [name, program] : programs) {
        if (program.output_instructions.size() == 0) {
            continue;
        }
        if (is_subprogram(program)) {
            continue;
        }
        program_count++;
    }

    // Build a global helper function index across all programs in the module and
    // encode instructions (deferred from generate() to allow global index assignment).
    build_global_helper_index();

    for (auto& [name, program] : programs) {
        if (program.output_instructions.size() == 0) {
            continue;
        }

        auto program_name = !program.program_name.empty() ? program.program_name : name;
        const std::string prog_c_id =
            !program.sanitized_program_name.empty() ? program.sanitized_program_name : program_name.c_identifier();

        // Skip subprograms — their helpers are included in the entry program's helper array.
        if (is_subprogram(program)) {
            continue;
        }

        // Emit the helper function array for this entry program.
        // When subprograms exist, emit the full global helper array for every entry
        // program so helper_data[] indices stay dense and consistent with encoded calls.
        // When no subprograms exist, emit the program's own helpers in original order.
        if (!global_helpers_ordered.empty()) {
            // Subprogram mode: use global index ordering so shared subprograms see
            // consistent helper_data[] indices.  Entries for helpers that this entry
            // program does NOT transitively use are emitted as sentinels
            // (helper_id = 0, name = "") so the native loader can skip them during
            // resolution and hash computation.
            std::string helper_array_name = prog_c_id + "_helpers";
            output_stream << "static helper_function_entry_t " << helper_array_name << "[] = {" << std::endl;

            // Build the set of helper IDs this entry program actually needs.
            auto transitive_ids = get_helper_ids(program_name);
            std::set<int32_t> transitive_id_set(transitive_ids.begin(), transitive_ids.end());

            for (const auto& [helper_name, id] : global_helpers_ordered) {
                bool used = transitive_id_set.count(id) > 0;
                output_stream << INDENT "{" << std::endl;
                output_stream << INDENT " {" << EBPF_NATIVE_HELPER_FUNCTION_ENTRY_CURRENT_VERSION << ", "
                              << EBPF_NATIVE_HELPER_FUNCTION_ENTRY_CURRENT_VERSION_SIZE << ", "
                              << EBPF_NATIVE_HELPER_FUNCTION_ENTRY_CURRENT_VERSION_TOTAL_SIZE << "},"
                              << " // Version header." << std::endl;
                if (used) {
                    output_stream << INDENT " " << id << "," << std::endl;
                    output_stream << INDENT " " << helper_name.quoted() << "," << std::endl;
                } else {
                    output_stream << INDENT " 0," << std::endl;
                    output_stream << INDENT " \"\"," << std::endl;
                }
                output_stream << INDENT "}," << std::endl;
            }

            output_stream << "};" << std::endl;
            output_stream << std::endl;
        } else if (program.helper_functions.size() > 0) {
            // No subprograms: emit helpers in helper.index order so helper_data[]
            // layout matches encoded helper call indices.
            std::string helper_array_name = prog_c_id + "_helpers";
            output_stream << "static helper_function_entry_t " << helper_array_name << "[] = {" << std::endl;

            std::map<size_t, std::pair<unsafe_string, int32_t>> helpers_by_index;
            for (const auto& [helper_name, helper] : program.helper_functions) {
                auto [it, inserted] = helpers_by_index.insert({helper.index, {helper_name, helper.id}});
                if (!inserted && it->second.second != helper.id) {
                    throw bpf_code_generator_exception("helper index maps to multiple helper IDs");
                }
                if (!inserted) {
                    // Prefer canonical helper_id_* names when aliases share the same helper index.
                    if (helper_name.raw().rfind("helper_id_", 0) == 0) {
                        it->second.first = helper_name;
                    }
                }
            }

            size_t expected_index = 0;
            std::vector<std::pair<unsafe_string, int32_t>> ordered_helpers;
            ordered_helpers.reserve(helpers_by_index.size());
            for (const auto& [index, helper_pair] : helpers_by_index) {
                if (index != expected_index) {
                    throw bpf_code_generator_exception("helper index is not dense");
                }
                ordered_helpers.push_back(helper_pair);
                expected_index++;
            }

            for (const auto& [helper_name, helper_id] : ordered_helpers) {
                output_stream << INDENT "{" << std::endl;
                output_stream << INDENT " {" << EBPF_NATIVE_HELPER_FUNCTION_ENTRY_CURRENT_VERSION << ", "
                              << EBPF_NATIVE_HELPER_FUNCTION_ENTRY_CURRENT_VERSION_SIZE << ", "
                              << EBPF_NATIVE_HELPER_FUNCTION_ENTRY_CURRENT_VERSION_TOTAL_SIZE << "},"
                              << " // Version header." << std::endl;
                output_stream << INDENT " " << helper_id << "," << std::endl;
                output_stream << INDENT " " << helper_name.quoted() << "," << std::endl;
                output_stream << INDENT "}," << std::endl;
            }

            output_stream << "};" << std::endl;
            output_stream << std::endl;
        }

        if (!global_btf_resolved_functions_ordered.empty()) {
            std::string btf_array_name = prog_c_id + "_btf_resolved_functions";
            output_stream << "static btf_resolved_function_entry_t " << btf_array_name << "[] = {" << std::endl;

            auto transitive_dependencies = get_btf_resolved_function_dependencies(program_name);
            std::set<std::string> transitive_dependency_keys;
            for (const auto& dependency : transitive_dependencies) {
                transitive_dependency_keys.insert(_btf_resolved_function_key(dependency.module_guid, dependency.name));
            }

            for (const auto& function : global_btf_resolved_functions_ordered) {
                bool used = transitive_dependency_keys.count(
                                _btf_resolved_function_key(function.module_guid, function.name.raw())) > 0;
                output_stream << INDENT "{" << std::endl;
                output_stream << INDENT " {" << EBPF_NATIVE_BTF_RESOLVED_FUNCTION_ENTRY_CURRENT_VERSION << ", "
                              << EBPF_NATIVE_BTF_RESOLVED_FUNCTION_ENTRY_CURRENT_VERSION_SIZE << ", "
                              << EBPF_NATIVE_BTF_RESOLVED_FUNCTION_ENTRY_CURRENT_VERSION_TOTAL_SIZE << "},"
                              << " // Version header." << std::endl;
                if (used) {
                    output_stream << INDENT " " << function.name.quoted() << "," << std::endl;
                    output_stream << INDENT " " << format_guid(&function.module_guid, false) << "," << std::endl;
                } else {
                    output_stream << INDENT " \"\"," << std::endl;
                    output_stream << INDENT " " << format_guid(&_guid_null, false) << "," << std::endl;
                }
                output_stream << INDENT "}," << std::endl;
            }

            output_stream << "};" << std::endl;
            output_stream << std::endl;
        } else if (program.btf_resolved_functions.size() > 0) {
            std::string btf_array_name = prog_c_id + "_btf_resolved_functions";
            output_stream << "static btf_resolved_function_entry_t " << btf_array_name << "[] = {" << std::endl;

            using btf_resolved_function_map_value_t =
                std::decay_t<decltype(program.btf_resolved_functions.begin()->second)>;
            std::map<size_t, btf_resolved_function_map_value_t> functions_by_index;
            for (const auto& [_, function] : program.btf_resolved_functions) {
                functions_by_index.insert({function.index, function});
            }

            size_t expected_index = 0;
            for (const auto& [index, function] : functions_by_index) {
                if (index != expected_index) {
                    throw bpf_code_generator_exception("BTF-resolved function index is not dense");
                }
                output_stream << INDENT "{" << std::endl;
                output_stream << INDENT " {" << EBPF_NATIVE_BTF_RESOLVED_FUNCTION_ENTRY_CURRENT_VERSION << ", "
                              << EBPF_NATIVE_BTF_RESOLVED_FUNCTION_ENTRY_CURRENT_VERSION_SIZE << ", "
                              << EBPF_NATIVE_BTF_RESOLVED_FUNCTION_ENTRY_CURRENT_VERSION_TOTAL_SIZE << "},"
                              << " // Version header." << std::endl;
                output_stream << INDENT " " << function.name.quoted() << "," << std::endl;
                output_stream << INDENT " " << format_guid(&function.module_guid, false) << "," << std::endl;
                output_stream << INDENT "}," << std::endl;
                expected_index++;
            }

            output_stream << "};" << std::endl;
            output_stream << std::endl;
        }

        if (programs.size() > program_count) {
            output_stream << "// Forward references for local functions." << std::endl;
            for (auto& [_, subprogram] : programs) {
                if (is_subprogram(subprogram)) {
                    const std::string fwd_c_id = !subprogram.sanitized_program_name.empty()
                                                     ? subprogram.sanitized_program_name
                                                     : subprogram.program_name.c_identifier();
                    output_stream << "static uint64_t" << std::endl;
                    output_stream << fwd_c_id
                                  << "(uint64_t r1, uint64_t r2, uint64_t r3, uint64_t r4, uint64_t r5, uint64_t r10, "
                                     "void* context, const program_runtime_context_t* runtime_context);"
                                  << std::endl;
                }
            }
            output_stream << std::endl;
        }

        // Emit the program and attach type GUID.
        std::string program_type_name = prog_c_id + "_program_type_guid";
        std::string attach_type_name = prog_c_id + "_attach_type_guid";
        std::string program_info_hash_name = prog_c_id + "_program_info_hash";

        auto guid_declaration =
            std::format("static GUID {} = {};", program_type_name, format_guid(&program.program_type, false));

        if (guid_declaration.length() <= LINE_BREAK_WIDTH) {
            output_stream << guid_declaration << std::endl;
        } else {
            output_stream << format("static GUID {} = {};", program_type_name, format_guid(&program.program_type, true))
                          << std::endl;
        }
        guid_declaration =
            std::format("static GUID {} = {};", attach_type_name, format_guid(&program.expected_attach_type, false));
        if (guid_declaration.length() <= LINE_BREAK_WIDTH) {
            output_stream << guid_declaration << std::endl;
        } else {
            output_stream << std::format(
                                 "static GUID {} = {};",
                                 attach_type_name,
                                 format_guid(&program.expected_attach_type, true))
                          << std::endl;
        }

        if (program.program_info_hash.has_value()) {
            output_stream << "static const uint8_t " << program_info_hash_name << "[] = {" << std::endl;
            for (size_t i = 0; i < program.program_info_hash.value().size(); i++) {
                if (i % 16 == 0) {
                    output_stream << INDENT "";
                }
                output_stream << std::to_string(program.program_info_hash.value().at(i)) << ", ";
                if (i % 16 == 15) {
                    output_stream << std::endl;
                }
            }
            output_stream << INDENT "};" << std::endl;
        }

        if (program.referenced_map_indices.size() > 0) {
            // Emit the array for the maps used.
            std::string map_array_name = prog_c_id + "_maps";
            output_stream << std::format("static uint16_t {}[] = {{\n", map_array_name);
            for (const auto& map_index : program.referenced_map_indices) {
                output_stream << INDENT << std::to_string(map_index) << "," << std::endl;
            }
            output_stream << "};" << std::endl;
            output_stream << std::endl;
        }

        auto& line_info = section_line_info[program.elf_section_name];
        auto first_line_info = line_info.find(program.output_instructions.front().instruction_offset);
        std::string prolog_line_info;

        auto result = std::find_if(line_info.begin(), line_info.end(), [&prolog_line_info](const auto& pair) {
            if (pair.second.file_name.empty() || pair.second.line_number == 0) {
                return false;
            }
            prolog_line_info = std::format(
                "#line {} {}\n", std::to_string(pair.second.line_number), pair.second.file_name.quoted_filename());
            return true;
        });

        // Emit entry point.
        output_stream << "#pragma code_seg(push, " << program.pe_section_name.quoted() << ")" << std::endl;
        output_stream << std::format(
                             "static uint64_t\n{}(void* context, const program_runtime_context_t* runtime_context)",
                             prog_c_id)
                      << std::endl;
        output_stream << prolog_line_info << "{" << std::endl;

        // Emit prologue.
        program.get_register_name(0);
        program.get_register_name(1);
        program.get_register_name(10);
        output_stream << prolog_line_info << INDENT "// Prologue." << std::endl;
        const size_t maximum_call_depth = get_maximum_call_depth(program_name);
        const std::string stack_size = maximum_call_depth == 1
                                           ? "UBPF_STACK_SIZE"
                                           : "(UBPF_STACK_SIZE * " + std::to_string(maximum_call_depth) + ")";
        output_stream << prolog_line_info << INDENT "uint64_t stack[(" << stack_size << " + 7) / 8];" << std::endl;
        for (const auto& r : _register_names) {
            // Skip unused registers.
            if (program.referenced_registers.find(r) == program.referenced_registers.end()) {
                continue;
            }
            output_stream << prolog_line_info << INDENT "register uint64_t " << r.c_str() << " = 0;" << std::endl;
        }
        output_stream << std::endl;
        output_stream << prolog_line_info << INDENT "" << program.get_register_name(1) << " = (uintptr_t)context;"
                      << std::endl;
        output_stream << prolog_line_info << INDENT "" << program.get_register_name(10)
                      << " = (uintptr_t)((uint8_t*)stack + sizeof(stack));" << std::endl;
        size_t entry_helper_count = 0;
        size_t entry_btf_resolved_function_count = 0;
        if (!global_helpers_ordered.empty()) {
            entry_helper_count = global_helpers_ordered.size();
        } else {
            std::set<size_t> helper_indices;
            for (const auto& [_, helper] : program.helper_functions) {
                helper_indices.insert(helper.index);
            }
            entry_helper_count = helper_indices.size();
        }
        if (!global_btf_resolved_functions_ordered.empty()) {
            entry_btf_resolved_function_count = global_btf_resolved_functions_ordered.size();
        } else {
            std::set<size_t> btf_resolved_function_indices;
            for (const auto& [_, function] : program.btf_resolved_functions) {
                btf_resolved_function_indices.insert(function.index);
            }
            entry_btf_resolved_function_count = btf_resolved_function_indices.size();
        }
        if (program.referenced_map_indices.size() == 0 && entry_helper_count == 0 &&
            entry_btf_resolved_function_count == 0) {
            output_stream << prolog_line_info << INDENT "UNREFERENCED_PARAMETER(runtime_context);" << std::endl;
        }
        output_stream << std::endl;

        // Emit encoded instructions.
        program.emit_instructions(output_stream, line_info);

        // Emit epilogue.
        output_stream << prolog_line_info << "}" << std::endl;
        output_stream << "#pragma code_seg(pop)" << std::endl;
        output_stream << "#line __LINE__ __FILE__" << std::endl << std::endl;

        // Emit subprograms once. Multiple entry programs can share the same
        // local-call graph, so re-emitting every subprogram per entry creates
        // duplicate static function definitions in generated C.
        if (!subprograms_emitted) {
            for (auto& [_, subprogram] : programs) {
                if (is_subprogram(subprogram)) {
                    emit_subprogram(output_stream, subprogram);
                }
            }
            subprograms_emitted = true;
        }
    }

    if (program_count != 0) {
        output_stream << "#pragma data_seg(push, \"programs\")" << std::endl;
        output_stream << "static program_entry_t _programs[] = {" << std::endl;
        for (auto& [name, program] : programs) {
            if (is_subprogram(program)) {
                continue;
            }
            auto program_name = !program.program_name.empty() ? program.program_name : name;
            size_t map_count = program.referenced_map_indices.size();
            size_t helper_count = 0;
            size_t btf_resolved_function_count = 0;
            if (!global_helpers_ordered.empty()) {
                helper_count = global_helpers_ordered.size();
            } else {
                std::set<size_t> helper_indices;
                for (const auto& [_, helper] : program.helper_functions) {
                    helper_indices.insert(helper.index);
                }
                helper_count = helper_indices.size();
            }
            if (!global_btf_resolved_functions_ordered.empty()) {
                btf_resolved_function_count = global_btf_resolved_functions_ordered.size();
            } else {
                std::set<size_t> btf_resolved_function_indices;
                for (const auto& [_, function] : program.btf_resolved_functions) {
                    btf_resolved_function_indices.insert(function.index);
                }
                btf_resolved_function_count = btf_resolved_function_indices.size();
            }
            const std::string prog_c_id = !program.sanitized_program_name.empty() ? program.sanitized_program_name
                                                                                  : program_name.c_identifier();
            auto map_array_name = map_count ? (prog_c_id + "_maps") : "NULL";
            auto helper_array_name = helper_count ? (prog_c_id + "_helpers") : "NULL";
            auto btf_array_name =
                btf_resolved_function_count ? (prog_c_id + "_btf_resolved_functions") : "NULL";
            auto program_type_guid_name = prog_c_id + "_program_type_guid";
            auto attach_type_guid_name = prog_c_id + "_attach_type_guid";
            auto program_info_hash_name = prog_c_id + "_program_info_hash";
            output_stream << INDENT "{" << std::endl;
            output_stream << INDENT INDENT << "0," << std::endl;
            output_stream << INDENT INDENT "{" << EBPF_NATIVE_PROGRAM_ENTRY_CURRENT_VERSION << ", "
                          << EBPF_NATIVE_PROGRAM_ENTRY_CURRENT_VERSION_SIZE << ", "
                          << EBPF_NATIVE_PROGRAM_ENTRY_CURRENT_VERSION_TOTAL_SIZE << "},"
                          << " // Version header." << std::endl;
            output_stream << INDENT INDENT << prog_c_id << "," << std::endl;
            output_stream << INDENT INDENT << program.pe_section_name.quoted() << "," << std::endl;
            output_stream << INDENT INDENT << program.elf_section_name.quoted() << "," << std::endl;
            output_stream << INDENT INDENT << program_name.quoted() << "," << std::endl;
            output_stream << INDENT INDENT << map_array_name << "," << std::endl;
            output_stream << INDENT INDENT << program.referenced_map_indices.size() << "," << std::endl;
            output_stream << INDENT INDENT << helper_array_name.c_str() << "," << std::endl;
            output_stream << INDENT INDENT << helper_count << "," << std::endl;
            output_stream << INDENT INDENT << program.output_instructions.size() << "," << std::endl;
            output_stream << INDENT INDENT "&" << program_type_guid_name << "," << std::endl;
            output_stream << INDENT INDENT "&" << attach_type_guid_name << "," << std::endl;
            if (program.program_info_hash.has_value()) {
                output_stream << INDENT INDENT << program_info_hash_name << "," << std::endl;
                output_stream << INDENT INDENT << program.program_info_hash.value().size() << "," << std::endl;
                // Append the hash type.
                std::string hash_string = program.program_info_hash_type;
                if (hash_string.empty()) {
                    // If the hash type is not known, use the default hash type.
                    hash_string = EBPF_HASH_ALGORITHM;
                    program.program_info_hash_type = hash_string;
                }
                output_stream << INDENT INDENT << "\"" << hash_string << "\"," << std::endl;
            }
            if (btf_resolved_function_count > 0) {
                if (!program.program_info_hash.has_value()) {
                    output_stream << INDENT INDENT << "NULL," << std::endl;
                    output_stream << INDENT INDENT << "0," << std::endl;
                    output_stream << INDENT INDENT << "NULL," << std::endl;
                }
                output_stream << INDENT INDENT << btf_array_name.c_str() << "," << std::endl;
                output_stream << INDENT INDENT << btf_resolved_function_count << "," << std::endl;
            }
            output_stream << INDENT "}," << std::endl;
        }
        output_stream << "};" << std::endl;
        output_stream << "#pragma data_seg(pop)" << std::endl;
        output_stream << std::endl;
    }
    output_stream << "static void" << std::endl
                  << "_get_programs(_Outptr_result_buffer_(*count) program_entry_t** programs, _Out_ size_t* count)"
                  << std::endl;
    output_stream << "{" << std::endl;
    if (program_count != 0) {
        output_stream << INDENT "*programs = _programs;" << std::endl;
    } else {
        output_stream << INDENT "*programs = NULL;" << std::endl;
    }
    output_stream << INDENT "*count = " << std::to_string(program_count) << ";" << std::endl;
    output_stream << "}" << std::endl;
    output_stream << std::endl;

    output_stream << "static void" << std::endl
                  << "_get_version(_Out_ bpf2c_version_t* version)" << std::endl
                  << "{" << std::endl
                  << INDENT "version->major = EBPF_VERSION_MAJOR;" << std::endl
                  << INDENT "version->minor = EBPF_VERSION_MINOR;" << std::endl
                  << INDENT "version->revision = EBPF_VERSION_REVISION;" << std::endl
                  << "}" << std::endl
                  << std::endl;

    if (!map_initial_values.empty()) {
        output_stream << "#pragma data_seg(push, \"map_initial_values\")" << std::endl;
        for (const auto& [name, map_values] : map_initial_values) {
            std::string map_name = name.c_identifier();
            std::string map_initial_values_name = "_" + map_name + "_initial_string_table[]";
            output_stream << "// clang-format off" << std::endl;
            output_stream << "static const char* " << map_initial_values_name << " = {" << std::endl;
            for (const auto& value : map_values) {
                if (value.empty()) {
                    output_stream << INDENT << "NULL," << std::endl;
                } else {
                    output_stream << INDENT << value.quoted() << "," << std::endl;
                }
            }
            output_stream << "};" << std::endl;
            output_stream << "// clang-format on" << std::endl;
            output_stream << std::endl;
        }

        // Emit a static array of map_initial_values_t for each map.
        output_stream << "static map_initial_values_t _map_initial_values_array[] = {" << std::endl;
        for (const auto& [name, values] : map_initial_values) {
            output_stream << INDENT "{" << std::endl;
            output_stream << INDENT INDENT << ".header = {" << EBPF_NATIVE_MAP_INITIAL_VALUES_CURRENT_VERSION << ", "
                          << EBPF_NATIVE_MAP_INITIAL_VALUES_CURRENT_VERSION_SIZE << ", "
                          << EBPF_NATIVE_MAP_INITIAL_VALUES_CURRENT_VERSION_TOTAL_SIZE << "}," << std::endl;
            output_stream << INDENT INDENT << ".name = " << name.quoted() << "," << std::endl;
            output_stream << INDENT INDENT << ".count = " << values.size() << "," << std::endl;
            output_stream << INDENT INDENT << ".values = "
                          << "_" << name.c_identifier() << "_initial_string_table"
                          << "," << std::endl;
            output_stream << INDENT "}," << std::endl;
        }
        output_stream << "};" << std::endl;
        output_stream << "#pragma data_seg(pop)" << std::endl;
        output_stream << std::endl;
    }

    // Emit _get_map_initial_values function.
    output_stream << "static void" << std::endl
                  << "_get_map_initial_values(_Outptr_result_buffer_(*count) map_initial_values_t** "
                     "map_initial_values, _Out_ size_t* count)"
                  << std::endl;
    output_stream << "{" << std::endl;
    if (map_initial_values.size() != 0) {
        output_stream << INDENT "*map_initial_values = _map_initial_values_array;" << std::endl;
    } else {
        output_stream << INDENT "*map_initial_values = NULL;" << std::endl;
    }
    output_stream << INDENT "*count = " << std::to_string(map_initial_values.size()) << ";" << std::endl;
    output_stream << "}" << std::endl;
    output_stream << std::endl;

    output_stream << "metadata_table_t " << c_name.c_identifier() << "_metadata_table = {" << std::endl;
    output_stream << INDENT "sizeof(metadata_table_t)," << std::endl;
    output_stream << INDENT "_get_programs," << std::endl;
    output_stream << INDENT "_get_maps," << std::endl;
    output_stream << INDENT "_get_hash," << std::endl;
    output_stream << INDENT "_get_version," << std::endl;
    output_stream << INDENT "_get_map_initial_values," << std::endl;
    output_stream << INDENT "_get_global_variable_sections," << std::endl;
    output_stream << "};\n";
}

std::string
bpf_code_generator::format_guid(const GUID* guid, bool split) const
{
    std::string output(120, '\0');
    std::string format_string;
    if (split) {
        format_string =
            "{\n" INDENT "0x%08x, 0x%04x, 0x%04x, {0x%02x, 0x%02x, 0x%02x, 0x%02x, 0x%02x, 0x%02x, 0x%02x, 0x%02x}}";
    } else {
        format_string = "{0x%08x, 0x%04x, 0x%04x, {0x%02x, 0x%02x, 0x%02x, 0x%02x, 0x%02x, 0x%02x, 0x%02x, 0x%02x}}";
    }
    auto count = snprintf(
        output.data(),
        output.size(),
        format_string.c_str(),
        guid->Data1,
        guid->Data2,
        guid->Data3,
        guid->Data4[0],
        guid->Data4[1],
        guid->Data4[2],
        guid->Data4[3],
        guid->Data4[4],
        guid->Data4[5],
        guid->Data4[6],
        guid->Data4[7]);
    if (count < 0) {
        throw bpf_code_generator_exception("Error formatting GUID");
    }

    output.resize(strlen(output.c_str()));
    return output;
}

void
bpf_code_generator::set_pe_section_name(
    _Inout_ bpf_code_generator_program& program, const bpf_code_generator::unsafe_string& elf_section_name)
{
    const std::string raw_name = elf_section_name.raw();
    if (auto existing = _elf_to_pe_section_name.find(raw_name); existing != _elf_to_pe_section_name.end()) {
        program.pe_section_name = existing->second;
        return;
    }

    auto is_safe_pe_name = [](const std::string& candidate) {
        if (candidate.empty() || candidate.length() > 8) {
            return false;
        }
        for (unsigned char ch : candidate) {
            if (ch < 0x20 || ch >= 0x7f || ch == '"' || ch == '\\') {
                return false;
            }
        }
        return true;
    };

    if (is_safe_pe_name(raw_name) && !_used_pe_section_names.contains(raw_name)) {
        _elf_to_pe_section_name.emplace(raw_name, raw_name);
        _used_pe_section_names.insert(raw_name);
        program.pe_section_name = elf_section_name;
        return;
    }

    // Generate a unique <= 8-character short PE section name "<prefix>~<counter>".
    // Bound counter strictly below 10,000,000 so "~<counter>" never exceeds 8 bytes.
    const std::string prefix_src = elf_section_name.c_identifier();
    constexpr int max_pe_counter = 9999999;
    while (pe_section_name_counter < max_pe_counter) {
        pe_section_name_counter++;
        std::string suffix = "~" + std::to_string(pe_section_name_counter);
        size_t max_prefix = (suffix.size() < 8) ? (8 - suffix.size()) : 0;
        std::string candidate = prefix_src.substr(0, max_prefix) + suffix;
        if (_used_pe_section_names.insert(candidate).second) {
            _elf_to_pe_section_name.emplace(raw_name, candidate);
            program.pe_section_name = candidate;
            return;
        }
    }
    throw bpf_code_generator_exception("too many PE section names");
}
