// Copyright (c) eBPF for Windows contributors
// SPDX-License-Identifier: MIT

#include <bpf/bpf.h>

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#ifdef _WIN32
#include <crtdbg.h>
#include <io.h>
#include <stdlib.h>
#define close _close
#else
#include <unistd.h>
#endif

typedef int (*behavior_test_fn)(int map_fd, uint32_t* key, uint32_t* value);

typedef struct behavior_test
{
    const char* name;
    behavior_test_fn run;
    enum bpf_map_type map_type;
} behavior_test_t;

static int
lookup_invalid_fd(int map_fd, uint32_t* key, uint32_t* value)
{
    (void)map_fd;
    return bpf_map_lookup_elem(-1, key, value);
}

static int
update_invalid_fd(int map_fd, uint32_t* key, uint32_t* value)
{
    (void)map_fd;
    return bpf_map_update_elem(-1, key, value, BPF_ANY);
}

static int
delete_invalid_fd(int map_fd, uint32_t* key, uint32_t* value)
{
    (void)map_fd;
    (void)value;
    return bpf_map_delete_elem(-1, key);
}

static int
next_key_invalid_fd(int map_fd, uint32_t* key, uint32_t* value)
{
    (void)map_fd;
    return bpf_map_get_next_key(-1, key, value);
}

static int
lookup_null_key(int map_fd, uint32_t* key, uint32_t* value)
{
    (void)key;
    return bpf_map_lookup_elem(map_fd, NULL, value);
}

static int
lookup_null_value(int map_fd, uint32_t* key, uint32_t* value)
{
    (void)value;
    return bpf_map_lookup_elem(map_fd, key, NULL);
}

static int
update_null_key(int map_fd, uint32_t* key, uint32_t* value)
{
    (void)key;
    return bpf_map_update_elem(map_fd, NULL, value, BPF_ANY);
}

static int
update_null_value(int map_fd, uint32_t* key, uint32_t* value)
{
    (void)value;
    return bpf_map_update_elem(map_fd, key, NULL, BPF_ANY);
}

static int
update_invalid_flags(int map_fd, uint32_t* key, uint32_t* value)
{
    return bpf_map_update_elem(map_fd, key, value, UINT64_MAX);
}

static int
delete_null_key(int map_fd, uint32_t* key, uint32_t* value)
{
    (void)key;
    (void)value;
    return bpf_map_delete_elem(map_fd, NULL);
}

static int
next_key_null_output(int map_fd, uint32_t* key, uint32_t* value)
{
    (void)key;
    (void)value;
    // A missing array key restarts iteration at the first element.
    const uint32_t missing_key = UINT32_MAX;
    return bpf_map_get_next_key(map_fd, &missing_key, NULL);
}

static int
next_key_null_key(int map_fd, uint32_t* key, uint32_t* value)
{
    (void)key;
    return bpf_map_get_next_key(map_fd, NULL, value);
}

static int
hash_update_noexist_existing_key(int map_fd, uint32_t* key, uint32_t* value)
{
    return bpf_map_update_elem(map_fd, key, value, BPF_NOEXIST);
}

static int
hash_update_exist_missing_key(int map_fd, uint32_t* key, uint32_t* value)
{
    const uint32_t missing_key = *key + 1;
    return bpf_map_update_elem(map_fd, &missing_key, value, BPF_EXIST);
}

static const behavior_test_t tests[] = {
    {"hash.update.noexist_existing_key", hash_update_noexist_existing_key, BPF_MAP_TYPE_HASH},
    {"hash.update.exist_missing_key", hash_update_exist_missing_key, BPF_MAP_TYPE_HASH},
    {"lookup.invalid_fd", lookup_invalid_fd, BPF_MAP_TYPE_UNSPEC},
    {"update.invalid_fd", update_invalid_fd, BPF_MAP_TYPE_UNSPEC},
    {"delete.invalid_fd", delete_invalid_fd, BPF_MAP_TYPE_UNSPEC},
    {"next_key.invalid_fd", next_key_invalid_fd, BPF_MAP_TYPE_UNSPEC},
    {"lookup.null_key", lookup_null_key, BPF_MAP_TYPE_ARRAY},
    {"lookup.null_value", lookup_null_value, BPF_MAP_TYPE_ARRAY},
    {"update.null_key", update_null_key, BPF_MAP_TYPE_ARRAY},
    {"update.null_value", update_null_value, BPF_MAP_TYPE_ARRAY},
    {"update.invalid_flags", update_invalid_flags, BPF_MAP_TYPE_ARRAY},
    {"delete.null_key", delete_null_key, BPF_MAP_TYPE_ARRAY},
    {"next_key.null_output", next_key_null_output, BPF_MAP_TYPE_ARRAY},
    {"next_key.null_key", next_key_null_key, BPF_MAP_TYPE_ARRAY},
};

int
main(int argc, char** argv)
{
#ifdef _WIN32
    _CrtSetReportMode(_CRT_ASSERT, _CRTDBG_MODE_FILE);
    _CrtSetReportFile(_CRT_ASSERT, _CRTDBG_FILE_STDERR);
    _set_abort_behavior(0, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);
#endif
    const behavior_test_t* test = NULL;
    uint32_t key = 0;
    uint32_t value = 1;
    int map_fd = -1;
    int result;
    int saved_errno;
    size_t index;

    if (argc != 2) {
        fprintf(stderr, "usage: %s <test-name>\n", argv[0]);
        return 2;
    }

    if (strcmp(argv[1], "--list") == 0) {
        for (index = 0; index < sizeof(tests) / sizeof(tests[0]); index++) {
            printf("%s\n", tests[index].name);
        }
        return 0;
    }

    for (index = 0; index < sizeof(tests) / sizeof(tests[0]); index++) {
        if (strcmp(argv[1], tests[index].name) == 0) {
            test = &tests[index];
            break;
        }
    }

    if (test == NULL) {
        fprintf(stderr, "unknown test: %s\n", argv[1]);
        return 2;
    }

    if (test->map_type != BPF_MAP_TYPE_UNSPEC) {
        const uint32_t max_entries = test->map_type == BPF_MAP_TYPE_HASH ? 2 : 1;
        errno = 0;
        map_fd = bpf_map_create(
            test->map_type, "behavior_test", sizeof(key), sizeof(value), max_entries, NULL);
        if (map_fd < 0) {
            printf("setup.map_create\t%d\t%d\n", map_fd, errno);
            return 1;
        }
    }

    if (test->map_type == BPF_MAP_TYPE_HASH) {
        const uint32_t initial_value = 0;
        errno = 0;
        result = bpf_map_update_elem(map_fd, &key, &initial_value, BPF_ANY);
        if (result != 0) {
            printf("setup.map_seed\t%d\t%d\n", result, errno);
            close(map_fd);
            return 1;
        }
    }

    errno = 0;
    result = test->run(map_fd, &key, &value);
    saved_errno = errno;

    printf("%s\t%d\t%d\n", test->name, result, saved_errno);
    if (map_fd >= 0) {
        close(map_fd);
    }
    return 0;
}
