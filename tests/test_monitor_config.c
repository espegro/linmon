// SPDX-License-Identifier: GPL-2.0-or-later
#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <errno.h>
#include "test_framework.h"
#include "monitor_config.h"

// Capture the actual data passed to libbpf without loading kernel programs.
static struct bpf_config current;
static struct network_cidr blocks[MAX_NETWORK_CIDRS];
static bool present[MAX_NETWORK_CIDRS];

int bpf_map_update_elem(int fd, const void *key, const void *value, __u64 flags)
{
    (void)flags;
    __u32 i = *(const __u32 *)key;
    if (fd == 1) {
        current = *(const struct bpf_config *)value;
    } else if (i < MAX_NETWORK_CIDRS) {
        blocks[i] = *(const struct network_cidr *)value;
        present[i] = true;
    } else {
        return -EINVAL;
    }
    return 0;
}

int bpf_map_delete_elem(int fd, const void *key)
{
    (void)fd;
    __u32 i = *(const __u32 *)key;
    if (i >= MAX_NETWORK_CIDRS || !present[i]) {
        errno = ENOENT;
        return -1;
    }
    present[i] = false;
    return 0;
}

int main(void)
{
    TEST_SUITE("Kernel monitoring configuration");
    TEST_CASE("Disabled file and exit monitoring leave log tamper alerts enabled");
    struct linmon_config cfg = {
        .monitor_processes = true, .monitor_tcp = true, .monitor_log_tamper = true,
    };
    ASSERT_EQ(update_bpf_config(1, &cfg), 0);
    ASSERT_EQ(current.enabled, MON_EXEC | MON_TCP | MON_LOG_TAMPER);
    ASSERT_EQ(current.max_uid, UID_NO_LIMIT);
    cfg.monitor_process_exit = true;
    cfg.monitor_files = cfg.monitor_udp = cfg.monitor_vsock = true;
    ASSERT_EQ(update_bpf_config(1, &cfg), 0);
    ASSERT_EQ(current.enabled, MON_EXEC | MON_EXIT | MON_FILES | MON_TCP |
                               MON_UDP | MON_VSOCK | MON_LOG_TAMPER);
    cfg.monitor_processes = false;
    ASSERT_EQ(update_bpf_config(1, &cfg), 0);
    ASSERT_FALSE(current.enabled & (MON_EXEC | MON_EXIT));

    TEST_CASE("Socket byte order and stale CIDR entries on reload");
    cfg.ignore_networks = "10.0.0.0/8,192.0.2.1/32";
    ASSERT_EQ(update_network_filters(2, &cfg), 0);
    ASSERT_TRUE(present[0] && present[1]);
    ASSERT_TRUE(cidr_matches(&blocks[0], inet_addr("10.1.2.3")));
    ASSERT_FALSE(cidr_matches(&blocks[0], inet_addr("192.0.2.10")));
    ASSERT_TRUE(cidr_matches(&blocks[1], inet_addr("192.0.2.1")));
    ASSERT_FALSE(cidr_matches(&blocks[1], inet_addr("192.0.2.2")));
    cfg.ignore_networks = "0.0.0.0/0";
    ASSERT_EQ(update_network_filters(2, &cfg), 0);
    ASSERT_TRUE(present[0] && !present[1]);
    ASSERT_TRUE(cidr_matches(&blocks[0], inet_addr("203.0.113.4")));
    cfg.ignore_networks = NULL;
    ASSERT_EQ(update_network_filters(2, &cfg), 0);
    ASSERT_FALSE(present[0]);
    print_test_summary();
    return tests_failed != 0;
}
