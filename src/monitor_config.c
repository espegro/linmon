// SPDX-License-Identifier: GPL-2.0-or-later
#include <bpf/bpf.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "monitor_config.h"

struct bpf_config make_bpf_config(const struct linmon_config *config)
{
    return (struct bpf_config) {
        .min_uid = config->min_uid,
        .max_uid = config->max_uid ? config->max_uid : UID_NO_LIMIT,
        .capture_cmdline = config->capture_cmdline,
        .require_tty = config->require_tty,
        .ignore_threads = config->ignore_threads,
        .enabled = (config->monitor_processes ? MON_EXEC : 0) |
                   (config->monitor_processes && config->monitor_process_exit ? MON_EXIT : 0) |
                   (config->monitor_files ? MON_FILES : 0) |
                   (config->monitor_tcp ? MON_TCP : 0) |
                   (config->monitor_udp ? MON_UDP : 0) |
                   (config->monitor_vsock ? MON_VSOCK : 0) |
                   (config->monitor_log_tamper ? MON_LOG_TAMPER : 0),
    };
}

int update_bpf_config(int map_fd, const struct linmon_config *config)
{
    const struct bpf_config value = make_bpf_config(config);
    __u32 key = 0;
    return bpf_map_update_elem(map_fd, &key, &value, BPF_ANY);
}

int update_network_filters(int map_fd, const struct linmon_config *config)
{
    struct network_cidr blocks[MAX_NETWORK_CIDRS];
    __u32 count = 0;
    if (config->ignore_networks) {
        char *list = strdup(config->ignore_networks);
        if (!list)
            return -ENOMEM;
        char *save;
        for (char *s = strtok_r(list, ",", &save); s; s = strtok_r(NULL, ",", &save)) {
            if (count == MAX_NETWORK_CIDRS || parse_cidr(s, &blocks[count])) {
                free(list);
                return -EINVAL;
            }
            count++;
        }
        free(list);
    }

    // Replace active entries before removing stale ones on a shorter reload.
    for (__u32 i = 0; i < MAX_NETWORK_CIDRS; i++) {
        if (i < count) {
            int err = bpf_map_update_elem(map_fd, &i, &blocks[i], BPF_ANY);
            if (err)
                return err;
        } else if (bpf_map_delete_elem(map_fd, &i) && errno != ENOENT) {
            return -errno;
        }
    }
    if (count)
        printf("  Network CIDR filtering: %u block(s) loaded\n", count);
    return 0;
}
