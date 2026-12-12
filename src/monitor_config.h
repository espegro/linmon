// SPDX-License-Identifier: GPL-2.0-or-later
#ifndef LINMON_MONITOR_CONFIG_H
#define LINMON_MONITOR_CONFIG_H

#include "config.h"
#include "../bpf/common.h"

struct bpf_config make_bpf_config(const struct linmon_config *config);
int update_bpf_config(int map_fd, const struct linmon_config *config);
int update_network_filters(int map_fd, const struct linmon_config *config);

#endif
