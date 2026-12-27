// SPDX-License-Identifier: AGPL-3.0-or-later
/* What the switch (vpn.c) and the account screen (account.c) share. */
#pragma once
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "tg_status.h"

#define PATH_CAP 512
#define STATE_FILE "vpn.state"          /* the switch: mod.json menu "state" */
#define JSON_FILE "vpn.json"            /* daemon/main.go Status */
#define LOGOUT_FILE "logout"

static inline const char *need_env(const char *name) {
    const char *v = getenv(name);
    if (v && *v) return v;
    fprintf(stderr, "vpn: %s is not set\n", name);
    exit(2);
}

static inline int in_dir(char out[PATH_CAP], const char *dir, const char *name) {
    int n = snprintf(out, PATH_CAP, "%s/%s", dir, name);
    return n > 0 && n < PATH_CAP ? 0 : -1;
}

/* the process that holds the switch, 0 when it is off */
static inline pid_t holder(const char *run) {
    char p[PATH_CAP], b[256];
    tg_status s;
    if (in_dir(p, run, STATE_FILE) < 0 || tg_status_read(p, b, sizeof b) < 0) return 0;
    tg_status_parse(b, &s);
    return s.pid > 1 && tg_status_writer_alive(&s) ? (pid_t)s.pid : 0;
}
