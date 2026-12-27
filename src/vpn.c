// SPDX-License-Identifier: AGPL-3.0-or-later
/*
 * vpn — the switch. `toggle` (the menu entry) and `up` stay as the holder of the switch: unpack vpnd, the VPN
 * itself (daemon/, shipped compressed among the assets), run it, start it again when it fails, and take it and
 * everything it did to the network down on SIGTERM. tgd ends every program of the install area with the
 * session; vpnd runs from the data folder, so this program is what tgd finds, and vpnd ends with it.
 *
 *   vpn toggle | up | down | doctor
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sys/file.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <dirent.h>
#include <stdint.h>
#include <time.h>

#include "common.h"
#include "third_party/puff.h"

#define ASSET "vpnd.gz"
#define UNPACKED_MAX (64ul << 20)
#define CHILD_STOP_MS 2200              /* tgd gives a program 3 s after its SIGTERM */
#define DOWN_WAIT_MS 5000
#define RESTARTS 3                      /* in a row; a run of RUN_OK_S starts the count anew */
#define RUN_OK_S 60

static const char *g_run, *g_data;

static long long now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (long long)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

static void nap(int ms) {
    struct timespec t = { ms / 1000, (ms % 1000) * 1000000L };
    nanosleep(&t, NULL);
}

/* tone and text for the page; with_pid: it counts only while this program lives */
static void status(int with_pid, const char *tone, const char *value, const char *detail) {
    char p[PATH_CAP], b[512], self[96] = "";
    if (with_pid) tg_status_self(self, sizeof self);
    snprintf(b, sizeof b, "%stone=%s\nvalue=%s\ndetail=%.90s\n", self, tone, value, detail);
    if (in_dir(p, g_run, "status") == 0) tg_status_store(p, b);
    fprintf(stderr, "vpn: %s: %s\n", value, detail);
}

static void drop(const char *name) {
    char p[PATH_CAP];
    if (in_dir(p, g_run, name) == 0) unlink(p);
}

/* ---- unpacking vpnd ---- */

static uint32_t crc32_of(const uint8_t *p, size_t n) {
    static uint32_t t[256];
    if (!t[1])
        for (uint32_t i = 0; i < 256; i++) {
            uint32_t c = i;
            for (int k = 0; k < 8; k++) c = c & 1 ? 0xedb88320u ^ (c >> 1) : c >> 1;
            t[i] = c;
        }
    uint32_t c = ~0u;
    while (n--) c = t[(c ^ *p++) & 255] ^ (c >> 8);
    return ~c;
}

static uint32_t le32(const uint8_t *p) { return p[0] | p[1] << 8 | p[2] << 16 | (uint32_t)p[3] << 24; }

static int write_all(int fd, const uint8_t *p, size_t n) {
    while (n) {
        ssize_t k = write(fd, p, n);
        if (k < 0 && errno == EINTR) continue;
        if (k <= 0) return -1;
        p += k;
        n -= (size_t)k;
    }
    return 0;
}

static const char *inflate_to(const uint8_t *z, size_t zn, const char *dst) {
    uint32_t size = le32(z + zn - 4), crc = le32(z + zn - 8);
    if (memcmp(z, "\x1f\x8b\x08", 3) || z[3] || !size || size > UNPACKED_MAX) return "vpnd.gz is damaged";
    uint8_t *out = malloc(size);
    if (!out) return "not enough memory";
    unsigned long on = size, in = zn - 18;      /* gzip -n: a header of 10 bytes, a trailer of 8 */
    const char *why = NULL;
    if (puff(out, &on, z + 10, &in) || on != size || crc32_of(out, on) != crc) why = "vpnd.gz is damaged";
    char tmp[PATH_CAP];
    if (!why && snprintf(tmp, sizeof tmp, "%s.tmp", dst) >= (int)sizeof tmp) why = "path too long";
    if (!why) {
        int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0700);
        if (fd < 0 || write_all(fd, out, on) < 0 || fchmod(fd, 0700) < 0 || fsync(fd) < 0) why = strerror(errno);
        if (fd >= 0 && close(fd) < 0 && !why) why = strerror(errno);
        if (!why && rename(tmp, dst) < 0) why = strerror(errno);
        if (why) unlink(tmp);
    }
    free(out);
    return why;
}

/* The version in use, unpacked once into the data folder; those of earlier versions go. */
static const char *unpack(char vpnd[PATH_CAP]) {
    static char err[96];
    char exe[PATH_CAP], gz[PATH_CAP + 32], name[40];
    ssize_t k = readlink("/proc/self/exe", exe, sizeof exe - 1);
    if (k <= 0) return "cannot find the mod's files";
    exe[k] = 0;
    for (int i = 0; i < 2; i++) {               /* mods/vpn/bin/vpn -> mods/vpn */
        char *s = strrchr(exe, '/');
        if (!s) return "cannot find the mod's files";
        *s = 0;
    }
    snprintf(gz, sizeof gz, "%s/assets/" ASSET, exe);
    int fd = open(gz, O_RDONLY | O_CLOEXEC);
    struct stat st;
    uint8_t tail[8];
    if (fd < 0 || fstat(fd, &st) < 0 || st.st_size < 32 || pread(fd, tail, 8, st.st_size - 8) != 8) {
        if (fd >= 0) close(fd);
        return "vpnd.gz is missing";
    }
    snprintf(name, sizeof name, "vpnd-%08x%08x", le32(tail), le32(tail + 4));
    const char *why = in_dir(vpnd, g_data, name) < 0 ? "path too long" : NULL;
    struct stat have;
    if (!why && !(stat(vpnd, &have) == 0 && S_ISREG(have.st_mode) && (uint64_t)have.st_size == le32(tail + 4))) {
        DIR *d = opendir(g_data);               /* the old one first: both may not fit */
        for (struct dirent *e; d && (e = readdir(d));)
            if (!strncmp(e->d_name, "vpnd-", 5)) unlinkat(dirfd(d), e->d_name, 0);
        if (d) closedir(d);
        uint8_t *z = malloc((size_t)st.st_size);
        size_t n = 0;
        while (z && n < (size_t)st.st_size) {
            ssize_t r = read(fd, z + n, (size_t)st.st_size - n);
            if (r <= 0) break;
            n += (size_t)r;
        }
        why = !z ? "not enough memory" : n != (size_t)st.st_size ? "cannot read vpnd.gz" : inflate_to(z, n, vpnd);
        free(z);
    }
    close(fd);
    if (why) { snprintf(err, sizeof err, "Cannot unpack: %s", why); return err; }
    return NULL;
}

/* ---- children ---- */

static void child_setup(int die_with_us) {
    sigset_t none;
    sigemptyset(&none);
    sigprocmask(SIG_SETMASK, &none, NULL);
    if (die_with_us) prctl(PR_SET_PDEATHSIG, SIGTERM);
}

static pid_t start_vpnd(const char *vpnd, const char *arg) {
    char self[96] = "", pid[24] = "", start[32] = "";
    tg_status_self(self, sizeof self);
    sscanf(self, "pid=%23[0-9]\nstart=%31[0-9]", pid, start);
    pid_t parent = getpid(), c = fork();
    if (c) return c;
    child_setup(1);
    if (getppid() != parent) _exit(1);
    setenv("TG_VPN_OWNER", pid, 1);
    setenv("TG_VPN_OWNER_START", start, 1);
    execl(vpnd, "vpnd", arg, (char *)NULL);
    _exit(127);
}

/* `network up join`: the Network mod's program with its own folders. Its answer goes to `out`. */
static pid_t start_network(const char *out, char *const argv[]) {
    pid_t c = fork();
    if (c) return c;
    child_setup(1);
    const char *root = need_env("TG_RUN_ROOT"), *cur = getenv("TG_CURRENT_DIR");
    char bin[PATH_CAP], run[PATH_CAP], conf[PATH_CAP];
    snprintf(bin, sizeof bin, "%s/" TG_NETWORK_BIN, cur && *cur ? cur : TG_PATH_CURRENT);
    snprintf(run, sizeof run, "%s/" TG_NETWORK_MOD, root);
    snprintf(conf, sizeof conf, "%s", need_env("TG_CONFIG_FILE"));
    char *s = strrchr(conf, '/');
    if (!s || (size_t)(s - conf) + sizeof "/" TG_NETWORK_MOD ".conf" > sizeof conf) _exit(1);
    strcpy(s, "/" TG_NETWORK_MOD ".conf");
    setenv("TG_MOD_ID", TG_NETWORK_MOD, 1);
    setenv("TG_RUN_DIR", run, 1);
    setenv("TG_CONFIG_FILE", conf, 1);
    int fd = out ? open(out, O_WRONLY | O_CREAT | O_TRUNC, 0600) : -1;
    if (fd >= 0) dup2(fd, 1);
    execv(bin, argv);
    _exit(127);
}

static int link_is_up(void) {
    char p[PATH_CAP], b[1024];
    tg_status s;
    if (in_dir(p, need_env("TG_RUN_ROOT"), TG_NETWORK_MOD "/network.state") < 0 || tg_status_read(p, b, sizeof b) < 0) return 0;
    tg_status_parse(b, &s);
    return s.pid > 1 && tg_status_writer_alive(&s);
}

/* the link this switch brought up, as "--holder=PID:START"; 0 when someone else did */
static int our_link(const char *out, char arg[64]) {
    char b[1024];
    unsigned long long start = 0;
    long pid = 0;
    int changed = 0;
    if (tg_status_read(out, b, sizeof b) < 0) return 0;
    for (char *save = NULL, *l = strtok_r(b, "\n", &save); l; l = strtok_r(NULL, "\n", &save)) {
        sscanf(l, "pid=%ld", &pid);
        sscanf(l, "start=%llu", &start);
        sscanf(l, "changed=%d", &changed);
    }
    if (!changed || pid < 2) return 0;
    snprintf(arg, 64, "--holder=%ld:%llu", pid, start);
    return 1;
}

static void stop_child(pid_t c) {
    if (c <= 0) return;
    kill(c, SIGTERM);
    for (long long end = now_ms() + CHILD_STOP_MS; now_ms() < end; nap(20))
        if (waitpid(c, NULL, WNOHANG) != 0) return;
    kill(c, SIGKILL);
    waitpid(c, NULL, 0);
}

static int hold(void) {
    char p[PATH_CAP], vpnd[PATH_CAP], net_out[PATH_CAP], b[96];
    umask(022);
    if (in_dir(p, g_run, "vpn.lock") < 0) return 1;
    int lock = open(p, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (lock < 0 || flock(lock, LOCK_EX | LOCK_NB) < 0) { fprintf(stderr, "vpn: already starting\n"); return 0; }
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, SIGTERM);
    sigaddset(&set, SIGINT);
    sigaddset(&set, SIGCHLD);
    sigprocmask(SIG_BLOCK, &set, NULL);
    tg_status_self(b, sizeof b);
    if (in_dir(p, g_run, STATE_FILE) < 0 || tg_status_store(p, b) < 0) return 1;
    drop(LOGOUT_FILE);
    status(1, "amber", "Starting", "Getting the VPN ready");

    const char *fail = unpack(vpnd);
    pid_t child = 0, net = 0;
    int tries = 0, stop = 0, owned = 0;
    char link_arg[64];
    in_dir(net_out, g_run, "network.out");
    unlink(net_out);
    if (!fail && !link_is_up()) {
        char *up[] = { "network", "up", "join", NULL };
        net = start_network(net_out, up);
    }
    long long began = 0, again = now_ms();
    while (!fail && !stop) {
        if (!child && now_ms() >= again) {
            child = start_vpnd(vpnd, NULL);
            if (child < 0) { child = 0; fail = strerror(errno); break; }
            began = now_ms();
        }
        struct timespec t = { 1, 0 };
        int sig = sigtimedwait(&set, NULL, &t);
        if (sig == SIGTERM || sig == SIGINT) stop = 1;
        int st;
        for (pid_t c; (c = waitpid(-1, &st, WNOHANG)) > 0;) {
            if (c == net) {
                net = 0;
                owned = our_link(net_out, link_arg);
            } else if (c == child) {
                child = 0;
                pid_t clean = start_vpnd(vpnd, "cleanup");
                if (clean > 0) waitpid(clean, NULL, 0);
                if (stop) break;
                if (now_ms() - began > RUN_OK_S * 1000) tries = 0;
                fprintf(stderr, "vpn: vpnd ended (%s %d)\n", WIFSIGNALED(st) ? "signal" : "exit", WIFSIGNALED(st) ? WTERMSIG(st) : WEXITSTATUS(st));
                if (++tries > RESTARTS) { fail = "It ended several times, see the log"; break; }
                again = now_ms() + 3000;
                status(1, "amber", "Starting again", "The VPN ended by itself");
            }
        }
    }
    if (net > 0) stop_child(net);               /* its SIGTERM undoes a link that is coming up */
    if (child > 0) {
        stop_child(child);
        pid_t clean = start_vpnd(vpnd, "cleanup");
        if (clean > 0) waitpid(clean, NULL, 0);
    }
    if (owned) {                                /* only if that link is still ours */
        char *down[] = { "network", "down", link_arg, NULL };
        pid_t c = start_network(NULL, down);
        if (c > 0) waitpid(c, NULL, 0);
    }
    unlink(net_out);
    drop(JSON_FILE);
    drop(STATE_FILE);
    if (fail) { status(0, "red", "Could not start", fail); return 1; }
    drop("status");
    return 0;
}

static int down(pid_t h) {
    kill(h, SIGTERM);
    for (long long end = now_ms() + DOWN_WAIT_MS; now_ms() < end; nap(50))
        if (holder(g_run) != h) return 0;
    fprintf(stderr, "vpn: %d does not stop\n", (int)h);
    return 1;
}

int main(int argc, char **argv) {
    const char *cmd = argc == 2 ? argv[1] : "";
    g_run = need_env("TG_RUN_DIR");
    g_data = need_env("TG_DATA_DIR");
    pid_t h = holder(g_run);
    if (!strcmp(cmd, "toggle")) return h ? down(h) : hold();
    if (!strcmp(cmd, "up")) return h ? 0 : hold();
    if (!strcmp(cmd, "down")) return h ? down(h) : 0;
    if (!strcmp(cmd, "doctor")) {
        char vpnd[PATH_CAP];
        const char *why = unpack(vpnd);
        if (why) { fprintf(stderr, "vpn: %s\n", why); return 1; }
        execl(vpnd, "vpnd", "doctor", (char *)NULL);
        perror("vpn");
        return 1;
    }
    fprintf(stderr, "usage: vpn toggle | up | down | doctor\n");
    return 2;
}
