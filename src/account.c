// SPDX-License-Identifier: AGPL-3.0-or-later
/* The Tailscale login on the goggles: the link as a code for the phone's camera, and logging out. */
#define _GNU_SOURCE
#include <fcntl.h>
#include <sys/stat.h>

#include "common.h"
#include "third_party/qrcodegen.h"
#include "tg_ui.h"

#define POLL_MS 1000
#define URL_CAP 256
#define CARD_X 340
#define CARD_Y 70
#define CARD_W 1240
#define CARD_H 940

typedef struct {
    int on;                             /* the switch */
    char value[96], detail[96], mode[16], url[URL_CAP], name[128];
} state_t;

/* a string from vpn.json, which Go writes on one line without escapes in what is read here */
static void json_str(const char *text, const char *key, char *out, size_t cap) {
    char pat[32];
    snprintf(pat, sizeof pat, "\"%s\":\"", key);
    const char *p = strstr(text, pat);
    size_t n = 0;
    if (p)
        for (p += strlen(pat); *p && *p != '"' && n + 1 < cap; p++) {
            if (*p == '\\' && p[1]) p++;
            out[n++] = *p;
        }
    out[n] = 0;
}

static void load(const char *run, state_t *s) {
    char p[PATH_CAP], b[4096];
    memset(s, 0, sizeof *s);
    s->on = holder(run) != 0;
    if (!s->on || in_dir(p, run, JSON_FILE) < 0 || tg_status_read(p, b, sizeof b) < 0) return;
    json_str(b, "value", s->value, sizeof s->value);
    json_str(b, "detail", s->detail, sizeof s->detail);
    json_str(b, "mode", s->mode, sizeof s->mode);
    json_str(b, "login_url", s->url, sizeof s->url);
    json_str(b, "name", s->name, sizeof s->name);
}

static void centred(tg_ui *ui, int font, int y, const char *s, uint32_t c) {
    tg_ui_text(ui, font, (TG_UI_W - tg_ui_text_width(ui, font, s)) / 2, y, s, c);
}

static int draw_code(tg_ui *ui, const char *url) {
    static uint8_t qr[qrcodegen_BUFFER_LEN_FOR_VERSION(15)], tmp[qrcodegen_BUFFER_LEN_FOR_VERSION(15)];
    if (!qrcodegen_encodeText(url, tmp, qr, qrcodegen_Ecc_MEDIUM, 1, 15, qrcodegen_Mask_AUTO, true)) return -1;
    /* the card tg_ui_message draws, which would show it empty first */
    memset(tg_ui_pixels(ui), 0, sizeof(uint32_t) * TG_UI_W * TG_UI_H);
    tg_ui_rect(ui, CARD_X, CARD_Y, CARD_W, CARD_H, tg_ui_corner(ui, 36), tg_ui_color(ui, TG_PAL_CARD));
    tg_ui_outline(ui, CARD_X, CARD_Y, CARD_W, CARD_H, tg_ui_corner(ui, 36), 2, tg_ui_color(ui, TG_PAL_CARD_EDGE));
    int n = qrcodegen_getSize(qr), px = 520 / (n + 8), side = px * (n + 8);
    int x = (TG_UI_W - side) / 2, y = 300;
    centred(ui, TG_FONT_TITLE, 180, "Log in to Tailscale", tg_ui_color(ui, TG_PAL_TEXT));
    centred(ui, TG_FONT_SMALL, 245, "Point your phone's camera here, or copy the address from the web app", tg_ui_color(ui, TG_PAL_MUTED));
    tg_ui_rect(ui, x, y, side, side, 0, 0xffffffffu);   /* black on white in every theme: cameras need it */
    for (int r = 0; r < n; r++)
        for (int c = 0; c < n; c++)
            if (qrcodegen_getModule(qr, c, r)) tg_ui_rect(ui, x + (c + 4) * px, y + (r + 4) * px, px, px, 0, 0xff000000u);
    centred(ui, TG_FONT_SMALL, y + side + 16, url, tg_ui_color(ui, TG_PAL_MUTED));
    return 0;
}

static int can_log_out(const state_t *s, const char *data) {
    char p[PATH_CAP];
    if (s->on) return s->name[0] != 0;
    return in_dir(p, data, "tailscale/tailscaled.state") == 0 && access(p, F_OK) == 0;
}

static void log_out(const state_t *s, const char *run, const char *data) {
    char p[PATH_CAP];
    if (!s->on) {                       /* the key goes; the device stays listed until it is removed there */
        if (in_dir(p, data, "tailscale/tailscaled.state") == 0) unlink(p);
        return;
    }
    if (in_dir(p, run, LOGOUT_FILE) < 0) return;
    int fd = open(p, O_WRONLY | O_CREAT | O_CLOEXEC, 0600);
    if (fd >= 0) close(fd);
}

static void draw(tg_ui *ui, const state_t *s, const char *data) {
    char text[320];
    if (s->url[0] && draw_code(ui, s->url) == 0) { tg_ui_present(ui); return; }
    const char *title = s->value[0] ? s->value : s->on ? "Starting" : "The VPN is off";
    const char *out = can_log_out(s, data) ? "OK: log out of Tailscale" : "";
    if (!s->on) snprintf(text, sizeof text, "%s", out[0] ? out : "Switch VPN on, then log in here");
    else if (s->name[0]) snprintf(text, sizeof text, "%s, %s. %s", s->name, s->detail, out);
    else if (!strcmp(s->mode, "wireguard")) snprintf(text, sizeof text, "VPN type is WireGuard: there is nothing to log in to");
    else snprintf(text, sizeof text, "%s", s->detail);
    tg_ui_message(ui, title, text);     /* shows it, too */
}

int main(void) {
    const char *run = need_env("TG_RUN_DIR"), *data = need_env("TG_DATA_DIR");
    tg_ui *ui = tg_ui_open_popup("vpn");
    if (!ui) return 1;
    tg_ui_load_palette(ui);
    tg_ui_key_sounds(ui);
    state_t s, was;
    load(run, &s);
    draw(ui, &s, data);
    for (;;) {
        int k = tg_ui_key(ui, POLL_MS), redraw = 0;
        if (k == TG_UI_BACK || k == TG_UI_EXIT || k == TG_UI_LEFT) break;
        if (k == TG_UI_OK && can_log_out(&s, data)) {
            int yes = tg_ui_dialog(ui, "Log out of Tailscale?", "The goggles leave your tailnet until you log in again.", "Log out", "Stay", 1);
            if (yes < 0) break;
            if (yes) log_out(&s, run, data);
            redraw = 1;
        }
        was = s;
        load(run, &s);
        if (tg_ui_load_palette(ui) > 0 || memcmp(&was, &s, sizeof s) || redraw) draw(ui, &s, data);
    }
    tg_ui_close(ui);
    return 0;
}
