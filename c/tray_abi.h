#ifndef SECRETD_TRAY_ABI_H
#define SECRETD_TRAY_ABI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Event codes returned by secretd_tray_poll_event:
//   0 = none
//   1 = show
//   2 = toggle
//   3 = lock
//   4 = quit

void secretd_configure_accessory_app(void);
int32_t secretd_tray_init(const uint8_t *rgba, size_t rgba_len, uint32_t width, uint32_t height, uint8_t unlocked, uint32_t pending_count);
void secretd_tray_set_icon(const uint8_t *rgba, size_t rgba_len, uint32_t width, uint32_t height);
void secretd_tray_set_tooltip(const char *tooltip);
void secretd_tray_rebuild_menu(uint8_t unlocked, uint32_t pending_count);
int32_t secretd_tray_wake_fd(void);
int32_t secretd_tray_poll_event(void);
void secretd_tray_notify_state(void);
int32_t secretd_tray_take_state_dirty(void);
void secretd_tray_shutdown(void);

int32_t secretd_pipe_open(int32_t *read_fd, int32_t *write_fd);
void secretd_pipe_wake(int32_t write_fd);
void secretd_pipe_close(int32_t fd);
int32_t secretd_wait_readable(int32_t fd, int32_t wake_fd, int32_t timeout_ms);

int32_t secretd_spawn_detached(const char *exe_path, uint8_t show_flag);
int32_t secretd_socket_ports(int32_t fd, uint16_t *local_port, uint16_t *peer_port);
int32_t secretd_chmod_path(const char *path, uint32_t mode);

#ifdef __cplusplus
}
#endif

#endif
