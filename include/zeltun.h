#ifndef ZELTUN_H
#define ZELTUN_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// Route actions
#define ZELTUN_ACTION_DIRECT 0
#define ZELTUN_ACTION_PROXY  1
#define ZELTUN_ACTION_DROP   2
#define BYPTUN_ACTION_DIRECT ZELTUN_ACTION_DIRECT
#define BYPTUN_ACTION_PROXY  ZELTUN_ACTION_PROXY
#define BYPTUN_ACTION_DROP   ZELTUN_ACTION_DROP

// Split modes
#define ZELTUN_MODE_GLOBAL  0
#define ZELTUN_MODE_INCLUDE 1
#define ZELTUN_MODE_EXCLUDE 2
#define BYPTUN_MODE_GLOBAL  ZELTUN_MODE_GLOBAL
#define BYPTUN_MODE_INCLUDE ZELTUN_MODE_INCLUDE
#define BYPTUN_MODE_EXCLUDE ZELTUN_MODE_EXCLUDE

#define ZELTUN_GHOST_LANE_RECOVER_ABANDONED (1u << 0)
#define ZELTUN_MULLVAD_RECOVER_ABANDONED ZELTUN_GHOST_LANE_RECOVER_ABANDONED

// Runtime optimizer bitmask flags (default: 57 = BLOCK_QUIC | BYPASS_LAN | GAMING_QOS | CLEAN_DNS)
#define ZELTUN_OPT_BLOCK_QUIC       (1u << 0)
#define ZELTUN_OPT_MSS_CLAMP        (1u << 1)
#define ZELTUN_OPT_SNI_SNIFF        (1u << 2)
#define ZELTUN_OPT_BYPASS_LAN       (1u << 3)
#define ZELTUN_OPT_GAMING_QOS       (1u << 4)
#define ZELTUN_OPT_CLEAN_DNS        (1u << 5)
#define ZELTUN_OPT_STRICT_ANTI_LEAK (1u << 6)
#define ZELTUN_OPT_TRACE_TCP_ROUTES (1u << 7)

// Log levels emitted to zeltun_set_log_callback / zeltun_poll_log
#define ZELTUN_LOG_INFO  0
#define ZELTUN_LOG_WARN  1
#define ZELTUN_LOG_ERROR 2

typedef struct ZeltunStatsEx {
    uint32_t struct_size;
    uint32_t is_running;
    uint64_t rx_bytes;
    uint64_t tx_bytes;
    uint64_t proxy_bytes;
    uint64_t direct_bytes;
    uint64_t dropped_packets;
    uint32_t active_tcp_conns;
    uint32_t active_udp_sessions;
} ZeltunStatsEx;

typedef void (*ZeltunLogCallback)(uint8_t level, const char* message);

// Core lifecycle & routing
int32_t zeltun_start(const char* socks_addr, uint32_t phys_if_index, uint32_t ring_capacity);
// Optional WFP TCP Include backend. app_paths contains absolute UTF-8 executable
// paths separated by semicolons or newlines. Use zeltun_stop to release its filters.
int32_t zeltun_start_wfp_tcp(const char* socks_addr, const char* app_paths);
// Check the device without modifying its state. 1 = openable, 0 = absent, -1 = error.
int32_t zeltun_ghost_lane_available(void);
// Start Wintun with Ghost Lane in the requested mode. Use full UTF-8
// executable paths separated by semicolons or newlines for Exclude.
// NULL or empty apps starts with zero kernel rules.
int32_t zeltun_start_ghost_lane(const char* socks_addr, uint32_t phys_if_index, uint32_t ring_capacity, uint8_t mode, const char* apps, uint32_t flags);
// Recover abandoned Ghost Lane state without starting Wintun. Use while disconnected.
int32_t zeltun_recover_ghost_lane(void);
// Start Ghost Lane in native IPv4 Exclude mode.
// excluded_paths contains absolute UTF-8 executable paths separated by semicolons or newlines.
int32_t zeltun_start_ghost_lane_exclude(const char* socks_addr, uint32_t phys_if_index, uint32_t ring_capacity, const char* excluded_paths);
// Switch mode for new connections. With Ghost Lane, Exclude uses full paths.
int32_t zeltun_set_rules(uint8_t mode, const char* apps_csv);
// Replace both app lists live or stage them for the next Wintun start.
// Lists are UTF-8. Userspace accepts comma-separated names or paths.
// Ghost Lane accepts semicolon-separated absolute .exe paths. Each list may
// be NULL or empty. Success is 0. Read details on failure with zeltun_get_last_error.
#define ZELTUN_SPLIT_EX_INVALID_INPUT        (-1)
#define ZELTUN_SPLIT_EX_INCLUDE_CONFLICT     (-2)
#define ZELTUN_SPLIT_EX_UNSUPPORTED_BACKEND  (-3)
#define ZELTUN_SPLIT_EX_DRIVER_ERROR         (-4)
#define ZELTUN_SPLIT_EX_BUSY                 (-5)
#define ZELTUN_SPLIT_EX_INTERNAL_ERROR       (-6)
int32_t zeltun_set_split_rules_ex(uint8_t mode, const char* userspace_apps, const char* ghost_lane_apps);
int32_t zeltun_set_options(uint32_t opt_flags, uint16_t tcp_mss);
int32_t zeltun_get_stats(uint64_t* out_rx_bytes, uint64_t* out_tx_bytes, uint32_t* out_active_conns);
// Reset Ghost Lane state if active and tear down the tunnel. Keep the DLL loaded.
int32_t zeltun_stop(void);

// Extended configuration, hot-swap, and telemetry hooks
int32_t zeltun_configure_adapter(const char* adapter_name, const char* tun_ip, const char* tun_gw, uint32_t mtu);
int32_t zeltun_set_dns(const char* primary_dns, const char* secondary_dns, uint8_t enable_nrpt);
int32_t zeltun_set_tun_behavior(uint8_t ipv6_mode, uint8_t strict_anti_leak, uint32_t udp_timeout_secs);
int32_t zeltun_update_physical_if(uint32_t phys_if_index, const char* gateway, const char* lan_ip);
int32_t zeltun_set_socks(const char* socks_addr);
int32_t zeltun_add_bypass_ip(const char* ip_cstr);
int32_t zeltun_clear_bypass_ips(void);
int32_t zeltun_get_stats_ex(ZeltunStatsEx* out);
int32_t zeltun_cleanup_stale(const char* adapter_name, const char* tun_gw);
// Callbacks can run on a worker thread. Use zeltun_poll_log for UI integration.
int32_t zeltun_set_log_callback(ZeltunLogCallback cb);
int32_t zeltun_poll_log(char* buf, uint32_t buf_len, uint8_t* out_level);
int32_t zeltun_get_last_error(char* buf, uint32_t buf_len);

// Backward-compatible legacy C-ABI aliases
int32_t zeltun_mullvad_available(void);
int32_t zeltun_start_mullvad(const char* socks_addr, uint32_t phys_if_index, uint32_t ring_capacity, uint8_t mode, const char* apps, uint32_t flags);
int32_t zeltun_recover_mullvad(void);
int32_t zeltun_start_mullvad_exclude(const char* socks_addr, uint32_t phys_if_index, uint32_t ring_capacity, const char* excluded_paths);
int32_t byptun_start(const char* socks_addr, uint32_t phys_if_index, uint32_t ring_capacity);
int32_t byptun_set_rules(uint8_t mode, const char* apps_csv);
int32_t byptun_set_options(uint32_t opt_flags, uint16_t tcp_mss);
int32_t byptun_get_stats(uint64_t* out_rx_bytes, uint64_t* out_tx_bytes, uint32_t* out_active_conns);
int32_t byptun_stop(void);

#ifdef __cplusplus
}
#endif

#endif // ZELTUN_H
