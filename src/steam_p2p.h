/* Steam P2P transport for the versus (Windows, Linux x86_64, macOS only).
 *
 * It does not replace net.c / vs_host.c: it is a loopback bridge in front of them.
 *   host:   Steam peers <-> one local UDP socket each <-> 127.0.0.1:<the host's UDP port>
 *   client: the game's UDP socket (net_open("127.0.0.1", bridge port)) <-> Steam <-> the host
 * Steamworks is loaded at run time (steam_api64.dll / libsteam_api.so / libsteam_api.dylib,
 * next to the executable) through its flat C API, so nothing here links against the SDK and
 * the SDK is never redistributed by this project. Android and Raspberry Pi (ARM Linux) builds
 * compile to stubs that report "not available": the caller then uses UDP as before.
 */
#ifndef STEAM_P2P_H
#define STEAM_P2P_H

#include <stdint.h>

#if !defined(__ANDROID__) && \
    ((defined(_WIN32) && (defined(__x86_64__) || defined(_M_X64))) || (defined(__linux__) && defined(__x86_64__)) || defined(__APPLE__))
#define STEAM_P2P_SUPPORTED 1
#else
#define STEAM_P2P_SUPPORTED 0
#endif

#define STEAM_APPID 480 /* Spacewar: Valve's test app. Fine for friends; a release needs its own AppID. */

/* "7656119XXXXXXXXXX": a SteamID64 typed or pasted (17 digits, public universe, individual account) -> id; 0 on success.
 * On every platform: a device without Steam still recognises the code and can say why it cannot use it. */
static inline int steam_p2p_parse_id(const char *text, uint64_t *id) {
  if (!text || !id) return -1;
  while (*text == ' ') ++text;
  int n = 0;
  uint64_t v = 0;
  for (; text[n] >= '0' && text[n] <= '9'; ++n) {
    if (n >= 17) return -1;
    v = v * 10 + (uint64_t)(text[n] - '0');
  }
  while (text[n] == ' ' || text[n] == '\r' || text[n] == '\n') ++n;
  if (n != 17 || text[n] || (v >> 56) != 1 || ((v >> 52) & 0xf) != 1) return -1;
  *id = v;
  return 0;
}

#if STEAM_P2P_SUPPORTED

/* 1 if this platform supports it AND the Steam client is running and the API started (checked once) */
int steam_p2p_available(void);
uint64_t steam_p2p_my_id(void); /* this player's SteamID64, 0 if not available */

/* call once per frame while hosting/joining (cheap; does nothing if Steam was never started) */
void steam_p2p_pump(void);

/* HOST: accept Steam peers and relay them to the local UDP port `udp_port` (the port vs_host opened). `owner` is the host's own player id:
 * a Steam peer's HELLO in that id is thrown away (vs_host.c takes the owner's id from any loopback address, and every Steam peer arrives from the
 * loopback, so without this a peer that read the id in a lobby packet could take the host's place). 0 on success */
int steam_p2p_host_start(int udp_port, uint32_t owner);
void steam_p2p_host_stop(void);
int steam_p2p_invite(void);

/* CLIENT: connect to the host's SteamID64; on success *bridge_port is the local UDP port to give net_open() on 127.0.0.1 */
int steam_p2p_join(uint64_t host_id, int *bridge_port);
void steam_p2p_leave(void);
/* an invite was accepted in the Steam client: 1 and *host_id */
int steam_p2p_take_join_request(uint64_t *host_id);

void steam_p2p_shutdown(void);

#else /* Android, Raspberry Pi / ARM Linux: nothing to load; every call says "not available" so the caller keeps using UDP */

static inline int steam_p2p_available(void) { return 0; }
static inline uint64_t steam_p2p_my_id(void) { return 0; }
static inline void steam_p2p_pump(void) {}
static inline int steam_p2p_host_start(int udp_port, uint32_t owner) { return (void)udp_port, (void)owner, -1; }
static inline void steam_p2p_host_stop(void) {}
static inline int steam_p2p_invite(void) { return -1; }
static inline int steam_p2p_join(uint64_t host_id, int *bridge_port) { return (void)host_id, (void)bridge_port, -1; }
static inline void steam_p2p_leave(void) {}
static inline int steam_p2p_take_join_request(uint64_t *host_id) { return (void)host_id, 0; }
static inline void steam_p2p_shutdown(void) {}

#endif

#endif
