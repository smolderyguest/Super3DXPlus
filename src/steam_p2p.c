/* Steam P2P transport: see steam_p2p.h. UNTESTED against a real Steam client; the flat-API
 * names below follow steam_api_flat.h of Steamworks SDK 1.5x/1.6x. If a symbol is missing in
 * your SDK version the loader fails cleanly and the game stays on UDP. */
#include "steam_p2p.h"

#if STEAM_P2P_SUPPORTED /* (the other platforms use the header's inline stubs: nothing to compile) */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
typedef SOCKET sfd;
#define SFD_BAD INVALID_SOCKET
#define LIBNAME "steam_api64.dll"
#define LOADLIB(n) ((void *)LoadLibraryA(n))
#define GETSYM(l, n) ((void *)GetProcAddress((HMODULE)(l), n))
static void sclose(sfd s) { closesocket(s); }
static void snonblock(sfd s) {
  u_long one = 1;
  ioctlsocket(s, FIONBIO, &one);
#ifndef SIO_UDP_CONNRESET
#define SIO_UDP_CONNRESET _WSAIOW(IOC_VENDOR, 12)
#endif
  BOOL no = FALSE;
  DWORD ret = 0;
  WSAIoctl(s, SIO_UDP_CONNRESET, &no, sizeof no, NULL, 0, &ret, NULL, NULL); /* (an ICMP "port closed" must not poison the socket) */
}
#else
#include <arpa/inet.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
typedef int sfd;
#define SFD_BAD (-1)
#ifdef __APPLE__
#define LIBNAME "libsteam_api.dylib"
#else
#define LIBNAME "libsteam_api.so"
#endif
#define LOADLIB(n) dlopen(n, RTLD_NOW)
#define GETSYM(l, n) dlsym(l, n)
static void sclose(sfd s) { close(s); }
static void snonblock(sfd s) { fcntl(s, F_SETFL, fcntl(s, F_GETFL, 0) | O_NONBLOCK); }
#endif

#define MAXPEER 4
#define MAXMSG 1200 /* an unreliable Steam message is limited to about one MTU; the versus' packets are far smaller */
#define SEND_FLAGS 5 /* k_nSteamNetworkingSend_UnreliableNoDelay: the versus is UDP and does its own handling of loss */
#define IDENT_STEAMID 16 /* k_ESteamNetworkingIdentityType_SteamID */

/* SteamNetworkingIdentity: int type, int size, union { uint64 steamid; char raw[128]; } = 136 bytes */
typedef struct {
  int32_t type, size;
  union {
    uint64_t id;
    char raw[128];
  } u;
} SIdent;
/* SteamNetworkingMessage_t starts with: void *m_pData; int m_cbSize; (all that is read) */
typedef struct {
  void *data;
  int size;
} SMsgHead;
/* CallbackMsg_t of the manual dispatch */
typedef struct {
  int32_t user, callback;
  unsigned char *param;
  int32_t size;
} SCallbackMsg;

typedef struct {
  uint32_t conn;
  sfd fd;
  int used;
} Peer;

static struct {
  int tried, ok;
  void *lib;
  /* flat API */
  void (*shutdown)(void);
  void (*run_callbacks)(void);
  void *(*sockets_get)(void);
  void *(*utils_get)(void);
  void *(*friends_get)(void);
  uint32_t (*listen_p2p)(void *, int, int, const void *);
  uint32_t (*connect_p2p)(void *, const SIdent *, int, int, const void *);
  int (*accept)(void *, uint32_t);
  unsigned char (*close_conn)(void *, uint32_t, int, const char *, unsigned char);
  unsigned char (*close_listen)(void *, uint32_t);
  int (*send_msg)(void *, uint32_t, const void *, uint32_t, int, int64_t *);
  int (*recv_msgs)(void *, uint32_t, SMsgHead **, int);
  void (*msg_release)(SMsgHead *);
  int (*rt_status)(void *, uint32_t, void *, int, void *);
  unsigned char (*get_identity)(void *, SIdent *);
  unsigned char (*set_status_cb)(void *, void (*)(void *));
  void (*init_relay)(void *);
  void (*sockets_run_callbacks)(void *);
  /* manual dispatch (for the friends' "join game") */
  void (*md_init)(void);
  void (*md_run_frame)(int32_t);
  unsigned char (*md_next)(int32_t, SCallbackMsg *);
  void (*md_free)(int32_t);
  int32_t (*get_pipe)(void);
  /* friends */
  unsigned char (*set_rich)(void *, const char *, const char *);
  void (*invite_dialog)(void *, const char *);
  void *(*steam_utils_get)(void);
  unsigned char (*is_overlay_enabled)(void *);

  void *sockets, *utils, *friends, *steam_utils;
  int manual;
  uint64_t me;

  uint32_t listen;
  int host_port;
  uint32_t owner; /* the host's own player id: no Steam peer may say it is that player */
  Peer peer[MAXPEER];

  uint32_t cconn;
  sfd cfd;
  struct sockaddr_in game;
  int game_known;

  int join_pending;
  uint64_t join_id;
} S = { .cfd = SFD_BAD };

#define LOAD(field, name) (S.field = (void *)GETSYM(S.lib, name))

/* ---- loading ---- */
static void *first_sym(const char *const *names) {
  for (; *names; ++names) {
    void *p = GETSYM(S.lib, *names);
    if (p) return p;
  }
  return NULL;
}

static void on_status(void *info);

/* the interface the way steam_api.h's inline accessors get it: by version string, through the library's own factory (works in every SDK version) */
static void *find_iface(const char *const *versions) {
  void *(*find)(int32_t, const char *) = (void *(*)(int32_t, const char *))GETSYM(S.lib, "SteamInternal_FindOrCreateUserInterface");
  int32_t (*user)(void) = (int32_t (*)(void))GETSYM(S.lib, "SteamAPI_GetHSteamUser");
  if (!find || !user) return NULL;
  for (; *versions; ++versions) {
    void *p = find(user(), *versions);
    if (p) return p;
  }
  return NULL;
}

static int steam_load(void) {
  if (S.tried) return S.ok;
  S.tried = 1;
#ifdef _WIN32
  WSADATA w;
  WSAStartup(MAKEWORD(2, 2), &w);
#endif
#ifdef _WIN32
  S.lib = LOADLIB(LIBNAME); /* (LoadLibrary looks in the program's own folder first) */
#else
  S.lib = LOADLIB("./" LIBNAME); /* (dlopen with a bare name skips the current folder; play.sh and the macOS launcher start in the game's folder) */
  if (!S.lib) S.lib = LOADLIB(LIBNAME);
#endif
  if (!S.lib) return 0;

  /* AppID 480 when the game was not started by Steam: steam_appid.txt next to the process */
  FILE *f = fopen("steam_appid.txt", "rb");
  if (f) fclose(f);
  else if ((f = fopen("steam_appid.txt", "wb"))) fprintf(f, "%d", STEAM_APPID), fclose(f);

  int started = 0;
  int (*init_flat)(char *) = (int (*)(char *))GETSYM(S.lib, "SteamAPI_InitFlat");
  if (init_flat) {
    char err[1024] = { 0 };
    started = init_flat(err) == 0; /* k_ESteamAPIInitResult_OK */
    if (!started) fprintf(stderr, "steam: init failed: %s\n", err);
  } else {
    unsigned char (*init)(void) = (unsigned char (*)(void))GETSYM(S.lib, "SteamAPI_Init");
    started = init && init();
  }
  if (!started) return 0;

  LOAD(shutdown, "SteamAPI_Shutdown");
  LOAD(run_callbacks, "SteamAPI_RunCallbacks");
  static const char *const sockets_names[] = { "SteamAPI_SteamNetworkingSockets_SteamAPI", "SteamAPI_SteamNetworkingSockets_v012", "SteamAPI_SteamNetworkingSockets_v009", NULL };
  static const char *const utils_names[] = { "SteamAPI_SteamNetworkingUtils_SteamAPI", "SteamAPI_SteamNetworkingUtils_v004", "SteamAPI_SteamNetworkingUtils_v003", NULL };
  static const char *const friends_names[] = { "SteamAPI_SteamFriends_v018", "SteamAPI_SteamFriends_v017", "SteamAPI_SteamFriends_v016", "SteamAPI_SteamFriends_v015", "SteamAPI_SteamFriends", NULL };
  static const char *const sutils_names[] = { "SteamAPI_SteamUtils_v010", "SteamAPI_SteamUtils_v009", "SteamAPI_SteamUtils", NULL };
  S.sockets_get = first_sym(sockets_names);
  S.utils_get = first_sym(utils_names);
  S.friends_get = first_sym(friends_names);
  S.steam_utils_get = first_sym(sutils_names);
  LOAD(listen_p2p, "SteamAPI_ISteamNetworkingSockets_CreateListenSocketP2P");
  LOAD(connect_p2p, "SteamAPI_ISteamNetworkingSockets_ConnectP2P");
  LOAD(accept, "SteamAPI_ISteamNetworkingSockets_AcceptConnection");
  LOAD(close_conn, "SteamAPI_ISteamNetworkingSockets_CloseConnection");
  LOAD(close_listen, "SteamAPI_ISteamNetworkingSockets_CloseListenSocket");
  LOAD(send_msg, "SteamAPI_ISteamNetworkingSockets_SendMessageToConnection");
  LOAD(recv_msgs, "SteamAPI_ISteamNetworkingSockets_ReceiveMessagesOnConnection");
  LOAD(msg_release, "SteamAPI_SteamNetworkingMessage_t_Release");
  LOAD(rt_status, "SteamAPI_ISteamNetworkingSockets_GetConnectionRealTimeStatus");
  LOAD(get_identity, "SteamAPI_ISteamNetworkingSockets_GetIdentity");
  LOAD(set_status_cb, "SteamAPI_ISteamNetworkingUtils_SetGlobalCallback_SteamNetConnectionStatusChanged");
  LOAD(init_relay, "SteamAPI_ISteamNetworkingUtils_InitRelayNetworkAccess");
  LOAD(sockets_run_callbacks, "SteamAPI_ISteamNetworkingSockets_RunCallbacks");
  LOAD(md_init, "SteamAPI_ManualDispatch_Init");
  LOAD(md_run_frame, "SteamAPI_ManualDispatch_RunFrame");
  LOAD(md_next, "SteamAPI_ManualDispatch_GetNextCallback");
  LOAD(md_free, "SteamAPI_ManualDispatch_FreeLastCallback");
  LOAD(get_pipe, "SteamAPI_GetHSteamPipe");
  LOAD(set_rich, "SteamAPI_ISteamFriends_SetRichPresence");
  LOAD(invite_dialog, "SteamAPI_ISteamFriends_ActivateGameOverlayInviteDialogConnectString");
  LOAD(is_overlay_enabled, "SteamAPI_ISteamUtils_IsOverlayEnabled");

  static const char *const sockets_ver[] = { "SteamNetworkingSockets012", "SteamNetworkingSockets011", "SteamNetworkingSockets010", "SteamNetworkingSockets009", NULL };
  static const char *const utils_ver[] = { "SteamNetworkingUtils004", "SteamNetworkingUtils003", NULL };
  S.sockets = S.sockets_get ? S.sockets_get() : NULL;
  if (!S.sockets) S.sockets = find_iface(sockets_ver);
  S.utils = S.utils_get ? S.utils_get() : NULL;
  if (!S.utils) S.utils = find_iface(utils_ver);
  S.friends = S.friends_get ? S.friends_get() : NULL;
  if (!S.friends) {
    static const char *const friends_ver[] = { "SteamFriends018", "SteamFriends017", "SteamFriends016", "SteamFriends015", NULL };
    S.friends = find_iface(friends_ver);
  }
  S.steam_utils = S.steam_utils_get ? S.steam_utils_get() : NULL;
  if (!S.steam_utils) {
    static const char *const sutils_ver[] = { "SteamUtils010", "SteamUtils009", NULL };
    S.steam_utils = find_iface(sutils_ver);
  }
  {
    const struct {
      const void *p;
      const char *name;
    } need[] = {
      { S.sockets, "the ISteamNetworkingSockets interface (SteamNetworkingSockets012..009)" },
      { S.utils, "the ISteamNetworkingUtils interface (SteamNetworkingUtils004/003)" },
      { (const void *)S.listen_p2p, "SteamAPI_ISteamNetworkingSockets_CreateListenSocketP2P" },
      { (const void *)S.connect_p2p, "SteamAPI_ISteamNetworkingSockets_ConnectP2P" },
      { (const void *)S.accept, "SteamAPI_ISteamNetworkingSockets_AcceptConnection" },
      { (const void *)S.close_conn, "SteamAPI_ISteamNetworkingSockets_CloseConnection" },
      { (const void *)S.close_listen, "SteamAPI_ISteamNetworkingSockets_CloseListenSocket" },
      { (const void *)S.send_msg, "SteamAPI_ISteamNetworkingSockets_SendMessageToConnection" },
      { (const void *)S.recv_msgs, "SteamAPI_ISteamNetworkingSockets_ReceiveMessagesOnConnection" },
      { (const void *)S.msg_release, "SteamAPI_SteamNetworkingMessage_t_Release" },
      { (const void *)S.rt_status, "SteamAPI_ISteamNetworkingSockets_GetConnectionRealTimeStatus" },
      { (const void *)S.get_identity, "SteamAPI_ISteamNetworkingSockets_GetIdentity" },
      { (const void *)S.set_status_cb, "SteamAPI_ISteamNetworkingUtils_SetGlobalCallback_SteamNetConnectionStatusChanged" },
      { (const void *)S.run_callbacks, "SteamAPI_RunCallbacks" },
    };
    int bad = 0;
    for (size_t i = 0; i < sizeof need / sizeof need[0]; ++i)
      if (!need[i].p) fprintf(stderr, "steam: missing %s\n", need[i].name), bad = 1;
    if (bad) {
      fprintf(stderr, "steam: the Steam API library lacks what the P2P bridge needs (see the lines above); staying on UDP\n");
      if (S.shutdown) S.shutdown();
      return 0;
    }
  }

  /* manual dispatch lets us see the friends' join requests; the networking callbacks have their own pump */
  S.manual = S.md_init && S.md_run_frame && S.md_next && S.md_free && S.get_pipe && S.sockets_run_callbacks;
  if (S.manual) S.md_init();
  S.set_status_cb(S.utils, on_status);
  if (S.init_relay) S.init_relay(S.utils);

  SIdent me;
  memset(&me, 0, sizeof me);
  if (S.get_identity(S.sockets, &me) && me.type == IDENT_STEAMID) S.me = me.u.id;
  {
    int ov = S.is_overlay_enabled && S.steam_utils ? (int)S.is_overlay_enabled(S.steam_utils) : -1;
    fprintf(stderr, "steam: initialized (AppID %d, overlay %s)\n", STEAM_APPID, ov == 1 ? "enabled" : ov == 0 ? "DISABLED" : "unknown");
  }
  S.ok = 1;
  return 1;
}

int steam_p2p_available(void) { return steam_load(); }
uint64_t steam_p2p_my_id(void) {
  if (!steam_load()) return 0;
  if (!S.me) { /* (the identity is only known once logged on: ask again) */
    SIdent me;
    memset(&me, 0, sizeof me);
    if (S.get_identity(S.sockets, &me) && me.type == IDENT_STEAMID) S.me = me.u.id;
  }
  return S.me;
}

/* ---- loopback sockets ---- */
static sfd loop_socket(int *port) {
  sfd s = socket(AF_INET, SOCK_DGRAM, 0);
  if (s == SFD_BAD) return SFD_BAD;
  struct sockaddr_in a;
  memset(&a, 0, sizeof a);
  a.sin_family = AF_INET;
  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  if (bind(s, (struct sockaddr *)&a, sizeof a) != 0) {
    sclose(s);
    return SFD_BAD;
  }
  if (port) {
    socklen_t l = sizeof a;
    getsockname(s, (struct sockaddr *)&a, &l);
    *port = ntohs(a.sin_port);
  }
  snonblock(s);
  return s;
}

/* ---- connection state ---- */
static int conn_state(uint32_t h) {
  unsigned char st[1024]; /* SteamNetConnectionRealTimeStatus_t: its first int is the state */
  memset(st, 0, sizeof st);
  if (S.rt_status(S.sockets, h, st, 0, NULL) != 1) return 0;
  int state;
  memcpy(&state, st, sizeof state);
  return state;
}

static void drop_peer(Peer *p) {
  if (p->conn) S.close_conn(S.sockets, p->conn, 0, "bye", 0);
  if (p->fd != SFD_BAD && p->used) sclose(p->fd);
  memset(p, 0, sizeof *p);
}

/* called from SteamAPI_RunCallbacks / ISteamNetworkingSockets::RunCallbacks: only the connection handle (the struct's first field) is read */
static void on_status(void *info) {
  uint32_t h;
  memcpy(&h, info, sizeof h);
  int state = conn_state(h);
  enum { CONNECTING = 1, CLOSED_BY_PEER = 4, PROBLEM = 5 };
  if (state == CONNECTING && h != S.cconn && S.listen) { /* an incoming one */
    for (int i = 0; i < MAXPEER; ++i)
      if (S.peer[i].used && S.peer[i].conn == h) return;
    for (int i = 0; i < MAXPEER; ++i)
      if (!S.peer[i].used) {
        sfd fd = loop_socket(NULL);
        if (fd == SFD_BAD) break;
        if (S.accept(S.sockets, h) != 1) {
          sclose(fd);
          break;
        }
        S.peer[i].used = 1, S.peer[i].conn = h, S.peer[i].fd = fd;
        return;
      }
    S.close_conn(S.sockets, h, 0, "full", 0); /* (the lobby holds four) */
    return;
  }
  if (state == CLOSED_BY_PEER || state == PROBLEM) {
    if (h == S.cconn) {
      S.close_conn(S.sockets, h, 0, "bye", 0);
      S.cconn = 0;
      return;
    }
    for (int i = 0; i < MAXPEER; ++i)
      if (S.peer[i].used && S.peer[i].conn == h) {
        drop_peer(&S.peer[i]);
        return;
      }
    S.close_conn(S.sockets, h, 0, "bye", 0);
  }
}

/* ---- the bridge ---- */
/* a HELLO ("WV", version 1, kind 1, then the player's id) in the host's own id */
static int claims_owner(const unsigned char *b, int len) {
  if (!S.owner || len < 8 || b[0] != 'W' || b[1] != 'V' || b[2] != 1 || b[3] != 1) return 0;
  return (b[4] | (uint32_t)b[5] << 8 | (uint32_t)b[6] << 16 | (uint32_t)b[7] << 24) == S.owner;
}

static void relay_from_steam(uint32_t conn, sfd fd, const struct sockaddr_in *to, int to_host) {
  SMsgHead *m[16];
  int n = S.recv_msgs(S.sockets, conn, m, 16);
  for (int i = 0; i < n; ++i) {
    if (to_host && claims_owner((const unsigned char *)m[i]->data, m[i]->size)) { /* (vs_host.c trusts the loopback for the owner: not a peer's say-so) */
      S.msg_release(m[i]);
      continue;
    }
    if (m[i]->size > 0 && m[i]->size <= 2048 && to) sendto(fd, (const char *)m[i]->data, (size_t)m[i]->size, 0, (const struct sockaddr *)to, sizeof *to);
    S.msg_release(m[i]);
  }
}

static void relay_to_steam(uint32_t conn, sfd fd, struct sockaddr_in *from, int *from_known) {
  char buf[2048];
  for (int k = 0; k < 64; ++k) {
    struct sockaddr_in src;
    socklen_t sl = sizeof src;
    int n = (int)recvfrom(fd, buf, sizeof buf, 0, (struct sockaddr *)&src, &sl);
    if (n <= 0) break;
    if (from) *from = src, *from_known = 1;
    if (n <= MAXMSG && conn) S.send_msg(S.sockets, conn, buf, (uint32_t)n, SEND_FLAGS, NULL);
  }
}

void steam_p2p_pump(void) {
  if (!S.ok) return;
  if (S.manual) {
    int32_t pipe = S.get_pipe();
    S.md_run_frame(pipe);
    SCallbackMsg cb;
    while (S.md_next(pipe, &cb)) {
      if (cb.callback == 337 && cb.param && cb.size >= 8 + 8) { /* GameRichPresenceJoinRequested_t: CSteamID, char connect[256] */
        char text[257] = { 0 };
        memcpy(text, cb.param + 8, (size_t)(cb.size - 8 < 256 ? cb.size - 8 : 256));
        const char *last = strrchr(text, ' ');
        uint64_t id = 0;
        if (steam_p2p_parse_id(last ? last + 1 : text, &id) == 0) S.join_pending = 1, S.join_id = id;
      }
      S.md_free(pipe);
    }
    S.sockets_run_callbacks(S.sockets); /* (the connections' status changes: on_status) */
  } else {
    S.run_callbacks();
  }

  struct sockaddr_in host;
  memset(&host, 0, sizeof host);
  host.sin_family = AF_INET;
  host.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  host.sin_port = htons((uint16_t)S.host_port);
  for (int i = 0; i < MAXPEER; ++i) {
    Peer *p = &S.peer[i];
    if (!p->used) continue;
    if (S.host_port) relay_from_steam(p->conn, p->fd, &host, 1);
    relay_to_steam(p->conn, p->fd, NULL, NULL);
  }
  if (S.cfd != SFD_BAD) {
    if (S.cconn) relay_from_steam(S.cconn, S.cfd, S.game_known ? &S.game : NULL, 0);
    relay_to_steam(S.cconn, S.cfd, &S.game, &S.game_known);
  }
}

/* ---- host ---- */
int steam_p2p_host_start(int udp_port, uint32_t owner) {
  if (!steam_load()) return -1;
  steam_p2p_host_stop();
  S.listen = S.listen_p2p(S.sockets, 0, 0, NULL);
  if (!S.listen) return -1;
  S.host_port = udp_port;
  S.owner = owner;
  if (S.set_rich && S.friends) { /* the friends list's "Join Game" */
    char c[64];
    snprintf(c, sizeof c, "+connect_steam %llu", (unsigned long long)steam_p2p_my_id());
    S.set_rich(S.friends, "connect", c);
  }
  return 0;
}

void steam_p2p_host_stop(void) {
  if (!S.ok) return;
  for (int i = 0; i < MAXPEER; ++i)
    if (S.peer[i].used) drop_peer(&S.peer[i]);
  if (S.listen) S.close_listen(S.sockets, S.listen);
  S.listen = 0, S.host_port = 0, S.owner = 0;
  if (S.set_rich && S.friends) S.set_rich(S.friends, "connect", "");
}

int steam_p2p_invite(void) {
  if (!steam_load() || !S.invite_dialog || !S.friends || !S.listen) return -1;
  if (S.is_overlay_enabled && S.steam_utils && !S.is_overlay_enabled(S.steam_utils)) return -2;
  char c[64];
  snprintf(c, sizeof c, "+connect_steam %llu", (unsigned long long)steam_p2p_my_id());
  S.invite_dialog(S.friends, c);
  return 0;
}

/* ---- client ---- */
int steam_p2p_join(uint64_t host_id, int *bridge_port) {
  if (!steam_load() || !host_id) return -1;
  steam_p2p_leave();
  int port = 0;
  S.cfd = loop_socket(&port);
  if (S.cfd == SFD_BAD) return -1;
  SIdent id;
  memset(&id, 0, sizeof id);
  id.type = IDENT_STEAMID, id.size = 8, id.u.id = host_id;
  S.cconn = S.connect_p2p(S.sockets, &id, 0, 0, NULL);
  if (!S.cconn) {
    sclose(S.cfd), S.cfd = SFD_BAD;
    return -1;
  }
  S.game_known = 0;
  *bridge_port = port;
  return 0;
}

void steam_p2p_leave(void) {
  if (!S.ok) return;
  if (S.cconn) S.close_conn(S.sockets, S.cconn, 0, "bye", 1);
  S.cconn = 0;
  if (S.cfd != SFD_BAD) sclose(S.cfd);
  S.cfd = SFD_BAD, S.game_known = 0;
}

int steam_p2p_take_join_request(uint64_t *host_id) {
  if (!S.join_pending) return 0;
  S.join_pending = 0;
  *host_id = S.join_id;
  return 1;
}

void steam_p2p_shutdown(void) {
  if (!S.ok) return;
  steam_p2p_leave();
  steam_p2p_host_stop();
  if (S.shutdown) S.shutdown();
  S.ok = 0;
}

#endif
