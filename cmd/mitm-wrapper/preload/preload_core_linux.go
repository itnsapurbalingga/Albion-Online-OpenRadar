//go:build mitm_preload && linux

package main

/*
#cgo LDFLAGS: -lpthread -ldl
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/types.h>

// Interposer state, set from Go via the exported functions below.
static int g_enabled = 0;
static char g_proxy[256] = "127.0.0.1:5056";
static int g_game_port = 5056;

void preload_set_enabled(int v) { g_enabled = v ? 1 : 0; }
void preload_set_game_port(int p) { g_game_port = (p > 0) ? p : 5056; }
void preload_set_proxy(const char *v) {
	if (v && *v) {
		strncpy(g_proxy, v, sizeof(g_proxy) - 1);
		g_proxy[sizeof(g_proxy) - 1] = '\0';
	}
}

// Per-fd original destination, so replies can be sourced from the real game
// address instead of the local proxy.
struct orig_entry {
	int fd;
	struct sockaddr_storage addr;
	socklen_t addrlen;
	struct orig_entry *next;
};
static struct orig_entry *g_origins;
static pthread_mutex_t g_orig_lock = PTHREAD_MUTEX_INITIALIZER;

static void store_orig(int fd, const struct sockaddr *addr, socklen_t addrlen) {
	struct orig_entry *e = malloc(sizeof(*e));
	if (e == NULL) return;
	e->fd = fd;
	e->addrlen = addrlen;
	memcpy(&e->addr, addr, addrlen);
	pthread_mutex_lock(&g_orig_lock);
	e->next = g_origins;
	g_origins = e;
	pthread_mutex_unlock(&g_orig_lock);
}

static int lookup_orig(int fd, struct sockaddr_storage *out, socklen_t *outlen) {
	int found = 0;
	pthread_mutex_lock(&g_orig_lock);
	for (struct orig_entry *e = g_origins; e != NULL; e = e->next) {
		if (e->fd == fd) {
			memcpy(out, &e->addr, e->addrlen);
			*outlen = e->addrlen;
			found = 1;
			break;
		}
	}
	pthread_mutex_unlock(&g_orig_lock);
	return found;
}

static void clear_orig(int fd) {
	pthread_mutex_lock(&g_orig_lock);
	struct orig_entry **pp = &g_origins;
	while (*pp != NULL) {
		if ((*pp)->fd == fd) {
			struct orig_entry *dead = *pp;
			*pp = dead->next;
			free(dead);
			break;
		}
		pp = &(*pp)->next;
	}
	pthread_mutex_unlock(&g_orig_lock);
}

static int is_udp(int fd) {
	int type = 0;
	socklen_t len = sizeof(type);
	if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &len) != 0) return 0;
	return type == SOCK_DGRAM;
}

// Parse "ip:port" or "[v6]:port" into a sockaddr.
static int parse_proxy(const char *s, struct sockaddr_storage *out, socklen_t *outlen) {
	char buf[256];
	if (s == NULL) return -1;
	strncpy(buf, s, sizeof(buf) - 1);
	buf[sizeof(buf) - 1] = '\0';
	char *colon = strrchr(buf, ':');
	if (colon == NULL) return -1;
	*colon = '\0';
	char *host = buf;
	int port = atoi(colon + 1);
	if (port <= 0 || port > 65535) return -1;
	memset(out, 0, sizeof(*out));
	if (host[0] == '[') {
		host++;
		size_t hl = strlen(host);
		if (hl > 0 && host[hl - 1] == ']') host[hl - 1] = '\0';
	}
	struct sockaddr_in *a4 = (struct sockaddr_in *)out;
	struct sockaddr_in6 *a6 = (struct sockaddr_in6 *)out;
	if (inet_pton(AF_INET, host, &a4->sin_addr) == 1) {
		a4->sin_family = AF_INET;
		a4->sin_port = htons((uint16_t)port);
		*outlen = sizeof(*a4);
		return 0;
	}
	if (inet_pton(AF_INET6, host, &a6->sin6_addr) == 1) {
		a6->sin6_family = AF_INET6;
		a6->sin6_port = htons((uint16_t)port);
		*outlen = sizeof(*a6);
		return 0;
	}
	return -1;
}

static int same_addr(const struct sockaddr *a, socklen_t alen,
					 const struct sockaddr_storage *p, socklen_t plen) {
	return alen == plen && memcmp(a, p, alen) == 0;
}

static int dest_port(const struct sockaddr *a, socklen_t alen) {
	if (alen == sizeof(struct sockaddr_in))
		return ntohs(((const struct sockaddr_in *)a)->sin_port);
	if (alen == sizeof(struct sockaddr_in6))
		return ntohs(((const struct sockaddr_in6 *)a)->sin6_port);
	return 0;
}

typedef ssize_t (*sendto_fn)(int, const void *, size_t, int, const struct sockaddr *, socklen_t);
typedef ssize_t (*recvfrom_fn)(int, void *, size_t, int, struct sockaddr *, socklen_t *);
typedef int (*connect_fn)(int, const struct sockaddr *, socklen_t);
typedef ssize_t (*sendmsg_fn)(int, const struct msghdr *, int);
typedef ssize_t (*recvmsg_fn)(int, struct msghdr *, int);
typedef int (*close_fn)(int);

static sendto_fn real_sendto;
static recvfrom_fn real_recvfrom;
static connect_fn real_connect;
static sendmsg_fn real_sendmsg;
static recvmsg_fn real_recvmsg;
static close_fn real_close;

static pthread_once_t real_once = PTHREAD_ONCE_INIT;
static void resolve_real(void) {
	real_sendto = (sendto_fn)dlsym(RTLD_NEXT, "sendto");
	real_recvfrom = (recvfrom_fn)dlsym(RTLD_NEXT, "recvfrom");
	real_connect = (connect_fn)dlsym(RTLD_NEXT, "connect");
	real_sendmsg = (sendmsg_fn)dlsym(RTLD_NEXT, "sendmsg");
	real_recvmsg = (recvmsg_fn)dlsym(RTLD_NEXT, "recvmsg");
	real_close = (close_fn)dlsym(RTLD_NEXT, "close");
}
static void ensure_real(void) { pthread_once(&real_once, resolve_real); }

// ---- interposed UDP entry points ----

ssize_t sendto(int fd, const void *buf, size_t len, int flags,
			   const struct sockaddr *addr, socklen_t addrlen) {
	ensure_real();
	if (g_enabled && addr != NULL && is_udp(fd) &&
		dest_port(addr, addrlen) == (uint16_t)g_game_port) {
		struct sockaddr_storage proxy;
		socklen_t plen = sizeof(proxy);
		if (parse_proxy(g_proxy, &proxy, &plen) == 0 &&
			!same_addr(addr, addrlen, &proxy, plen)) {
			store_orig(fd, addr, addrlen);
			return real_sendto(fd, buf, len, flags, (const struct sockaddr *)&proxy, plen);
		}
	}
	return real_sendto(fd, buf, len, flags, addr, addrlen);
}

ssize_t recvfrom(int fd, void *buf, size_t len, int flags,
				 struct sockaddr *src, socklen_t *srclen) {
	ensure_real();
	ssize_t n = real_recvfrom(fd, buf, len, flags, src, srclen);
	if (n >= 0 && g_enabled && src != NULL && srclen != NULL && *srclen > 0) {
		struct sockaddr_storage orig;
		socklen_t origlen = sizeof(orig);
		if (lookup_orig(fd, &orig, &origlen)) {
			memcpy(src, &orig, origlen);
			*srclen = origlen;
		}
	}
	return n;
}

int connect(int fd, const struct sockaddr *addr, socklen_t addrlen) {
	ensure_real();
	if (g_enabled && addr != NULL && is_udp(fd) &&
		dest_port(addr, addrlen) == (uint16_t)g_game_port) {
		struct sockaddr_storage proxy;
		socklen_t plen = sizeof(proxy);
		if (parse_proxy(g_proxy, &proxy, &plen) == 0 &&
			!same_addr(addr, addrlen, &proxy, plen)) {
			store_orig(fd, addr, addrlen);
			int r = real_connect(fd, (const struct sockaddr *)&proxy, plen);
			if (r != 0) clear_orig(fd);
			return r;
		}
	}
	return real_connect(fd, addr, addrlen);
}

ssize_t sendmsg(int fd, const struct msghdr *msg, int flags) {
	ensure_real();
	if (g_enabled && msg != NULL && msg->msg_name != NULL && is_udp(fd) &&
		dest_port(msg->msg_name, msg->msg_namelen) == (uint16_t)g_game_port) {
		struct sockaddr_storage proxy;
		socklen_t plen = sizeof(proxy);
		if (parse_proxy(g_proxy, &proxy, &plen) == 0 &&
			!same_addr(msg->msg_name, msg->msg_namelen, &proxy, plen)) {
			struct msghdr mutable = *msg;
			mutable.msg_name = (struct sockaddr *)&proxy;
			store_orig(fd, msg->msg_name, msg->msg_namelen);
			return real_sendmsg(fd, &mutable, flags);
		}
	}
	return real_sendmsg(fd, msg, flags);
}

ssize_t recvmsg(int fd, struct msghdr *msg, int flags) {
	ensure_real();
	ssize_t n = real_recvmsg(fd, msg, flags);
	if (n >= 0 && g_enabled && msg != NULL && msg->msg_name != NULL && msg->msg_namelen > 0) {
		struct sockaddr_storage orig;
		socklen_t origlen = sizeof(orig);
		if (lookup_orig(fd, &orig, &origlen)) {
			memcpy(msg->msg_name, &orig, origlen);
			msg->msg_namelen = origlen;
		}
	}
	return n;
}

int close(int fd) {
	ensure_real();
	clear_orig(fd);
	return real_close(fd);
}

extern void go_mitm_init(void);
__attribute__((constructor)) static void mitm_preload_constructor(void) {
	go_mitm_init();
}
*/
import "C"
