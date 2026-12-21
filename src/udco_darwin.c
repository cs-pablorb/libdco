// SPDX-License-Identifier: MPL-2.0
/*
 * libdco — udco's Darwin half: a 1 s kqueue timer, the tunnel (a utun
 * device, an embedder's utun fd, or the packet interface of udco_pktio.c),
 * and a recvfrom() socket drain
 *
 * The timer, the tun and the packet interface's wake-up sit in udco's own
 * kqueue, which udco_get_fd() hands to socket.c's event loop as the
 * backend's fd.  A NetworkExtension provider gets packets, not a
 * descriptor, so it uses the packet interface.  A privileged process
 * outside NetworkExtension gets a utun device instead: ldco_new() opens one
 * for an @ifname of "utun" (the kernel picks the unit) or "utunN".  Any
 * other name, with no fd given, runs the engine tunnel-less.
 *
 * A utun packet carries its address family, 4 bytes in network order,
 * ahead of the IP header; udco's packets do not, so it is stripped on read
 * and added on write.
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/event.h>
#include <sys/ioctl.h>
#include <sys/kern_control.h>
#include <sys/socket.h>
#include <sys/sys_domain.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <net/if.h>
#include <net/if_utun.h>
#include <netinet/in.h>

#include "udco_os.h"
#include "udco_pktio.h"
#include "udco_udp.h"

/* The kevents in udco's kqueue besides the tun's, by ident and user data
 * alike; all three are told apart by their filter
 */
#define EV_TIMER 1
#define EV_PKTIO 2

/* The address family ahead of each utun packet */
#define UTUN_HDR 4

struct udco_os {
	int kq;
	int tun_fd; /* a utun device; -1: none */
	bool pktio; /* the packet interface is the tun */
};

/*
 * An embedder's utun fd (say, a privileged helper's, passed over a
 * socket), taken by the next udco_os_init(); and the engine one may be
 * attached to at runtime.  Process-global like LIBDCO_BACKEND: one engine
 * a process.
 */
static int g_pending_tun_fd = -1;
static bool g_defer_tun;
static struct ldco_context *g_engine;

static int kev_change(int kq, uintptr_t ident, int16_t filter, uint16_t flags,
		      uint32_t fflags, intptr_t data)
{
	struct kevent kev;
	int ret;

	EV_SET(&kev, ident, filter, flags, fflags, data, (void *)ident);
	do {
		ret = kevent(kq, &kev, 1, NULL, 0, NULL);
	} while (ret < 0 && errno == EINTR);
	return ret < 0 ? -errno : 0;
}

static int set_nonblock_cloexec(int fd)
{
	int fl = fcntl(fd, F_GETFL, 0);

	if (fl < 0 || fcntl(fd, F_SETFL, fl | O_NONBLOCK) < 0 ||
	    fcntl(fd, F_SETFD, FD_CLOEXEC) < 0)
		return -errno;
	return 0;
}

/*
 * The utun unit @ifname asks for: 0 for "utun" (the kernel picks), N + 1
 * for "utunN"; -1 if @ifname is not a utun name
 */
static int utun_unit(const char *ifname)
{
	const char *p = ifname + 4;
	long n = 0;

	if (strncmp(ifname, "utun", 4) != 0)
		return -1;
	if (!*p)
		return 0;
	if (*p == '0' && p[1])
		return -1; /* "utun01" names no device */
	for (; *p; p++) {
		if (*p < '0' || *p > '9' || n > 65535)
			return -1;
		n = n * 10 + (*p - '0');
	}
	return (int)n + 1;
}

/* Open a utun device for @unit (see utun_unit()); its name into @name */
static int utun_open(int unit, char *name, size_t namelen)
{
	struct ctl_info info;
	struct sockaddr_ctl sc;
	socklen_t len = (socklen_t)namelen;
	int fd, err;

	fd = socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL);
	if (fd < 0)
		return -errno;
	memset(&info, 0, sizeof(info));
	strlcpy(info.ctl_name, UTUN_CONTROL_NAME, sizeof(info.ctl_name));
	if (ioctl(fd, CTLIOCGINFO, &info) < 0)
		goto fail;
	memset(&sc, 0, sizeof(sc));
	sc.sc_len = sizeof(sc);
	sc.sc_family = AF_SYSTEM;
	sc.ss_sysaddr = AF_SYS_CONTROL;
	sc.sc_id = info.ctl_id;
	sc.sc_unit = (uint32_t)unit;
	if (connect(fd, (struct sockaddr *)&sc, sizeof(sc)) < 0)
		goto fail;
	if (getsockopt(fd, SYSPROTO_CONTROL, UTUN_OPT_IFNAME, name, &len) < 0)
		goto fail;
	err = set_nonblock_cloexec(fd);
	if (err < 0) {
		close(fd);
		return err;
	}

	/* mirror the kernel device's default MTU, as on Linux */
	int s = socket(AF_INET, SOCK_DGRAM, 0);

	if (s >= 0) {
		struct ifreq ifr;

		memset(&ifr, 0, sizeof(ifr));
		strlcpy(ifr.ifr_name, name, sizeof(ifr.ifr_name));
		ifr.ifr_mtu = UDCO_MTU;
		ioctl(s, SIOCSIFMTU, &ifr);
		close(s);
	}
	return fd;

fail:
	err = -errno;
	close(fd);
	return err;
}

static int tun_watch(struct udco_os *o, int fd)
{
	/* level-triggered: a capped tun burst re-arms by itself */
	return kev_change(o->kq, (uintptr_t)fd, EVFILT_READ, EV_ADD, 0, 0);
}

static void tun_drop(struct udco_os *o)
{
	if (o->tun_fd < 0)
		return;
	kev_change(o->kq, (uintptr_t)o->tun_fd, EVFILT_READ, EV_DELETE, 0, 0);
	close(o->tun_fd); /* a utun device vanishes with its fd */
	o->tun_fd = -1;
}

void ldco_userspace_set_tun_fd(int fd)
{
	g_pending_tun_fd = fd;
}

void ldco_userspace_defer_tun(void)
{
	g_defer_tun = true;
}

int ldco_userspace_attach_tun_fd(int fd)
{
	struct udco_os *o;
	int err;

	if (fd < 0)
		return -EINVAL;
	if (!g_engine) {
		/* the engine is not up yet: udco_os_init() takes it */
		g_pending_tun_fd = fd;
		return 0;
	}
	o = udco_os_of(g_engine);
	if (o->pktio)
		return -EBUSY; /* the packet interface takes the tun's place */
	err = set_nonblock_cloexec(fd);
	if (err < 0)
		return err;
	tun_drop(o);
	err = tun_watch(o, fd);
	if (err < 0)
		return err;
	o->tun_fd = fd;
	return 0;
}

static void pktio_wake(void *arg)
{
	/* cppcheck-suppress constVariablePointer ; it wakes @o's kqueue */
	struct udco_os *o = arg;

	kev_change(o->kq, EV_PKTIO, EVFILT_USER, 0, NOTE_TRIGGER, 0);
}

/* Take the tun this engine runs over, if any */
static int tun_init(struct ldco_context *dco, struct udco_os *o)
{
	char name[IFNAMSIZ] = "";
	int fd, err;

	if (g_pending_tun_fd >= 0) {
		/* the embedder's utun: the embedder configures the interface */
		fd = g_pending_tun_fd;
		g_pending_tun_fd = -1;
		err = set_nonblock_cloexec(fd);
		if (err == 0)
			err = tun_watch(o, fd);
		if (err < 0) {
			close(fd);
			return err;
		}
		o->tun_fd = fd;
		return 0;
	}
	if (g_defer_tun || utun_unit(dco->ifname) < 0)
		return 0; /* tunnel-less until an fd is attached */

	fd = utun_open(utun_unit(dco->ifname), name, sizeof(name));
	if (fd < 0) {
		fprintf(stderr, "libdco: udco: cannot open %s: %s\n",
			dco->ifname, strerror(-fd));
		return fd;
	}
	err = tun_watch(o, fd);
	if (err < 0) {
		close(fd);
		return err;
	}
	o->tun_fd = fd;
	/* "utun" becomes the unit the kernel picked */
	strlcpy(dco->ifname, name, sizeof(dco->ifname));
	return 0;
}

int udco_os_init(struct ldco_context *dco, struct udco_os **os)
{
	struct udco_os *o = calloc(1, sizeof(*o));
	int err;

	if (!o)
		return -ENOMEM;
	o->tun_fd = -1;
	o->kq = kqueue();
	if (o->kq < 0) {
		err = -errno;
		goto err;
	}
	if (fcntl(o->kq, F_SETFD, FD_CLOEXEC) < 0) {
		err = -errno;
		goto err;
	}
	if (pktio_wanted()) {
		err = kev_change(o->kq, EV_PKTIO, EVFILT_USER,
				 EV_ADD | EV_CLEAR, 0, 0);
		if (err == 0)
			err = pktio_open(pktio_wake, o);
		if (err < 0)
			goto err;
		o->pktio = true;
	} else {
		err = tun_init(dco, o);
		if (err < 0)
			goto err;
	}
	*os = o;
	g_engine = dco;
	return 0;

err:
	udco_os_free(dco, o);
	return err;
}

void udco_os_free(const struct ldco_context *dco, struct udco_os *o)
{
	if (!o)
		return;
	if (o->pktio)
		pktio_close(); /* before the kqueue it wakes goes */
	if (o->tun_fd >= 0)
		close(o->tun_fd); /* its kevent goes with it */
	if (o->kq >= 0)
		close(o->kq);
	if (g_engine == dco)
		g_engine = NULL;
	free(o);
}

bool udco_os_tun_up(const struct udco_os *o)
{
	return o->pktio || o->tun_fd >= 0;
}

int udco_os_tun_write(struct udco_os *o, const uint8_t *pkt, size_t len)
{
	uint32_t af;
	struct iovec iov[2];

	if (o->pktio) {
		pktio_rx(pkt, len);
		return 0;
	}
	if (len < 1)
		return -EINVAL;
	switch (pkt[0] >> 4) {
	case 4:
		af = htonl(AF_INET);
		break;
	case 6:
		af = htonl(AF_INET6);
		break;
	default:
		return -EAFNOSUPPORT;
	}
	iov[0].iov_base = &af;
	iov[0].iov_len = sizeof(af);
	iov[1].iov_base = (void *)pkt;
	iov[1].iov_len = len;
	return writev(o->tun_fd, iov, 2) < 0 ? -errno : 0;
}

void udco_os_flush(const struct udco_os *o)
{
	/* tun writes go out one at a time */
	if (o->pktio)
		pktio_rx_done();
}

/* The next packet from the tun into @buf, without its address family: its
 * length, or 0 if none waits
 */
static size_t tun_read(struct udco_os *o, uint8_t *buf, size_t cap)
{
	uint32_t af;
	struct iovec iov[2] = {
		{ .iov_base = &af, .iov_len = sizeof(af) },
		{ .iov_base = buf, .iov_len = cap },
	};
	ssize_t n;

	do {
		n = readv(o->tun_fd, iov, 2);
	} while (n < 0 && errno == EINTR);
	return n > UTUN_HDR ? (size_t)n - UTUN_HDR : 0;
}

void udco_os_arm(struct udco_os *o, int64_t ms)
{
	/* re-adding changes it; in milliseconds.  Coalescing would hold a
	 * filter's short deadlines for 100 ms or more, so not under 1 s */
	kev_change(o->kq, EV_TIMER, EVFILT_TIMER, EV_ADD | EV_ONESHOT,
		   ms < 1000 ? NOTE_CRITICAL : 0, (intptr_t)ms);
}

int udco_get_fd(const struct ldco_context *dco)
{
	return udco_os_of(dco)->kq;
}

int udco_process_events(struct ldco_context *dco)
{
	static const struct timespec now;
	struct udco_os *o = udco_os_of(dco);
	struct kevent evs[4];
	int n;

	while ((n = kevent(o->kq, NULL, 0, evs, 4, &now)) > 0) {
		for (int e = 0; e < n; e++) {
			if (evs[e].filter == EVFILT_TIMER) {
				udco_timers(dco, true);
			} else if (evs[e].filter == EVFILT_USER) {
				pktio_drain(dco);
			} else if (evs[e].filter == EVFILT_READ &&
				   (int)evs[e].ident == o->tun_fd) {
				uint8_t pkt[UDCO_MAX_PKT];
				size_t len;
				int burst = 0;

				while (burst++ < UDCO_TX_BURST &&
				       (len = tun_read(o, pkt, sizeof(pkt))) > 0)
					udco_tun_tx(dco, pkt, len);
			}
		}
		if (n < 4)
			break;
	}
	return 0;
}

/*
 * The socket drain: Darwin has no recvmmsg() and coalesces no datagrams,
 * so one recvfrom() a datagram.  Data packets are decrypted and delivered
 * in-library; the rare control packets are handed back to the caller.
 */
int udco_rx_socket(struct ldco_socket *s)
{
	const int socket_fd = s->fd;

	static uint8_t buf[UDP_RECV_MAX];
	int total = 0;

	while (total < UDCO_RX_CAP) {
		struct sockaddr_storage src;
		socklen_t srclen = sizeof(src);
		ssize_t n = os_recvfrom(socket_fd, buf, sizeof(buf),
					(struct sockaddr *)&src, &srclen);

		if (n < 0) {
			if (errno == EINTR)
				continue;
			return (errno == EAGAIN || errno == EWOULDBLOCK) ? total
									 : -errno;
		}
		total += udco_rx_split(s, buf, (size_t)n, (size_t)n,
				       (struct sockaddr *)&src, srclen);
	}
	return total;
}
