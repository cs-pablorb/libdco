/* SPDX-License-Identifier: MPL-2.0 */
#ifndef DCO_PRIVATE_H
#define DCO_PRIVATE_H

#include <net/if.h>
#include <stdbool.h>

/*
 * LIBDCO_USERSPACE_ONLY builds the library without the kernel/netlink
 * backend (no libnl, no linux/ovpn.h): only udco.c plus the
 * dco_userspace_only.c API shim are compiled.  For platforms without the
 * ovpn module or libnl — Android above all.
 */
#ifndef LIBDCO_USERSPACE_ONLY
#include <netlink/netlink.h>
#include <netlink/socket.h>
#endif

#include "libdco.h"

/* Kernels that predate the in-tree ovpn (< 6.16) or distro headers that
 * haven't been updated yet may be missing OVPN_CMD_PEER_FLOAT_NTF.
 * The value is stable; it is the last command defined in the spec.
 */
#ifndef OVPN_CMD_PEER_FLOAT_NTF
#define OVPN_CMD_PEER_FLOAT_NTF 11
#endif

/* OVPN_A_PEER_TX_ID (asymmetric peer-id support: the id stamped on
 * outgoing data packets, distinct from the local RX-lookup id) is newer
 * than most installed uapi headers.  The value is stable.
 */
#ifndef OVPN_A_PEER_TX_ID
#define OVPN_A_PEER_TX_ID 24
#endif

/* OVPN_A_PEER_RX_ID (the id matched on data packets received from this
 * peer; may be shared by peers attached to different sockets) is newer
 * still.  The value is stable.
 */
#ifndef OVPN_A_PEER_RX_ID
#define OVPN_A_PEER_RX_ID 25
#endif

/* <linux/if_link.h> defines IFLA_OVPN_MODE, IFLA_OVPN_MAX and enum ovpn_mode
 * (OVPN_MODE_P2P, OVPN_MODE_MP) on kernels >= 6.16.  No local fallback is
 * needed because this library targets that kernel ABI.
 */
#ifndef LIBDCO_USERSPACE_ONLY
#include <linux/if_link.h>
#endif

/*
 * Pending async event.
 *
 * libnl is not re-entrant, so a netlink message handler may not fire a
 * user callback directly: it builds one of these and queues it, and the
 * callbacks fire from dco_drain_pending() AFTER nl_recvmsgs() returns.
 *
 * A queue (not a single slot) is required because one nl_recvmsgs()
 * batch can carry several notifications, and notifications can arrive
 * interleaved with a synchronous command's reply — both would otherwise
 * clobber a single slot before it is ever dispatched.
 */
struct dco_pending_event {
	int type;
	uint32_t peer_id;
	int key_id;
	uint32_t del_reason;
	struct sockaddr_storage float_addr;
};

/* Max notifications buffered between two dispatch points.  Generous: one
 * nl_recvmsgs() batch holds far fewer in practice.
 */
#define DCO_PENDING_MAX 64

struct dco_context {
#ifndef LIBDCO_USERSPACE_ONLY
	struct nl_sock *nl_sock;
	struct nl_cb *nl_cb;

	int ovpn_dco_id; /* genl family id for "ovpn"   */
	int ovpn_mcast_id; /* multicast group id "peers"  */
	int ctrlid; /* nlctrl family id            */

	unsigned int ifindex;

	int status; /* drives synchronous cmd completion: 1 = pending   */
	bool locked; /* re-entrancy guard: set while inside nl_recvmsgs() */
	bool draining; /* re-entrancy guard for dco_drain_pending()         */

	/* FIFO ring of deferred notifications awaiting dispatch */
	struct dco_pending_event pending[DCO_PENDING_MAX];
	unsigned int pending_head; /* index of the next event to dispatch */
	unsigned int pending_count; /* number of queued events             */
#endif /* !LIBDCO_USERSPACE_ONLY */

	dco_mode_t mode;
	char ifname[IFNAMSIZ];

	struct dco_callbacks cbs;
	void *user_data;

	/* Userspace data-plane backend state; non-NULL selects the udco
	 * backend (udco.c) and every public entry point dispatches to it
	 * instead of the kernel/netlink implementation.
	 */
	struct udco *udco;
};

/* ------------------------------------------------------------------ */
/* Shared internal helpers (implemented in dco.c)                       */
/* ------------------------------------------------------------------ */

#ifndef LIBDCO_USERSPACE_ONLY
struct nl_msg *dco_nlmsg_create(struct dco_context *dco, uint8_t cmd);
int dco_nl_msg_send(struct dco_context *dco, struct nl_msg *msg,
		    const char *prefix);
int dco_nl_recvmsgs(struct dco_context *dco, const char *prefix);
#endif

/* ------------------------------------------------------------------ */
/* Userspace data-plane backend (implemented in udco.c)                 */
/* ------------------------------------------------------------------ */

int udco_init(struct dco_context *dco);
void udco_free(struct dco_context *dco);
int udco_get_fd(struct dco_context *dco);
int udco_process_events(struct dco_context *dco);
int udco_new_peer(struct dco_context *dco, uint32_t peer_id, uint32_t tx_id,
		  uint32_t rx_id, int socket_fd, const struct sockaddr *remote,
		  const struct in_addr *vpn_ipv4,
		  const struct in6_addr *vpn_ipv6);
int udco_set_peer(struct dco_context *dco, uint32_t peer_id,
		  int keepalive_interval, int keepalive_timeout);
int udco_del_peer(struct dco_context *dco, uint32_t peer_id);
int udco_get_peer_stats(struct dco_context *dco, uint32_t peer_id);
int udco_get_all_peer_stats(struct dco_context *dco);
int udco_new_key(struct dco_context *dco, uint32_t peer_id, int key_id,
		 dco_key_slot_t slot, dco_cipher_t cipher,
		 const uint8_t *encrypt_key, size_t encrypt_key_len,
		 const uint8_t *encrypt_nonce_tail, const uint8_t *decrypt_key,
		 size_t decrypt_key_len, const uint8_t *decrypt_nonce_tail);
int udco_swap_keys(struct dco_context *dco, uint32_t peer_id);
int udco_del_key(struct dco_context *dco, uint32_t peer_id,
		 dco_key_slot_t slot);
int udco_rx(struct dco_context *dco, int socket_fd, const uint8_t *pkt,
	    size_t len, const struct sockaddr *src, socklen_t srclen);
int udco_route_add(struct dco_context *dco, uint32_t peer_id, int family,
		   const uint8_t *addr, int prefixlen);
int udco_peer_set_snat(struct dco_context *dco, uint32_t peer_id, int family,
		       const uint8_t *local, const uint8_t *peer);

#endif /* DCO_PRIVATE_H */
