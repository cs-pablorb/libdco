/* SPDX-License-Identifier: MPL-2.0 */
#ifndef DCO_PRIVATE_H
#define DCO_PRIVATE_H

#include <net/if.h>
#include <stdbool.h>

#include <netlink/netlink.h>
#include <netlink/socket.h>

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
#include <linux/if_link.h>

/*
 * Pending async event state.
 *
 * The netlink message handler populates these fields when a kernel
 * notification arrives.  After the handler returns, dco_process_events()
 * inspects msg_type and fires the appropriate callback.
 *
 * Fields are only valid when msg_type != 0.
 */
struct dco_pending_event {
    int      type;
    uint32_t peer_id;
    int      key_id;
    uint32_t del_reason;
    struct sockaddr_storage float_addr;
    struct dco_peer_stats   stats;
    bool     has_stats;
};

struct dco_context {
    struct nl_sock *nl_sock;
    struct nl_cb   *nl_cb;

    int ovpn_dco_id;    /* genl family id for "ovpn"   */
    int ovpn_mcast_id;  /* multicast group id "peers"  */
    int ctrlid;         /* nlctrl family id            */

    unsigned int ifindex;
    dco_mode_t   mode;
    char         ifname[IFNAMSIZ];

    int  status;   /* drives synchronous cmd completion: 1 = pending   */
    bool locked;   /* re-entrancy guard: set while inside nl_recvmsgs() */

    struct dco_pending_event pending;

    struct dco_callbacks cbs;
    void *user_data;
};

/* ------------------------------------------------------------------ */
/* Shared internal helpers (implemented in dco.c)                       */
/* ------------------------------------------------------------------ */

struct nl_msg *dco_nlmsg_create(struct dco_context *dco, uint8_t cmd);
int            dco_nl_msg_send(struct dco_context *dco, struct nl_msg *msg,
                                const char *prefix);
int            dco_nl_recvmsgs(struct dco_context *dco, const char *prefix);

#endif /* DCO_PRIVATE_H */
