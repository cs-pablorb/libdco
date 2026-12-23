/* SPDX-License-Identifier: MPL-2.0 */
/*
 * libdco — udco's peers, keys and the batches packets travel in
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */

#ifndef UDCO_INT_H
#define UDCO_INT_H

#include <openssl/evp.h>

#include "udco_os.h"
#include "udco_udp.h"

#define UDCO_MAX_PEERS 32

/* 256-bit sliding replay window, as in the kernel's pktid_recv */
#define UDCO_REPLAY_WINDOW 256

/* Packets per batch */
#define UDCO_BATCH 32

/*
 * A key slot's key.  Immutable once installed, apart from the counters.
 */
struct udco_key {
	int refs;
	uint8_t key_id;
	EVP_CIPHER_CTX *enc;
	EVP_CIPHER_CTX *dec;
	uint8_t enc_tail[LDCO_NONCE_TAIL_SIZE];
	uint8_t dec_tail[LDCO_NONCE_TAIL_SIZE];

	uint64_t tx_ctr; /* packet ids handed out; the last id used */
	bool swap_notified;

	/* replay window: highest id seen + bitmap of the ids below it */
	uint32_t rx_max;
	uint64_t rx_window[UDCO_REPLAY_WINDOW / 64];
};

/* Seconds since boot, suspend included; immune to wall-clock steps */
static inline time_t now_sec(void)
{
	return (time_t)(os_now_ms() / 1000);
}

struct udco_peer {
	int refs; /* the table's, and one per batch and user */
	bool dead; /* out of the table */
	uint32_t peer_id; /* unique local handle */
	uint32_t tx_id; /* stamped on TX */
	uint32_t rx_id; /* matched on RX (per socket) */
	int sockfd;
	struct ldco_socket *sock; /* the owned socket sockfd belongs to */
	bool is_tcp; /* TCP stream peer: TX via its send queue, not sendto() */

	struct sockaddr_storage remote;
	socklen_t remote_len;
	bool float_pending; /* remote changed, not yet reported */

	bool has_vpn4, has_vpn6;
	struct in_addr vpn4;
	struct in6_addr vpn6;
	bool router; /* alone, it routes every address (a pulled server) */

	/*
	 * Static per-peer source-NAT for embedders whose tun carries a single
	 * address (Android's VpnService cannot set a per-route source, so the
	 * OS sources every off-subnet packet from the one tun address).  When
	 * set, TX rewrites the inner source snat*_local -> snat*_peer so the
	 * wire carries this server's own assigned address, and RX rewrites the
	 * inner destination back snat*_peer -> snat*_local.  Off (the daemon
	 * uses per-route src hints instead) unless ldco_peer_set_snat() is
	 * called.
	 */
	bool snat4, snat6;
	struct in_addr snat4_local, snat4_peer;
	struct in6_addr snat6_local, snat6_peer;

	struct udco_key *keys[2]; /* [LDCO_KEY_SLOT_PRIMARY/SECONDARY] */

	int keepalive_interval; /* seconds, 0 = off */
	int keepalive_timeout; /* seconds, 0 = off */
	int64_t last_tx, last_rx;

	struct ldco_peer_stats stats;
};

/*
 * One packet, crypted in place: the wire packet starts at pkt_wire(), its
 * payload at pkt_plain(), with a filter's room either side.
 */
struct udco_pkt {
	struct udco_pkt *next; /* free list */
	/* of the payload before TX and after RX crypto, else of the wire
	 * packet; -1: dropped
	 */
	int len;
	uint32_t pktid;
	int sockfd; /* RX: the socket it arrived on */
	bool alt; /* RX: under its batch's key2 */
	socklen_t srclen;
	struct sockaddr_storage src;
	uint8_t buf[LDCO_WIRE_BUF];
};

#define pkt_wire(pkt) ((pkt)->buf + LDCO_WIRE_MAX_OVERHEAD)
#define pkt_plain(pkt) (pkt_wire(pkt) + UDCO_HDR_SIZE)

/*
 * Packets of one peer, one direction.  TX under one key; RX under up to
 * two, so that a peer's packets under both keys of a rekey stay in one
 * batch, in the order they came.
 */
struct udco_batch {
	struct udco_batch *next; /* free list */
	struct udco_peer *peer; /* reference */
	struct udco_key *key; /* reference */
	struct udco_key *key2; /* RX: reference or NULL, see udco_pkt.alt */
	bool tx;
	bool keepalive; /* TX: the keepalive message, not tun traffic */
	int n;
	struct udco_pkt *pkts[UDCO_BATCH];
};

/* Batches being filled, one per peer */
struct udco_stage {
	int n, max;
	struct udco_batch *open[UDCO_BATCH];
};

/*
 * Inner-IP routing table: maps a destination prefix to the peer that
 * serves it (its next-hop is that peer's VPN address).  This is the
 * userspace equivalent of what the kernel ovpn path derives from the
 * system FIB — a destination behind a peer (a pushed subnet, the default
 * route under redirect-gateway, a network behind a mesh peer) is resolved
 * by longest-prefix match to the serving peer.  Each peer's own VPN
 * address is an implicit host route and need not be added here.
 */
#define UDCO_MAX_ROUTES 256

struct udco_route {
	bool used;
	uint8_t family; /* AF_INET / AF_INET6 */
	uint8_t addr[16]; /* network, masked to prefixlen */
	uint8_t prefixlen;
	uint32_t peer_id; /* serving peer */
};

struct udco {
	struct ldco_context *dco;
	struct udco_os *os; /* the tun and the timer */
	int64_t next_tick; /* the engine's 1 s tick, os_now_ms() */
	int64_t armed; /* when the timer fires */
	struct udp_batch *txb; /* data packets the pass has not sent yet */

	struct udco_peer *peers[UDCO_MAX_PEERS];
	struct udco_route routes[UDCO_MAX_ROUTES];

	struct udco_stage tx, rx;
	struct udco_pkt *spare;

	struct udco_pkt *free_pkts;
	int n_free_pkts;
	int idle_pkts; /* the fewest there were since the last tick */
	struct udco_batch *free_batches;
};

#endif /* UDCO_INT_H */
