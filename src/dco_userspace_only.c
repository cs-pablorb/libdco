// SPDX-License-Identifier: MPL-2.0
/*
 * libdco — public API for userspace-only builds (LIBDCO_USERSPACE_ONLY)
 *
 * Replaces dco.c on platforms without the ovpn kernel module and without
 * libnl (Android above all): every entry point goes straight to the udco
 * backend, no LIBDCO_BACKEND env check involved.  Compile this file plus
 * udco.c with -DLIBDCO_USERSPACE_ONLY; do NOT compile dco.c.
 *
 * Copyright (C) 2026 Clavenza Srl
 * Author: Antonio Quartulli <antonio@clavenza.it>
 */

#ifndef LIBDCO_USERSPACE_ONLY
#error "dco_userspace_only.c is only part of LIBDCO_USERSPACE_ONLY builds"
#endif

#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include "dco_private.h"

dco_context_t *dco_new(const char *ifname, dco_mode_t mode,
		       const struct dco_callbacks *cbs, void *user_data)
{
	struct dco_context *dco = calloc(1, sizeof(*dco));
	int ret;

	if (!dco)
		return NULL;
	strncpy(dco->ifname, ifname, IFNAMSIZ - 1);
	dco->mode = mode;
	dco->user_data = user_data;
	if (cbs)
		dco->cbs = *cbs;
	ret = udco_init(dco);
	if (ret < 0) {
		free(dco);
		errno = -ret;
		return NULL;
	}
	return dco;
}

void dco_free(dco_context_t *dco)
{
	if (!dco)
		return;
	udco_free(dco);
	free(dco);
}

int dco_get_fd(dco_context_t *dco)
{
	return udco_get_fd(dco);
}

int dco_process_events(dco_context_t *dco)
{
	return udco_process_events(dco);
}

int dco_rx(dco_context_t *dco, int socket_fd, const uint8_t *pkt, size_t len,
	   const struct sockaddr *src, socklen_t srclen)
{
	return udco_rx(dco, socket_fd, pkt, len, src, srclen);
}

int dco_route_add(dco_context_t *dco, uint32_t peer_id,
		  const struct in_addr *dst4, const struct in6_addr *dst6,
		  int prefixlen)
{
	if (dst4)
		return udco_route_add(dco, peer_id, AF_INET,
				      (const uint8_t *)dst4, prefixlen);
	if (dst6)
		return udco_route_add(dco, peer_id, AF_INET6,
				      (const uint8_t *)dst6, prefixlen);
	return -EINVAL;
}

int dco_peer_set_snat(dco_context_t *dco, uint32_t peer_id, int family,
		      const void *local, const void *peer)
{
	return udco_peer_set_snat(dco, peer_id, family, local, peer);
}

int dco_new_peer(dco_context_t *dco, uint32_t peer_id, uint32_t tx_id,
		 uint32_t rx_id, int socket_fd, const struct sockaddr *local,
		 const struct sockaddr *remote, const struct in_addr *vpn_ipv4,
		 const struct in6_addr *vpn_ipv6)
{
	(void)local;
	return udco_new_peer(dco, peer_id, tx_id, rx_id, socket_fd, remote,
			     vpn_ipv4, vpn_ipv6);
}

int dco_set_peer(dco_context_t *dco, uint32_t peer_id, int keepalive_interval,
		 int keepalive_timeout, int mss)
{
	(void)mss;
	return udco_set_peer(dco, peer_id, keepalive_interval,
			     keepalive_timeout);
}

int dco_del_peer(dco_context_t *dco, uint32_t peer_id)
{
	return udco_del_peer(dco, peer_id);
}

int dco_get_peer_stats(dco_context_t *dco, uint32_t peer_id)
{
	return udco_get_peer_stats(dco, peer_id);
}

int dco_get_all_peer_stats(dco_context_t *dco)
{
	return udco_get_all_peer_stats(dco);
}

int dco_new_key(dco_context_t *dco, uint32_t peer_id, int key_id,
		dco_key_slot_t slot, dco_cipher_t cipher,
		const uint8_t *encrypt_key, size_t encrypt_key_len,
		const uint8_t *encrypt_nonce_tail, const uint8_t *decrypt_key,
		size_t decrypt_key_len, const uint8_t *decrypt_nonce_tail)
{
	return udco_new_key(dco, peer_id, key_id, slot, cipher, encrypt_key,
			    encrypt_key_len, encrypt_nonce_tail, decrypt_key,
			    decrypt_key_len, decrypt_nonce_tail);
}

int dco_swap_keys(dco_context_t *dco, uint32_t peer_id)
{
	return udco_swap_keys(dco, peer_id);
}

int dco_del_key(dco_context_t *dco, uint32_t peer_id, dco_key_slot_t slot)
{
	return udco_del_key(dco, peer_id, slot);
}

int dco_is_available(void)
{
	return 1; /* no kernel module needed */
}

const char *dco_get_version(void)
{
	return "userspace";
}
