#include "arp.h"
#include "base.h"
#include "types.h"
#include "ether.h"
#include "arpcache.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// #include "log.h"

// send an arp request: encapsulate an arp request packet, send it out through
// iface_send_packet
void arp_send_request(iface_info_t *iface, u32 dst_ip)
{
	//fprintf(stderr, "TODO: send arp request when lookup failed in arpcache.\n");

    char* packet = malloc(sizeof(struct ether_header) + sizeof(struct ether_arp));
    struct ether_header* eh = (struct ether_header*)packet;// ether header part
    struct ether_arp* arp_hdr = (struct ether_arp*)(packet + sizeof(struct ether_header));
    // arp hearder part

    // fill ethernet header
	memset(eh->ether_dhost, 0xff, ETH_ALEN); 		// Dest Ether Addr: broadcast
	memcpy(eh->ether_shost, iface->mac, ETH_ALEN); 	// Src Ether Addr
    eh->ether_type = htons(ETH_P_ARP); 				// Proto Type: 0x0806 
    
    // fill arp header
	arp_hdr->arp_hrd = htons(ARPHRD_ETHER); 		// ARP Header: 0x01
	arp_hdr->arp_pro = htons(ETH_P_IP); 			// ARP Proto: 0x0x00
	arp_hdr->arp_hln = ETH_ALEN; 					// HW Addr Len: 6
	arp_hdr->arp_pln = 4; 							// Proto Addr Len: 4
	arp_hdr->arp_op = htons(ARPOP_REQUEST); 		// ARP Operation Type: 1 for request
	memcpy(arp_hdr->arp_sha, iface->mac, ETH_ALEN); // Sender HW Addr
	arp_hdr->arp_spa = htonl(iface->ip); 			// Sender Proto Addr
	memset(arp_hdr->arp_tha, 0x00, ETH_ALEN); 		// Target HW Addr: 0 for request
    arp_hdr->arp_tpa = htonl(dst_ip); 				// Target Proto Addr
    
    iface_send_packet(iface, packet, sizeof(struct ether_header) + sizeof(struct ether_arp));
}

// send an arp reply packet: encapsulate an arp reply packet, send it out
// through iface_send_packet
void arp_send_reply(iface_info_t *iface, struct ether_arp *req_hdr)
{
    //fprintf(stderr, "TODO: send arp reply when receiving arp request.\n");
    
    char* packet = malloc(sizeof(struct ether_header) + sizeof(struct ether_arp));
	struct ether_header *eh = (struct ether_header *)packet;// ether header part
    struct ether_arp* arp_hdr = (struct ether_arp*)(packet + sizeof(struct ether_header));
    // arp hearder part

    // fill ethernet header
    memcpy(eh->ether_dhost, req_hdr->arp_sha, ETH_ALEN);// Dest Ether Addr
	memcpy(eh->ether_shost, iface->mac, ETH_ALEN);      // Src Ether Addr
	eh->ether_type = htons(ETH_P_ARP);                  // Proto Type: 0x0806

    // fill arp header
    arp_hdr->arp_hrd = htons(ARPHRD_ETHER);               // ARP Header: 0x01
	arp_hdr->arp_pro = htons(ETH_P_IP);                   // ARP Proto: 0x0x00
	arp_hdr->arp_hln = ETH_ALEN;                          // HW Addr Len: 6
	arp_hdr->arp_pln = 4;                                 // Proto Addr Len: 4
	arp_hdr->arp_op = htons(ARPOP_REPLY);                 // ARP Operation Type: 2 for reply
	memcpy(arp_hdr->arp_sha, iface->mac, ETH_ALEN);       // Sender HW Addr
	arp_hdr->arp_spa = htonl(iface->ip);                  // Sender Proto Addr
	memcpy(arp_hdr->arp_tha, req_hdr->arp_sha, ETH_ALEN); // Target HW Addr
    arp_hdr->arp_tpa = req_hdr->arp_spa;                  // Target Proto Addr
    
    iface_send_packet(iface, packet, sizeof(struct ether_header) + sizeof(struct ether_arp));
}

void handle_arp_packet(iface_info_t *iface, char *packet, int len)
{
    //fprintf(stderr, "TODO: process arp packet: arp request & arp reply.\n");

    if (len < sizeof(struct ether_header) + sizeof(struct ether_arp)) 
        return;// safety check

	struct ether_arp *arp_hdr = (struct ether_arp *)(packet + sizeof(struct ether_header));
	u16 op = ntohs(arp_hdr->arp_op);
	u32 spa = ntohl(arp_hdr->arp_spa);
	u32 tpa = ntohl(arp_hdr->arp_tpa);

	if (op == ARPOP_REQUEST) {
		if (tpa == iface->ip) {
			arpcache_insert(spa, arp_hdr->arp_sha);
			arp_send_reply(iface, arp_hdr);
		}
	}
	else if (op == ARPOP_REPLY) 
		arpcache_insert(spa, arp_hdr->arp_sha);
}

// send (IP) packet through arpcache lookup 
//
// Lookup the mac address of dst_ip in arpcache. If it is found, fill the
// ethernet header and emit the packet by iface_send_packet, otherwise, pending 
// this packet into arpcache, and send arp request.
void iface_send_packet_by_arp(iface_info_t *iface, u32 dst_ip, char *packet, int len)
{
	struct ether_header *eh = (struct ether_header *)packet;
	memcpy(eh->ether_shost, iface->mac, ETH_ALEN);// source host
	eh->ether_type = htons(ETH_P_IP);

	u8 dst_mac[ETH_ALEN];
	int found = arpcache_lookup(dst_ip, dst_mac);// dest host
    if (found) {
        // log(DEBUG, "found the mac of %x, send this packet", dst_ip);
        memcpy(eh->ether_dhost, dst_mac, ETH_ALEN);
		iface_send_packet(iface, packet, len);
	}
    else // not found
        // log(DEBUG, "lookup %x failed, pend this packet", dst_ip);
        arpcache_append_packet(iface, dst_ip, packet, len);
}
