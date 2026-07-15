#include "icmp.h"
#include "ip.h"
#include "rtable.h"
#include "arp.h"
#include "base.h"

#include <stdio.h>
#include <stdlib.h>

// send icmp packet
void icmp_send_packet(const char *in_pkt, int len, u8 type, u8 code)
{
    //fprintf(stderr, "TODO: malloc and send icmp packet.\n");
    /* four types:
    1.fail in rtable search:
    type = 3, code = 0, rest of ICMP header: 0 for first 4B,
    copy IP header & following 8B;
    2.fail in arp search:
    type = 3, code = 1, rest of ICMP header: same as above;
    3.TTL = 0:
    type = 11, code = 0, rest of ICMP header: same as above;
    4.receive ping(type = 8):
    type = 0, code = 0, rest of ICMP header: copy responding parts in ping.
    */
    /*
    [ 以太网头(14)] 
    [ 新IP头 (20)]  <-- 对应 IP_BASE_HDR_SIZE
    [ ICMP头 (8) ]  <-- 从这里开始计算 Checksum
    [ 旧IP头     ]  <-- 对应 IP_HDR_SIZE(in_ip_hdr)
    [ 旧数据 (8) ]*/
    struct iphdr* in_ip_hdr = packet_to_ip_hdr(in_pkt);

    // compute length: ping & others
    int packet_len;
    if (type == ICMP_ECHOREPLY)
    {
        packet_len = len;
    }
    else
    {
        packet_len = ETHER_HDR_SIZE + IP_BASE_HDR_SIZE +
            ICMP_HDR_SIZE + IP_HDR_SIZE(in_ip_hdr) + 8;
        // rest of ICMP header: 0 for first 4B, copy IP header & following 8B
    }
    rt_entry_t* entry = longest_prefix_match(ntohl(in_ip_hdr->saddr));

    // set headers
    char *send_pkt = malloc(packet_len * sizeof(char));
    struct ether_header *eh = (struct ether_header *) send_pkt;
    struct iphdr *iph = packet_to_ip_hdr(send_pkt);// skip ether_header
    struct icmphdr* icmph = (struct icmphdr*)(send_pkt + ETHER_HDR_SIZE +
        IP_BASE_HDR_SIZE);
    // skip ether_header & ip_header

    eh->ether_type = htons(ETH_P_IP);
    ip_init_hdr(iph, entry->iface->ip, ntohl(in_ip_hdr->saddr),
        packet_len - ETHER_HDR_SIZE, 1);

    icmph->code = code;
    icmph->type = type;
    
    //set other parts
    if(type == 0){// reply to ping
        memcpy(send_pkt + ETHER_HDR_SIZE + IP_HDR_SIZE(iph) + 4,
            in_pkt + ETHER_HDR_SIZE + IP_HDR_SIZE(in_ip_hdr) + 4,
            packet_len - (ETHER_HDR_SIZE + IP_HDR_SIZE(in_ip_hdr) + 4));
        // copy data from ping
        /*Points to the start of the ICMP data
        (after Ethernet header, IP header, and 4 bytes of ICMP header)*/
    }
    else {
        memset(send_pkt + ETHER_HDR_SIZE + IP_HDR_SIZE(iph) + 4, 0, 4);
        // 0 for first 4B
        memcpy(send_pkt + ETHER_HDR_SIZE + IP_HDR_SIZE(iph) + 8,
            in_ip_hdr, IP_HDR_SIZE(in_ip_hdr) + 8);
        // copy IP header & following 8B
    }
    icmph->checksum = icmp_checksum(icmph,
        packet_len - ETHER_HDR_SIZE - IP_BASE_HDR_SIZE);
    ip_send_packet(send_pkt, packet_len);
}
