#include "nat.h"
#include "ip.h"
#include "icmp.h"
#include "tcp.h"
#include "rtable.h"
#include "arp.h"
#include "log.h"

#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>

static struct nat_table nat;

// get the interface from iface name
static iface_info_t *if_name_to_iface(const char *if_name)
{
	iface_info_t *iface = NULL;
	list_for_each_entry(iface, &instance->iface_list, list) {
		if (strcmp(iface->name, if_name) == 0)
			return iface;
	}
	log(ERROR, "Could not find the desired interface according to if_name '%s'", if_name);
	return NULL;
}

// determine the direction of the packet, DIR_IN / DIR_OUT / DIR_INVALID
static int get_packet_direction(char* packet)
{
    //fprintf(stdout, "TODO: determine the direction of this packet.\n");

    struct iphdr* ip = packet_to_ip_hdr(packet);
    u32 saddr = ntohl(ip->saddr);
    u32 daddr = ntohl(ip->daddr);

    // 1. 根据目的地址查询路由条目
    rt_entry_t *dst_rt = longest_prefix_match(daddr);
    rt_entry_t *src_rt = longest_prefix_match(saddr);

    if (!dst_rt || !src_rt) return DIR_INVALID;

    // 2. 判定 DIR_OUT: 
    // 源地址在内部（内网口可达），目的地址在外部（外网口可达）
    if (src_rt->iface->index == nat.internal_iface->index && 
        dst_rt->iface->index == nat.external_iface->index) {
        return DIR_OUT;
    }

    // 3. 判定 DIR_IN: 
    // 源地址在外部（外网口可达），且目的地址是 external_iface 的 IP
    if (src_rt->iface->index == nat.external_iface->index && 
        daddr == nat.external_iface->ip) {
        return DIR_IN;
    }

    return DIR_INVALID;
}

// 计算映射表的 Hash 值 (参考课件第12页，利用不变量 remote_ip/port)
static u8 get_nat_hash(u32 remote_ip, u16 remote_port) {
	u16 hash = hash8((char *)&remote_ip, 4) ^ hash8((char *)&remote_port, 2);
	return (u8)(hash % HASH_8BITS);
}

// do translation for the packet: replace the ip/port, recalculate ip & tcp
// checksum, update the statistics of the tcp connection
void do_translation(iface_info_t *iface, char *packet, int len, int dir)
{
    //fprintf(stdout, "TODO: do translation for this packet.\n");

    struct iphdr* ip = packet_to_ip_hdr(packet);
    struct tcphdr* tcp = packet_to_tcp_hdr(packet);

	u32 saddr = ntohl(ip->saddr);
	u32 daddr = ntohl(ip->daddr);
	u16 sport = ntohs(tcp->sport);
	u16 dport = ntohs(tcp->dport);

	// 确定远端 IP/Port
	u32 remote_ip = (dir == DIR_OUT) ? daddr : saddr;
	u16 remote_port = (dir == DIR_OUT) ? dport : sport;

	pthread_mutex_lock(&nat.lock);

	struct nat_mapping *m = NULL;
	u8 hash = get_nat_hash(remote_ip, remote_port);
	struct list_head *head = &nat.nat_mapping_list[hash];

	// 1. 在对应的 Hash 桶中查找现有映射
	list_for_each_entry(m, head, list) {
		if (dir == DIR_OUT) {
			if (m->internal_ip == saddr && m->internal_port == sport &&
				m->remote_ip == remote_ip && m->remote_port == remote_port) {
				goto found;
			}
		} else {
			if (m->external_ip == daddr && m->external_port == dport &&
				m->remote_ip == remote_ip && m->remote_port == remote_port) {
				goto found;
			}
		}
	}

	// 2. 如果没找到，尝试建立新映射
	if (dir == DIR_OUT) {
		// SNAT: 必须是第一个包 (通常是 SYN) 才建立
		m = malloc(sizeof(struct nat_mapping));
		memset(m, 0, sizeof(*m));
		m->internal_ip = saddr;
		m->internal_port = sport;
		m->remote_ip = remote_ip;
		m->remote_port = remote_port;
		m->external_ip = nat.external_iface->ip;
		
		// 分配端口 (1024-65535)
		int port_found = 0;
		for (int p = NAT_PORT_MIN; p <= NAT_PORT_MAX; p++) {
			if (!nat.assigned_ports[p]) {
				nat.assigned_ports[p] = 1;
				m->external_port = (u16)p;
				port_found = 1;
				break;
			}
		}
		if (!port_found) {
			free(m);
			pthread_mutex_unlock(&nat.lock);
			free(packet);
			return;
		}// don't have enough ports
		list_add_tail(&m->list, head);
        log(DEBUG, "Created SNAT: "IP_FMT":%u -> "IP_FMT":%u",
            HOST_IP_FMT_STR(saddr), sport,
            HOST_IP_FMT_STR(m->external_ip), m->external_port);
    }
	else if (dir == DIR_IN) {
		// DNAT: 查规则表
		struct dnat_rule *r;
		int rule_found = 0;
		list_for_each_entry(r, &nat.rules, list) {
			if (r->external_ip == daddr && r->external_port == dport) {
				m = malloc(sizeof(struct nat_mapping));
				memset(m, 0, sizeof(*m));
				m->internal_ip = r->internal_ip;
				m->internal_port = r->internal_port;
				m->external_ip = daddr;
				m->external_port = dport;
				m->remote_ip = remote_ip;
				m->remote_port = remote_port;
				list_add_tail(&m->list, head);
				rule_found = 1;
                log(DEBUG, "Created DNAT mapping to "IP_FMT":%u",
                    HOST_IP_FMT_STR(m->internal_ip), m->internal_port);
                break;
			}
		}
		if (!rule_found) {
			pthread_mutex_unlock(&nat.lock);
            icmp_send_packet(packet, len,
                ICMP_DEST_UNREACH, ICMP_HOST_UNREACH);
            free(packet);
			return;
		}
	}

found:
	m->update_time = time(NULL);

	// 3. 更新 TCP 状态 (用于老化判断)
	if (dir == DIR_OUT) {
		m->conn.internal_seq_end = tcp_seq_end(ip, tcp);
		if (tcp->flags & TCP_FIN) m->conn.internal_fin = 1;
		if (tcp->flags & TCP_ACK) m->conn.internal_ack = ntohl(tcp->ack);
		
		// 执行翻译 (改源)
		ip->saddr = htonl(m->external_ip);
		tcp->sport = htons(m->external_port);
	} else {
		m->conn.external_seq_end = tcp_seq_end(ip, tcp);
		if (tcp->flags & TCP_FIN) m->conn.external_fin = 1;
		if (tcp->flags & TCP_ACK) m->conn.external_ack = ntohl(tcp->ack);

		// 执行翻译 (改目)
		ip->daddr = htonl(m->internal_ip);
		tcp->dport = htons(m->internal_port);
	}

	// 4. 重算校验和
	tcp->checksum = tcp_checksum(ip, tcp);
	ip->checksum = ip_checksum(ip);

	pthread_mutex_unlock(&nat.lock);

	// 5. 转发包
	if (dir == DIR_OUT)
		iface_send_packet_by_arp(nat.external_iface, m->remote_ip, packet, len);
	else
		iface_send_packet_by_arp(nat.internal_iface, m->internal_ip, packet, len);
}

void nat_translate_packet(iface_info_t *iface, char *packet, int len)
{
	int dir = get_packet_direction(packet);
	if (dir == DIR_INVALID) {
		log(ERROR, "Invalid packet direction, drop it.");
		icmp_send_packet(packet, len, ICMP_DEST_UNREACH, ICMP_HOST_UNREACH);
		free(packet);
		return ;
	}

	struct iphdr *ip = packet_to_ip_hdr(packet);
	if (ip->protocol != IPPROTO_TCP) {
		free(packet);
		return ;
	}

	do_translation(iface, packet, len, dir);
}

// check whether the flow is finished according to FIN bit and sequence number
// XXX: seq_end is calculated by `tcp_seq_end` in tcp.h
static int is_flow_finished(struct nat_connection *conn)
{
    return (conn->internal_fin && conn->external_fin) && \
            (conn->internal_ack >= conn->external_seq_end) && \
            (conn->external_ack >= conn->internal_seq_end);
}

// nat timeout thread: find the finished flows, remove them and free port
// resource
void *nat_timeout()
{
	while (1) {
        //fprintf(stdout, "TODO: sweep finished flows periodically.\n");

        sleep(1);
        time_t now = time(NULL);
		pthread_mutex_lock(&nat.lock);
		for (int i = 0; i < HASH_8BITS; i++) {
			struct nat_mapping *m, *q;
			list_for_each_entry_safe(m, q, &nat.nat_mapping_list[i], list) {
				// 连接结束或 60秒无数据
                if (is_flow_finished(&m->conn) ||
                    (now - m->update_time > TCP_ESTABLISHED_TIMEOUT)) {
                    nat.assigned_ports[m->external_port] = 0;
					list_delete_entry(&m->list);
					free(m);
				}
			}
		}
		pthread_mutex_unlock(&nat.lock);
	}
	return NULL;
}

int parse_config(const char *filename)
{
    //fprintf(stdout, "TODO: parse config file, including i-iface, e-iface (and dnat-rules if existing).\n");

    FILE* f = fopen(filename, "r");
    if (!f) return -1;

	char buf[512];
	while (fgets(buf, sizeof(buf), f)) {
		if (strstr(buf, "internal-iface:")) {
			char name[32];
			sscanf(strstr(buf, ":") + 1, "%s", name);
			nat.internal_iface = if_name_to_iface(name);
		}
		else if (strstr(buf, "external-iface:")) {
			char name[32];
			sscanf(strstr(buf, ":") + 1, "%s", name);
			nat.external_iface = if_name_to_iface(name);
		}
		else if (strstr(buf, "dnat-rules:")) {
			char ext_ip_str[32], int_ip_str[32];
			int ext_p, int_p;
            sscanf(strstr(buf, ":") + 1, " %[^:]:%d -> %[^:]:%d",
                ext_ip_str, &ext_p, int_ip_str, &int_p);// 注意:前面有空格！！！

			struct dnat_rule *r = malloc(sizeof(struct dnat_rule));
			r->external_ip = ntohl(inet_addr(ext_ip_str));
			r->external_port = (u16)ext_p;
			r->internal_ip = ntohl(inet_addr(int_ip_str));
            r->internal_port = (u16)int_p;

            if (r->external_ip == INADDR_NONE || r->internal_ip == INADDR_NONE) {
                log(ERROR, "Invalid IP in DNAT rule: %s or %s", ext_ip_str, int_ip_str);
                    free(r);
            } else {
                list_add_tail(&r->list, &nat.rules);
                log(INFO, "Successfully loaded rule: "IP_FMT":%d -> "IP_FMT":%d", 
                    HOST_IP_FMT_STR(r->external_ip), r->external_port,
                    HOST_IP_FMT_STR(r->internal_ip), r->internal_port);
            }
            //exit
            list_add_tail(&r->list, &nat.rules);
        }
    }
	fclose(f);
	return 0;
}

// initialize
void nat_init(const char *config_file)
{
	memset(&nat, 0, sizeof(nat));

	for (int i = 0; i < HASH_8BITS; i++)
		init_list_head(&nat.nat_mapping_list[i]);

	init_list_head(&nat.rules);

	// seems unnecessary
	memset(nat.assigned_ports, 0, sizeof(nat.assigned_ports));

	parse_config(config_file);

	pthread_mutex_init(&nat.lock, NULL);

	pthread_create(&nat.thread, NULL, nat_timeout, NULL);
}

void nat_exit()
{
    //fprintf(stdout, "TODO: release all resources allocated.\n");
    pthread_cancel(nat.thread);
    pthread_join(nat.thread, NULL);
	pthread_mutex_lock(&nat.lock);
	for (int i = 0; i < HASH_8BITS; i++) {
		struct nat_mapping *m, *q;
		list_for_each_entry_safe(m, q, &nat.nat_mapping_list[i], list) {
			list_delete_entry(&m->list);
			free(m);
		}
	}
	pthread_mutex_unlock(&nat.lock);
}