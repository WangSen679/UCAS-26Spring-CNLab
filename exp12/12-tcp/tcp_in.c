#include "tcp.h"
#include "tcp_sock.h"
#include "tcp_timer.h"
#include <sys/time.h>

#include "log.h"
#include "ring_buffer.h"

#include <stdlib.h>
// update the snd_wnd of tcp_sock
//
// if the snd_wnd before updating is zero, notify tcp_sock_send (wait_send)
static inline void tcp_update_window(struct tcp_sock *tsk, struct tcp_cb *cb)
{
	u16 old_snd_wnd = tsk->snd_wnd;
	tsk->snd_wnd = cb->rwnd;
	if (old_snd_wnd == 0)
		wake_up(tsk->wait_send);
}

// update the snd_wnd safely: cb->ack should be between snd_una and snd_nxt
static inline void tcp_update_window_safe(struct tcp_sock *tsk, struct tcp_cb *cb)
{
	if (less_or_equal_32b(tsk->snd_una, cb->ack) && less_or_equal_32b(cb->ack, tsk->snd_nxt))
		tcp_update_window(tsk, cb);
}

#ifndef max
#	define max(x,y) ((x)>(y) ? (x) : (y))
#endif

// check whether the sequence number of the incoming packet is in the receiving
// window
static inline int is_tcp_seq_valid(struct tcp_sock *tsk, struct tcp_cb *cb)
{
	u32 rcv_end = tsk->rcv_nxt + max(tsk->rcv_wnd, 1);
	if (less_than_32b(cb->seq, rcv_end) && less_or_equal_32b(tsk->rcv_nxt, cb->seq_end)) {
		return 1;
	}
	else {
		log(ERROR, "received packet with invalid seq, drop it.");
		return 0;
	}
}

static void handle_ofo_packet(struct tcp_sock *tsk, struct tcp_cb *cb) 
{
    // 如果这个包完全在期待序号之前，或者是空的，直接不处理
    if (less_than_32b(cb->seq, tsk->rcv_nxt) || cb->pl_len <= 0) return;

    struct ofo_seg *new_seg = malloc(sizeof(struct ofo_seg));
    new_seg->seq = cb->seq;
    new_seg->len = cb->pl_len;
    new_seg->payload = malloc(cb->pl_len);
    memcpy(new_seg->payload, cb->payload, cb->pl_len);

    struct ofo_seg *iter;
    // 按 seq 升序查找插入位置
    list_for_each_entry(iter, &tsk->rcv_ofo_buf, list) {
        if (less_than_32b(new_seg->seq, iter->seq)) {
            list_add_tail(&new_seg->list, &iter->list);
            return;
        } else if (new_seg->seq == iter->seq) {
            // 重复的乱序包，释放掉
            free(new_seg->payload);
            free(new_seg);
            return;
        }
    }
    // 如果比现有的都大，插到末尾
    list_add_tail(&new_seg->list, &tsk->rcv_ofo_buf);
}

static void move_ofo_to_ring_buffer(struct tcp_sock *tsk) 
{
    struct ofo_seg *seg, *tmp;
    // 检查链表头部，看是否能和当前的 rcv_nxt 接上
    list_for_each_entry_safe(seg, tmp, &tsk->rcv_ofo_buf, list) {
        if (seg->seq == tsk->rcv_nxt) {
            int free_space = ring_buffer_free(tsk->rcv_buf);
            int write_len = min(seg->len, free_space);
            
            write_ring_buffer(tsk->rcv_buf, seg->payload, write_len);
            tsk->rcv_nxt += write_len;
            
            // 从乱序队列删除并释放
            list_delete_entry(&seg->list);
            free(seg->payload);
            free(seg);
        } else if (less_than_32b(seg->seq, tsk->rcv_nxt)) {
            // 这是一个已经被之前包覆盖的旧乱序包，直接删除
            list_delete_entry(&seg->list);
            free(seg->payload);
            free(seg);
        } else {
            // 中间还有“空洞”，停止处理
            break;
        }
    }
}

void log_cwnd_data(struct tcp_sock *tsk, const char *event) {
    static FILE *fp = NULL;
    if (fp == NULL) {
        fp = fopen("cwnd_trace.csv", "w");
        fprintf(fp, "time_us,cwnd,ssthresh,event\n"); // 写入表头
    }
    
    struct timeval tv;
    gettimeofday(&tv, NULL);
    long long now_us = (long long)tv.tv_sec * 1000000LL + tv.tv_usec;
    
    // 记录：时间(微秒), 当前拥塞窗口, 当前阈值, 触发事件(ACK或TIMEOUT)
    fprintf(fp, "%lld,%u,%u,%s\n", now_us, tsk->cwnd, tsk->ssthresh, event);
    fflush(fp); // 确保实时写入磁盘
}

// Process the incoming packet according to TCP state machine. 
void tcp_process(struct tcp_sock *tsk, struct tcp_cb *cb, char *packet)
{
    //fprintf(stdout, "TODO: implement %s please.\n", __FUNCTION__);

    struct tcphdr * tcp_head = packet_to_tcp_hdr(packet);

    if (cb->flags & TCP_ACK) {
        // 情况 A：收到了新的确认 (ACK 推进了)
        if (greater_than_32b(cb->ack, tsk->snd_una)) {
            tsk->retrans_attempts = 0;
            // 1. 更新已确认序号
            tsk->snd_una = cb->ack;

            if (tsk->cwnd < tsk->ssthresh) {
                // 慢启动阶段：指数增长
                tsk->cwnd += 1460; 
            } else {
                // 拥塞避免阶段：线性增长 (每个 RTT 增加一个 MSS)
                tsk->cwnd += (1460.0 * 1460.0 / tsk->cwnd); 
            }
            //log_cwnd_data(tsk, "ACK"); 
            // 2. 更新发送窗口：取 cwnd 和对方通告窗口的最小值
            //tsk->snd_wnd = cb->rwnd;
            tsk->snd_wnd = min(tsk->cwnd, (u32)cb->rwnd);

            // 3. 清理发送缓冲区，重置重传计时器
            struct send_seg *seg, *tmpseg;
            list_for_each_entry_safe(seg, tmpseg, &tsk->send_buf, list) {
                if (less_or_equal_32b(seg->seq + seg->len, tsk->snd_una)) {
                    list_delete_entry(&seg->list);
                    if (seg->payload) free(seg->payload);
                    free(seg);
                }
            }
            
            if (list_empty(&tsk->send_buf)) tcp_unset_retrans_timer(tsk);
            else tcp_set_retrans_timer(tsk);

            // 4. 确认推进了，唤醒发送进程
            wake_up(tsk->wait_send);
        }
        // 情况 B：收到重复的 ACK，但窗口信息可能更新了
        else if (cb->ack == tsk->snd_una) {
            // 如果 ACK 没动，但对方通告的窗口变大了
            if (cb->rwnd > tsk->snd_wnd) {
                tsk->snd_wnd = cb->rwnd;
                wake_up(tsk->wait_send);
            }
        }
    }

    // LISTEN -> SYN_RECV
    if (tsk->state == TCP_LISTEN)
    {
        // handle the first SYN
        if (tcp_head->flags & TCP_SYN)
        {
            struct tcp_sock* child_tsk = alloc_tcp_sock();
            //memcpy(child_tsk, tsk, sizeof(struct tcp_sock));
            // build child socket and copy from parent socket
            child_tsk->parent = tsk;
			child_tsk->sk_sip = cb->daddr;
			child_tsk->sk_sport = cb->dport;
			child_tsk->sk_dip = cb->saddr;
            child_tsk->sk_dport = cb->sport;
            // init snd_nxt, iss and rcv_nxt
            child_tsk->snd_nxt = child_tsk->iss = tcp_new_iss();
			child_tsk->rcv_nxt = cb->seq + 1;

            child_tsk->snd_wnd = cb->rwnd;
            
            list_add_tail(&child_tsk->list, &child_tsk->parent->listen_queue);
            // add in listen_queue, P19
			tcp_send_control_packet(child_tsk, TCP_SYN|TCP_ACK);
			tcp_set_state(child_tsk, TCP_SYN_RECV);
			tcp_hash(child_tsk);
		}
		return;
    }

    // SYN_SENT -> ESTABLISHED
    else if (tsk->state == TCP_SYN_SENT)
    {
        if (tcp_head->flags & (TCP_ACK | TCP_SYN))
        {
            wake_up(tsk->wait_connect);// wake up app in connect()
			tsk->rcv_nxt = cb->seq + 1;
			tcp_send_control_packet(tsk, TCP_ACK);
            tcp_set_state(tsk, TCP_ESTABLISHED);
            // update rcv_nxt, send ACK and goto established
        }
		return;
    }

    // SYN_RECV -> ESTABLISHED
    else if (tsk->state == TCP_SYN_RECV)
    {
        // handle second ACK
        if (tcp_head->flags & TCP_ACK)
        {
            if (tcp_sock_accept_queue_full(tsk->parent)) {
				return;
			}
			tcp_sock_accept_enqueue(tsk);
			wake_up(tsk->parent->wait_accept);// wake up app in accept
			tcp_set_state(tsk, TCP_ESTABLISHED);
		}
		return;
    }
    
    if (is_tcp_seq_valid(tsk, cb) == 0)
        return;
    // not in rev, drop
    
    if (tsk->state == TCP_ESTABLISHED) {
        if (cb->pl_len > 0 || (cb->flags & TCP_FIN)) {
            // 情况 1: 期待的顺序包到达
            if (cb->seq == tsk->rcv_nxt) {
                // 1. 写入当前包
                if (cb->pl_len > 0) {
                    write_ring_buffer(tsk->rcv_buf, cb->payload, cb->pl_len);
                    tsk->rcv_nxt += cb->pl_len;
                }
                
                // 2. 检查之前存着的乱序包能不能接上
                if (!list_empty(&tsk->rcv_ofo_buf)) {
                    move_ofo_to_ring_buffer(tsk);
                }

                // 3. 处理 FIN
                if (cb->flags & TCP_FIN) {
                    tsk->rcv_nxt += 1;
                    tcp_set_state(tsk, TCP_CLOSE_WAIT);
                }

                // 4. 更新窗口，回复 ACK，唤醒 read
                tsk->rcv_wnd = ring_buffer_free(tsk->rcv_buf);
                tcp_send_control_packet(tsk, TCP_ACK);
                wake_up(tsk->wait_recv);
            } 
            // 情况 2: 乱序包到达
            else if (greater_than_32b(cb->seq, tsk->rcv_nxt)) {
                // 将其存入乱序队列
                handle_ofo_packet(tsk, cb);
                tcp_send_control_packet(tsk, TCP_ACK);
            }
            // 情况 3: 旧的重复包到达
            else {
                tcp_send_control_packet(tsk, TCP_ACK);
            }
        }
    }

    // FIN_WAIT_1 -> TIME_WAIT/FIN_WAIT_2
    else if (tsk->state == TCP_FIN_WAIT_1)
    {
        if (tcp_head->flags & TCP_ACK)
        {
            if (cb->flags & TCP_FIN)// recv ACK with FIN
            {
                tsk->rcv_nxt = cb->seq + 1;// FIN has a seq
				tcp_send_control_packet(tsk, TCP_ACK);
				tcp_set_state(tsk, TCP_TIME_WAIT);// skip FIN_WAIT_2
				tcp_set_timewait_timer(tsk);
            }
            else
            {
                tcp_set_state(tsk, TCP_FIN_WAIT_2);
            }
		}
    }

    // FIN_WAIT_2 -> TIME_WAIT
    else if (tsk->state == TCP_FIN_WAIT_2)
    {
        if (tcp_head->flags & TCP_FIN)
        {
            tsk->rcv_nxt = cb->seq + 1;
			tcp_send_control_packet(tsk, TCP_ACK);
			tcp_set_state(tsk, TCP_TIME_WAIT);
			tcp_set_timewait_timer(tsk);
		}
    }

    
    // LAST_ACK -> CLOSED
    else if (tsk->state == TCP_LAST_ACK)
    {
        if (tcp_head->flags & TCP_ACK)
        {
            tcp_set_state(tsk, TCP_CLOSED);
		}
    }
}
