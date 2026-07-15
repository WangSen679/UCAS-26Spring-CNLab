#include "tcp.h"
#include "tcp_timer.h"
#include "tcp_sock.h"

#include <stdio.h>
#include <unistd.h>
#include <sys/time.h>

static struct list_head timer_list;

static long long get_time_us()
{
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (long long)tv.tv_sec * 1000000LL + tv.tv_usec;
}

// scan the timer_list, handle time-wait and retransmit timers
void tcp_scan_timer_list()
{
    struct tcp_timer *entry, *ptr;
    long long cur_us = get_time_us();
	list_for_each_entry_safe(entry, ptr, &timer_list, list) {
        if (entry->enable == 0)
            continue;

        if (entry->type == 0) {
            // timewait stored timeout in seconds previously; compare in us
            int cur_time = time(NULL);
            if ((cur_time - entry->timeout) > (TCP_TIMEWAIT_TIMEOUT / 1000000)) {
                struct tcp_sock* tsk = timewait_to_tcp_sock(entry);
                list_delete_entry(&entry->list);
                tcp_set_state(tsk, TCP_CLOSED);
                tcp_unhash(tsk);
                tcp_bind_unhash(tsk);
            }
        }
        else if (entry->type == 1) {
            struct tcp_sock* tsk = retranstimer_to_tcp_sock(entry);

            // 计算当前应该等待的时间间隔：200ms * 2^重传次数
            long long current_interval = TCP_RETRANS_INTERVAL_INITIAL * (1LL << tsk->retrans_attempts);

            if ((cur_us - entry->timeout) >= current_interval) {
                // 拥塞控制动作：
                tsk->ssthresh = max(tsk->cwnd / 2, 2 * 1460); // 阈值减半
                tsk->cwnd = 1460;                             // 窗口降为 1
                tsk->snd_wnd = min(tsk->cwnd, tsk->adv_wnd);  // 更新发送窗口
                //log_cwnd_data(tsk, "TIMEOUT");

                // 1. 检查是否超过最大重传次数 (按照课件要求设为 3)
                if (tsk->retrans_attempts >= 3) {
                    // 发送 RST 包通知对方
                    tcp_send_control_packet(tsk, TCP_RST);
                    
                    // 关闭连接，回收资源
                    tcp_set_state(tsk, TCP_CLOSED);
                    tcp_unhash(tsk);
                    tcp_bind_unhash(tsk);
                    
                    // 停止计时器
                    entry->enable = 0;
                    list_delete_entry(&entry->list);
                } 
                else {
                    // 2. 执行重传
                    if (!list_empty(&tsk->send_buf)) {
                        struct send_seg *seg = list_entry(tsk->send_buf.next, struct send_seg, list);
                        tcp_resend_packet(tsk, seg->payload, seg->len, seg->seq);
                    }
                    
                    // 3. 增加重传计数并更新基准时间
                    tsk->retrans_attempts++;
                    entry->timeout = get_time_us();
                }
            }
        }
    }
}

// set the timewait timer of a tcp sock, by adding the timer into timer_list
void tcp_set_timewait_timer(struct tcp_sock *tsk)
{
    tsk->timewait.enable = 1;
	tsk->timewait.type = 0;
	tsk->timewait.timeout = time(NULL);
	list_add_tail(&tsk->timewait.list, &timer_list);
}

void tcp_set_retrans_timer(struct tcp_sock *tsk)
{
    tsk->retrans_attempts = 0;
    if (tsk->retrans_timer.enable == 1)
    {
        // reset timeout
        tsk->retrans_timer.timeout = get_time_us();
        return;
    }
    tsk->retrans_timer.enable = 1;
    tsk->retrans_timer.type = 1;
    tsk->retrans_timer.timeout = get_time_us();
    list_add_tail(&tsk->retrans_timer.list, &timer_list);
}

void tcp_unset_retrans_timer(struct tcp_sock *tsk)
{
    if (tsk->retrans_timer.enable == 1) {
        list_delete_entry(&tsk->retrans_timer.list);
        tsk->retrans_timer.enable = 0;
    }
}

// scan the timer_list periodically by calling tcp_scan_timer_list
void *tcp_timer_thread(void *arg)
{
	init_list_head(&timer_list);
	while (1) {
		usleep(TCP_TIMER_SCAN_INTERVAL);
		tcp_scan_timer_list();
	}

	return NULL;
}
