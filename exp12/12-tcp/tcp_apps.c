// #include "tcp_sock.h"

// #include "log.h"

// #include <unistd.h>

// // tcp server application, listens to port (specified by arg) and serves only one
// // connection request
// void *tcp_server(void *arg)
// {
// 	u16 port = *(u16 *)arg;
// 	struct tcp_sock *tsk = alloc_tcp_sock();

// 	struct sock_addr addr;
// 	addr.ip = htonl(0);
// 	addr.port = port;
// 	if (tcp_sock_bind(tsk, &addr) < 0) {
// 		log(ERROR, "tcp_sock bind to port %hu failed", ntohs(port));
// 		exit(1);
// 	}

// 	if (tcp_sock_listen(tsk, 3) < 0) {
// 		log(ERROR, "tcp_sock listen failed");
// 		exit(1);
// 	}

// 	log(DEBUG, "listen to port %hu.", ntohs(port));

// 	struct tcp_sock *csk = tcp_sock_accept(tsk);

// 	log(DEBUG, "accept a connection.");

// 	sleep(5);

// 	tcp_sock_close(csk);
	
// 	return NULL;
// }

// // tcp client application, connects to server (ip:port specified by arg), each
// // time sends one bulk of data and receives one bulk of data 
// void *tcp_client(void *arg)
// {
// 	struct sock_addr *skaddr = arg;

// 	struct tcp_sock *tsk = alloc_tcp_sock();

// 	if (tcp_sock_connect(tsk, skaddr) < 0) {
// 		log(ERROR, "tcp_sock connect to server ("IP_FMT":%hu)failed.", \
// 				NET_IP_FMT_STR(skaddr->ip), ntohs(skaddr->port));
// 		exit(1);
// 	}

// 	sleep(1);

// 	tcp_sock_close(tsk);

// 	return NULL;
// }

// #include "tcp_sock.h"
// #include "log.h"
// #include <unistd.h>
// #include <string.h>
// #include <stdlib.h>
// #include <stdio.h>

// #define BUFFER_SIZE 1024

// // 基础数据字符串，长度为 10 + 26 + 26 = 62
// const char *base_data = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";

// // tcp server application
// void *tcp_server(void *arg)
// {
//     u16 port = *(u16 *)arg;
//     struct tcp_sock *tsk = alloc_tcp_sock();
    
//     struct sock_addr addr;
//     addr.ip = htonl(0);
//     addr.port = port;
//     if (tcp_sock_bind(tsk, &addr) < 0) {
//         log(ERROR, "tcp_sock bind failed");
//         exit(1);
//     }
    
//     if (tcp_sock_listen(tsk, 3) < 0) {
//         log(ERROR, "tcp_sock listen failed");
//         exit(1);
//     }
    
//     struct tcp_sock *csk = tcp_sock_accept(tsk);
    
//     char recv_buf[BUFFER_SIZE];
//     char send_buf[BUFFER_SIZE + 32];
//     int ret;
    
//     while (1) {
//         memset(recv_buf, 0, BUFFER_SIZE);
//         ret = tcp_sock_read(csk, recv_buf, BUFFER_SIZE - 1);
//         if (ret <= 0) break; 
        
//         recv_buf[ret] = '\0';
        
//         // 严格遵守 OJ 要求的前缀和格式
//         snprintf(send_buf, sizeof(send_buf), "server echoes: %s", recv_buf);
//         tcp_sock_write(csk, send_buf, strlen(send_buf));
//     }
    
//     tcp_sock_close(csk);
//     tcp_sock_close(tsk);

//     //sleep(1);
//     exit(0);
//     return NULL;
// }

// // tcp client application
// void *tcp_client(void *arg)
// {
//     struct sock_addr *skaddr = arg;
//     struct tcp_sock *tsk = alloc_tcp_sock();
    
//     if (tcp_sock_connect(tsk, skaddr) < 0) {
//         log(ERROR, "tcp_sock connect failed.");
//         exit(1);
//     }
    
//     char send_buf[BUFFER_SIZE];
//     char recv_buf[BUFFER_SIZE];
//     int ret;
//     int base_len = strlen(base_data);
    
//     // 参照 python 脚本，循环 10 次
//     for (int i = 0; i < 10; i++) {
//         memset(send_buf, 0, BUFFER_SIZE);
        
//         // 模拟 Python 的 data[i:] + data[:i+1]
//         // 第一部分：从 i 开始到末尾
//         strcpy(send_buf, base_data + i);
//         // 第二部分：从头开始到 i (长度为 i+1)
//         strncat(send_buf, base_data, i + 1);
        
//         // 发送构造好的字符串
//         ret = tcp_sock_write(tsk, send_buf, strlen(send_buf));
//         if (ret < 0) break;
        
//         // 接收回复
//         memset(recv_buf, 0, BUFFER_SIZE);
//         ret = tcp_sock_read(tsk, recv_buf, BUFFER_SIZE - 1);
//         if (ret <= 0) break;
        
//         recv_buf[ret] = '\0';
        
//         fprintf(stdout, "%s\n", recv_buf);
//         fflush(stdout);
        
//         //sleep(1); 
//     }
    
//     tcp_sock_close(tsk);
//     //sleep(1);
//     exit(0);
//     return NULL;
// }

#include "include/tcp_sock.h"
#include "include/log.h"
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>

// 服务器端：防御性修改
void *tcp_server(void *arg)
{
    u16 port = *(u16 *)arg;
    struct tcp_sock *tsk = alloc_tcp_sock();
    struct sock_addr addr = {htonl(0), port};

    if (tcp_sock_bind(tsk, &addr) < 0) exit(1);
    if (tcp_sock_listen(tsk, 3) < 0) exit(1);

    struct tcp_sock *csk = tcp_sock_accept(tsk);

    FILE *fp = fopen("server-output.dat", "wb");
    // 增加缓冲区大小，从栈转移到堆，减少对 thread tcache 的直接压力
    char *buffer = (char *)malloc(8192); 
    int len_read;

    while (1) {
        // 确保 read 不会超过分配的 8192 字节
        len_read = tcp_sock_read(csk, buffer, 8192);
        if (len_read <= 0) break;
        fwrite(buffer, 1, len_read, fp);
    }

    fclose(fp);
    free(buffer); // 显式释放

    tcp_sock_close(csk);
    tcp_sock_close(tsk);
    
    log(DEBUG, "Server thread exiting safely.");
    return NULL;    
}

// 客户端：防御性修改
void *tcp_client(void *arg)
{
    struct sock_addr *skaddr = arg;
    struct tcp_sock *tsk = alloc_tcp_sock();

    if (tcp_sock_connect(tsk, skaddr) < 0) exit(1);

    FILE *fp = fopen("client-input.dat", "rb");
    if (!fp) exit(1);

    // 安全获取文件大小
    fseek(fp, 0, SEEK_END);
    long file_size = ftell(fp);
    fseek(fp, 0, SEEK_SET);

    if (file_size > 0) {
        char *data = (char *)malloc(file_size);
        if (data) {
            fread(data, 1, file_size, fp);
            tcp_sock_write(tsk, data, file_size);
            
            // 关键：在 free 之前确保协议栈已经发完，防止异步访问
            while (tsk->snd_una < tsk->snd_nxt) {
                usleep(5000);
            }
            free(data);
        }
    }
    fclose(fp);

    tcp_sock_close(tsk);
    sleep(1); 
    return NULL;
}