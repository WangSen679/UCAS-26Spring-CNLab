#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <pthread.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <signal.h>
#include "include/tcp_sock.h"

#define PORT 80
#define BUFFER_SIZE 4096

void* handle_client(void* arg) {
    //int client_fd = *(int*)arg;
    struct tcp_sock *client_tsk = *(struct tcp_sock **)arg;
    free(arg); // free the allocated memory

    char buffer[BUFFER_SIZE];
    
    // int n = read(client_fd, buffer, BUFFER_SIZE - 1);
    // if (n <= 0) {
    //     close(client_fd);
    //     return NULL;
    // }
    int n = tcp_sock_read(client_tsk, buffer, BUFFER_SIZE - 1);
    if (n <= 0) {
        tcp_sock_close(client_tsk);
        return NULL;
    }
    buffer[n] = '\0';

    char method[16], path[256];
    if (sscanf(buffer, "%15s %255s", method, path) != 2) {
        //close(client_fd);
        tcp_sock_close(client_tsk);
        return NULL;
    }

    char filepath[512] = ".";
    strcat(filepath, path);
    if (strcmp(path, "/") == 0) {
        strcat(filepath, "index.html");
    }

    int fd = open(filepath, O_RDONLY);
    if (fd < 0) {
        char* not_found_resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n";
        // write(client_fd, not_found_resp, (int)strlen(not_found_resp));
        // close(client_fd);
        tcp_sock_write(client_tsk, not_found_resp, (int)strlen(not_found_resp));
        tcp_sock_close(client_tsk);
        return NULL;
    }
    
    struct stat st;
    fstat(fd, &st);
    long total_size = st.st_size;

    long range_start = -1, range_end = -1;
    char* range_hdr = strstr(buffer, "Range: bytes=");
    if (range_hdr) {
        range_hdr += 13; 
        char* dash = strchr(range_hdr, '-');
        if (dash) {
            range_start = atol(range_hdr);
            if (dash[1] >= '0' && dash[1] <= '9') {
                range_end = atol(dash + 1);
            }
        }
    }

    char header[1024];
    if (range_start >= 0) {
    	// partial content
        if (range_end == -1 || range_end >= total_size) {
            range_end = total_size - 1;
        }
        long content_length = range_end - range_start + 1;
        sprintf(header, "HTTP/1.1 206 Partial Content\r\n"
                        "Content-Range: bytes %ld-%ld/%ld\r\n"
                        "Content-Length: %ld\r\n\r\n",
                range_start, range_end, total_size, content_length);
        //write(client_fd, header, (int)strlen(header));
        tcp_sock_write(client_tsk, header, (int)strlen(header));

        lseek(fd, range_start, SEEK_SET);
        long bytes_left = content_length;
        char file_buf[BUFFER_SIZE];
        
        while (bytes_left > 0) {
            int to_read = bytes_left < BUFFER_SIZE ? bytes_left : BUFFER_SIZE;
            int r = read(fd, file_buf, to_read); // XXX: read from local file
            if (r <= 0) break;
            //write(client_fd, file_buf, r); 
            tcp_sock_write(client_tsk, file_buf, r); 
            bytes_left -= r;
        }
    } else {
    	// full content
        sprintf(header, "HTTP/1.1 200 OK\r\n"
                        "Content-Length: %ld\r\n\r\n", total_size);
        //write(client_fd, header, (int)strlen(header));
        tcp_sock_write(client_tsk, header, (int)strlen(header));

        char file_buf[BUFFER_SIZE];
        int r;
        while ((r = read(fd, file_buf, BUFFER_SIZE)) > 0) { // XXX: read from local file
            //write(client_fd, file_buf, r); 
            tcp_sock_write(client_tsk, file_buf, r); 
        }
    }

    close(fd); // XXX: close the file
    //close(client_fd);
    tcp_sock_close(client_tsk);

    return NULL;
}

//int main()
void* http_server_thread(void* arg)
{
    // int server_fd = socket(AF_INET, SOCK_STREAM, 0);
    // if (server_fd < 0) {
    //     perror("socket error");
    //     exit(1);
    // }

    // struct sockaddr_in server_addr;
    // server_addr.sin_family = AF_INET;
    
    // server_addr.sin_addr.s_addr = INADDR_ANY; 
    // server_addr.sin_port = htons(PORT); 

    // if (bind(server_fd, (struct sockaddr*)&server_addr, sizeof(server_addr)) < 0) {
    //     perror("bind error");
    //     exit(1);
    // }

    // if (listen(server_fd, 10) < 0) {
    //     perror("listen error");
    //     exit(1);
    // }

    struct tcp_sock *server_tsk = alloc_tcp_sock();
    if (!server_tsk) {
        perror("alloc_tcp_sock error");
        exit(1);
    }

    struct sock_addr server_addr;
    server_addr.ip = htonl(INADDR_ANY); 
    server_addr.port = htons(PORT); 

    if (tcp_sock_bind(server_tsk, &server_addr) < 0) {
        perror("tcp_sock_bind error");
        exit(1);
    }

    if (tcp_sock_listen(server_tsk, 10) < 0) {
        perror("tcp_sock_listen error");
        exit(1);
    }

    printf("Server listening on port %d...\n", PORT);

    // while (1) {
    //     struct sockaddr_in client_addr;
    //     socklen_t client_len = sizeof(client_addr);
        
    //     int client_fd = accept(server_fd, (struct sockaddr*)&client_addr, &client_len);
    //     if (client_fd < 0) {
    //         continue;
    //     }
        
    //     int* arg = malloc(sizeof(int)); // will be free'd in handle_client().
    //     *arg = client_fd;
        
    //     pthread_t tid;
    //     pthread_create(&tid, NULL, handle_client, arg);
    //     pthread_detach(tid); 
    // }

    // close(server_fd);

    while (1) {
        struct tcp_sock *client_tsk = tcp_sock_accept(server_tsk);
        if (!client_tsk) {
            continue;
        }
        
        struct tcp_sock **arg = malloc(sizeof(struct tcp_sock *));
        *arg = client_tsk;
        
        pthread_t tid;
        pthread_create(&tid, NULL, handle_client, arg);
        pthread_detach(tid); 
    }

    tcp_sock_close(server_tsk);

    return NULL;
}
