#include "captive_dns.h"

#include <arpa/inet.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

static const char *TAG = "CAP-DNS";

static volatile bool s_running;
static TaskHandle_t  s_task;
static int           s_sock = -1;

static void dns_task(void *arg)
{
    (void)arg;
    s_sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s_sock < 0) {
        ESP_LOGE(TAG, "socket failed");
        s_running = false;
        s_task = NULL;
        vTaskDelete(NULL);
        return;
    }

    int opt = 1;
    setsockopt(s_sock, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct timeval tv = { .tv_sec = 1, .tv_usec = 0 };
    setsockopt(s_sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    struct sockaddr_in bind_addr = {
        .sin_family = AF_INET,
        .sin_port = htons(53),
        .sin_addr.s_addr = htonl(INADDR_ANY),
    };
    if (bind(s_sock, (struct sockaddr *)&bind_addr, sizeof(bind_addr)) != 0) {
        ESP_LOGE(TAG, "bind UDP:53 failed");
        close(s_sock);
        s_sock = -1;
        s_running = false;
        s_task = NULL;
        vTaskDelete(NULL);
        return;
    }

    ESP_LOGI(TAG, "Captive Portal DNS listening on UDP:53 -> 192.168.4.1");
    uint8_t buf[512];

    while (s_running) {
        struct sockaddr_in peer;
        socklen_t peer_len = sizeof(peer);
        ssize_t len = recvfrom(s_sock, buf, sizeof(buf) - 16, 0,
                               (struct sockaddr *)&peer, &peer_len);
        if (len < 12) continue;

        /* Skip DNS header (12B) and question section */
        int pos = 12;
        while (pos < len && buf[pos] != 0) {
            if ((buf[pos] & 0xC0) == 0xC0) { pos += 2; break; }
            pos += 1 + buf[pos];
        }
        if (pos < len && buf[pos] == 0) pos++;
        pos += 4; /* QTYPE + QCLASS */
        if (pos > len || pos + 16 > (int)sizeof(buf)) continue;

        /* Turn query into authoritative A-record response pointing to 192.168.4.1 */
        buf[2] = 0x81; /* QR=1, RD=1 */
        buf[3] = 0x80; /* RA=1, RCODE=0 */
        buf[6] = 0x00; buf[7] = 0x01; /* ANCOUNT = 1 */
        buf[8] = 0x00; buf[9] = 0x00; /* NSCOUNT = 0 */
        buf[10] = 0x00; buf[11] = 0x00; /* ARCOUNT = 0 */

        int r = pos;
        buf[r++] = 0xC0; buf[r++] = 0x0C; /* Name pointer to offset 12 */
        buf[r++] = 0x00; buf[r++] = 0x01; /* Type A */
        buf[r++] = 0x00; buf[r++] = 0x01; /* Class IN */
        buf[r++] = 0x00; buf[r++] = 0x00; buf[r++] = 0x00; buf[r++] = 60; /* TTL 60s */
        buf[r++] = 0x00; buf[r++] = 0x04; /* RDLENGTH 4 */
        buf[r++] = 192;  buf[r++] = 168;  buf[r++] = 4;    buf[r++] = 1;  /* 192.168.4.1 */

        sendto(s_sock, buf, (size_t)r, 0, (struct sockaddr *)&peer, peer_len);
    }

    close(s_sock);
    s_sock = -1;
    s_task = NULL;
    ESP_LOGI(TAG, "Captive Portal DNS stopped");
    vTaskDelete(NULL);
}

void captive_dns_start(void)
{
    if (s_running) return;
    s_running = true;
    xTaskCreate(dns_task, "cap_dns", 3072, NULL, 3, &s_task);
}

void captive_dns_stop(void)
{
    s_running = false;
}

bool captive_dns_is_running(void)
{
    return s_running;
}
