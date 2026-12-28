#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "driver/gpio.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_sntp.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/event_groups.h"
#include "nvs_flash.h"

#include "app_config.h"
#include "captive_dns.h"
#include "hap_bridge.h"
#include "hap_controller.h"
#include "log_ring.h"
#include "miot_multi_occ.h"
#include "mqtt_ha.h"
#include "web_ui.h"

static const char *TAG = "MAIN";
static EventGroupHandle_t s_wifi_eg;
static float s_last_miot_lux[MAX_FP2_DEVICES];

#define WIFI_GOT_IP_BIT BIT0
#if CONFIG_IDF_TARGET_ESP32C3
#define BOOT_BTN_GPIO   GPIO_NUM_9
#else
#define BOOT_BTN_GPIO   GPIO_NUM_0
#endif

static void boot_btn_task(void *arg)
{
    (void)arg;
    gpio_config_t io = {
        .pin_bit_mask = 1ULL << BOOT_BTN_GPIO,
        .mode = GPIO_MODE_INPUT,
        .pull_up_en = GPIO_PULLUP_ENABLE,
    };
    gpio_config(&io);

    for (;;) {
        if (gpio_get_level(BOOT_BTN_GPIO) == 0) {
            int held_ms = 0;
            while (gpio_get_level(BOOT_BTN_GPIO) == 0) {
                vTaskDelay(pdMS_TO_TICKS(50));
                held_ms += 50;
                if (held_ms == 5000) {
                    ESP_LOGW(TAG, "BOOT held 5s -> release now to reset Wi-Fi & open AP, or hold 10s for factory reset");
                }
                if (held_ms >= 10000) {
                    ESP_LOGW(TAG, "BOOT held 10s -> FACTORY RESET (erasing NVS)...");
                    nvs_flash_erase();
                    vTaskDelay(pdMS_TO_TICKS(200));
                    esp_restart();
                }
            }
            if (held_ms >= 5000) {
                ESP_LOGW(TAG, "Resetting Wi-Fi credentials (keeping FP2 & Mi Home pairings) -> rebooting into AP mode...");
                bridge_net_cfg_t *net = app_config_net();
                net->wifi_ssid[0] = '\0';
                net->wifi_pass[0] = '\0';
                app_config_save_net();
                vTaskDelay(pdMS_TO_TICKS(200));
                esp_restart();
            }
        }
        vTaskDelay(pdMS_TO_TICKS(50));
    }
}

static void wifi_event_handler(void *arg, esp_event_base_t base,
                               int32_t id, void *data)
{
    (void)arg;
    if (base == WIFI_EVENT && id == WIFI_EVENT_STA_START) {
        esp_wifi_connect();
    } else if (base == WIFI_EVENT && id == WIFI_EVENT_STA_DISCONNECTED) {
        ESP_LOGW(TAG, "Wi-Fi disconnected, retrying...");
        esp_wifi_connect();
    } else if (base == IP_EVENT && id == IP_EVENT_STA_GOT_IP) {
        ip_event_got_ip_t *ev = (ip_event_got_ip_t *)data;
        ESP_LOGI(TAG, "Wi-Fi connected! IP=" IPSTR "  (Web UI: http://" IPSTR "/)",
                 IP2STR(&ev->ip_info.ip), IP2STR(&ev->ip_info.ip));
        xEventGroupSetBits(s_wifi_eg, WIFI_GOT_IP_BIT);
    }
}

static void start_wifi(void)
{
    s_wifi_eg = xEventGroupCreate();
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());

    esp_netif_t *sta_netif = esp_netif_create_default_wifi_sta();
    esp_netif_set_hostname(sta_netif, "fp2-miot-bridge");
    esp_netif_create_default_wifi_ap();

    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&cfg));

    ESP_ERROR_CHECK(esp_event_handler_register(WIFI_EVENT, ESP_EVENT_ANY_ID, &wifi_event_handler, NULL));
    ESP_ERROR_CHECK(esp_event_handler_register(IP_EVENT, IP_EVENT_STA_GOT_IP, &wifi_event_handler, NULL));

    bridge_net_cfg_t *net = app_config_net();
    if (net->wifi_ssid[0]) {
        wifi_config_t sta = {0};
        snprintf((char *)sta.sta.ssid, sizeof(sta.sta.ssid), "%.31s", net->wifi_ssid);
        snprintf((char *)sta.sta.password, sizeof(sta.sta.password), "%.63s", net->wifi_pass);
        sta.sta.threshold.authmode = net->wifi_pass[0] ? WIFI_AUTH_WPA2_PSK : WIFI_AUTH_OPEN;

        ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
        ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &sta));
        ESP_ERROR_CHECK(esp_wifi_start());

        EventBits_t bits = xEventGroupWaitBits(s_wifi_eg, WIFI_GOT_IP_BIT, pdFALSE, pdTRUE,
                                               pdMS_TO_TICKS(15000));
        if (!(bits & WIFI_GOT_IP_BIT)) {
            ESP_LOGW(TAG, "STA connect timeout, enabling fallback AP 'FP2-MIoT-Bridge'");
            wifi_config_t ap = {
                .ap = {
                    .ssid = "FP2-MIoT-Bridge",
                    .ssid_len = 15,
                    .channel = 6,
                    .max_connection = 4,
                    .authmode = WIFI_AUTH_OPEN,
                },
            };
            ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_APSTA));
            ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_AP, &ap));
            captive_dns_start();
        }
    } else {
        ESP_LOGI(TAG, "No Wi-Fi configured -> starting Captive Portal AP 'FP2-MIoT-Bridge' (http://192.168.4.1)");
        wifi_config_t ap = {
            .ap = {
                .ssid = "FP2-MIoT-Bridge",
                .ssid_len = 15,
                .channel = 6,
                .max_connection = 4,
                .authmode = WIFI_AUTH_OPEN,
            },
        };
        /* APSTA mode allows /api/wifi_scan while serving the Captive Portal AP */
        ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_APSTA));
        ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_AP, &ap));
        ESP_ERROR_CHECK(esp_wifi_start());
        captive_dns_start();
    }
}

/* ---------------- HAP Controller -> MIoT BLE + HA MQTT Bridge Callbacks ---------------- */
static void on_fp2_ready(int fp2_idx)
{
    ESP_LOGI(TAG, "FP2[%d] online & synced", fp2_idx);
    mqtt_ha_publish_fp2_discovery(fp2_idx);
    hap_bridge_refresh_config();
    fp2_device_t *d = app_config_fp2(fp2_idx);
    if (d) s_last_miot_lux[fp2_idx] = d->lux;
    for (int i = 0; i < MAX_ZONES; i++) {
        zone_slot_t *z = app_config_zone(i);
        if (z && z->used && z->fp2_idx == fp2_idx) {
            miot_multi_occ_notify_state(i, z->occupied);
            miot_multi_occ_notify_lux(i, z->lux);
        }
    }
}

static void on_fp2_disconnected(int fp2_idx)
{
    ESP_LOGW(TAG, "FP2[%d] disconnected", fp2_idx);
}

static void on_zone_occupancy(int zone_idx, uint8_t occupied)
{
    miot_multi_occ_notify_state(zone_idx, occupied);
    mqtt_ha_publish_zone_state(zone_idx, occupied);
    hap_bridge_notify_zone(zone_idx, occupied);
}

static void on_fp2_lux(int fp2_idx, float lux)
{
    mqtt_ha_publish_fp2_lux(fp2_idx, lux);
    hap_bridge_notify_lux(fp2_idx, lux);

    float prev = s_last_miot_lux[fp2_idx];
    if (fabsf(lux - prev) >= 0.5f) {
        s_last_miot_lux[fp2_idx] = lux;
        for (int i = 0; i < MAX_ZONES; i++) {
            zone_slot_t *z = app_config_zone(i);
            if (z && z->used && z->fp2_idx == fp2_idx && z->miot_enabled && z->miot_bound) {
                miot_multi_occ_notify_lux(i, lux);
            }
        }
    }
}

void app_main(void)
{
    log_ring_init();

    esp_err_t err = nvs_flash_init();
    if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        nvs_flash_erase();
        ESP_ERROR_CHECK(nvs_flash_init());
    }

    app_config_init();
    xTaskCreate(boot_btn_task, "boot_btn", 3072, NULL, 3, NULL);
    start_wifi();

    /* Local SNTP sync (CST-8) for millisecond wall-clock latency measurement */
    setenv("TZ", "CST-8", 1);
    tzset();
    esp_sntp_setoperatingmode(ESP_SNTP_OPMODE_POLL);
    esp_sntp_set_sync_mode(SNTP_SYNC_MODE_IMMED);
    esp_sntp_setservername(0, "ntp.aliyun.com");
    esp_sntp_setservername(1, "ntp.tencent.com");
    esp_sntp_setservername(2, "pool.ntp.org");
    esp_sntp_init();

    web_ui_init();
    miot_multi_occ_init();
    mqtt_ha_init();

    hap_ctrl_callbacks_t cbs = {
        .on_fp2_ready        = on_fp2_ready,
        .on_fp2_disconnected = on_fp2_disconnected,
        .on_zone_occupancy   = on_zone_occupancy,
        .on_fp2_lux          = on_fp2_lux,
    };
    hap_controller_init(&cbs);
    hap_bridge_init();

    ESP_LOGI(TAG, "=== FP2 -> MIoT Presence & HomeKit & HA MQTT Bridge Ready ===");
}
