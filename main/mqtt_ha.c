#include "mqtt_ha.h"
#include "app_config.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>
#include "cJSON.h"
#include "esp_log.h"
#include "esp_system.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "mqtt_client.h"

static const char *TAG = "MQTT-HA";

static esp_mqtt_client_handle_t s_client;
static bool s_connected;
static char s_restart_topic[64];

static void sanitize_id(const char *in, char *out, size_t cap)
{
    size_t j = 0;
    for (size_t i = 0; in && in[i] && j + 1 < cap; i++) {
        unsigned char c = (unsigned char)in[i];
        if (isalnum(c)) out[j++] = (char)tolower(c);
        else if (c == '_' || c == '-') out[j++] = (char)c;
    }
    out[j] = '\0';
}

static void publish_bridge_diag_states(void)
{
    if (!s_connected || !s_client) return;
    bridge_net_cfg_t *net = app_config_net();
    char topic[80], val[24];

    snprintf(topic, sizeof(topic), "%s/bridge/free_heap", net->mqtt_prefix);
    snprintf(val, sizeof(val), "%.1f", (float)esp_get_free_heap_size() / 1024.0f);
    esp_mqtt_client_publish(s_client, topic, val, 0, 0, 1);

    wifi_ap_record_t ap;
    if (esp_wifi_sta_get_ap_info(&ap) == ESP_OK) {
        snprintf(topic, sizeof(topic), "%s/bridge/rssi", net->mqtt_prefix);
        snprintf(val, sizeof(val), "%d", ap.rssi);
        esp_mqtt_client_publish(s_client, topic, val, 0, 0, 1);
    }
}

static void add_bridge_device_obj(cJSON *root)
{
    cJSON *dev = cJSON_AddObjectToObject(root, "device");
    cJSON *ids = cJSON_AddArrayToObject(dev, "identifiers");
    cJSON_AddItemToArray(ids, cJSON_CreateString("fp2br_bridge_s3"));
    cJSON_AddStringToObject(dev, "name", "FP2 MIoT Bridge");
    cJSON_AddStringToObject(dev, "manufacturer", "DIY (ESP32-S3)");
    cJSON_AddStringToObject(dev, "model", "FP2 -> MIoT & HA Bridge");
}

static void publish_bridge_discovery(void)
{
    if (!s_connected || !s_client) return;
    bridge_net_cfg_t *net = app_config_net();
    char avail_topic[64], stat_t[80], disc_t[128];
    snprintf(avail_topic, sizeof(avail_topic), "%s/status", net->mqtt_prefix);

    /* 1. Free Heap (KB) */
    {
        cJSON *root = cJSON_CreateObject();
        snprintf(stat_t, sizeof(stat_t), "%s/bridge/free_heap", net->mqtt_prefix);
        snprintf(disc_t, sizeof(disc_t), "%s/sensor/fp2br_bridge_heap/config", net->ha_disc_prefix);
        cJSON_AddStringToObject(root, "name", "Free Memory");
        cJSON_AddStringToObject(root, "unique_id", "fp2br_bridge_heap");
        cJSON_AddStringToObject(root, "state_topic", stat_t);
        cJSON_AddStringToObject(root, "availability_topic", avail_topic);
        cJSON_AddStringToObject(root, "unit_of_measurement", "KB");
        cJSON_AddStringToObject(root, "state_class", "measurement");
        cJSON_AddStringToObject(root, "entity_category", "diagnostic");
        cJSON_AddStringToObject(root, "icon", "mdi:memory");
        add_bridge_device_obj(root);
        char *p = cJSON_PrintUnformatted(root);
        if (p) { esp_mqtt_client_publish(s_client, disc_t, p, 0, 1, 1); free(p); }
        cJSON_Delete(root);
    }

    /* 2. Wi-Fi Signal RSSI (dBm) */
    {
        cJSON *root = cJSON_CreateObject();
        snprintf(stat_t, sizeof(stat_t), "%s/bridge/rssi", net->mqtt_prefix);
        snprintf(disc_t, sizeof(disc_t), "%s/sensor/fp2br_bridge_rssi/config", net->ha_disc_prefix);
        cJSON_AddStringToObject(root, "name", "Wi-Fi Signal");
        cJSON_AddStringToObject(root, "unique_id", "fp2br_bridge_rssi");
        cJSON_AddStringToObject(root, "state_topic", stat_t);
        cJSON_AddStringToObject(root, "availability_topic", avail_topic);
        cJSON_AddStringToObject(root, "device_class", "signal_strength");
        cJSON_AddStringToObject(root, "unit_of_measurement", "dBm");
        cJSON_AddStringToObject(root, "state_class", "measurement");
        cJSON_AddStringToObject(root, "entity_category", "diagnostic");
        add_bridge_device_obj(root);
        char *p = cJSON_PrintUnformatted(root);
        if (p) { esp_mqtt_client_publish(s_client, disc_t, p, 0, 1, 1); free(p); }
        cJSON_Delete(root);
    }

    /* 3. Restart Button */
    {
        cJSON *root = cJSON_CreateObject();
        snprintf(disc_t, sizeof(disc_t), "%s/button/fp2br_bridge_restart/config", net->ha_disc_prefix);
        cJSON_AddStringToObject(root, "name", "Restart");
        cJSON_AddStringToObject(root, "unique_id", "fp2br_bridge_restart");
        cJSON_AddStringToObject(root, "command_topic", s_restart_topic);
        cJSON_AddStringToObject(root, "payload_press", "PRESS");
        cJSON_AddStringToObject(root, "availability_topic", avail_topic);
        cJSON_AddStringToObject(root, "device_class", "restart");
        cJSON_AddStringToObject(root, "entity_category", "config");
        add_bridge_device_obj(root);
        char *p = cJSON_PrintUnformatted(root);
        if (p) { esp_mqtt_client_publish(s_client, disc_t, p, 0, 1, 1); free(p); }
        cJSON_Delete(root);
    }

    publish_bridge_diag_states();
}

static void publish_all_discovery(void)
{
    publish_bridge_discovery();
    for (int i = 0; i < MAX_FP2_DEVICES; i++) {
        fp2_device_t *d = app_config_fp2(i);
        if (d && d->used && d->paired) {
            mqtt_ha_publish_fp2_discovery(i);
        }
    }
}

static void diag_task(void *arg)
{
    (void)arg;
    for (;;) {
        vTaskDelay(pdMS_TO_TICKS(30000));
        if (s_connected) publish_bridge_diag_states();
    }
}

static void mqtt_event_handler(void *handler_args, esp_event_base_t base,
                               int32_t event_id, void *event_data)
{
    (void)handler_args; (void)base;
    esp_mqtt_event_handle_t ev = (esp_mqtt_event_handle_t)event_data;
    bridge_net_cfg_t *net = app_config_net();

    switch (event_id) {
    case MQTT_EVENT_CONNECTED: {
        s_connected = true;
        ESP_LOGI(TAG, "MQTT connected");
        char avail_topic[64];
        snprintf(avail_topic, sizeof(avail_topic), "%s/status", net->mqtt_prefix);
        esp_mqtt_client_publish(s_client, avail_topic, "online", 0, 1, 1);
        esp_mqtt_client_subscribe(s_client, s_restart_topic, 1);
        publish_all_discovery();
        break;
    }
    case MQTT_EVENT_DISCONNECTED:
        s_connected = false;
        ESP_LOGW(TAG, "MQTT disconnected");
        break;
    case MQTT_EVENT_DATA:
        if (ev->topic && ev->topic_len == (int)strlen(s_restart_topic) &&
            strncmp(ev->topic, s_restart_topic, (size_t)ev->topic_len) == 0) {
            ESP_LOGW(TAG, "Restart requested from HA MQTT button, rebooting...");
            vTaskDelay(pdMS_TO_TICKS(300));
            esp_restart();
        }
        break;
    case MQTT_EVENT_ERROR:
        ESP_LOGW(TAG, "MQTT error type=%d", ev->error_handle ? ev->error_handle->error_type : -1);
        break;
    default:
        break;
    }
}

void mqtt_ha_init(void)
{
    bridge_net_cfg_t *net = app_config_net();
    if (!net->mqtt_host[0]) {
        ESP_LOGI(TAG, "MQTT host not configured, skipping MQTT init");
        return;
    }

    const char *host = net->mqtt_host;
    if (strncasecmp(host, "mqtt://", 7) == 0) host += 7;
    uint16_t port = net->mqtt_port ? net->mqtt_port : 1883;

    static char s_uri[96];
    static char s_lwt_topic[64];
    snprintf(s_uri, sizeof(s_uri), "mqtt://%s:%u", host, (unsigned)port);
    snprintf(s_lwt_topic, sizeof(s_lwt_topic), "%s/status", net->mqtt_prefix);
    snprintf(s_restart_topic, sizeof(s_restart_topic), "%s/bridge/restart/set", net->mqtt_prefix);

    ESP_LOGI(TAG, "Connecting MQTT broker: %s", s_uri);

    esp_mqtt_client_config_t cfg = {
        .broker.address.uri = s_uri,
        .credentials.username = net->mqtt_user[0] ? net->mqtt_user : NULL,
        .credentials.authentication.password = net->mqtt_pass[0] ? net->mqtt_pass : NULL,
        .session.last_will = {
            .topic = s_lwt_topic,
            .msg = "offline",
            .msg_len = 7,
            .qos = 1,
            .retain = 1,
        },
    };

    s_client = esp_mqtt_client_init(&cfg);
    if (!s_client) {
        ESP_LOGE(TAG, "esp_mqtt_client_init failed");
        return;
    }
    esp_mqtt_client_register_event(s_client, ESP_EVENT_ANY_ID, mqtt_event_handler, NULL);
    esp_mqtt_client_start(s_client);
    xTaskCreate(diag_task, "mqtt_diag", 3072, NULL, 2, NULL);
}

bool mqtt_ha_is_connected(void)
{
    return s_connected;
}

void mqtt_ha_publish_fp2_discovery(int fp2_idx)
{
    if (!s_connected || !s_client) return;
    fp2_device_t *d = app_config_fp2(fp2_idx);
    if (!d || !d->used || !d->paired) return;

    bridge_net_cfg_t *net = app_config_net();
    char sid[32];
    sanitize_id(d->hap_id[0] ? d->hap_id : d->name, sid, sizeof(sid));

    char avail_topic[64];
    snprintf(avail_topic, sizeof(avail_topic), "%s/status", net->mqtt_prefix);

    /* 1. Illuminance Sensor */
    if (d->lux_iid > 0) {
        cJSON *root = cJSON_CreateObject();
        char uid[64], stat_t[96], disc_t[128], dev_id[48];
        snprintf(uid, sizeof(uid), "fp2br_%s_lux", sid);
        snprintf(stat_t, sizeof(stat_t), "%s/%s/lux", net->mqtt_prefix, sid);
        snprintf(disc_t, sizeof(disc_t), "%s/sensor/%s/config", net->ha_disc_prefix, uid);
        snprintf(dev_id, sizeof(dev_id), "fp2br_%s", sid);

        cJSON_AddStringToObject(root, "name", "Illuminance");
        cJSON_AddStringToObject(root, "unique_id", uid);
        cJSON_AddStringToObject(root, "state_topic", stat_t);
        cJSON_AddStringToObject(root, "availability_topic", avail_topic);
        cJSON_AddStringToObject(root, "device_class", "illuminance");
        cJSON_AddStringToObject(root, "unit_of_measurement", "lx");
        cJSON_AddStringToObject(root, "state_class", "measurement");

        cJSON *dev = cJSON_AddObjectToObject(root, "device");
        cJSON *ids = cJSON_AddArrayToObject(dev, "identifiers");
        cJSON_AddItemToArray(ids, cJSON_CreateString(dev_id));
        cJSON_AddStringToObject(dev, "name", d->name);
        cJSON_AddStringToObject(dev, "manufacturer", "Aqara (ESP32-S3 Bridge)");
        cJSON_AddStringToObject(dev, "model", "FP2 Presence Sensor");

        char *payload = cJSON_PrintUnformatted(root);
        if (payload) {
            esp_mqtt_client_publish(s_client, disc_t, payload, 0, 1, 1);
            free(payload);
        }
        cJSON_Delete(root);
        mqtt_ha_publish_fp2_lux(fp2_idx, d->lux);
    }

    /* 2. Each Zone Occupancy Binary Sensor */
    for (int i = 0; i < MAX_ZONES; i++) {
        zone_slot_t *z = app_config_zone(i);
        if (!z || !z->used || z->fp2_idx != fp2_idx) continue;

        cJSON *root = cJSON_CreateObject();
        char uid[64], stat_t[96], disc_t[128], dev_id[48];
        snprintf(uid, sizeof(uid), "fp2br_%s_z%u_%u", sid, z->aid, z->iid);
        snprintf(stat_t, sizeof(stat_t), "%s/%s/zone_%u_%u", net->mqtt_prefix, sid, z->aid, z->iid);
        snprintf(disc_t, sizeof(disc_t), "%s/binary_sensor/%s/config", net->ha_disc_prefix, uid);
        snprintf(dev_id, sizeof(dev_id), "fp2br_%s", sid);

        cJSON_AddStringToObject(root, "name", z->name);
        cJSON_AddStringToObject(root, "unique_id", uid);
        cJSON_AddStringToObject(root, "state_topic", stat_t);
        cJSON_AddStringToObject(root, "availability_topic", avail_topic);
        cJSON_AddStringToObject(root, "device_class", "occupancy");
        cJSON_AddStringToObject(root, "payload_on", "ON");
        cJSON_AddStringToObject(root, "payload_off", "OFF");

        cJSON *dev = cJSON_AddObjectToObject(root, "device");
        cJSON *ids = cJSON_AddArrayToObject(dev, "identifiers");
        cJSON_AddItemToArray(ids, cJSON_CreateString(dev_id));
        cJSON_AddStringToObject(dev, "name", d->name);
        cJSON_AddStringToObject(dev, "manufacturer", "Aqara (ESP32-S3 Bridge)");
        cJSON_AddStringToObject(dev, "model", "FP2 Presence Sensor");

        char *payload = cJSON_PrintUnformatted(root);
        if (payload) {
            esp_mqtt_client_publish(s_client, disc_t, payload, 0, 1, 1);
            free(payload);
        }
        cJSON_Delete(root);
        mqtt_ha_publish_zone_state(i, z->occupied);
    }
}

void mqtt_ha_publish_zone_state(int zone_idx, uint8_t occupied)
{
    if (!s_connected || !s_client) return;
    zone_slot_t *z = app_config_zone(zone_idx);
    if (!z || !z->used) return;
    fp2_device_t *d = app_config_fp2(z->fp2_idx);
    if (!d || !d->used) return;

    bridge_net_cfg_t *net = app_config_net();
    char sid[32], stat_t[96];
    sanitize_id(d->hap_id[0] ? d->hap_id : d->name, sid, sizeof(sid));
    snprintf(stat_t, sizeof(stat_t), "%s/%s/zone_%u_%u", net->mqtt_prefix, sid, z->aid, z->iid);
    esp_mqtt_client_publish(s_client, stat_t, occupied ? "ON" : "OFF", 0, 0, 1);
}

void mqtt_ha_publish_fp2_lux(int fp2_idx, float lux)
{
    if (!s_connected || !s_client) return;
    fp2_device_t *d = app_config_fp2(fp2_idx);
    if (!d || !d->used) return;

    bridge_net_cfg_t *net = app_config_net();
    char sid[32], stat_t[96], val[24];
    sanitize_id(d->hap_id[0] ? d->hap_id : d->name, sid, sizeof(sid));
    snprintf(stat_t, sizeof(stat_t), "%s/%s/lux", net->mqtt_prefix, sid);
    snprintf(val, sizeof(val), "%.1f", lux);
    esp_mqtt_client_publish(s_client, stat_t, val, 0, 0, 1);
}
