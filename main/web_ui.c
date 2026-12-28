#include "web_ui.h"
#include "app_config.h"
#include "captive_dns.h"
#include "hap_bridge.h"
#include "hap_controller.h"
#include "log_ring.h"
#include "miot_multi_occ.h"
#include "mqtt_ha.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "cJSON.h"
#include "esp_http_server.h"
#include "esp_log.h"
#include "esp_ota_ops.h"
#include "esp_system.h"
#include "esp_wifi.h"

static const char *TAG = "WEB-UI";

extern const uint8_t index_html_start[] asm("_binary_index_html_start");
extern const uint8_t index_html_end[]   asm("_binary_index_html_end");
extern const uint8_t qr_js_start[]      asm("_binary_qr_js_start");
extern const uint8_t qr_js_end[]        asm("_binary_qr_js_end");

static char *read_post_body(httpd_req_t *req)
{
    int len = req->content_len;
    if (len <= 0 || len > 2048) return NULL;
    char *buf = malloc((size_t)len + 1);
    if (!buf) return NULL;
    int got = 0;
    while (got < len) {
        int r = httpd_req_recv(req, buf + got, (size_t)(len - got));
        if (r <= 0) { free(buf); return NULL; }
        got += r;
    }
    buf[len] = '\0';
    return buf;
}

static esp_err_t send_json(httpd_req_t *req, cJSON *root)
{
    char *s = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);
    if (!s) return httpd_resp_send_500(req);
    httpd_resp_set_type(req, "application/json");
    esp_err_t err = httpd_resp_sendstr(req, s);
    free(s);
    return err;
}

static esp_err_t h_favicon(httpd_req_t *req)
{
    httpd_resp_set_status(req, "204 No Content");
    return httpd_resp_send(req, NULL, 0);
}

static esp_err_t h_index(httpd_req_t *req)
{
    httpd_resp_set_type(req, "text/html; charset=utf-8");
    size_t len = (size_t)(index_html_end - index_html_start);
    if (len > 0 && index_html_start[len - 1] == '\0') len--;
    return httpd_resp_send(req, (const char *)index_html_start, (ssize_t)len);
}

static esp_err_t h_qr_js(httpd_req_t *req)
{
    httpd_resp_set_type(req, "application/javascript; charset=utf-8");
    httpd_resp_set_hdr(req, "Cache-Control", "public, max-age=86400");
    size_t len = (size_t)(qr_js_end - qr_js_start);
    if (len > 0 && qr_js_start[len - 1] == '\0') len--;
    return httpd_resp_send(req, (const char *)qr_js_start, (ssize_t)len);
}

static esp_err_t h_captive_404(httpd_req_t *req, httpd_err_code_t err)
{
    (void)err;
    if (captive_dns_is_running() && strncmp(req->uri, "/api/", 5) != 0) {
        httpd_resp_set_status(req, "302 Found");
        httpd_resp_set_hdr(req, "Location", "http://192.168.4.1/");
        return httpd_resp_send(req, NULL, 0);
    }
    httpd_resp_send_err(req, HTTPD_404_NOT_FOUND, "Not Found");
    return ESP_OK;
}

static esp_err_t h_status(httpd_req_t *req)
{
    cJSON *root = cJSON_CreateObject();
    cJSON_AddBoolToObject(root, "mqtt_ok", mqtt_ha_is_connected());
    cJSON_AddNumberToObject(root, "free_heap", (double)esp_get_free_heap_size());
    wifi_ap_record_t ap;
    cJSON_AddNumberToObject(root, "rssi", (esp_wifi_sta_get_ap_info(&ap) == ESP_OK) ? ap.rssi : 0);
    cJSON_AddNumberToObject(root, "pair_zone", miot_multi_occ_pairing_zone());
    cJSON_AddBoolToObject(root, "sync_mode", miot_multi_occ_is_sync_mode());
    const esp_partition_t *running = esp_ota_get_running_partition();
    cJSON_AddStringToObject(root, "ota_part", running ? running->label : "?");
    cJSON_AddNumberToObject(root, "max_fp2", MAX_FP2_DEVICES);
    cJSON_AddNumberToObject(root, "max_zones", MAX_ZONES);

    bridge_net_cfg_t *net = app_config_net();
    cJSON *nj = cJSON_AddObjectToObject(root, "net");
    cJSON_AddStringToObject(nj, "wifi_ssid", net->wifi_ssid);
    cJSON_AddStringToObject(nj, "mqtt_host", net->mqtt_host);
    cJSON_AddNumberToObject(nj, "mqtt_port", net->mqtt_port ? net->mqtt_port : 1883);
    cJSON_AddStringToObject(nj, "mqtt_user", net->mqtt_user);
    cJSON_AddStringToObject(nj, "mqtt_prefix", net->mqtt_prefix);

    cJSON *hk = cJSON_AddObjectToObject(root, "hk");
    cJSON_AddStringToObject(hk, "pin", hap_bridge_get_pin());
    cJSON_AddStringToObject(hk, "id", hap_bridge_get_id());
    cJSON_AddNumberToObject(hk, "paired", hap_bridge_paired_count());
    char setup_uri[32];
    hap_bridge_get_setup_uri(setup_uri, sizeof(setup_uri));
    cJSON_AddStringToObject(hk, "setup_uri", setup_uri);

    cJSON *fp2_arr = cJSON_AddArrayToObject(root, "fp2");
    for (int i = 0; i < MAX_FP2_DEVICES; i++) {
        fp2_device_t *d = app_config_fp2(i);
        if (!d || !d->used) continue;
        cJSON *o = cJSON_CreateObject();
        cJSON_AddNumberToObject(o, "idx", i);
        cJSON_AddStringToObject(o, "name", d->name);
        cJSON_AddStringToObject(o, "ip", d->ip);
        cJSON_AddNumberToObject(o, "port", d->port);
        cJSON_AddStringToObject(o, "hap_id", d->hap_id);
        cJSON_AddBoolToObject(o, "connected", d->connected);
        cJSON_AddNumberToObject(o, "lux", d->lux);
        cJSON_AddStringToObject(o, "last_err", d->last_err);
        cJSON_AddItemToArray(fp2_arr, o);
    }

    cJSON *z_arr = cJSON_AddArrayToObject(root, "zones");
    for (int i = 0; i < MAX_ZONES; i++) {
        zone_slot_t *z = app_config_zone(i);
        if (!z || !z->used) continue;
        cJSON *o = cJSON_CreateObject();
        cJSON_AddNumberToObject(o, "idx", i);
        cJSON_AddNumberToObject(o, "fp2_idx", z->fp2_idx);
        cJSON_AddStringToObject(o, "name", z->name);
        cJSON_AddBoolToObject(o, "occupied", z->occupied != 0);
        cJSON_AddNumberToObject(o, "lux", z->lux);
        cJSON_AddBoolToObject(o, "miot_enabled", z->miot_enabled);
        cJSON_AddBoolToObject(o, "miot_bound", z->miot_bound);
        char mac_s[20];
        snprintf(mac_s, sizeof(mac_s), "%02X:%02X:%02X:%02X:%02X:%02X",
                 z->miot_mac_air[5], z->miot_mac_air[4], z->miot_mac_air[3],
                 z->miot_mac_air[2], z->miot_mac_air[1], z->miot_mac_air[0]);
        cJSON_AddStringToObject(o, "mac", mac_s);
        cJSON_AddItemToArray(z_arr, o);
    }
    return send_json(req, root);
}

static esp_err_t h_wifi_scan(httpd_req_t *req)
{
    cJSON *root = cJSON_CreateObject();
    cJSON *arr  = cJSON_AddArrayToObject(root, "items");

    wifi_scan_config_t scfg = { .show_hidden = false };
    if (esp_wifi_scan_start(&scfg, true) == ESP_OK) {
        uint16_t ap_num = 16;
        wifi_ap_record_t *recs = calloc(ap_num, sizeof(wifi_ap_record_t));
        if (recs && esp_wifi_scan_get_ap_records(&ap_num, recs) == ESP_OK) {
            for (uint16_t i = 0; i < ap_num; i++) {
                const char *s = (const char *)recs[i].ssid;
                if (!s[0]) continue;
                /* Deduplicate SSID */
                bool dup = false;
                for (uint16_t j = 0; j < i; j++) {
                    if (strcmp((const char *)recs[j].ssid, s) == 0) { dup = true; break; }
                }
                if (dup) continue;
                cJSON *o = cJSON_CreateObject();
                cJSON_AddStringToObject(o, "ssid", s);
                cJSON_AddNumberToObject(o, "rssi", recs[i].rssi);
                cJSON_AddItemToArray(arr, o);
            }
        }
        free(recs);
    }
    return send_json(req, root);
}

static esp_err_t h_net(httpd_req_t *req)
{
    char *body = read_post_body(req);
    if (!body) return httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "bad body");
    cJSON *j = cJSON_Parse(body);
    free(body);
    if (!j) return httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "bad json");

    bridge_net_cfg_t *net = app_config_net();
    cJSON *v;
    if ((v = cJSON_GetObjectItem(j, "wifi_ssid")) && cJSON_IsString(v) && v->valuestring[0])
        snprintf(net->wifi_ssid, sizeof(net->wifi_ssid), "%.32s", v->valuestring);
    if ((v = cJSON_GetObjectItem(j, "wifi_pass")) && cJSON_IsString(v) && v->valuestring[0])
        snprintf(net->wifi_pass, sizeof(net->wifi_pass), "%.64s", v->valuestring);
    if ((v = cJSON_GetObjectItem(j, "mqtt_host")) && cJSON_IsString(v))
        snprintf(net->mqtt_host, sizeof(net->mqtt_host), "%.63s", v->valuestring);
    if ((v = cJSON_GetObjectItem(j, "mqtt_port")) && cJSON_IsNumber(v) && v->valueint > 0 && v->valueint <= 65535)
        net->mqtt_port = (uint16_t)v->valueint;
    if ((v = cJSON_GetObjectItem(j, "mqtt_user")) && cJSON_IsString(v))
        snprintf(net->mqtt_user, sizeof(net->mqtt_user), "%.32s", v->valuestring);
    if ((v = cJSON_GetObjectItem(j, "mqtt_pass")) && cJSON_IsString(v) && v->valuestring[0])
        snprintf(net->mqtt_pass, sizeof(net->mqtt_pass), "%.64s", v->valuestring);
    if ((v = cJSON_GetObjectItem(j, "mqtt_prefix")) && cJSON_IsString(v) && v->valuestring[0])
        snprintf(net->mqtt_prefix, sizeof(net->mqtt_prefix), "%.31s", v->valuestring);
    cJSON_Delete(j);

    app_config_save_net();
    cJSON *resp = cJSON_CreateObject();
    cJSON_AddBoolToObject(resp, "ok", true);
    send_json(req, resp);
    vTaskDelay(pdMS_TO_TICKS(500));
    esp_restart();
    return ESP_OK;
}

static esp_err_t h_scan(httpd_req_t *req)
{
    hap_discovered_t items[MAX_DISCOVERED_HAP];
    int n = hap_controller_scan(items, MAX_DISCOVERED_HAP);
    cJSON *root = cJSON_CreateObject();
    cJSON *arr = cJSON_AddArrayToObject(root, "items");
    for (int i = 0; i < n; i++) {
        cJSON *o = cJSON_CreateObject();
        cJSON_AddStringToObject(o, "name", items[i].name);
        cJSON_AddStringToObject(o, "ip", items[i].ip);
        cJSON_AddNumberToObject(o, "port", items[i].port);
        cJSON_AddStringToObject(o, "hap_id", items[i].hap_id);
        cJSON_AddBoolToObject(o, "unpaired", items[i].unpaired);
        cJSON_AddItemToArray(arr, o);
    }
    return send_json(req, root);
}

static esp_err_t h_pair_fp2(httpd_req_t *req)
{
    char *body = read_post_body(req);
    if (!body) return httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "bad body");
    cJSON *j = cJSON_Parse(body);
    free(body);
    if (!j) return httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "bad json");

    const char *ip     = cJSON_GetStringValue(cJSON_GetObjectItem(j, "ip"));
    const char *hap_id = cJSON_GetStringValue(cJSON_GetObjectItem(j, "hap_id"));
    const char *name   = cJSON_GetStringValue(cJSON_GetObjectItem(j, "name"));
    const char *pin    = cJSON_GetStringValue(cJSON_GetObjectItem(j, "pin"));
    cJSON *port_j      = cJSON_GetObjectItem(j, "port");
    uint16_t port      = cJSON_IsNumber(port_j) ? (uint16_t)port_j->valueint : 0;

    char err_msg[96] = {0};
    int idx = -1;
    if (ip && port && pin) {
        idx = hap_controller_pair(ip, port, hap_id ? hap_id : "", name ? name : "FP2",
                                  pin, err_msg, sizeof(err_msg));
    } else {
        snprintf(err_msg, sizeof(err_msg), "missing ip/port/pin");
    }
    cJSON_Delete(j);

    cJSON *resp = cJSON_CreateObject();
    cJSON_AddBoolToObject(resp, "ok", idx >= 0);
    cJSON_AddNumberToObject(resp, "idx", idx);
    if (idx < 0) cJSON_AddStringToObject(resp, "err", err_msg);
    return send_json(req, resp);
}

static esp_err_t h_rename_fp2(httpd_req_t *req)
{
    char *body = read_post_body(req);
    if (!body) return httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "bad body");
    cJSON *j = cJSON_Parse(body);
    free(body);
    if (!j) return httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "bad json");

    cJSON *idx_j  = cJSON_GetObjectItem(j, "idx");
    const char *n = cJSON_GetStringValue(cJSON_GetObjectItem(j, "name"));
    if (cJSON_IsNumber(idx_j) && n && n[0]) {
        int idx = idx_j->valueint;
        app_config_lock();
        fp2_device_t *d = app_config_fp2(idx);
        if (d && d->used) {
            snprintf(d->name, sizeof(d->name), "%.39s", n);
            app_config_save_fp2(idx);
        }
        app_config_unlock();
        mqtt_ha_publish_fp2_discovery(idx);
        hap_bridge_refresh_config();
    }
    cJSON_Delete(j);
    cJSON *resp = cJSON_CreateObject();
    cJSON_AddBoolToObject(resp, "ok", true);
    return send_json(req, resp);
}

static esp_err_t h_rename_zone(httpd_req_t *req)
{
    char *body = read_post_body(req);
    if (!body) return httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "bad body");
    cJSON *j = cJSON_Parse(body);
    free(body);
    if (!j) return httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "bad json");

    cJSON *idx_j  = cJSON_GetObjectItem(j, "idx");
    const char *n = cJSON_GetStringValue(cJSON_GetObjectItem(j, "name"));
    if (cJSON_IsNumber(idx_j) && n && n[0]) {
        int idx = idx_j->valueint;
        int fp2_idx = -1;
        app_config_lock();
        zone_slot_t *z = app_config_zone(idx);
        if (z && z->used) {
            snprintf(z->name, sizeof(z->name), "%.39s", n);
            app_config_save_zone(idx);
            fp2_idx = z->fp2_idx;
        }
        app_config_unlock();
        if (fp2_idx >= 0) mqtt_ha_publish_fp2_discovery(fp2_idx);
        hap_bridge_refresh_config();
    }
    cJSON_Delete(j);
    cJSON *resp = cJSON_CreateObject();
    cJSON_AddBoolToObject(resp, "ok", true);
    return send_json(req, resp);
}

static esp_err_t h_resync_fp2(httpd_req_t *req)
{
    char *body = read_post_body(req);
    if (!body) return httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "bad body");
    cJSON *j = cJSON_Parse(body);
    free(body);
    if (!j) return httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "bad json");
    cJSON *idx_j = cJSON_GetObjectItem(j, "idx");
    if (cJSON_IsNumber(idx_j)) {
        hap_controller_resync(idx_j->valueint);
    }
    cJSON_Delete(j);
    cJSON *resp = cJSON_CreateObject();
    cJSON_AddBoolToObject(resp, "ok", true);
    return send_json(req, resp);
}

static esp_err_t h_del_fp2(httpd_req_t *req)
{
    char *body = read_post_body(req);
    if (!body) return httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "bad body");
    cJSON *j = cJSON_Parse(body);
    free(body);
    if (!j) return httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "bad json");
    cJSON *idx_j = cJSON_GetObjectItem(j, "idx");
    bool unpaired = false;
    if (cJSON_IsNumber(idx_j)) {
        unpaired = hap_controller_unpair_and_delete(idx_j->valueint);
    }
    cJSON_Delete(j);
    cJSON *resp = cJSON_CreateObject();
    cJSON_AddBoolToObject(resp, "ok", true);
    cJSON_AddBoolToObject(resp, "unpaired", unpaired);
    return send_json(req, resp);
}

static esp_err_t h_zone_pair(httpd_req_t *req)
{
    char *body = read_post_body(req);
    if (!body) return httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "bad body");
    cJSON *j = cJSON_Parse(body);
    free(body);
    if (!j) return httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "bad json");

    int idx   = cJSON_IsNumber(cJSON_GetObjectItem(j, "idx")) ? cJSON_GetObjectItem(j, "idx")->valueint : -1;
    int start = cJSON_IsNumber(cJSON_GetObjectItem(j, "start")) ? cJSON_GetObjectItem(j, "start")->valueint : 0;
    cJSON_Delete(j);

    bool ok = true;
    if (start == 2) ok = miot_multi_occ_start_sync(idx);
    else if (start == 1) ok = miot_multi_occ_start_pairing(idx);
    else miot_multi_occ_stop_pairing();

    cJSON *resp = cJSON_CreateObject();
    cJSON_AddBoolToObject(resp, "ok", ok);
    return send_json(req, resp);
}

static esp_err_t h_zone_toggle(httpd_req_t *req)
{
    char *body = read_post_body(req);
    if (!body) return httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "bad body");
    cJSON *j = cJSON_Parse(body);
    free(body);
    if (!j) return httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "bad json");

    cJSON *idx_j = cJSON_GetObjectItem(j, "idx");
    cJSON *en_j  = cJSON_GetObjectItem(j, "enabled");
    if (cJSON_IsNumber(idx_j) && cJSON_IsBool(en_j)) {
        zone_slot_t *z = app_config_zone(idx_j->valueint);
        if (z && z->used) {
            z->miot_enabled = cJSON_IsTrue(en_j);
            app_config_save_zone(idx_j->valueint);
        }
    }
    cJSON_Delete(j);
    cJSON *resp = cJSON_CreateObject();
    cJSON_AddBoolToObject(resp, "ok", true);
    return send_json(req, resp);
}

static esp_err_t h_logs(httpd_req_t *req)
{
    char *buf = malloc(8192);
    if (!buf) return httpd_resp_send_500(req);
    size_t n = log_ring_read(buf, 8192);
    httpd_resp_set_type(req, "text/plain; charset=utf-8");
    esp_err_t err = httpd_resp_send(req, buf, (ssize_t)n);
    free(buf);
    return err;
}

static esp_err_t h_logs_clear(httpd_req_t *req)
{
    log_ring_clear();
    return httpd_resp_sendstr(req, "{\"ok\":true}");
}

static esp_err_t h_reboot(httpd_req_t *req)
{
    httpd_resp_sendstr(req, "{\"ok\":true}");
    vTaskDelay(pdMS_TO_TICKS(300));
    esp_restart();
    return ESP_OK;
}

static esp_err_t h_hk_pin(httpd_req_t *req)
{
    char *body = read_post_body(req);
    if (!body) return httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "bad body");
    cJSON *j = cJSON_Parse(body);
    free(body);
    if (!j) return httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "bad json");
    const char *pin = cJSON_GetStringValue(cJSON_GetObjectItem(j, "pin"));
    bool ok = false;
    if (pin && pin[0]) {
        hap_bridge_set_pin(pin, false);
        ok = true;
    }
    cJSON_Delete(j);
    cJSON *resp = cJSON_CreateObject();
    cJSON_AddBoolToObject(resp, "ok", ok);
    cJSON_AddStringToObject(resp, "pin", hap_bridge_get_pin());
    return send_json(req, resp);
}

static esp_err_t h_hk_reset(httpd_req_t *req)
{
    hap_bridge_reset_pairings();
    return httpd_resp_sendstr(req, "{\"ok\":true}");
}

static esp_err_t h_ota(httpd_req_t *req)
{
    const esp_partition_t *upd = esp_ota_get_next_update_partition(NULL);
    if (!upd) {
        return httpd_resp_send_err(req, HTTPD_500_INTERNAL_SERVER_ERROR, "No OTA partition");
    }

    ESP_LOGW(TAG, "OTA start -> partition %s (size=%lu)", upd->label, (unsigned long)upd->size);
    esp_ota_handle_t ota_h = 0;
    esp_err_t err = esp_ota_begin(upd, OTA_WITH_SEQUENTIAL_WRITES, &ota_h);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "esp_ota_begin failed: %s", esp_err_to_name(err));
        return httpd_resp_send_err(req, HTTPD_500_INTERNAL_SERVER_ERROR, "OTA begin failed");
    }

    uint8_t *buf = malloc(4096);
    if (!buf) {
        esp_ota_abort(ota_h);
        return httpd_resp_send_500(req);
    }

    int rem = req->content_len;
    int total = rem;
    int written = 0;
    int timeouts = 0;
    while (rem > 0) {
        int to_read = (rem > 4096) ? 4096 : rem;
        int r = httpd_req_recv(req, (char *)buf, (size_t)to_read);
        if (r <= 0) {
            if (r == HTTPD_SOCK_ERR_TIMEOUT && ++timeouts <= 5) continue;
            free(buf);
            esp_ota_abort(ota_h);
            ESP_LOGE(TAG, "OTA recv failed r=%d rem=%d", r, rem);
            return httpd_resp_send_err(req, HTTPD_500_INTERNAL_SERVER_ERROR, "Recv failed");
        }
        timeouts = 0;
        err = esp_ota_write(ota_h, buf, (size_t)r);
        if (err != ESP_OK) {
            free(buf);
            esp_ota_abort(ota_h);
            ESP_LOGE(TAG, "OTA write failed: %s", esp_err_to_name(err));
            return httpd_resp_send_err(req, HTTPD_500_INTERNAL_SERVER_ERROR, "OTA write failed");
        }
        rem -= r;
        written += r;
        if ((written % (256 * 1024)) < 4096) {
            ESP_LOGI(TAG, "OTA progress: %d / %d bytes", written, total);
        }
    }
    free(buf);

    err = esp_ota_end(ota_h);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "esp_ota_end failed: %s", esp_err_to_name(err));
        return httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Invalid firmware image");
    }

    err = esp_ota_set_boot_partition(upd);
    if (err != ESP_OK) {
        return httpd_resp_send_err(req, HTTPD_500_INTERNAL_SERVER_ERROR, "Set boot partition failed");
    }

    ESP_LOGW(TAG, "OTA success! Rebooting into %s...", upd->label);
    httpd_resp_sendstr(req, "OK");
    vTaskDelay(pdMS_TO_TICKS(600));
    esp_restart();
    return ESP_OK;
}

void web_ui_init(void)
{
    httpd_config_t cfg = HTTPD_DEFAULT_CONFIG();
    cfg.stack_size = 8192;
    cfg.max_uri_handlers = 22;
    cfg.recv_wait_timeout = 30;
    cfg.send_wait_timeout = 30;
    cfg.lru_purge_enable = true;

    httpd_handle_t srv = NULL;
    if (httpd_start(&srv, &cfg) != ESP_OK) {
        ESP_LOGE(TAG, "httpd_start failed");
        return;
    }

    static const httpd_uri_t uris[] = {
        { .uri = "/",                .method = HTTP_GET,  .handler = h_index },
        { .uri = "/qr.js",           .method = HTTP_GET,  .handler = h_qr_js },
        { .uri = "/favicon.ico",     .method = HTTP_GET,  .handler = h_favicon },
        { .uri = "/api/status",      .method = HTTP_GET,  .handler = h_status },
        { .uri = "/api/wifi_scan",   .method = HTTP_GET,  .handler = h_wifi_scan },
        { .uri = "/api/net",         .method = HTTP_POST, .handler = h_net },
        { .uri = "/api/scan",        .method = HTTP_GET,  .handler = h_scan },
        { .uri = "/api/pair_fp2",    .method = HTTP_POST, .handler = h_pair_fp2 },
        { .uri = "/api/rename_fp2",  .method = HTTP_POST, .handler = h_rename_fp2 },
        { .uri = "/api/rename_zone", .method = HTTP_POST, .handler = h_rename_zone },
        { .uri = "/api/resync_fp2",  .method = HTTP_POST, .handler = h_resync_fp2 },
        { .uri = "/api/del_fp2",     .method = HTTP_POST, .handler = h_del_fp2 },
        { .uri = "/api/zone_pair",   .method = HTTP_POST, .handler = h_zone_pair },
        { .uri = "/api/zone_toggle", .method = HTTP_POST, .handler = h_zone_toggle },
        { .uri = "/api/hk_pin",      .method = HTTP_POST, .handler = h_hk_pin },
        { .uri = "/api/hk_reset",    .method = HTTP_POST, .handler = h_hk_reset },
        { .uri = "/api/logs",        .method = HTTP_GET,  .handler = h_logs },
        { .uri = "/api/logs_clear",  .method = HTTP_POST, .handler = h_logs_clear },
        { .uri = "/api/reboot",      .method = HTTP_POST, .handler = h_reboot },
        { .uri = "/api/ota",         .method = HTTP_POST, .handler = h_ota },
    };
    for (size_t i = 0; i < sizeof(uris) / sizeof(uris[0]); i++) {
        httpd_register_uri_handler(srv, &uris[i]);
    }
    httpd_register_err_handler(srv, HTTPD_404_NOT_FOUND, h_captive_404);
    ESP_LOGI(TAG, "Web UI started on port 80 (OTA + Captive Portal + Live Logs)");
}
