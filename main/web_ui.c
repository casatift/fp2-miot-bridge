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

extern const uint8_t qr_js_start[] asm("_binary_qr_js_start");
extern const uint8_t qr_js_end[]   asm("_binary_qr_js_end");

static const char INDEX_HTML[] =
"<!DOCTYPE html><html lang='zh-CN'><head><meta charset='utf-8'>"
"<meta name='viewport' content='width=device-width,initial-scale=1'>"
"<title>FP2 → 米家人在 &amp; HA 桥接器</title>"
"<style>"
"body{font-family:system-ui,-apple-system,sans-serif;max-width:980px;margin:16px auto;padding:0 12px;background:#f5f6fa;color:#222}"
"h1{font-size:19px;margin:0 0 10px}.card{background:#fff;border-radius:10px;padding:14px;margin-bottom:12px;box-shadow:0 1px 4px rgba(0,0,0,.08)}"
"h2{font-size:15px;margin:0 0 10px;color:#333}input,select{padding:6px 8px;border:1px solid #ccc;border-radius:6px;margin:2px;font-size:13px}"
"button{padding:6px 11px;border:0;border-radius:6px;background:#2563eb;color:#fff;cursor:pointer;margin:2px;font-size:12px}"
"button.sec{background:#64748b}button.warn{background:#dc2626}button.ok{background:#16a34a}"
"table{width:100%;border-collapse:collapse;font-size:13px}th,td{border-bottom:1px solid #eee;padding:7px 5px;text-align:left}"
".tbl{overflow-x:auto}.row{display:flex;flex-wrap:wrap;align-items:center;gap:6px;margin-bottom:6px}"
".tag{display:inline-block;padding:2px 7px;border-radius:99px;font-size:12px;color:#fff}"
".on{background:#16a34a}.off{background:#94a3b8}.pair{background:#f59e0b}"
"pre#logbox{background:#0f172a;color:#e2e8f0;padding:10px;border-radius:8px;height:220px;overflow:auto;font-size:12px;line-height:1.4;white-space:pre-wrap;margin:6px 0 0}"
".prog{height:8px;background:#e2e8f0;border-radius:99px;overflow:hidden;margin-top:6px;display:none}"
".prog>div{height:100%;background:#16a34a;width:0%;transition:width .15s}"
".hk-wrap{display:flex;flex-wrap:wrap;align-items:center;gap:16px}"
".hk-badge{border:2px solid #111;border-radius:12px;padding:8px 10px 6px;background:#fff;text-align:center;flex:0 0 auto}"
".hk-code{display:flex;align-items:center;justify-content:center;gap:6px;font-family:ui-monospace,Consolas,monospace;font-size:15px;font-weight:700;letter-spacing:1.5px;margin-bottom:4px;color:#111}"
".hk-qr svg{display:block;margin:0 auto}"
"</style><script src='/qr.js'></script></head><body>"
"<h1>Aqara FP2 → 米家人在 &amp; HA MQTT 桥接器 (ESP32-S3)</h1>"
"<div class='card' id='sys'>加载中...</div>"

"<div class='card'><h2>1. Wi-Fi &amp; MQTT 配置</h2>"
"<div class='row'>"
"<button class='sec' onclick='scanWifi()'>扫描周围 Wi-Fi</button>"
"<select id='wlist' style='min-width:180px;display:none' onchange='if(this.value)ssid.value=this.value'></select>"
"</div>"
"<div class='row'><input id='ssid' placeholder='Wi-Fi SSID'><input id='wpass' type='password' placeholder='Wi-Fi 密码(留空不改)'></div>"
"<div class='row'><input id='mhost' style='width:165px' placeholder='MQTT IP(如192.168.12.163)'>"
"<input id='mport' style='width:70px' value='1883' placeholder='端口'>"
"<input id='muser' placeholder='MQTT 用户名'><input id='mpass' type='password' placeholder='MQTT 密码'>"
"<input id='mpref' placeholder='主题前缀(fp2bridge)'></div>"
"<button onclick='saveNet()'>保存并重启</button></div>"

"<div class='card'><h2>2. 扫描或手动配对 Aqara FP2 (HomeKit)</h2>"
"<div class='row'><button onclick='scanFp2()'>扫描局域网 FP2 (mDNS)</button></div>"
"<div id='scanRes' style='margin:6px 0;font-size:12px;color:#666'></div>"
"<div class='row' style='border-top:1px solid #eee;padding-top:8px;margin-top:8px'>"
"<span style='font-size:12px;color:#555'>手动配对(防mDNS隔离)：</span>"
"<input id='m_name' placeholder='名称(如客厅FP2)' style='width:120px'>"
"<input id='m_ip' placeholder='IP(如192.168.12.81)' style='width:135px'>"
"<input id='m_port' value='51826' placeholder='端口' style='width:65px'>"
"<input id='m_pin' placeholder='XXX-XX-XXX' style='width:105px'>"
"<button onclick='manualPair()'>手动配对</button></div></div>"

"<div class='card'><h2>3. 已接入 FP2 列表</h2><div class='tbl' id='fp2List'></div></div>"

"<div class='card'><h2>4. 全部分区 → 独立米家人在映射</h2>"
"<div style='font-size:12px;color:#666;margin-bottom:8px'>点「米家配对」后打开原版米家 App → + → 添加设备 → 附近设备即可添加独立小米人体存在传感器（含对应 FP2 光照度）。改名会同步刷新 HA 实体名。</div>"
"<div class='tbl' id='zoneList'></div></div>"

"<div class='card'><h2>5. 桥接回苹果 HomeKit（扫码直接添加）</h2>"
"<div style='font-size:12px;color:#666;margin-bottom:10px'>iPhone 打开「家庭」App → 右上角 + → 添加配件 → 直接扫描下方二维码即可（默认沿用第 1 台 FP2 的原配对码）。</div>"
"<div class='hk-wrap'>"
"<div class='hk-badge'><div class='hk-code'><span>🏠</span><span id='hkCode'>--- -- ---</span></div><div class='hk-qr' id='hkQr'></div></div>"
"<div style='flex:1;min-width:220px'>"
"<div class='row' id='hkBar'>加载中...</div>"
"<div class='row'><input id='hkPin' placeholder='XXX-XX-XXX' style='width:120px'>"
"<button onclick='setHkPin()'>修改配对码</button>"
"<button class='warn' onclick='resetHk()'>重置 HomeKit 配对</button></div>"
"<div style='font-size:12px;color:#666;margin-top:4px'>所有已接入的 FP2 会自动作为独立设备出现在苹果家庭中，后续新增或删除 FP2 也会自动同步。</div>"
"</div></div></div>"

"<div class='card'><h2>6. 网页 OTA 固件升级</h2>"
"<div class='row'><input type='file' id='otaFile' accept='.bin'>"
"<button class='ok' onclick='doOta()'>上传并升级</button>"
"<span id='otaMsg' style='font-size:12px;color:#555'></span></div>"
"<div class='prog' id='otaProg'><div id='otaBar'></div></div></div>"

"<div class='card'><h2>7. 实时运行日志</h2>"
"<div class='row'>"
"<button class='sec' onclick='toggleLog()' id='logBtn'>暂停刷新</button>"
"<button class='sec' onclick='clearLog()'>清空日志</button>"
"</div><pre id='logbox'>加载日志中...</pre></div>"

"<script>"
"let logPaused=false,otaRunning=false,lastQrUri='';"
"function renderHkQr(uri,pin){if(!uri||uri===lastQrUri)return;lastQrUri=uri;hkCode.textContent=pin;"
"try{if(typeof qrcode==='function'){let q=qrcode(0,'M');q.addData(uri);q.make();hkQr.innerHTML=q.createSvgTag(4,2);}}catch(e){}}"
"async function api(u,o){let r=await fetch(u,o);return r.json();}"
"async function load(){if(otaRunning)return;try{let d=await api('/api/status');"
"sys.innerHTML=`MQTT: <span class='tag ${d.mqtt_ok?'on':'off'}'>${d.mqtt_ok?'已连接':'未连接'}</span> &nbsp; Wi-Fi: <b>${d.rssi} dBm</b> &nbsp; 剩余内存: <b>${(d.free_heap/1024).toFixed(1)} KB</b> &nbsp; 固件分区: <b>${d.ota_part}</b> &nbsp; 米家配对中: <b>${d.pair_zone>=0?('Zone #'+d.pair_zone):'无'}</b> ${d.pair_zone>=0?\"<button class='warn' onclick='stopPair()'>停止配对</button>\":''} <button class='sec' onclick='rebootDev()'>重启设备</button>`;"
"if(!window._inited){window._inited=1;ssid.value=d.net.wifi_ssid;mhost.value=d.net.mqtt_host;mport.value=d.net.mqtt_port||1883;muser.value=d.net.mqtt_user;mpref.value=d.net.mqtt_prefix;hkPin.value=d.hk.pin;}"
"hkBar.innerHTML=`HomeKit 状态: <span class='tag ${d.hk.paired>0?'on':'off'}'>${d.hk.paired>0?('已配对 '+d.hk.paired+' 台苹果设备'):'待配对'}</span> &nbsp; ID: <code>${d.hk.id}</code>`;"
"renderHkQr(d.hk.setup_uri,d.hk.pin);"
"let fh='<table><tr><th>#</th><th>名称</th><th>IP:端口</th><th>HAP ID</th><th>状态</th><th>光照</th><th>操作</th></tr>';"
"d.fp2.forEach(f=>{fh+=`<tr><td>${f.idx}</td><td><b>${f.name}</b></td><td>${f.ip}:${f.port}</td><td>${f.hap_id}</td>"
"<td><span class='tag ${f.connected?'on':'off'}'>${f.connected?'在线':'重连中'}</span> ${f.last_err||''}</td>"
"<td>${f.lux.toFixed(1)} lx</td><td><button class='sec' onclick=\"renameFp2(${f.idx},'${f.name.replace(/'/g,'')}')\">改名</button>"
"<button class='warn' onclick='delFp2(${f.idx})'>删除</button></td></tr>`;});"
"fp2List.innerHTML=fh+'</table>';"
"let zh='<table><tr><th>#</th><th>FP2</th><th>分区名</th><th>有人/光照</th><th>虚拟 MAC</th><th>米家状态</th><th>操作</th></tr>';"
"d.zones.forEach(z=>{let isP=(d.pair_zone===z.idx);"
"zh+=`<tr><td>${z.idx}</td><td>FP2#${z.fp2_idx}</td><td><b>${z.name}</b></td>"
"<td><span class='tag ${z.occupied?'on':'off'}'>${z.occupied?'有人':'无人'}</span> ${z.lux.toFixed(1)}lx</td>"
"<td><code>${z.mac}</code></td>"
"<td><span class='tag ${isP?'pair':(z.miot_bound?'on':'off')}'>${isP?'配对中...':(z.miot_bound?'已绑定':'未绑定')}</span></td>"
"<td><button class='ok' onclick='pairZone(${z.idx})'>米家配对</button>"
"<button class='sec' onclick=\"renameZone(${z.idx},'${z.name.replace(/'/g,'')}')\">改名</button>"
"<button class='sec' onclick='toggleZone(${z.idx},${z.miot_enabled?0:1})'>${z.miot_enabled?'禁用':'启用'}</button></td></tr>`;});"
"zoneList.innerHTML=zh+'</table>';}catch(e){}}"
"async function loadLogs(){if(logPaused||otaRunning)return;try{let r=await fetch('/api/logs');let t=await r.text();let b=logbox;let atB=(b.scrollTop+b.clientHeight>=b.scrollHeight-25);b.textContent=t;if(atB)b.scrollTop=b.scrollHeight;}catch(e){}}"
"function toggleLog(){logPaused=!logPaused;logBtn.textContent=logPaused?'恢复刷新':'暂停刷新';}"
"async function clearLog(){await fetch('/api/logs_clear',{method:'POST'});logbox.textContent='';}"
"async function scanWifi(){wlist.style.display='inline-block';wlist.innerHTML='<option>正在扫描 Wi-Fi...</option>';"
"let r=await api('/api/wifi_scan');wlist.innerHTML='<option value=\"\">-- 选择扫描到的 Wi-Fi --</option>';"
"r.items.forEach(it=>{let o=document.createElement('option');o.value=it.ssid;o.textContent=`${it.ssid} (${it.rssi} dBm)`;wlist.appendChild(o);});}"
"async function saveNet(){await api('/api/net',{method:'POST',body:JSON.stringify({wifi_ssid:ssid.value,wifi_pass:wpass.value,mqtt_host:mhost.value.trim(),mqtt_port:parseInt(mport.value)||1883,mqtt_user:muser.value,mqtt_pass:mpass.value,mqtt_prefix:mpref.value})});alert('已保存，设备即将重启');}"
"async function rebootDev(){if(!confirm('确认重启设备？'))return;await fetch('/api/reboot',{method:'POST'});alert('设备重启中...');}"
"async function scanFp2(){scanRes.innerHTML='正在扫描 mDNS (约 2.5 秒)...';let r=await api('/api/scan');"
"if(!r.items.length){scanRes.innerHTML='未发现 _hap._tcp 设备（可尝试下方手动输入 IP 配对）';return;}"
"let h='<table><tr><th>名称</th><th>IP:端口</th><th>ID</th><th>配对状态</th><th>8位HomeKit码</th></tr>';"
"r.items.forEach((it,i)=>{h+=`<tr><td>${it.name}</td><td>${it.ip}:${it.port}</td><td>${it.hap_id}</td>"
"<td>${it.unpaired?'可配对':'已绑定'}</td>"
"<td><input id='pin_${i}' placeholder='XXX-XX-XXX' style='width:105px'>"
"<button onclick=\"pairFp2('${it.ip}',${it.port},'${it.hap_id}','${it.name}',pin_${i}.value)\">配对</button></td></tr>`;});"
"scanRes.innerHTML=h+'</table>';}"
"async function manualPair(){await pairFp2(m_ip.value.trim(),parseInt(m_port.value)||51826,'',m_name.value.trim()||'FP2',m_pin.value.trim());}"
"async function pairFp2(ip,port,hap_id,name,pin){if(!ip||!pin){alert('请填写 IP 和 8 位配对码（如 123-45-678）');return;}"
"let r=await api('/api/pair_fp2',{method:'POST',body:JSON.stringify({ip,port,hap_id,name,pin})});"
"alert(r.ok?'配对成功！':'配对失败: '+r.err);load();}"
"async function renameFp2(idx,oldN){let n=prompt('输入新的 FP2 名称：',oldN);if(!n)return;await api('/api/rename_fp2',{method:'POST',body:JSON.stringify({idx,name:n.trim()})});load();}"
"async function renameZone(idx,oldN){let n=prompt('输入新的分区名称（同步到 HA）：',oldN);if(!n)return;await api('/api/rename_zone',{method:'POST',body:JSON.stringify({idx,name:n.trim()})});load();}"
"async function delFp2(idx){if(!confirm('确认解除配对并删除该 FP2 及其所有分区？'))return;let r=await api('/api/del_fp2',{method:'POST',body:JSON.stringify({idx})});alert(r.unpaired?'已通知 FP2 解除 HomeKit 绑定，现在可直接接回苹果家庭！':'已删除本地记录（FP2 当前离线，如需接回苹果家庭请手动复位 FP2）');load();}"
"async function pairZone(idx){await api('/api/zone_pair',{method:'POST',body:JSON.stringify({idx,start:1})});load();}"
"async function stopPair(){await api('/api/zone_pair',{method:'POST',body:JSON.stringify({idx:-1,start:0})});load();}"
"async function toggleZone(idx,en){await api('/api/zone_toggle',{method:'POST',body:JSON.stringify({idx,enabled:!!en})});load();}"
"async function setHkPin(){let p=hkPin.value.trim();if(!p)return;let r=await api('/api/hk_pin',{method:'POST',body:JSON.stringify({pin:p})});alert(r.ok?'HomeKit 配对码已更新为 '+r.pin:'请输入 8 位数字配对码');load();}"
"async function resetHk(){if(!confirm('确认清除所有苹果家庭配对记录，使其恢复待配对状态？'))return;await api('/api/hk_reset',{method:'POST'});alert('已重置 HomeKit 配对');load();}"
"function doOta(){let f=otaFile.files[0];if(!f){alert('请先选择 .bin 固件文件');return;}"
"otaRunning=true;otaProg.style.display='block';otaBar.style.width='0%';otaMsg.textContent='正在上传...';"
"let x=new XMLHttpRequest();x.open('POST','/api/ota',true);x.timeout=120000;"
"x.upload.onprogress=e=>{if(e.lengthComputable){let p=Math.round(e.loaded*100/e.total);otaBar.style.width=p+'%';otaMsg.textContent='上传中 '+p+'%';}};"
"x.onload=()=>{if(x.status===200){otaBar.style.width='100%';otaMsg.textContent='升级成功，设备重启中...';setTimeout(()=>location.reload(),6000);}else{otaRunning=false;otaMsg.textContent='升级失败('+x.status+'): '+x.responseText;}};"
"x.onerror=()=>{otaRunning=false;otaMsg.textContent='网络中断';};x.ontimeout=()=>{otaRunning=false;otaMsg.textContent='上传超时';};x.send(f);}"
"load();loadLogs();setInterval(load,2500);setInterval(loadLogs,2000);"
"</script></body></html>";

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
    return httpd_resp_send(req, INDEX_HTML, HTTPD_RESP_USE_STRLEN);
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
    const esp_partition_t *running = esp_ota_get_running_partition();
    cJSON_AddStringToObject(root, "ota_part", running ? running->label : "?");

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
    if (start) ok = miot_multi_occ_start_pairing(idx);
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
