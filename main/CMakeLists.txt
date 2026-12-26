set(SDK_DIR "${CMAKE_CURRENT_LIST_DIR}/../third_party/miot-ble-sdk")

idf_component_register(
    SRCS "app_main.c"
         "app_config.c"
         "log_ring.c"
         "captive_dns.c"
         "ed25519_compact.c"
         "hap_tlv8.c"
         "hap_crypto.c"
         "hap_controller.c"
         "hap_bridge.c"
         "miot_gatt.c"
         "miot_multi_occ.c"
         "mqtt_ha.c"
         "web_ui.c"
         "${SDK_DIR}/src/miot_beacon.c"
         "${SDK_DIR}/src/miot_crypto.c"
         "${SDK_DIR}/src/miot_auth.c"
         "${SDK_DIR}/src/miot_device.c"
         "${SDK_DIR}/src/miot_ag2.c"
         "${SDK_DIR}/src/miot_spec.c"
         "${SDK_DIR}/src/miot_props.c"
         "${SDK_DIR}/src/miot_profiles.c"
         "${SDK_DIR}/port/esp32/miot_port_esp32.c"
    INCLUDE_DIRS "." "${SDK_DIR}/include"
    EMBED_TXTFILES "index.html" "qr.js"
    PRIV_REQUIRES
        bt
        nvs_flash
        mbedtls
        esp_wifi
        esp_event
        esp_netif
        esp_http_server
        esp_timer
        driver
        mqtt
        json
        mdns
        app_update
)

target_compile_definitions(${COMPONENT_LIB} PRIVATE MBEDTLS_DECLARE_PRIVATE_IDENTIFIERS)
