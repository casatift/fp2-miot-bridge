#include "esp_err.h"
#include "esp_attr.h"

/* Workaround for XMC 16MB flash chip (JEDEC ID 0x207018) not listed in IDF 5.5 is_xmc_chip_strict() */
esp_err_t IRAM_ATTR __wrap_bootloader_flash_xmc_startup(void)
{
    return ESP_OK;
}
