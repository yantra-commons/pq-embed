/*
 * pq-embed hardware measurement harness.
 *
 * For each enabled ML-DSA parameter set: generate a key pair and sign a fixed 32-byte
 * message with liboqs (via esp-pqc), then run OQS_SIG_verify ITERATIONS times inside a
 * dedicated task and report verify cycles (mean/min/max) and the task's stack high-water
 * mark as one JSON line:
 *
 *   {"pq_embed_harness":1,"scheme":"ml-dsa-65",...}
 *
 * Feed the serial log to `pq-embed ingest`. This file performs no cryptography itself;
 * every cryptographic operation is a liboqs library call.
 *
 * Stack: ESP-IDF FreeRTOS takes and reports stack sizes in bytes, so
 * used = VERIFY_TASK_STACK_BYTES - uxTaskGetStackHighWaterMark().
 * The value includes the small task entry overhead; public key and signature live on the heap.
 */
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "esp_cpu.h"
#include "esp_log.h"
#include "esp_system.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "sdkconfig.h"
#include <oqs/oqs.h>

#define ITERATIONS 100
#define VERIFY_TASK_STACK_BYTES (48 * 1024)

static const char *TAG = "pq-embed-harness";

typedef struct {
    OQS_SIG *sig;
    const uint8_t *msg;
    size_t msg_len;
    const uint8_t *signature;
    size_t signature_len;
    const uint8_t *pk;
    uint32_t cyc_min, cyc_max;
    uint64_t cyc_sum;
    int failures;
    uint32_t stack_used;
    SemaphoreHandle_t done;
} verify_job_t;

static void verify_task(void *arg) {
    verify_job_t *job = (verify_job_t *)arg;
    job->cyc_min = UINT32_MAX;
    job->cyc_max = 0;
    job->cyc_sum = 0;
    job->failures = 0;
    for (int i = 0; i < ITERATIONS; i++) {
        uint32_t start = esp_cpu_get_cycle_count();
        OQS_STATUS rc = OQS_SIG_verify(job->sig, job->msg, job->msg_len, job->signature,
                                       job->signature_len, job->pk);
        uint32_t cycles = esp_cpu_get_cycle_count() - start; /* unsigned diff handles wrap */
        if (rc != OQS_SUCCESS) {
            job->failures++;
        }
        if (cycles < job->cyc_min) job->cyc_min = cycles;
        if (cycles > job->cyc_max) job->cyc_max = cycles;
        job->cyc_sum += cycles;
    }
    job->stack_used = VERIFY_TASK_STACK_BYTES - (uint32_t)uxTaskGetStackHighWaterMark(NULL);
    xSemaphoreGive(job->done);
    vTaskDelete(NULL);
}

/* "esp32c6" -> "ESP32-C6", to match pq-embed profile chip names. */
static void chip_name(char *out, size_t n) {
    const char *t = CONFIG_IDF_TARGET;
    size_t j = 0;
    for (size_t i = 0; t[i] && j + 2 < n; i++) {
        if (i == 5 && t[i]) out[j++] = '-';
        char c = t[i];
        out[j++] = (c >= 'a' && c <= 'z') ? (char)(c - 32) : c;
    }
    out[j] = 0;
}

static void run(const char *alg, const char *scheme_id) {
    if (!OQS_SIG_alg_is_enabled(alg)) {
        ESP_LOGW(TAG, "%s not enabled in this build; skipped", alg);
        return;
    }
    OQS_SIG *sig = OQS_SIG_new(alg);
    if (!sig) {
        ESP_LOGE(TAG, "OQS_SIG_new(%s) failed", alg);
        return;
    }
    uint8_t *pk = malloc(sig->length_public_key);
    uint8_t *sk = malloc(sig->length_secret_key);
    uint8_t *signature = malloc(sig->length_signature);
    static const uint8_t msg[32] = "pq-embed harness fixed message!";
    size_t sig_len = 0;
    verify_job_t job = {0};
    if (!pk || !sk || !signature) {
        ESP_LOGE(TAG, "out of memory for %s buffers", alg);
        goto out;
    }
    if (OQS_SIG_keypair(sig, pk, sk) != OQS_SUCCESS ||
        OQS_SIG_sign(sig, signature, &sig_len, msg, sizeof msg, sk) != OQS_SUCCESS) {
        ESP_LOGE(TAG, "%s keypair/sign failed", alg);
        goto out;
    }
    job.sig = sig;
    job.msg = msg;
    job.msg_len = sizeof msg;
    job.signature = signature;
    job.signature_len = sig_len;
    job.pk = pk;
    job.done = xSemaphoreCreateBinary();
    if (xTaskCreate(verify_task, "pq_verify", VERIFY_TASK_STACK_BYTES, &job, 5, NULL) != pdPASS) {
        ESP_LOGE(TAG, "could not create verify task (%d bytes stack)", VERIFY_TASK_STACK_BYTES);
        goto out;
    }
    xSemaphoreTake(job.done, portMAX_DELAY);
    vSemaphoreDelete(job.done);
    if (job.failures) {
        ESP_LOGE(TAG, "%s: %d of %d verifications failed; not reporting", alg, job.failures, ITERATIONS);
        goto out;
    }
    char chip[24];
    chip_name(chip, sizeof chip);
    printf("{\"pq_embed_harness\":1,\"scheme\":\"%s\",\"implementation\":\"esp-pqc/liboqs\","
           "\"chip\":\"%s\",\"board\":null,\"clock_hz\":%" PRIu32 ",\"iterations\":%d,"
           "\"verify_cycles_mean\":%" PRIu64 ",\"verify_cycles_min\":%" PRIu32
           ",\"verify_cycles_max\":%" PRIu32 ",\"verify_stack_bytes\":%" PRIu32
           ",\"verify_code_bytes\":null,\"toolchain\":\"ESP-IDF %s\",\"portable\":true}\n",
           scheme_id, chip, (uint32_t)CONFIG_ESP_DEFAULT_CPU_FREQ_MHZ * 1000000u, ITERATIONS,
           job.cyc_sum / ITERATIONS, job.cyc_min, job.cyc_max, job.stack_used, esp_get_idf_version());
out:
    free(pk);
    if (sk) {
        OQS_MEM_cleanse(sk, sig->length_secret_key);
        free(sk);
    }
    free(signature);
    OQS_SIG_free(sig);
}

void app_main(void) {
    ESP_LOGI(TAG, "start: %d verifications per parameter set at %d MHz", ITERATIONS,
             CONFIG_ESP_DEFAULT_CPU_FREQ_MHZ);
    run("ML-DSA-44", "ml-dsa-44");
    run("ML-DSA-65", "ml-dsa-65");
    run("ML-DSA-87", "ml-dsa-87");
    ESP_LOGI(TAG, "done");
}
