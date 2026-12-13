#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAGIC_CRC 0xDEADBEEF

/*
 * Sample target with "silent" bugs for TRIAGE-AI demonstration:
 * 1. Magic-check guard (stalls vanilla greybox fuzzers)
 * 2. Silent heap-buffer-overflow (caught by ASan, often no immediate SIGSEGV)
 * 3. Uninitialized stack read (caught by MSan, silent in normal execution)
 */
void parse_mqtt_publish(const uint8_t *buf, size_t len, uint32_t crc) {
    if (crc != MAGIC_CRC) {
        return; // Guard constraint for FuzzReachAgent
    }

    // Silent Bug 1: Heap buffer overflow (allocates 16 bytes, copies up to len)
    char *topic = (char *)malloc(16);
    if (!topic) return;
    memcpy(topic, buf, len); // ASan: heap-buffer-overflow when len > 16

    // Silent Bug 2: Uninitialized variable read (MSan: use-of-uninitialized-value)
    int qos_flag;
    if (len > 4 && buf[0] == 0x30) {
        qos_flag = 1;
    }
    if (qos_flag == 1) {
        printf("QoS 1 packet processed\n");
    }

    free(topic);
}

int main(void) {
    uint8_t sample_payload[32];
    memset(sample_payload, 'A', sizeof(sample_payload));
    parse_mqtt_publish(sample_payload, sizeof(sample_payload), MAGIC_CRC);
    return 0;
}
