/*
 * Educational vulnerable target: Stack buffer overflow demo.
 *
 * Intentionally contains an unbounded stack buffer read for AddressSanitizer testing.
 * DO NOT expose to public networks.
 */

#include <stdio.h>
#include <string.h>
#include <unistd.h>

void vulnerable_parse(void) {
    char stack_buffer[64];
    memset(stack_buffer, 0, sizeof(stack_buffer));

    /* Vulnerability: Reads up to 512 bytes into a 64-byte stack buffer */
    ssize_t bytes_read = read(0, stack_buffer, 512);

    if (bytes_read > 0) {
        printf("PROCESSED_NATIVE_BYTES:%zd\n", bytes_read);
    } else {
        printf("PROCESSED_NATIVE_EMPTY\n");
    }
}

int main(int argc, char *argv[]) {
    vulnerable_parse();
    return 0;
}
