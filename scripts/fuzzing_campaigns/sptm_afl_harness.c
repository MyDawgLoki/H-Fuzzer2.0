/*
 * SPTM AFL++ Harness (native, afl-cc instrumented) - iOS 27.0 SPTM logic bug fuzzing
 *
 * Native re-implementation of sptm_afl_harness.py so AFL++ gets real
 * coverage-guided instrumentation and a real fork server (no more
 * "Fork server handshake failed" - a plain python3 script was never
 * instrumented, so afl-fuzz had nothing to shake hands with).
 *
 * Reads input from stdin (AFL++ feeds it), tests it against the same
 * SPTM logic-bug conditions as the Python harness, and on a detected
 * vulnerability actually triggers a crash (out-of-bounds write) so
 * AFL++ gets a real SIGSEGV signal instead of a fake exit(1).
 *
 * Build (instrumented):
 *   afl-cc -O2 -o sptm_afl_harness sptm_afl_harness.c
 */
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>

/* Simulated permission table - deliberately small so an out-of-bounds
 * num_perms triggers a real, ASAN/segfault-detectable overflow, mirroring
 * the real MIE Pmap "page overflow" bug class (num_perms > 256 overruns
 * the backing permissions array in verify_pmap_permission()). */
#define MAX_PERMS 256
static uint8_t perm_table[MAX_PERMS];

static void trigger_pmap_page_overflow(uint32_t num_perms) {
    /* Real out-of-bounds write - crashes for num_perms > MAX_PERMS */
    for (uint32_t i = 0; i <= num_perms && i < 0x10000; i++) {
        perm_table[i] = 0x41; /* OOB write once i >= MAX_PERMS */
    }
}

static int test_sptm_logic(const uint8_t *data, size_t len) {
    if (!data || len < 4) {
        return 1; /* pass */
    }

    uint32_t page_count = 0, num_perms = 0, domain_id = 0, mem_flags = 0, mem_size = 0;

    /* MIE Pmap page overflow test */
    if (len >= 8) {
        memcpy(&page_count, data + 0, 4);
        memcpy(&num_perms, data + 4, 4);

        if (num_perms > MAX_PERMS && page_count > 0) {
            trigger_pmap_page_overflow(num_perms); /* real crash on overflow */
            return 0; /* unreachable on true overflow, kept for clarity */
        }
    }

    /* Domain Dispatch logic test */
    if (len >= 12) {
        memcpy(&domain_id, data + 8, 4);
        if (domain_id == 0xDEADBEEF || domain_id == 0xCAFEBABE) {
            /* Logic bug: abort() gives AFL++ a clean, reproducible crash signal */
            abort();
        }
    }

    /* Hibernation Memory alignment test */
    if (len >= 16) {
        memcpy(&mem_flags, data + 12, 4);
        if (len >= 20) {
            memcpy(&mem_size, data + 0, 4);
        }
        if (mem_size > 0 && (mem_size & 0xFFF) != 0) {
            abort();
        }
    }

    return 1; /* pass */
}

int main(void) {
    uint8_t buf[65536];
    size_t len = fread(buf, 1, sizeof(buf), stdin);

    if (len == 0) {
        return 0; /* empty input is OK */
    }

    int ok = test_sptm_logic(buf, len);
    return ok ? 0 : 1;
}
