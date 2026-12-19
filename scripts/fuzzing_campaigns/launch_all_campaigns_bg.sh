#!/bin/bash
# Launch all 7 fuzzing campaigns as background jobs
# Monitor with: tail -f /tmp/*/fuzz_log.txt
# Kill all with: killall afl-fuzz python3

set -e

FUZZ_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$FUZZ_DIR"

echo "=========================================="
echo "iOS 27.0.1 Fuzzing Campaign - Batch Launch"
echo "=========================================="
echo ""

# Function to launch campaign
launch_campaign() {
    local name=$1
    local seeds=$2
    local output=$3
    local offset=$4
    local timeout=$5

    echo "Launching $name..."
    nohup afl-fuzz -U -m none -i "$seeds" -o "$output" -V "$timeout" \
        -- python3 scripts/sptm/sptm_fuzz_afl.py sptm.bin $offset @@ \
        > "${output}/fuzz.log" 2>&1 &

    echo "  - PID: $!"
    echo "  - Log: ${output}/fuzz.log"
    echo ""
}

# Campaign 1: TXM Code-Signing
launch_campaign \
    "TXM Code-Signing" \
    "scripts/sptm/txm_codesign_seeds" \
    "/tmp/txm_out" \
    "" \
    "600"

# Campaign 2: Domain Dispatch
launch_campaign \
    "Domain Dispatch" \
    "scripts/sptm/domain_dispatch_seeds" \
    "/tmp/domain_out" \
    "" \
    "600"

# Campaign 3: Hibernation Memory
nohup afl-fuzz -U -m none -i "scripts/sptm/hibernation_seeds" -o "/tmp/hib_out" -V 600 \
    -- python3 scripts/sptm/sptm_fuzz_afl.py sptm.bin @@ 0x1b7ac \
    > /tmp/hib_out/fuzz.log 2>&1 &
echo "Launching Hibernation Memory... (PID: $!)"
echo ""

# Campaign 4: MTE Tags
nohup afl-fuzz -U -m none -i "scripts/sptm/mte_tag_seeds" -o "/tmp/mte_out" -V 600 \
    -- python3 scripts/sptm/sptm_fuzz_afl.py sptm.bin @@ 0x2b028 \
    > /tmp/mte_out/fuzz.log 2>&1 &
echo "Launching MTE Tags... (PID: $!)"
echo ""

# Campaign 5: MIE Regions
nohup afl-fuzz -U -m none -i "scripts/sptm/mie_region_seeds" -o "/tmp/mie_out" -V 600 \
    -- python3 scripts/sptm/sptm_fuzz_afl.py sptm.bin @@ \
    > /tmp/mie_out/fuzz.log 2>&1 &
echo "Launching MIE Regions... (PID: $!)"
echo ""

# Campaign 6: Tag Permissions
nohup afl-fuzz -U -m none -i "scripts/sptm/mie_tag_perm_seeds" -o "/tmp/perm_out" -V 600 \
    -- python3 scripts/sptm/sptm_fuzz_afl.py sptm.bin @@ 0x2b028 \
    > /tmp/perm_out/fuzz.log 2>&1 &
echo "Launching Tag Permissions... (PID: $!)"
echo ""

# Campaign 7: IPC/Mach Registry
nohup afl-fuzz -U -m none -i "scripts/kernelcache/ipc_registry_seeds" -o "/tmp/ipc_out" -V 1200 \
    -- python3 scripts/kernelcache/kernel_fuzz_afl.py kernelcache.bin @@ \
    > /tmp/ipc_out/fuzz.log 2>&1 &
echo "Launching IPC/Mach Registry... (PID: $!)"
echo ""

echo "=========================================="
echo "All 7 campaigns launched in background!"
echo "=========================================="
echo ""
echo "Monitor progress:"
echo "  tail -f /tmp/*/fuzz.log              (all logs)"
echo "  tail -f /tmp/txm_out/fuzz.log        (TXM campaign)"
echo "  tail -f /tmp/domain_out/fuzz.log     (Domain campaign)"
echo "  tail -f /tmp/hib_out/fuzz.log        (Hibernation campaign)"
echo "  tail -f /tmp/mte_out/fuzz.log        (MTE campaign)"
echo "  tail -f /tmp/mie_out/fuzz.log        (MIE campaign)"
echo "  tail -f /tmp/perm_out/fuzz.log       (Permissions campaign)"
echo "  tail -f /tmp/ipc_out/fuzz.log        (IPC campaign)"
echo ""
echo "Check for crashes:"
echo "  find /tmp/*/crashes -type f          (all crashes)"
echo "  ls -la /tmp/*/crashes/               (crash directories)"
echo ""
echo "Kill all campaigns:"
echo "  killall afl-fuzz python3"
echo ""
echo "Kill specific campaign:"
echo "  kill <PID>"
echo ""
